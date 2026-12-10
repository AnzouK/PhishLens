"""
The text agent: a fine-tuned transformer that scores the wording of an
email, and its LIME explanation.

load() runs once at startup (FastAPI lifespan); text_agent() and
explain() are synchronous and CPU-bound, so the API calls them from a
worker thread.

A model directory can carry phishlens_text_agent.json, describing how the
model expects its input and how to read its output:

    {"normalize": true,            # text_normalize.normalize_text first
     "max_length": 256,            # tokens
     "temperature": 0.447,         # calibrated scores: softmax(logits / T)
     "override_threshold": 0.7,    # text score that can force the verdict
     "name": "...",                # shown in /health and the extension
     "version": "..."}

Without it (the v1 DistilBERT), the text is used as is, T = 1 and the
override threshold is settings.HIGH_CONF_OVERRIDE. A calibration.json
from the training code ({"temperature": T}) is read too.
"""

from __future__ import annotations

import json
import logging
import os
import stat
import time
from pathlib import Path
from typing import Any

import numpy as np

import model_cache
import settings
from language import FUNCTION_WORDS
from settings import (
    CLASS_NAMES,
    HF_MODEL_REPO,
    HF_MODEL_REVISION,
    HIGH_CONF_OVERRIDE,
    LIME_MAX_CHARS,
    LIME_NUM_SAMPLES,
    MAX_LEN,
    MODEL_CACHE_DIR,
    MODEL_DIR,
    MODEL_DTYPE,
    TORCH_NUM_THREADS,
)
from text_normalize import normalize_text
from unicode_text import collapse_invisible, without_invisible

LEGACY_REPO = "AnzouKiona/phishlens-distilbert"
META_FILE = "phishlens_text_agent.json"

logger = logging.getLogger("phishlens.text_model")

STATE: dict[str, Any] = {}
# Model folders copied from the cache by this process and not loaded
# yet: if one does not load, load() removes it and downloads the model
# instead.
_FROM_CACHE: set[Path] = set()


def _pick_device() -> str:
    """Apple Silicon GPU (MPS), then CUDA, then CPU."""
    import torch

    if hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
        return "mps"
    if torch.cuda.is_available():
        return "cuda"
    return "cpu"


def _regular(path: Path, follow: bool = True) -> bool:
    """A regular file that is not empty. A symbolic link to one counts,
    unless `follow` is False."""
    try:
        info = os.stat(path) if follow else os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(info.st_mode) and info.st_size > 0


def _has_weights(path: Path, follow: bool = True) -> bool:
    """True when the folder holds weights: a non-empty *.safetensors or
    *.bin file, or, for weights split in several files, every file named
    in model.safetensors.index.json. `follow`: see _regular."""
    index = path / "model.safetensors.index.json"
    try:
        if os.path.lexists(index):
            if not _regular(index, follow):
                return False
            shards = set(json.loads(index.read_text())["weight_map"].values())
            return bool(shards) and all(
                isinstance(s, str)
                and model_cache.single_component(s)
                and _regular(path / s, follow)
                for s in shards
            )
        return any(
            n.endswith((".safetensors", ".bin")) and _regular(path / n, follow)
            for n in os.listdir(path)
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def _complete(path: Path, follow: bool = True) -> bool:
    """Configuration, tokenizer and weights are all there. Without the
    weights, a download or a copy that stopped half way would be taken
    for a model and fail at load on every start.

    The local model folder may be made of symbolic links to real files
    (a huggingface_hub snapshot folder, mounted as MODEL_DIR): they are
    followed. For a cache source `follow` is False, because copy_tree
    refuses every link."""
    return (
        path.is_dir()
        and _regular(path / "config.json", follow)
        and _regular(path / "tokenizer_config.json", follow)
        and _has_weights(path, follow)
    )


def _copy_from_cache(cache_dir: Path, name: str, target: Path) -> bool:
    """Copy the model folder cache_dir/name to target (model_cache.py).
    False, with a warning, when the cache has no complete copy or the
    copy fails: the caller then downloads the model, unless another
    process has put it in place meanwhile."""
    try:
        if not model_cache.single_component(name):
            raise OSError(f"{name!r} is not a folder name")
        src = cache_dir / name
        # lstat first: _complete would follow a symbolic link.
        if not stat.S_ISDIR(os.lstat(src).st_mode):
            raise OSError(f"{src} is not a folder")
        if not _complete(src, follow=False):
            raise OSError("no complete copy there (configuration, tokenizer and weights)")
        start = time.monotonic()
        files, size = model_cache.copy_tree(src, target)
    except Exception as e:
        logger.warning("Model cache %s not used for %s (%s).", cache_dir, name, e)
        return _complete(target)
    _FROM_CACHE.add(target)
    logger.info(
        "Text model copied from the cache %s into %s (%d files, %d bytes, %.1f s).",
        src,
        target,
        files,
        size,
        time.monotonic() - start,
    )
    return _complete(target)


def ensure_model_available(
    model_dir: Path = MODEL_DIR,
    repo: str = HF_MODEL_REPO,
    revision: str | None = HF_MODEL_REVISION,
    *,
    cache_dir: Path | None = MODEL_CACHE_DIR,
) -> Path:
    """Directory of the text model to load.

    Each Hugging Face repository gets its own subfolder of model_dir
    (model_dir/<owner>--<name>), so switching HF_MODEL_REPO never loads the
    previous model by mistake; a pinned revision gets its own subfolder too
    (<owner>--<name>@<sha>). A checkpoint placed directly in model_dir
    (the layout of earlier versions, and of a local Docker setup) is used
    for the original v1 repository only.

    When that subfolder is missing and cache_dir (MODEL_CACHE_DIR) holds
    it, it is copied from there; otherwise, or if the copy fails, it is
    downloaded from Hugging Face.
    """
    name = model_cache.folder_name(repo, revision)
    # Checked before any path is built from the name. Such a name (a
    # revision like "refs/pr/1") still works locally and with Hugging
    # Face, as it always did; only the cache is left out.
    if cache_dir is not None and not model_cache.single_component(name):
        logger.warning(
            "Model cache %s not used for %s (%r is not a folder name).", cache_dir, repo, name
        )
        cache_dir = None
    target = model_dir / name
    if not revision:
        logger.warning("HF_MODEL_REVISION is not set: the latest commit of %s is used.", repo)
    if _complete(target):
        return target
    if repo == LEGACY_REPO and _complete(model_dir):
        return model_dir
    if cache_dir is not None and _copy_from_cache(cache_dir, name, target):
        return target
    logger.info("No local copy of %s: downloading it into %s.", repo, target)
    try:
        from huggingface_hub import snapshot_download
    except ImportError as e:
        raise RuntimeError(
            f"{target} is empty and huggingface_hub is not installed: put the "
            "checkpoint there or install huggingface_hub."
        ) from e
    target.mkdir(parents=True, exist_ok=True)
    # A private repository needs HF_TOKEN in the environment (read-only token).
    snapshot_download(repo_id=repo, revision=revision, local_dir=str(target))
    return target


def read_meta(model_dir: Path) -> dict[str, Any]:
    """How to feed and read this model (see the module docstring)."""
    meta: dict[str, Any] = {
        "normalize": False,
        "max_length": MAX_LEN,
        "temperature": 1.0,
        "override_threshold": HIGH_CONF_OVERRIDE,
    }
    for name in ("calibration.json", META_FILE):
        path = model_dir / name
        if path.is_file():
            meta.update(json.loads(path.read_text()))
    meta["temperature"] = float(meta["temperature"]) or 1.0
    if settings.TEXT_MAX_LENGTH:
        # A candidate setting (off by default): read more of each text
        # than the model's own metadata says. /health shows the number in
        # use, since it reports this dict.
        meta["max_length"] = settings.TEXT_MAX_LENGTH
    return meta


def display_name(meta: dict[str, Any], repo: str = HF_MODEL_REPO) -> str:
    """Human-readable model name for /health: the meta file's "name" (and
    "version"), else the repository id."""
    name = meta.get("name") or ("DistilBERT (English)" if repo == LEGACY_REPO else repo)
    version = meta.get("version")
    return f"{name} {version}" if version else name


_SPECIAL = (
    "bos_token",
    "eos_token",
    "unk_token",
    "sep_token",
    "pad_token",
    "cls_token",
    "mask_token",
)


def fast_tokenizer_kwargs(cfg: dict[str, Any]) -> dict[str, Any]:
    """Special tokens of a tokenizer_config.json, in the form
    PreTrainedTokenizerFast accepts (see _load_tokenizer)."""
    kwargs: dict[str, Any] = {k: cfg[k] for k in _SPECIAL if isinstance(cfg.get(k), str)}
    extra = cfg.get("extra_special_tokens") or cfg.get("additional_special_tokens")
    if isinstance(extra, list) and extra:
        kwargs["additional_special_tokens"] = [str(t) for t in extra]
    return kwargs


def _load_tokenizer(model_dir: Path):
    """AutoTokenizer, or the plain fast tokenizer built from tokenizer.json
    when the checkpoint was saved by a newer Transformers whose tokenizer
    class this version does not know (Transformers 5 writes
    "TokenizersBackend"). The tokenizer.json format is the same."""
    from transformers import AutoTokenizer

    try:
        return AutoTokenizer.from_pretrained(str(model_dir))
    except (ValueError, TypeError, AttributeError) as e:
        if not (model_dir / "tokenizer.json").is_file():
            raise
        from transformers import PreTrainedTokenizerFast

        logger.info("AutoTokenizer failed (%s): using tokenizer.json directly.", e)
        cfg = json.loads((model_dir / "tokenizer_config.json").read_text())
        tok = PreTrainedTokenizerFast(
            tokenizer_file=str(model_dir / "tokenizer.json"), **fast_tokenizer_kwargs(cfg)
        )
        tok.padding_side = cfg.get("padding_side", "right")
        tok.model_max_length = int(cfg.get("model_max_length", 512))
        return tok


def _load_from(model_dir: Path, device: str, dtype):
    from transformers import AutoModelForSequenceClassification

    tok = _load_tokenizer(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(str(model_dir), torch_dtype=dtype)
    model.to(device).eval()
    meta = read_meta(model_dir)
    _warm_up(tok, model, device, meta)
    return tok, model, meta


def _warm_up(tok, model, device: str, meta: dict[str, Any]) -> None:
    """Score one short text before the model is put in service.

    Weights can load and still be unusable (wrong shapes, a damaged
    tensor), and the first PyTorch call is much slower than the next
    ones: better to find out, and pay for it, at startup than on the
    first email. It runs inside _load_from so that a failure counts as a
    load failure, and a copy from the cache is replaced by a download.
    """
    probs = _proba(tok, model, device, meta, ["PhishLens warm-up: please verify your account."])
    if probs.shape != (1, 2) or not np.isfinite(probs).all():
        raise ValueError(f"warm-up inference returned {probs.tolist()!r}")


def load() -> None:
    """Load the tokenizer, the model and the LIME explainer into STATE."""
    import torch
    from lime.lime_text import LimeTextExplainer

    if TORCH_NUM_THREADS > 0:
        # PyTorch sizes its pool from the cores of the machine, not from
        # the CPU share a container is given (docs/operations.md).
        torch.set_num_threads(TORCH_NUM_THREADS)
        logger.info("PyTorch uses %d threads per model run (TORCH_NUM_THREADS).", TORCH_NUM_THREADS)
    model_dir = ensure_model_available()
    device = _pick_device()
    dtype = torch.float16 if MODEL_DTYPE == "float16" else torch.float32
    try:
        tok, model, meta = _load_from(model_dir, device, dtype)
    except Exception as e:
        if model_dir not in _FROM_CACHE:
            raise
        # The sizes matched but the content does not load (a damaged file
        # in the cache): the cache must not stop a start, so the copy is
        # removed and the model downloaded, once.
        logger.warning(
            "The text model copied from the cache does not load (%s): removing %s "
            "and downloading it from Hugging Face instead.",
            e,
            model_dir,
        )
        _FROM_CACHE.discard(model_dir)
        model_cache.remove(model_dir)
        model_dir = ensure_model_available(cache_dir=None)
        tok, model, meta = _load_from(model_dir, device, dtype)
        from_cache = False
    else:
        from_cache = model_dir in _FROM_CACHE
        _FROM_CACHE.discard(model_dir)
    STATE.update(
        from_cache=from_cache,
        tokenizer=tok,
        model=model,
        device=device,
        meta=meta,
        source=HF_MODEL_REPO,
        revision=HF_MODEL_REVISION,
        name=display_name(meta),
        lime=LimeTextExplainer(class_names=CLASS_NAMES, bow=False),
    )
    logger.info("Text model loaded from %s on %s (%s).", model_dir, device, meta)


def unload() -> None:
    STATE.clear()


def _meta() -> dict[str, Any]:
    return STATE.get("meta") or {
        "normalize": False,
        "max_length": MAX_LEN,
        "temperature": 1.0,
        "override_threshold": HIGH_CONF_OVERRIDE,
    }


def language_values(lang: str | None) -> dict[str, float]:
    """Temperature and override threshold of this language, from the
    "per_language" block of the model's metadata.

    Only with TEXT_LANG_CALIBRATION, and only the values that are there
    and usable: no setting, no block, no entry for the language nor for
    "other", or a value that is not a number in range, and the global
    value is used (an empty dict means: nothing changes).
    """
    if not settings.TEXT_LANG_CALIBRATION:
        return {}
    per = _meta().get("per_language")
    if not isinstance(per, dict):
        return {}
    entry = per.get(str(lang or "")[:2].lower()) or per.get("other")
    if not isinstance(entry, dict):
        return {}
    values: dict[str, float] = {}
    for key, low, high in (("temperature", 0.05, 100.0), ("override_threshold", 0.5, 1.0)):
        value = entry.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and low <= value <= high:
            values[key] = float(value)
    return values


def reading_language(text: str) -> str:
    """The language code TEXT_LANG_CALIBRATION reads a text in.

    Worked out on the text as shown, invisible characters removed: with
    a zero-width space inside each word, the text as written has no word
    of any language. text_agent takes the temperature from this, and the
    callers the threshold, so both always come from the same language.
    """
    from language import detect_language

    return detect_language(without_invisible(text or ""))["code"]


def override_threshold(lang: str | None = None) -> float:
    """Text score from which the text agent alone can force the phishing
    verdict on the default path (calibrated models need a lower one).
    `lang` is only given by a caller that found TEXT_LANG_CALIBRATION on."""
    if lang is not None:
        own = language_values(lang).get("override_threshold")
        if own is not None:
            return own
    return float(_meta()["override_threshold"])


def predict_proba_batch(texts: list[str], clean: bool = True) -> np.ndarray:
    """N x 2 array of [P(safe), P(phishing)] (the shape LIME expects).
    `clean`: invisible characters removed first (the text as shown);
    otherwise each run of them is cut to one (the text as written)."""
    texts = [without_invisible(t) if clean else collapse_invisible(t) for t in texts]
    return _proba(STATE["tokenizer"], STATE["model"], STATE["device"], _meta(), texts)


def _proba(tok, model, device: str, meta: dict[str, Any], texts: list[str]) -> np.ndarray:
    """Run the model on texts whose invisible characters are already handled."""
    import torch
    import torch.nn.functional as F

    texts = [normalize_text(t) for t in texts] if meta["normalize"] else texts
    inputs = tok(
        texts,
        truncation=True,
        max_length=int(meta["max_length"]),
        padding=True,
        return_tensors="pt",
    )
    inputs.pop("token_type_ids", None)
    inputs = {k: v.to(device) for k, v in inputs.items()}
    # inference_mode, not no_grad: it also skips the bookkeeping autograd
    # keeps on every tensor (version counters, view tracking), which this
    # code never needs. The result leaves the block as a NumPy array.
    with torch.inference_mode():
        logits = model(**inputs).logits
        return F.softmax(logits / meta["temperature"], dim=-1).cpu().numpy()


def text_agent(body: str) -> float:
    """Phishing probability of the email text, read as shown and as
    written, the higher kept. As shown (invisible characters removed),
    "V" + zero-width space + "erify" is the word it looks like. As written,
    the zero-width and byte-order-mark runs some mail is padded with stay:
    the model learned them as a sign, and removing them alone took
    padded phishing from 0.98 to 0.05 on the public benchmark. Neither
    adding nor removing such characters can lower the score. One model
    call in every case: a single text when the two readings are the same
    (most mail), else both readings in one batch of two.

    A variation selector after an emoji is enough to make the readings
    differ. Both are still scored then: the model saw emoji as written
    during training, and dropping that reading would move scores that
    only a benchmark can check."""
    shown, written = without_invisible(body or ""), collapse_invisible(body or "")
    readings = [shown] if shown == written else [shown, written]
    if settings.TEXT_HEAD_TAIL:
        # A third reading (and a fourth when the first two differ) for a
        # text longer than the window, still in the same model call.
        readings += [r for r in map(_head_and_tail, list(readings)) if r]
    if settings.TEXT_LANG_CALIBRATION and isinstance(_meta().get("per_language"), dict):
        # The language is only worked out for a model that has values
        # per language, and the same reading decides the threshold
        # (extension_backend gives reading_language to override_threshold).
        own = language_values(reading_language(body)).get("temperature")
        if own is not None:
            return float(_score_readings(readings, own)[:, 1].max())
    return float(_score_readings(readings)[:, 1].max())


# Tokens left free between the head and the tail of a head-and-tail reading.
HEAD_TAIL_MARGIN = 4


def _head_and_tail(text: str) -> str | None:
    """Return the start and the end of a text the model would cut, or None
    when the whole text fits in its window.

    The model reads max_length tokens and drops the rest, so the call to
    action at the end of a long email is never seen. This reading keeps
    the first TEXT_HEAD_TOKENS tokens and the last TEXT_TAIL_TOKENS, cut
    in the text itself at token boundaries (TEXT_HEAD_TAIL, off by
    default). The text is normalized first when the model wants it, so the
    tokens counted here are the ones the model will see.
    """
    meta = _meta()
    if meta["normalize"]:
        text = normalize_text(text)
    # Two places of the window go to the model's start and end marks.
    window = int(meta["max_length"]) - 2
    tail = settings.TEXT_TAIL_TOKENS
    # The head gives up a few tokens so that head, line break and tail fit
    # the window and the very end of the email is not cut again. The
    # margin is counted in tokens of the whole text: cut and joined, the
    # two pieces can tokenize into a few more (a word split at the cut,
    # the line break), and one token too many would cut the last word.
    head = min(settings.TEXT_HEAD_TOKENS, window - tail - HEAD_TAIL_MARGIN)
    # A text this short cannot hold more tokens than the window.
    if head < 1 or len(text) <= window:
        return None
    try:
        enc = STATE["tokenizer"](
            text, add_special_tokens=False, truncation=False, return_offsets_mapping=True
        )
        spans = [(a, b) for a, b in enc["offset_mapping"] if b > a]
    except Exception as e:
        # A tokenizer without offsets (not a "fast" one): no such reading.
        logger.warning("head and tail reading not available: %s", type(e).__name__)
        return None
    if len(spans) <= window:
        return None
    return text[: spans[head - 1][1]] + "\n" + text[spans[-tail][0] :]


def _score_readings(readings: list[str], temperature: float | None = None) -> np.ndarray:
    """N x 2 probabilities for texts whose invisible characters are
    already handled (predict_proba_batch would strip them again).
    `temperature` replaces the model's own (TEXT_LANG_CALIBRATION)."""
    meta = _meta() if temperature is None else {**_meta(), "temperature": temperature}
    return _proba(STATE["tokenizer"], STATE["model"], STATE["device"], meta, readings)


def explain(body: str) -> list[dict[str, Any]]:
    """Words that pushed the text agent the most, strongest first.

    At least five words are returned when LIME finds them, so the "Why?"
    panel is never empty even when a confident model spreads its weight
    thinly across many words.
    """
    exp = STATE["lime"].explain_instance(
        without_invisible(body)[:LIME_MAX_CHARS],
        predict_proba_batch,
        num_samples=LIME_NUM_SAMPLES,
        num_features=20,
        labels=(1,),  # explain in the phishing direction
    )
    # Words such as "the", "votre", "est" are left out of the display:
    # they say nothing to a reader even when the model leans on them.
    feats = [
        {"token": word, "weight": float(w), "supports": "phishing" if w > 0 else "safe"}
        for word, w in exp.as_list(label=1)
        if str(word).lower() not in FUNCTION_WORDS
    ][:12]
    feats.sort(key=lambda f: abs(f["weight"]), reverse=True)
    strong = [f for f in feats if abs(f["weight"]) >= 0.003]
    return strong if len(strong) >= 5 else feats[:8]
