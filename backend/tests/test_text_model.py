"""Text agent wrapper (text_model.py) with small stand-ins for torch,
transformers and LIME: the real model never loads in CI."""

from __future__ import annotations

import contextlib
import logging
import sys
import types
from pathlib import Path

import numpy as np
import pytest

import text_model


class FakeTensor:
    def __init__(self, arr):
        self.arr = np.asarray(arr, dtype=float)

    def to(self, _device):
        return self

    def cpu(self):
        return self

    def numpy(self):
        return self.arr

    def __truediv__(self, t):
        return FakeTensor(self.arr / t)


def _softmax(t, dim=-1):
    e = np.exp(t.arr - t.arr.max(axis=dim, keepdims=True))
    return FakeTensor(e / e.sum(axis=dim, keepdims=True))


@pytest.fixture
def fake_torch(monkeypatch):
    torch = types.ModuleType("torch")
    torch.no_grad = contextlib.nullcontext
    torch.inference_mode = contextlib.nullcontext
    torch.float16, torch.float32 = "float16", "float32"
    torch.cuda = types.SimpleNamespace(is_available=lambda: False)
    torch.backends = types.SimpleNamespace()
    nn = types.ModuleType("torch.nn")
    functional = types.ModuleType("torch.nn.functional")
    functional.softmax = _softmax
    torch.nn, nn.functional = nn, functional
    for name, mod in {"torch": torch, "torch.nn": nn, "torch.nn.functional": functional}.items():
        monkeypatch.setitem(sys.modules, name, mod)
    return torch


class FakeTokenizer:
    def __call__(self, texts, **_kw):
        # one "token" per text: its length, enough to vary the logits
        return {
            "input_ids": FakeTensor([[len(t)] for t in texts]),
            "token_type_ids": FakeTensor([[0]] * len(texts)),
        }


class FakeModel:
    def __call__(self, input_ids, **_kw):
        n = input_ids.arr[:, 0]
        # texts containing "verify" are longer in the tests: higher phishing logit
        return types.SimpleNamespace(
            logits=FakeTensor(np.stack([np.zeros_like(n), (n - 10) / 5], axis=1))
        )


class LoadedFake:
    """What from_pretrained returns in the load() tests: it stands for the
    tokenizer and for the model, and answers the warm-up inference.
    `nan`: weights that load but give no usable score."""

    def __init__(self, nan: bool = False):
        self.nan = nan
        self.warm_ups = 0

    def to(self, _device):
        return self

    def eval(self):
        return self

    def __call__(self, *args, **kw):
        if args:  # called as a tokenizer
            return FakeTokenizer()(*args, **kw)
        self.warm_ups += 1
        out = FakeModel()(**kw)
        if self.nan:
            out.logits = FakeTensor(np.full((1, 2), np.nan))
        return out


@pytest.fixture
def loaded(fake_torch, monkeypatch):
    monkeypatch.setattr(
        text_model, "STATE", {"tokenizer": FakeTokenizer(), "model": FakeModel(), "device": "cpu"}
    )
    return text_model.STATE


def test_predict_returns_two_probabilities_per_text(loaded):
    p = text_model.predict_proba_batch(["short", "a much longer text here"])
    assert p.shape == (2, 2) and np.allclose(p.sum(axis=1), 1.0)
    assert p[1, 1] > p[0, 1]


def test_the_model_runs_in_inference_mode(loaded, fake_torch, monkeypatch):
    events = []

    @contextlib.contextmanager
    def inference_mode():
        events.append("enter")
        yield
        events.append("exit")

    def no_grad():
        raise AssertionError("no_grad is no longer used")

    monkeypatch.setattr(fake_torch, "inference_mode", inference_mode)
    monkeypatch.setattr(fake_torch, "no_grad", no_grad)
    model = loaded["model"]
    monkeypatch.setitem(loaded, "model", lambda **kw: events.append("run") or model(**kw))
    p = text_model.predict_proba_batch(["hello there"])
    assert events == ["enter", "run", "exit"]
    assert isinstance(p, np.ndarray) and p.shape == (1, 2)


def test_text_agent_is_a_float_and_handles_empty_text(loaded):
    assert 0.0 <= text_model.text_agent("") <= 1.0
    assert isinstance(text_model.text_agent("hello"), float)


def test_two_readings_cost_one_model_call(loaded, monkeypatch):
    runs = []
    model = loaded["model"]
    monkeypatch.setitem(loaded, "model", lambda **kw: runs.append(1) or model(**kw))
    padded = "verify your account" + "\u200b" * 5 + " now"
    alone = [text_model.predict_proba_batch([padded], clean=c)[0, 1] for c in (True, False)]
    runs.clear()
    assert text_model.text_agent(padded) == pytest.approx(max(alone))
    assert runs == [1]


def test_explain_orders_by_weight_and_keeps_at_least_five(loaded):
    class Exp:
        def as_list(self, label):
            return [
                ("hi", 0.001),
                ("verify", 0.4),
                ("account", -0.2),
                ("now", 0.002),
                ("a", 0.0005),
                ("b", 0.0001),
            ]

    class Lime:
        def explain_instance(self, text, fn, **kw):
            assert len(text) <= text_model.LIME_MAX_CHARS and kw["labels"] == (1,)
            return Exp()

    loaded["lime"] = Lime()
    feats = text_model.explain("x" * 5000)
    assert [f["token"] for f in feats[:2]] == ["verify", "account"]
    assert feats[1]["supports"] == "safe" and len(feats) >= 5


def test_load_uses_a_local_checkpoint(tmp_path, fake_torch, monkeypatch):
    (tmp_path / "config.json").write_text("{}")
    (tmp_path / "tokenizer_config.json").write_text("{}")
    (tmp_path / "model.safetensors").write_bytes(b"weights")
    calls = {}

    class Auto:
        @classmethod
        def from_pretrained(cls, path, **kw):
            calls[cls.__name__] = (path, kw)
            return LoadedFake()

    transformers = types.ModuleType("transformers")
    transformers.AutoTokenizer = type("AutoTokenizer", (Auto,), {})
    transformers.AutoModelForSequenceClassification = type(
        "AutoModelForSequenceClassification", (Auto,), {}
    )
    lime_text = types.ModuleType("lime.lime_text")
    lime_text.LimeTextExplainer = lambda **kw: "explainer"
    monkeypatch.setitem(sys.modules, "transformers", transformers)
    monkeypatch.setitem(sys.modules, "lime", types.ModuleType("lime"))
    monkeypatch.setitem(sys.modules, "lime.lime_text", lime_text)
    monkeypatch.setattr(text_model, "MODEL_DIR", tmp_path)
    monkeypatch.setattr(text_model, "STATE", {})
    monkeypatch.setattr(
        text_model.ensure_model_available, "__defaults__", (tmp_path, text_model.LEGACY_REPO, None)
    )

    text_model.load()
    assert text_model.STATE["device"] == "cpu" and text_model.STATE["lime"] == "explainer"
    assert calls["AutoModelForSequenceClassification"][1]["torch_dtype"] == "float32"
    # one inference ran before the model was put in service
    assert text_model.STATE["model"].warm_ups == 1
    text_model.unload()
    assert text_model.STATE == {}


def _checkpoint(folder, weights):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "config.json").write_text("{}")
    (folder / "tokenizer_config.json").write_text("{}")
    (folder / "model.safetensors").write_bytes(weights)


@pytest.fixture
def cache_start(tmp_path, fake_torch, monkeypatch):
    """load() with a model cache, a transformers that refuses weights
    starting with "bad" and loads "odd!" ones that then give no score, and a Hugging Face stand-in that records its
    calls and writes the weights given in `hub.weights`."""
    repo, sha, name = (
        "owner/model",
        "0123456789abcdef0123456789abcdef01234567",
        "owner--model@0123456789ab",
    )
    hub = types.SimpleNamespace(calls=[], weights=b"good", name=name)
    hub.cache, hub.local = tmp_path / "cache", tmp_path / "local"

    def snapshot_download(repo_id, revision, local_dir):
        hub.calls.append(local_dir)
        _checkpoint(Path(local_dir), hub.weights)

    class Auto:
        @classmethod
        def from_pretrained(cls, path, **kw):
            if (Path(path) / "model.safetensors").read_bytes().startswith(b"bad"):
                raise ValueError("header too large")
            if (Path(path) / "model.safetensors").read_bytes() == b"odd!":
                return LoadedFake(nan=True)
            return LoadedFake()

    transformers = types.ModuleType("transformers")
    transformers.AutoTokenizer = Auto
    transformers.AutoModelForSequenceClassification = Auto
    hf = types.ModuleType("huggingface_hub")
    hf.snapshot_download = snapshot_download
    lime_text = types.ModuleType("lime.lime_text")
    lime_text.LimeTextExplainer = lambda **kw: "explainer"
    monkeypatch.setitem(sys.modules, "transformers", transformers)
    monkeypatch.setitem(sys.modules, "huggingface_hub", hf)
    monkeypatch.setitem(sys.modules, "lime", types.ModuleType("lime"))
    monkeypatch.setitem(sys.modules, "lime.lime_text", lime_text)
    monkeypatch.setattr(text_model, "STATE", {})
    monkeypatch.setattr(text_model, "_FROM_CACHE", set())
    ensure = text_model.ensure_model_available
    monkeypatch.setattr(ensure, "__defaults__", (hub.local, repo, sha))
    monkeypatch.setattr(ensure, "__kwdefaults__", {"cache_dir": hub.cache})
    return hub


def test_the_thread_count_is_only_set_when_asked(cache_start, fake_torch, monkeypatch):
    """TORCH_NUM_THREADS=0, the default: PyTorch keeps its own choice (the
    fake torch has no set_num_threads, and every other test loads so)."""
    asked = []
    assert text_model.TORCH_NUM_THREADS == 0
    assert not hasattr(fake_torch, "set_num_threads")
    text_model.load()
    fake_torch.set_num_threads = asked.append
    text_model.load()
    assert asked == []
    monkeypatch.setattr(text_model, "TORCH_NUM_THREADS", 2)
    text_model.load()
    assert asked == [2]


def test_damaged_copy_from_the_cache_is_replaced_by_a_download(cache_start, caplog):
    hub = cache_start
    _checkpoint(hub.cache / hub.name, b"bad!")  # right size, wrong content
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        text_model.load()
    target = hub.local / hub.name
    assert hub.calls == [str(target)] and "does not load" in caplog.text
    assert (target / "model.safetensors").read_bytes() == b"good"
    assert text_model.STATE["lime"] == "explainer" and not text_model._FROM_CACHE
    # downloaded in the end, and nothing of the removed copy is left
    assert text_model.STATE["from_cache"] is False
    assert [p.name for p in hub.local.iterdir()] == [hub.name]


def test_damaged_copy_is_moved_aside_before_it_is_deleted(cache_start, monkeypatch):
    """Another process starting meanwhile sees the whole folder or none."""
    import model_cache

    hub = cache_start
    target = hub.local / hub.name
    _checkpoint(hub.cache / hub.name, b"bad!")
    deleted = []
    real_rmtree = model_cache.shutil.rmtree

    def rmtree(path, ignore_errors=False):
        deleted.append((Path(path), target.exists()))
        real_rmtree(path, ignore_errors=ignore_errors)

    monkeypatch.setattr(model_cache.shutil, "rmtree", rmtree)
    text_model.load()
    [(path, target_there)] = deleted
    assert path != target and path.parent == target.parent and not target_there
    assert (target / "model.safetensors").read_bytes() == b"good"


def test_good_copy_from_the_cache_loads_without_the_hub(cache_start):
    _checkpoint(cache_start.cache / cache_start.name, b"good")
    text_model.load()
    assert cache_start.calls == [] and text_model.STATE["device"] == "cpu"
    assert text_model.STATE["from_cache"] is True
    # loaded: the folder is an ordinary local model from now on
    assert not text_model._FROM_CACHE


def test_second_load_failure_after_the_download_goes_up(cache_start):
    hub = cache_start
    _checkpoint(hub.cache / hub.name, b"bad!")
    hub.weights = b"bad too"
    with pytest.raises(ValueError, match="header too large"):
        text_model.load()
    assert len(hub.calls) == 1 and text_model.STATE == {}


def test_failed_warm_up_of_a_cache_copy_is_replaced_by_a_download(cache_start, caplog):
    # the weights load, but the first inference gives no usable score
    hub = cache_start
    _checkpoint(hub.cache / hub.name, b"odd!")
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        text_model.load()
    target = hub.local / hub.name
    assert hub.calls == [str(target)] and "warm-up" in caplog.text
    assert (target / "model.safetensors").read_bytes() == b"good"
    assert text_model.STATE["model"].warm_ups == 1


def test_failed_warm_up_of_a_local_model_goes_up(cache_start):
    hub = cache_start
    _checkpoint(hub.local / hub.name, b"odd!")
    with pytest.raises(ValueError, match="warm-up"):
        text_model.load()
    assert hub.calls == [] and text_model.STATE == {}


def test_load_failure_of_a_local_model_goes_up_and_keeps_the_files(cache_start):
    # not copied from the cache by this process: nothing is removed or retried
    hub = cache_start
    _checkpoint(hub.local / hub.name, b"bad!")
    _checkpoint(hub.cache / hub.name, b"good")
    with pytest.raises(ValueError, match="header too large"):
        text_model.load()
    assert hub.calls == [] and (hub.local / hub.name / "model.safetensors").read_bytes() == b"bad!"


def _snapshot(tmp_path, folder):
    """A folder laid out like a huggingface_hub snapshot: every file is a
    symbolic link to a real file kept elsewhere."""
    _checkpoint(tmp_path / "blobs", b"good")
    folder.mkdir(parents=True)
    for blob in (tmp_path / "blobs").iterdir():
        (folder / blob.name).symlink_to(blob)


def test_local_model_made_of_links_loads_without_the_hub(cache_start, tmp_path):
    # the layout a self-hosted server mounts as MODEL_DIR, possibly read-only
    hub = cache_start
    _snapshot(tmp_path, hub.local / hub.name)
    assert text_model._complete(hub.local / hub.name)
    text_model.load()
    assert hub.calls == [] and text_model.STATE["device"] == "cpu"
    assert (hub.local / hub.name / "model.safetensors").is_symlink()


def test_cache_made_of_links_is_refused(cache_start, tmp_path, caplog):
    hub = cache_start
    _snapshot(tmp_path, hub.cache / hub.name)
    assert not text_model._complete(hub.cache / hub.name, follow=False)
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        text_model.load()
    target = hub.local / hub.name
    assert hub.calls == [str(target)] and "no complete copy" in caplog.text
    assert not (target / "model.safetensors").is_symlink()


def test_damaged_meta_file_from_the_cache_is_replaced_by_a_download(cache_start, caplog):
    # tokenizer and weights load; phishlens_text_agent.json has the right
    # size but is not JSON any more
    hub = cache_start
    _checkpoint(hub.cache / hub.name, b"good")
    meta = '{"temperature": 0.5}'
    (hub.cache / hub.name / text_model.META_FILE).write_text("#" * len(meta))
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        text_model.load()
    target = hub.local / hub.name
    assert hub.calls == [str(target)] and "does not load" in caplog.text
    assert not (target / text_model.META_FILE).exists()
    assert text_model.STATE["meta"]["temperature"] == 1.0 and not text_model._FROM_CACHE


def test_missing_checkpoint_without_hub_library_is_a_clear_error(tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "huggingface_hub", None)
    with pytest.raises(RuntimeError, match="huggingface_hub"):
        text_model.ensure_model_available(tmp_path / "empty")


def test_v2_meta_normalises_input_and_applies_temperature(loaded, tmp_path):
    seen = []

    class Recorder(FakeTokenizer):
        def __call__(self, texts, **kw):
            seen.append((list(texts), kw["max_length"]))
            return super().__call__(texts, **kw)

    loaded["tokenizer"] = Recorder()
    loaded["meta"] = {
        "normalize": True,
        "max_length": 128,
        "temperature": 0.5,
        "override_threshold": 0.7,
    }
    p = text_model.predict_proba_batch(["Verify at https://evil.example/x now"])
    assert seen[0] == (["Verify at <URL> now"], 128)
    loaded["meta"]["temperature"] = 1.0
    p1 = text_model.predict_proba_batch(["Verify at https://evil.example/x now"])
    # T < 1 sharpens: the same logits give a more extreme probability
    assert abs(p[0, 1] - 0.5) > abs(p1[0, 1] - 0.5)
    assert text_model.override_threshold() == 0.7


def test_meta_files_are_read(tmp_path):
    import json

    meta = text_model.read_meta(tmp_path)
    assert meta["normalize"] is False and meta["temperature"] == 1.0
    (tmp_path / "calibration.json").write_text(json.dumps({"temperature": 0.447}))
    (tmp_path / "phishlens_text_agent.json").write_text(
        json.dumps({"normalize": True, "override_threshold": 0.7})
    )
    meta = text_model.read_meta(tmp_path)
    assert meta == {
        "normalize": True,
        "max_length": 256,
        "temperature": 0.447,
        "override_threshold": 0.7,
    }


def test_display_name():
    assert text_model.display_name({}, text_model.LEGACY_REPO) == "DistilBERT (English)"
    assert text_model.display_name({}, "owner/model") == "owner/model"
    meta = {"name": "PhishLens multilingual", "version": "r4p"}
    assert text_model.display_name(meta, "owner/model") == "PhishLens multilingual r4p"


def test_each_repository_has_its_own_folder(tmp_path, monkeypatch):
    for d in (tmp_path, tmp_path / "AnzouKiona--phishlens-v2"):
        d.mkdir(exist_ok=True)
        (d / "config.json").write_text("{}")
        (d / "tokenizer_config.json").write_text("{}")
        (d / "model.safetensors").write_bytes(b"weights")
    # legacy layout: a checkpoint directly in the folder is the v1 model
    assert text_model.ensure_model_available(tmp_path, text_model.LEGACY_REPO) == tmp_path
    assert (
        text_model.ensure_model_available(tmp_path, "AnzouKiona/phishlens-v2")
        == tmp_path / "AnzouKiona--phishlens-v2"
    )
    # a new repository never falls back to the old checkpoint
    calls = []
    hub = types.ModuleType("huggingface_hub")
    hub.snapshot_download = lambda repo_id, revision, local_dir: calls.append(
        (repo_id, revision, local_dir)
    )
    monkeypatch.setitem(sys.modules, "huggingface_hub", hub)
    out = text_model.ensure_model_available(tmp_path, "AnzouKiona/other", None)
    assert out == tmp_path / "AnzouKiona--other" and calls == [("AnzouKiona/other", None, str(out))]
    # a pinned revision is downloaded as such, into its own folder
    sha = "0123456789abcdef0123456789abcdef01234567"
    out = text_model.ensure_model_available(tmp_path, "AnzouKiona/other", sha)
    assert out == tmp_path / "AnzouKiona--other@0123456789ab" and calls[-1] == (
        "AnzouKiona/other",
        sha,
        str(out),
    )


def test_fast_tokenizer_kwargs_from_a_transformers_5_config():
    cfg = {
        "tokenizer_class": "TokenizersBackend",
        "bos_token": "<bos>",
        "pad_token": "<pad>",
        "mask_token": "<mask>",
        "extra_special_tokens": ["<start_of_turn>", "<end_of_turn>"],
        "model_max_length": 8192,
    }
    kw = text_model.fast_tokenizer_kwargs(cfg)
    assert kw == {
        "bos_token": "<bos>",
        "pad_token": "<pad>",
        "mask_token": "<mask>",
        "additional_special_tokens": ["<start_of_turn>", "<end_of_turn>"],
    }
