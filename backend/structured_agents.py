"""
PhishLens: the URL and metadata agents.

Each agent has a trained Random Forest (from AnzouKiona/phishlens-agents
or local files) and a rule-based fallback that always works. The forests
learned from older mail, so we only use them where they hold up (see
url_agent and the headers_source rule in the API).
"""

from __future__ import annotations

import logging
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlsplit

import model_cache
import settings
from auth_headers import org_domain
from email_parsing import urls_in_text
from known_domains import SUSPICIOUS_TLDS, URL_SHORTENERS
from link_alignment import (
    TRACKING,
    authority_of,
    browser_url,
    ip_host,
    on_cloud_file_host,
    well_known_link,
)
from link_alignment import link_host as _host
from sender_trust import impersonated_brand, sender_domain
from settings import (
    AGENTS_ALLOW_PICKLE,
    AGENTS_CACHE_DIR,
    HF_AGENTS_REPO,
    HF_AGENTS_REVISION,
    METADATA_MODEL_ENABLED,
)

logger = logging.getLogger("phishlens.structured_agents")

# Local folder of the agent files, relative to the working directory.
AGENTS_DIR = Path("./agents")


_URL_AGENT = None
_METADATA_AGENT = None
_FEATURE_EXTRACT = None
# The second URL agent (settings.URL_AGENT_V2), or None: then url_agent
# works as it does without the setting.
_URL_AGENT_V2 = None
URL_AGENT_V2_STEM = "url_agent_v2"
# Links of one email the second agent scores: the first link of each
# host, then the others, in the order of the list (visible links first).
URL_V2_MAX_LINKS = 30
# Agent files copied from the cache by this process and not loaded yet:
# if one does not load, _init_agent removes it and asks Hugging Face
# instead.
_FROM_CACHE: set[Path] = set()


def _hf_fetch(filename: str) -> Path | None:
    try:
        from huggingface_hub import hf_hub_download

        return Path(
            hf_hub_download(
                repo_id=HF_AGENTS_REPO,
                revision=HF_AGENTS_REVISION,
                filename=filename,
                repo_type="model",
                local_dir=str(AGENTS_DIR),
            )
        )
    except Exception as e:
        logger.info("%s not fetched from %s: %s", filename, HF_AGENTS_REPO, e)
        return None


def _cache_fetch(filename: str) -> Path | None:
    """Local copy of an agent file taken from AGENTS_CACHE_DIR, in its own
    folder per repository and revision (model_cache.py). None, with a
    warning, when the cache does not have the file or the copy fails: the
    caller then asks Hugging Face."""
    if AGENTS_CACHE_DIR is None:
        return None
    name = model_cache.folder_name(HF_AGENTS_REPO, HF_AGENTS_REVISION)
    try:
        if not model_cache.single_component(name):
            raise OSError(f"{name!r} is not a folder name")
        local = AGENTS_DIR / name / filename
        if local.is_file():
            return local
        folder = AGENTS_CACHE_DIR / name
        # A symbolic link in place of the folder is refused, like one in
        # place of the file (copy_file).
        if not stat.S_ISDIR(os.lstat(folder).st_mode):
            raise OSError(f"{folder} is not a folder")
        src = folder / filename
        size = model_cache.copy_file(src, local)
    except Exception as e:
        logger.warning(
            "Agents cache %s not used for %s (%s): asking Hugging Face instead.",
            AGENTS_CACHE_DIR,
            filename,
            e,
        )
        return None
    _FROM_CACHE.add(local)
    logger.info("%s copied from the cache %s into %s (%d bytes).", filename, src, local, size)
    return local


def _resolve_agent_file(stem: str, env_var: str) -> Path | None:
    """Find the agent file, trying the local override, then .skops (from
    the cache, then from Hugging Face), then .joblib."""
    local = os.environ.get(env_var)
    if local and Path(local).exists():
        # The second URL agent was never a pickle: a local file of
        # another kind is refused whatever AGENTS_ALLOW_PICKLE says, so
        # that the old setting cannot open a new way to run code.
        if stem == URL_AGENT_V2_STEM and Path(local).suffix != ".skops":
            logger.warning(
                "%s=%s is not a .skops file: not loaded (the second URL agent is never "
                "read as a pickle, even with AGENTS_ALLOW_PICKLE=1).",
                env_var,
                Path(local).name,
            )
            return None
        return Path(local)
    path = _cache_fetch(f"{stem}.skops") or _hf_fetch(f"{stem}.skops")
    if path:
        return path
    # The second URL agent was never published as a pickle file.
    if AGENTS_ALLOW_PICKLE and stem != URL_AGENT_V2_STEM:
        path = _hf_fetch(f"{stem}.joblib")
        if path:
            logger.warning(
                "Loading %s with pickle (AGENTS_ALLOW_PICKLE=1): convert it to "
                "%s.skops with scripts/convert_agents_to_skops.py.",
                path.name,
                stem,
            )
        return path
    return None


def _load_agent(agent, path: Path):
    if path.suffix == ".skops":
        import agent_io

        return agent_io.apply_state(agent, agent_io.load_skops_state(path))
    if not AGENTS_ALLOW_PICKLE:
        raise RuntimeError(f"{path.name} is a pickle file; set AGENTS_ALLOW_PICKLE=1 to load it")
    agent.load_model(str(path))
    return agent


def _init_agent(stem: str, env_var: str, factory):
    """Load one trained agent. If anything fails the heuristic stays in place."""
    try:
        path = _resolve_agent_file(stem, env_var)
        if not path:
            return None
        try:
            agent = _load_agent(factory(), path)
        except Exception as e:
            if path not in _FROM_CACHE:
                raise
            # Right size, but the file does not load (damaged in the
            # cache): remove the copy and ask Hugging Face, once.
            logger.warning(
                "%s copied from the cache does not load (%s): removing it and asking "
                "Hugging Face instead.",
                path.name,
                e,
            )
            _FROM_CACHE.discard(path)
            model_cache.remove(path)
            path = _hf_fetch(f"{stem}.skops")
            if not path:
                return None
            agent = _load_agent(factory(), path)
        else:
            _FROM_CACHE.discard(path)
        logger.info("Loaded trained %s from %s", stem, path)
        return agent
    except Exception as e:
        logger.warning("Could not load %s, using the rules instead: %s", stem, e)
        return None


def url_heuristic(urls: list[str], shorteners: bool = True) -> float:
    """Score the worst URL with simple rules.

    The rules look at plain http, a raw IP host, "@" in the URL, length,
    suspicious TLDs, credential keywords and files on public cloud hosts.
    With URL_SHORTENER_SIGNAL a link through a URL shortener adds 0.20;
    `shorteners=False` leaves that out, for the rule score that lets an
    attachment's links decide (fusion.url_confirmed): a shortener is a
    light sign, never a concrete one.
    """
    count_shorteners = shorteners and settings.URL_SHORTENER_SIGNAL
    bad = 0.0
    for u in urls:
        score = 0.0
        host = _host(u)
        if u.lower().startswith("http://"):
            score += 0.25
        if ip_host(host):
            score += 0.40
        if _has_userinfo(u):
            score += 0.35
        if len(u) > 75:
            score += 0.15
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            score += 0.30
        if _lookalike_host(host):
            score += 0.30
        if re.search(r"(login|verify|account|update|secure)", u, re.I):
            score += 0.10
        if on_cloud_file_host(u):
            score += 0.45
        if count_shorteners and on_shortener(host):
            score += 0.20
        if well_known_link(u):
            score = min(score, 0.10)
        bad = max(bad, min(score, 1.0))
    return bad


def on_shortener(host: str) -> bool:
    """Return True for the host of a URL shortener (bit.ly, tinyurl.com...)."""
    return host in URL_SHORTENERS or host.removeprefix("www.") in URL_SHORTENERS


def _has_userinfo(url: str) -> bool:
    """Return True for a "name@" part before the host, as in https://paypal.com@evil.example."""
    url = browser_url(url)
    try:
        return "@" in urlsplit(url if "://" in url else "http://" + url).netloc
    except ValueError:
        return "@" in authority_of(url)


def _lookalike_host(host: str) -> bool:
    """Return True for a host with non-Latin letters or punycode (xn--).

    That is the usual way to fake a brand domain with look-alike letters.
    """
    return bool(host) and (not host.isascii() or any(p.startswith("xn--") for p in host.split(".")))


def strong_link_sign(urls: list[str]) -> bool:
    """Return True for a link sign that real mail rarely shows.

    That means a raw IP host, "@" before the host, a suspicious TLD, a
    punycode host or a file on a public cloud host. Plain http, length and
    keywords don't count, because build servers, archives and personal
    sites in mailing-list mail have them too.
    """
    for u in urls:
        if well_known_link(u):
            continue
        host = _host(u)
        if ip_host(host) or _has_userinfo(u) or _lookalike_host(host):
            return True
        if host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS or on_cloud_file_host(u):
            return True
    return False


def v2_links(urls: list[str]) -> list[str]:
    """The links the second agent scores: at most URL_V2_MAX_LINKS, the
    first link of each host before a second link of any, so that forty
    links to one newsletter host do not push the one lure out. Links to
    large known sites are left to the rules, as for the first model, and
    so are click-tracking links (link_alignment.TRACKING): their long
    random addresses say nothing about where the reader ends up, and
    every newsletter carries them."""
    first: dict[str, str] = {}
    later: list[str] = []
    for u in dict.fromkeys(urls):
        if well_known_link(u):
            continue
        host = _host(u)
        if org_domain(host) in TRACKING:
            continue
        if host in first:
            later.append(u)
        else:
            first[host] = u
    return [*first.values(), *later][:URL_V2_MAX_LINKS]


def _url_agent_v2_score(urls: list[str]) -> float:
    """The highest phishing probability the second agent gives a link,
    over the rule score of all of them: like the first model, it can
    raise the rule score and never lower it."""
    score = url_heuristic(urls)
    links = v2_links(urls)
    if links:
        import url_features_v2

        rows = [url_features_v2.vector(u) for u in links]
        score = max(score, float(_URL_AGENT_V2.predict_proba(rows)[:, 1].max()))
    return score


def url_agent(urls: list[str], body_text: str = "") -> float:
    """Return the URL score.

    The forest was trained on emails with links written out in the text,
    and it extracts features from the text. So it only judges URLs that
    appear in `body_text`. Other URLs (Gmail link targets, HTML hrefs, QR
    codes) get the rule score. On real 2026 mail the forest scores almost
    any URL with a path around 0.95 (github.com/user/repo,
    wikipedia.org/wiki/...), and feeding it hidden targets flagged nearly
    every HTML email. The caller still checks those URLs against threat
    intelligence, which is where most of their value is.

    With URL_AGENT_V2 on and its model loaded, that forest is not used:
    the second agent reads one address at a time and scores every link,
    written or hidden (_url_agent_v2_score).
    """
    # Return early with no links. On an all-zero feature vector the forest
    # outputs a high probability.
    if not urls:
        return 0.05
    if _URL_AGENT_V2 is not None:
        try:
            return _url_agent_v2_score(urls)
        except Exception as e:
            logger.warning("url_agent v2 failed (%s); first model and rules used", e)
    # Compare URLs as urls_in_text normalises them ("HTTPS://", "www.", a
    # trailing dot), not character for character.
    written = set(urls_in_text(body_text))
    visible = [u for u in urls if u in written or u in body_text]
    hidden = [u for u in urls if u not in visible]

    score = 0.05
    if visible:
        score = url_heuristic(visible)
        # Links to large known sites keep the rule score. The forest reads
        # their long tracking links as phishing.
        if (
            _URL_AGENT is not None
            and _FEATURE_EXTRACT is not None
            and not all(well_known_link(u) for u in visible)
        ):
            try:
                # Pass the normalised links. The model's own pattern misses
                # "HTTPS://" and "www." and would only see the harmless
                # links next to them.
                feats = _FEATURE_EXTRACT.extract_url_features(" ".join(visible))
                pred = _URL_AGENT.get_prediction_with_confidence(feats)
                # The model can raise the rule score but never lower it. It
                # predates common cloud-hosted pages, IDN hosts and numeric
                # IPs, and reads them as harmless.
                score = max(score, float(pred["phishing_probability"]))
            except Exception as e:
                logger.warning("url_agent trained path failed (%s); rules used", e)
    if hidden:
        score = max(score, url_heuristic(hidden))
    return score


def metadata_agent(headers: dict[str, str], raw_email: bytes | None = None) -> float:
    """Return the metadata score from the forest on the raw email, or from header rules."""
    if _METADATA_AGENT is not None and _FEATURE_EXTRACT is not None and raw_email:
        try:
            feats = _FEATURE_EXTRACT.extract_metadata_features(raw_email)
            pred = _METADATA_AGENT.get_prediction_with_confidence(feats)
            return float(pred["phishing_probability"])
        except Exception as e:
            logger.warning("metadata_agent trained path failed (%s); rules used", e)
    score = 0.0
    sender = sender_domain(headers.get("from", "")) or ""
    reply_to = sender_domain(headers.get("reply-to", "")) or ""
    # Replies sent to another organisation. Compared by organisational
    # domain: support.example.com answering for example.com is the same
    # sender, not a redirection.
    if reply_to and org_domain(reply_to) != org_domain(sender):
        score += 0.45
    # No DKIM / SPF / Authentication-Results
    auth = headers.get("authentication-results", "")
    if "dkim=fail" in auth or "spf=fail" in auth:
        score += 0.40
    if "authentication-results" not in headers:
        score += 0.15
    # Brand name over someone else's address. extension_backend also raises
    # the sender score to IMPERSONATION_META for this.
    if impersonated_brand(headers.get("from", "")):
        score += 0.35
    return min(score, 1.0)


def _check_v2(agent) -> None:
    """Refuse a file that was not trained on the features this server
    computes: another list of names, another count, another version."""
    import url_features_v2

    names = list(url_features_v2.FEATURE_NAMES)
    if list(agent.feature_names) != names:
        raise ValueError(
            f"its {len(agent.feature_names)} features are not the {len(names)} of "
            "url_features_v2.py, in the same order"
        )
    for part in (agent.scaler, agent.model):
        count = getattr(part, "n_features_in_", len(names))
        if count != len(names):
            raise ValueError(f"{type(part).__name__} expects {count} features, not {len(names)}")
    history = agent.training_history or {}
    version = history.get("features_version")
    if version != url_features_v2.FEATURES_VERSION:
        raise ValueError(
            f"it was trained on features version {version!r}, this server computes "
            f"version {url_features_v2.FEATURES_VERSION}"
        )
    # The brands and the tables the features read (known_domains.py) may
    # have gained a name since the model was trained. The features mean
    # the same, so the model is kept; the log says to retrain.
    digest = history.get("tables_digest")
    if digest != url_features_v2.TABLES_DIGEST:
        logger.warning(
            "%s.skops was trained with other brand and host tables (%s, this server has %s): "
            "it is used, and should be retrained on the current tables.",
            URL_AGENT_V2_STEM,
            digest,
            url_features_v2.TABLES_DIGEST,
        )


def _init_url_v2():
    """Load the second URL agent, or return None with a warning that says
    why: the setting was asked for, so its absence must be seen."""
    from rf_agent import RandomForestAgent

    agent = _init_agent(URL_AGENT_V2_STEM, "URL_AGENT_V2_PATH", RandomForestAgent)
    if agent is None:
        logger.warning(
            "URL_AGENT_V2 is on but %s.skops was not found or did not load: the first URL "
            "model and the rules are used, as without the setting.",
            URL_AGENT_V2_STEM,
        )
        return None
    try:
        _check_v2(agent)
    except Exception as e:
        logger.warning(
            "URL_AGENT_V2 is on but %s.skops is refused (%s): the first URL model and the "
            "rules are used, as without the setting.",
            URL_AGENT_V2_STEM,
            e,
        )
        return None
    logger.info("Second URL agent in service: every link is scored, hidden ones included.")
    return agent


def load() -> None:
    """Load the feature extractor and any trained agents that are available.

    Whatever is missing falls back to the rules.
    """
    global _URL_AGENT, _METADATA_AGENT, _FEATURE_EXTRACT, _URL_AGENT_V2
    _URL_AGENT_V2 = None
    if AGENTS_ALLOW_PICKLE:
        # Said at every start while it is on, whether or not a pickle
        # file ends up being loaded, so nobody learns it at the upgrade.
        logger.warning(
            "AGENTS_ALLOW_PICKLE=1 is deprecated and will be removed in the next major "
            "version: convert the agent files with scripts/convert_agents_to_skops.py "
            "and unset it."
        )
    try:
        from feature_extraction import FeatureExtractor
        from rf_agent import RandomForestAgent

        _FEATURE_EXTRACT = FeatureExtractor()
        _URL_AGENT = _init_agent("url_agent", "URL_AGENT_PATH", RandomForestAgent)
        # The metadata forest is only used when METADATA_MODEL_ENABLED is
        # set (off by default): otherwise it is not downloaded, copied or
        # kept in memory.
        _METADATA_AGENT = (
            _init_agent("metadata_agent", "METADATA_AGENT_PATH", RandomForestAgent)
            if METADATA_MODEL_ENABLED
            else None
        )
        if not _URL_AGENT and not _METADATA_AGENT:
            logger.info("No trained agents loaded: rule-based fallbacks only.")
    except Exception as e:
        logger.warning("Feature extractor init failed, rules only: %s", e)
    if settings.URL_AGENT_V2:
        try:
            _URL_AGENT_V2 = _init_url_v2()
        except Exception as e:
            logger.warning("URL_AGENT_V2 is on but its model could not be set up: %s", e)


def url_model_ready() -> bool:
    return _URL_AGENT is not None and _FEATURE_EXTRACT is not None


def url_v2_ready() -> bool:
    return _URL_AGENT_V2 is not None


def metadata_model_ready() -> bool:
    return _METADATA_AGENT is not None and _FEATURE_EXTRACT is not None
