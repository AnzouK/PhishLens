"""Loading the trained URL / metadata agents (structured_agents.py)."""

from __future__ import annotations

import numpy as np
import pytest

pytest.importorskip("sklearn")
pytest.importorskip("skops")

from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

import agent_io  # noqa: E402
import structured_agents as sa  # noqa: E402


def _write_agent(path):
    X = np.array([[0, 0], [1, 1], [8, 9], [9, 8]] * 5, dtype=float)
    y = np.array([0, 0, 1, 1] * 5)
    scaler = StandardScaler().fit(X)
    model = RandomForestClassifier(n_estimators=5, random_state=0).fit(scaler.transform(X), y)
    agent_io.dump_skops_state({"model": model, "scaler": scaler, "feature_names": ["a", "b"]}, path)


@pytest.fixture
def no_hub(monkeypatch):
    monkeypatch.setattr(sa, "_hf_fetch", lambda filename: None)
    for name in ("_URL_AGENT", "_METADATA_AGENT", "_FEATURE_EXTRACT"):
        monkeypatch.setattr(sa, name, None)


def test_local_skops_files_are_loaded(tmp_path, monkeypatch, no_hub):
    _write_agent(tmp_path / "url.skops")
    _write_agent(tmp_path / "meta.skops")
    monkeypatch.setenv("URL_AGENT_PATH", str(tmp_path / "url.skops"))
    monkeypatch.setenv("METADATA_AGENT_PATH", str(tmp_path / "meta.skops"))
    monkeypatch.setattr(sa, "METADATA_MODEL_ENABLED", True)
    sa.load()
    assert sa.url_model_ready() and sa.metadata_model_ready()


def test_metadata_agent_is_not_loaded_when_switched_off(tmp_path, monkeypatch, no_hub):
    # not read from a local path, not copied from the cache, not downloaded
    _write_agent(tmp_path / "url.skops")
    _write_agent(tmp_path / "meta.skops")
    monkeypatch.setenv("URL_AGENT_PATH", str(tmp_path / "url.skops"))
    monkeypatch.setenv("METADATA_AGENT_PATH", str(tmp_path / "meta.skops"))
    monkeypatch.setattr(sa, "METADATA_MODEL_ENABLED", False)
    asked = []
    resolve = sa._resolve_agent_file
    monkeypatch.setattr(
        sa, "_resolve_agent_file", lambda stem, env: asked.append(stem) or resolve(stem, env)
    )
    sa.load()
    assert asked == ["url_agent"]
    assert sa.url_model_ready() and not sa.metadata_model_ready()
    assert sa._METADATA_AGENT is None


def test_agents_load_from_the_cache_without_the_hub(tmp_path, monkeypatch, no_hub):
    folder = tmp_path / "cache" / "owner--agents@0123456789ab"
    folder.mkdir(parents=True)
    _write_agent(folder / "url_agent.skops")
    _write_agent(folder / "metadata_agent.skops")
    monkeypatch.setattr(sa, "_hf_fetch", lambda filename: pytest.fail("Hugging Face asked"))
    monkeypatch.setattr(sa, "AGENTS_CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(sa, "AGENTS_DIR", tmp_path / "agents")
    monkeypatch.setattr(sa, "HF_AGENTS_REPO", "owner/agents")
    monkeypatch.setattr(sa, "HF_AGENTS_REVISION", "0123456789abcdef0123456789abcdef01234567")
    monkeypatch.delenv("URL_AGENT_PATH", raising=False)
    monkeypatch.delenv("METADATA_AGENT_PATH", raising=False)
    monkeypatch.setattr(sa, "_FROM_CACHE", set())
    monkeypatch.setattr(sa, "METADATA_MODEL_ENABLED", True)
    sa.load()
    assert sa.url_model_ready() and sa.metadata_model_ready() and not sa._FROM_CACHE
    local = tmp_path / "agents" / "owner--agents@0123456789ab"
    assert sorted(p.name for p in local.iterdir()) == ["metadata_agent.skops", "url_agent.skops"]


@pytest.fixture
def damaged_cache(tmp_path, monkeypatch, no_hub):
    """An agents cache whose url_agent.skops has the size of a real one
    but not its content."""
    folder = tmp_path / "cache" / "owner--agents@0123456789ab"
    folder.mkdir(parents=True)
    _write_agent(tmp_path / "good.skops")
    (folder / "url_agent.skops").write_bytes(b"x" * (tmp_path / "good.skops").stat().st_size)
    monkeypatch.setattr(sa, "AGENTS_CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(sa, "AGENTS_DIR", tmp_path / "agents")
    monkeypatch.setattr(sa, "HF_AGENTS_REPO", "owner/agents")
    monkeypatch.setattr(sa, "HF_AGENTS_REVISION", "0123456789abcdef0123456789abcdef01234567")
    monkeypatch.setattr(sa, "_FROM_CACHE", set())
    monkeypatch.delenv("URL_AGENT_PATH", raising=False)
    return tmp_path


def test_damaged_agent_from_the_cache_is_replaced_by_the_hub(damaged_cache, monkeypatch, caplog):
    from rf_agent import RandomForestAgent

    asked = []
    good = damaged_cache / "good.skops"
    monkeypatch.setattr(sa, "_hf_fetch", lambda filename: asked.append(filename) or good)
    with caplog.at_level("WARNING", logger="phishlens.structured_agents"):
        agent = sa._init_agent("url_agent", "URL_AGENT_PATH", RandomForestAgent)
    assert agent is not None and asked == ["url_agent.skops"]
    assert "does not load" in caplog.text and not sa._FROM_CACHE
    local = damaged_cache / "agents" / "owner--agents@0123456789ab" / "url_agent.skops"
    assert not local.exists()
    # moved aside first, then deleted: no leftover under another name
    assert list(local.parent.iterdir()) == []


def test_damaged_agent_everywhere_leaves_the_rules(damaged_cache, monkeypatch, caplog):
    from rf_agent import RandomForestAgent

    # Hugging Face has nothing: the rules, as before
    assert sa._init_agent("url_agent", "URL_AGENT_PATH", RandomForestAgent) is None
    # Hugging Face gives a damaged file too: one retry, then the rules
    asked = []
    bad = damaged_cache / "bad.skops"
    bad.write_bytes(b"x" * 100)
    monkeypatch.setattr(sa, "_hf_fetch", lambda filename: asked.append(filename) or bad)
    with caplog.at_level("WARNING", logger="phishlens.structured_agents"):
        assert sa._init_agent("url_agent", "URL_AGENT_PATH", RandomForestAgent) is None
    assert asked == ["url_agent.skops"] and "using the rules instead" in caplog.text
    assert bad.exists()


@pytest.mark.parametrize("given_by", ["URL_AGENT_PATH", "local copy"])
def test_damaged_agent_not_copied_by_this_start_is_kept(damaged_cache, monkeypatch, given_by):
    from rf_agent import RandomForestAgent

    # a file named by URL_AGENT_PATH, or a local copy left by an earlier
    # start: it does not load, the rules are used, and it is neither
    # removed nor replaced from Hugging Face
    if given_by == "URL_AGENT_PATH":
        bad = damaged_cache / "mine.skops"
        monkeypatch.setenv("URL_AGENT_PATH", str(bad))
    else:
        bad = damaged_cache / "agents" / "owner--agents@0123456789ab" / "url_agent.skops"
        bad.parent.mkdir(parents=True)
    bad.write_bytes(b"x" * 100)
    monkeypatch.setattr(sa, "_hf_fetch", lambda filename: pytest.fail("Hugging Face asked"))
    assert sa._init_agent("url_agent", "URL_AGENT_PATH", RandomForestAgent) is None
    assert bad.read_bytes() == b"x" * 100 and not sa._FROM_CACHE


def test_nothing_published_leaves_the_rules(monkeypatch, no_hub):
    monkeypatch.delenv("URL_AGENT_PATH", raising=False)
    monkeypatch.delenv("METADATA_AGENT_PATH", raising=False)
    sa.load()
    assert not sa.url_model_ready() and not sa.metadata_model_ready()
    assert sa.url_agent(["http://10.0.0.1/login"]) >= 0.7


def test_pickle_refused_when_disabled(tmp_path, monkeypatch, no_hub):
    joblib = pytest.importorskip("joblib")
    path = tmp_path / "url_agent.joblib"
    joblib.dump({"model": None, "scaler": None, "feature_names": []}, path)
    monkeypatch.setattr(sa, "AGENTS_ALLOW_PICKLE", False)
    monkeypatch.setenv("URL_AGENT_PATH", str(path))
    from rf_agent import RandomForestAgent

    assert sa._init_agent("url_agent", "URL_AGENT_PATH", RandomForestAgent) is None


def test_trained_url_agent_scores_visible_links(tmp_path, monkeypatch, no_hub):
    _write_agent(tmp_path / "url.skops")
    monkeypatch.setenv("URL_AGENT_PATH", str(tmp_path / "url.skops"))
    monkeypatch.delenv("METADATA_AGENT_PATH", raising=False)
    sa.load()

    class Features:
        def extract_url_features(self, text):
            return {"a": 9, "b": 9}

    monkeypatch.setattr(sa, "_FEATURE_EXTRACT", Features())
    body = "Pay here https://example.org/pay"
    assert sa.url_agent(["https://example.org/pay"], body_text=body) > 0.5


@pytest.mark.parametrize("allowed", [True, False])
def test_pickle_setting_warns_at_startup_that_it_will_go(
    tmp_path, monkeypatch, no_hub, caplog, allowed
):
    """AGENTS_ALLOW_PICKLE still works, and says at each start that it is
    deprecated; nothing is said while it is off."""
    _write_agent(tmp_path / "url.skops")
    monkeypatch.setenv("URL_AGENT_PATH", str(tmp_path / "url.skops"))
    monkeypatch.setattr(sa, "AGENTS_ALLOW_PICKLE", allowed)
    with caplog.at_level("WARNING", logger="phishlens.structured_agents"):
        sa.load()
    assert sa.url_model_ready()
    said = "AGENTS_ALLOW_PICKLE=1 is deprecated" in caplog.text
    assert said is allowed
    if allowed:
        assert "next major version" in caplog.text
        assert "convert_agents_to_skops.py" in caplog.text
