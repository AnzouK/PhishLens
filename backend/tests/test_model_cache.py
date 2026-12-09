"""Start without Hugging Face: MODEL_CACHE_DIR and AGENTS_CACHE_DIR
(model_cache.py, text_model.ensure_model_available,
structured_agents._cache_fetch). Everything runs offline in temporary
folders; the Hugging Face calls are stand-ins that record their use."""

from __future__ import annotations

import logging
import os
import sys
import types

import pytest

import model_cache
import structured_agents as sa
import text_model

REPO = "owner/model"
SHA = "0123456789abcdef0123456789abcdef01234567"
NAME = "owner--model@0123456789ab"


def _fill(folder, weights=b"w" * 1000):
    folder.mkdir(parents=True)
    (folder / "config.json").write_text("{}")
    (folder / "tokenizer_config.json").write_text("{}")
    if weights is not None:
        (folder / "model.safetensors").write_bytes(weights)
    (folder / ".cache" / "huggingface").mkdir(parents=True)
    (folder / ".cache" / "huggingface" / "x.metadata").write_text("meta")
    return folder


@pytest.fixture
def hub(monkeypatch):
    """A huggingface_hub whose snapshot_download writes a tiny checkpoint."""
    calls = []

    def snapshot_download(repo_id, revision, local_dir):
        calls.append((repo_id, revision, local_dir))
        for f in ("config.json", "tokenizer_config.json"):
            with open(os.path.join(local_dir, f), "w") as out:
                out.write("{}")

    mod = types.ModuleType("huggingface_hub")
    mod.snapshot_download = snapshot_download
    monkeypatch.setitem(sys.modules, "huggingface_hub", mod)
    return calls


def test_folder_name_and_single_component():
    assert model_cache.folder_name(REPO, SHA) == NAME
    assert model_cache.folder_name(REPO, None) == "owner--model"
    assert model_cache.single_component(NAME)
    for bad in ("", ".", "..", "a/b", "a\\b", "a\0b"):
        assert not model_cache.single_component(bad)


def test_cache_present_is_copied_and_the_hub_is_not_called(tmp_path, hub, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)
    (cache / NAME / "sub").mkdir()
    (cache / NAME / "sub" / "extra.json").write_text("[1]")
    with caplog.at_level(logging.INFO, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert out == local / NAME and hub == []
    assert (out / "model.safetensors").read_bytes() == b"w" * 1000
    assert (out / "sub" / "extra.json").read_text() == "[1]"
    assert not (out / ".cache").exists()
    assert "copied from the cache" in caplog.text and "No local copy" not in caplog.text
    # nothing temporary is left next to the model
    assert [p.name for p in local.iterdir()] == [NAME]


def test_cache_off_by_default_downloads(tmp_path, hub):
    assert text_model.ensure_model_available.__kwdefaults__ == {"cache_dir": None}
    out = text_model.ensure_model_available(tmp_path / "local", REPO, SHA)
    assert hub == [(REPO, SHA, str(out))]


def test_cache_without_this_revision_downloads_with_a_warning(tmp_path, hub, caplog):
    cache = tmp_path / "cache"
    _fill(cache / "owner--model@ffffffffffff")
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(tmp_path / "local", REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))]
    assert "Model cache" in caplog.text and "not used" in caplog.text
    # a cache folder that does not exist at all is the same
    out = text_model.ensure_model_available(
        tmp_path / "local2", REPO, SHA, cache_dir=tmp_path / "absent"
    )
    assert hub[-1] == (REPO, SHA, str(out))


@pytest.mark.parametrize("missing", ["config.json", "tokenizer_config.json", "model.safetensors"])
def test_incomplete_cache_downloads(tmp_path, hub, caplog, missing):
    cache, local = tmp_path / "cache", tmp_path / "local"
    (_fill(cache / NAME) / missing).unlink()
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "no complete copy" in caplog.text
    assert not (out / "model.safetensors").exists()


def test_size_mismatch_fails_the_copy_and_leaves_nothing(tmp_path, hub, monkeypatch, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)

    def short_copy(fin, fout, _length=0):
        fout.write(fin.read()[:-1] if fin.name.endswith("model.safetensors") else fin.read())

    monkeypatch.setattr(model_cache.shutil, "copyfileobj", short_copy)
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))]
    assert "999 bytes copied, 1000 expected" in caplog.text
    assert not (out / "model.safetensors").exists()
    assert [p.name for p in local.iterdir()] == [NAME]


def test_copy_error_downloads_with_a_warning(tmp_path, hub, monkeypatch, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)

    def boom(src, dst):
        raise PermissionError("read-only file system")

    monkeypatch.setattr(model_cache, "copy_tree", boom)
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "read-only file system" in caplog.text


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores folder permissions")
def test_read_only_model_dir_falls_back(tmp_path, hub, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)
    local.mkdir()
    local.chmod(0o555)
    try:
        # the copy fails, and the download stand-in fails the same way
        with (
            caplog.at_level(logging.WARNING, logger="phishlens.text_model"),
            pytest.raises(OSError),
        ):
            text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    finally:
        local.chmod(0o755)
    assert "Model cache" in caplog.text and len(hub) == 0
    assert list(local.iterdir()) == []


def test_local_model_is_used_without_touching_the_cache(tmp_path, hub, monkeypatch):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME, weights=b"cache")
    _fill(local / NAME, weights=b"local")
    monkeypatch.setattr(model_cache, "copy_tree", lambda *a: pytest.fail("copied"))
    out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert (out / "model.safetensors").read_bytes() == b"local" and hub == []
    # the v1 layout (checkpoint directly in MODEL_DIR) is left alone too
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "config.json").write_text("{}")
    (legacy / "tokenizer_config.json").write_text("{}")
    assert (
        text_model.ensure_model_available(legacy, text_model.LEGACY_REPO, None, cache_dir=cache)
        == legacy
    )


def test_second_start_does_not_copy_again(tmp_path, hub, monkeypatch):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)
    text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    monkeypatch.setattr(model_cache, "copy_tree", lambda *a: pytest.fail("copied again"))
    assert text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache) == local / NAME
    assert hub == []


def test_half_downloaded_local_folder_is_not_overwritten(tmp_path, hub, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)
    (local / NAME).mkdir(parents=True)
    (local / NAME / "config.json").write_text("{}")  # an interrupted download
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "not used" in caplog.text
    assert [p.name for p in local.iterdir()] == [NAME]


def test_model_put_in_place_by_another_process_is_used(tmp_path, hub, monkeypatch):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)

    def lost_race(src, dst):
        _fill(dst)
        raise OSError("Directory not empty")

    monkeypatch.setattr(model_cache, "copy_tree", lost_race)
    assert text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache) == local / NAME
    assert hub == []


def test_symlink_in_the_cache_is_refused(tmp_path, hub, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    secret = tmp_path / "secret.txt"
    secret.write_text("not a model file")
    _fill(cache / NAME)
    (cache / NAME / "vocab.txt").symlink_to(secret)
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "not a regular file" in caplog.text
    assert not (out / "vocab.txt").exists()
    # a linked folder is refused as well
    (cache / NAME / "vocab.txt").unlink()
    (cache / NAME / "linked").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(OSError, match="not a regular file"):
        model_cache.copy_tree(cache / NAME, tmp_path / "elsewhere")
    assert not (tmp_path / "elsewhere").exists()


@pytest.mark.parametrize(
    ("repo", "revision"),
    [("..", None), ("owner/model", "../../../etc"), ("owner\\model", None), ("", None)],
)
def test_settings_cannot_point_outside_the_cache(
    tmp_path, hub, monkeypatch, caplog, repo, revision
):
    cache = tmp_path / "deep" / "cache"
    cache.mkdir(parents=True)
    # complete "models" where a traversal would land
    for outside in (tmp_path / "deep", tmp_path / "etc"):
        outside.mkdir(exist_ok=True)
        (outside / "config.json").write_text("{}")
        (outside / "tokenizer_config.json").write_text("{}")
        (outside / "model.safetensors").write_bytes(b"x")
    monkeypatch.setattr(model_cache, "copy_tree", lambda *a: pytest.fail("copied"))
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        try:
            text_model.ensure_model_available(tmp_path / "local", repo, revision, cache_dir=cache)
        except Exception:
            pass  # what the download does with such a name is not the point here
    assert "is not a folder name" in caplog.text


def test_copy_file_refuses_links_and_replaces_atomically(tmp_path):
    src = tmp_path / "a.skops"
    src.write_bytes(b"abc")
    assert model_cache.copy_file(src, tmp_path / "out" / "a.skops") == 3
    assert [p.name for p in (tmp_path / "out").iterdir()] == ["a.skops"]
    link = tmp_path / "link.skops"
    link.symlink_to(src)
    with pytest.raises(OSError, match="not a regular file"):
        model_cache.copy_file(link, tmp_path / "out" / "b.skops")
    with pytest.raises(OSError):
        model_cache.copy_file(tmp_path / "absent.skops", tmp_path / "out" / "c.skops")
    assert [p.name for p in (tmp_path / "out").iterdir()] == ["a.skops"]


# Agents


@pytest.fixture
def agents(tmp_path, monkeypatch):
    hub_calls = []
    monkeypatch.setattr(sa, "_hf_fetch", lambda filename: hub_calls.append(filename))
    monkeypatch.setattr(sa, "AGENTS_DIR", tmp_path / "agents")
    monkeypatch.setattr(sa, "AGENTS_CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(sa, "HF_AGENTS_REPO", "owner/agents")
    monkeypatch.setattr(sa, "HF_AGENTS_REVISION", SHA)
    monkeypatch.setattr(sa, "AGENTS_ALLOW_PICKLE", False)
    monkeypatch.delenv("URL_AGENT_PATH", raising=False)
    folder = tmp_path / "cache" / "owner--agents@0123456789ab"
    folder.mkdir(parents=True)
    return types.SimpleNamespace(hub=hub_calls, cache=folder, local=tmp_path / "agents")


def test_agent_file_is_copied_from_the_cache(agents, caplog):
    (agents.cache / "url_agent.skops").write_bytes(b"forest")
    with caplog.at_level(logging.INFO, logger="phishlens.structured_agents"):
        path = sa._resolve_agent_file("url_agent", "URL_AGENT_PATH")
    assert path == agents.local / "owner--agents@0123456789ab" / "url_agent.skops"
    assert path.read_bytes() == b"forest" and agents.hub == []
    assert "copied from the cache" in caplog.text
    # second start: the local copy is used, the cache is not read
    (agents.cache / "url_agent.skops").unlink()
    assert sa._resolve_agent_file("url_agent", "URL_AGENT_PATH") == path and agents.hub == []


def test_agent_missing_from_the_cache_asks_the_hub(agents, caplog):
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        assert sa._resolve_agent_file("url_agent", "URL_AGENT_PATH") is None
    assert agents.hub == ["url_agent.skops"] and "Agents cache" in caplog.text


def test_agent_copy_error_asks_the_hub(agents, monkeypatch, caplog):
    (agents.cache / "url_agent.skops").write_bytes(b"forest")

    def boom(src, dst):
        raise PermissionError("read-only file system")

    monkeypatch.setattr(model_cache, "copy_file", boom)
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        sa._resolve_agent_file("url_agent", "URL_AGENT_PATH")
    assert agents.hub == ["url_agent.skops"] and "read-only file system" in caplog.text


def test_agents_cache_off_by_default_and_override_first(agents, tmp_path, monkeypatch):
    (agents.cache / "url_agent.skops").write_bytes(b"forest")
    own = tmp_path / "own.skops"
    own.write_bytes(b"mine")
    monkeypatch.setenv("URL_AGENT_PATH", str(own))
    assert sa._resolve_agent_file("url_agent", "URL_AGENT_PATH") == own
    monkeypatch.delenv("URL_AGENT_PATH")
    monkeypatch.setattr(sa, "AGENTS_CACHE_DIR", None)
    assert sa._resolve_agent_file("url_agent", "URL_AGENT_PATH") is None
    assert agents.hub == ["url_agent.skops"] and not agents.local.exists()


def test_agents_revision_cannot_point_outside_the_cache(agents, monkeypatch, caplog):
    monkeypatch.setattr(sa, "HF_AGENTS_REVISION", "../../x")
    monkeypatch.setattr(model_cache, "copy_file", lambda *a: pytest.fail("copied"))
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        sa._resolve_agent_file("url_agent", "URL_AGENT_PATH")
    assert "is not a folder name" in caplog.text and agents.hub == ["url_agent.skops"]


def test_settings_read_the_environment(monkeypatch):
    import importlib

    import settings

    try:
        monkeypatch.setenv("MODEL_CACHE_DIR", "/model-cache/text")
        monkeypatch.setenv("AGENTS_CACHE_DIR", "")
        fresh = importlib.reload(settings)
        assert str(fresh.MODEL_CACHE_DIR) == "/model-cache/text" and fresh.AGENTS_CACHE_DIR is None
    finally:
        monkeypatch.undo()
        importlib.reload(settings)
