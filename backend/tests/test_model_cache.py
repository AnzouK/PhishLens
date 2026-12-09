"""Start without Hugging Face: MODEL_CACHE_DIR and AGENTS_CACHE_DIR
(model_cache.py, text_model.ensure_model_available,
structured_agents._cache_fetch). Everything runs offline in temporary
folders; the Hugging Face calls are stand-ins that record their use."""

from __future__ import annotations

import json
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
        data = fin.read()
        fout.write(data[:-1] if len(data) == 1000 else data)  # the weights lose a byte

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
    (legacy / "model.safetensors").write_bytes(b"local")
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


def test_name_that_is_not_a_folder_name_skips_the_cache_only(tmp_path, hub, monkeypatch, caplog):
    # A revision such as refs/pr/1 gives a name with a slash: no path is
    # built from it inside the cache, the download goes on as before.
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / "owner--model@refs" / "pr" / "1")
    monkeypatch.setattr(text_model, "_copy_from_cache", lambda *a: pytest.fail("cache read"))
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, "refs/pr/1", cache_dir=cache)
    assert out == local / "owner--model@refs/pr/1" and hub == [(REPO, "refs/pr/1", str(out))]
    assert "is not a folder name" in caplog.text


def test_linked_model_folder_is_refused(tmp_path, hub, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(tmp_path / "elsewhere" / "model")
    cache.mkdir()
    (cache / NAME).symlink_to(tmp_path / "elsewhere" / "model", target_is_directory=True)
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "is not a folder" in caplog.text
    assert not (out / "model.safetensors").exists()
    with pytest.raises(OSError, match="is not a folder"):
        model_cache.copy_tree(cache / NAME, tmp_path / "copy")
    assert not (tmp_path / "copy").exists()


@pytest.mark.parametrize("empty", ["config.json", "tokenizer_config.json", "model.safetensors"])
def test_empty_file_in_the_cache_downloads(tmp_path, hub, caplog, empty):
    cache, local = tmp_path / "cache", tmp_path / "local"
    (_fill(cache / NAME) / empty).write_bytes(b"")
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "no complete copy" in caplog.text
    assert not (out / "model.safetensors").exists()


def test_local_folder_without_weights_is_not_complete(tmp_path, hub, monkeypatch):
    # an interrupted download left the two JSON files: it is resumed
    local = tmp_path / "local"
    _fill(local / NAME, weights=None)
    out = text_model.ensure_model_available(local, REPO, SHA)
    assert hub == [(REPO, SHA, str(out))]
    (out / "model.safetensors").write_bytes(b"")
    text_model.ensure_model_available(local, REPO, SHA)
    assert len(hub) == 2
    # another process put only the two JSON files there during the copy
    cache, local = tmp_path / "cache", tmp_path / "local2"
    _fill(cache / NAME)

    def lost_race(src, dst):
        _fill(dst, weights=None)
        raise OSError("Directory not empty")

    monkeypatch.setattr(model_cache, "copy_tree", lost_race)
    out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub[-1] == (REPO, SHA, str(out)) and len(hub) == 3


def _shards(folder, names):
    (folder / "model.safetensors").unlink()
    (folder / "model.safetensors.index.json").write_text(
        json.dumps({"weight_map": {f"layer.{i}": n for i, n in enumerate(names)}})
    )


def test_weights_in_several_files_must_all_be_there(tmp_path, hub, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    names = ["model-00001-of-00002.safetensors", "model-00002-of-00002.safetensors"]
    _shards(_fill(cache / NAME), names)
    (cache / NAME / names[0]).write_bytes(b"a" * 10)
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "no complete copy" in caplog.text
    # an empty second file is not enough either
    (cache / NAME / names[1]).write_bytes(b"")
    text_model.ensure_model_available(tmp_path / "local2", REPO, SHA, cache_dir=cache)
    assert len(hub) == 2
    (cache / NAME / names[1]).write_bytes(b"b" * 10)
    out = text_model.ensure_model_available(tmp_path / "local3", REPO, SHA, cache_dir=cache)
    assert len(hub) == 2 and (out / names[1]).read_bytes() == b"b" * 10
    # an index that is not readable JSON, or names a path, counts as no weights
    for bad in ("{", '{"weight_map": {"a": "../x.safetensors"}}', '{"weight_map": {}}'):
        (cache / NAME / "model.safetensors.index.json").write_text(bad)
        assert not text_model._has_weights(cache / NAME)


def test_empty_or_linked_index_in_the_cache_is_not_complete(tmp_path):
    folder = _fill(tmp_path / "cache" / NAME)
    names = ["model-00001-of-00002.safetensors", "model-00002-of-00002.safetensors"]
    _shards(folder, names)
    for n in names:
        (folder / n).write_bytes(b"a" * 10)
    index = folder / "model.safetensors.index.json"
    assert text_model._complete(folder, follow=False)
    real = tmp_path / "index.json"
    real.write_text(index.read_text())
    # empty: the other weights in the folder do not make up for it
    index.write_text("")
    assert not text_model._has_weights(folder, follow=False)
    assert not text_model._has_weights(folder)
    # a link to a good index: fine in a local model folder, not in a cache
    index.unlink()
    index.symlink_to(real)
    assert not text_model._has_weights(folder, follow=False)
    assert not text_model._complete(folder, follow=False)
    assert text_model._has_weights(folder)
    # a file listed in the index that is a link: the same
    index.unlink()
    index.write_text(real.read_text())
    (tmp_path / "shard").write_bytes(b"b" * 10)
    (folder / names[1]).unlink()
    (folder / names[1]).symlink_to(tmp_path / "shard")
    assert not text_model._has_weights(folder, follow=False)
    assert text_model._has_weights(folder)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_named_pipe_in_the_cache_is_refused_without_waiting(tmp_path, hub, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)
    os.mkfifo(cache / NAME / "vocab.txt")
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "not a regular file" in caplog.text
    # a file replaced by a pipe after the listing: the open itself
    # refuses it, and returns at once although nobody writes to the pipe
    with pytest.raises(OSError, match="not a regular file"):
        model_cache._open(cache / NAME / "vocab.txt")
    # the weights as a pipe: no weights
    (cache / NAME / "vocab.txt").unlink()
    (cache / NAME / "model.safetensors").unlink()
    os.mkfifo(cache / NAME / "model.safetensors")
    text_model.ensure_model_available(tmp_path / "local2", REPO, SHA, cache_dir=cache)
    assert len(hub) == 2


def test_file_replaced_by_a_link_after_the_listing_is_not_followed(tmp_path):
    src, secret = tmp_path / "src", tmp_path / "secret.txt"
    secret.write_text("not a model file")
    _fill(src)
    files = model_cache._regular_files(src)
    assert (model_cache.Path("config.json"), 2) in files
    (src / "config.json").unlink()
    (src / "config.json").symlink_to(secret)
    with pytest.raises(OSError):
        model_cache._open(src / "config.json")


def test_file_that_changes_during_the_copy_fails_it(tmp_path, hub, monkeypatch, caplog):
    cache, local = tmp_path / "cache", tmp_path / "local"
    _fill(cache / NAME)
    real = model_cache.shutil.copyfileobj

    def still_being_written(fin, fout, length=0):
        real(fin, fout, length)
        if fout.tell() == 1000:  # the weights
            with open(cache / NAME / "model.safetensors", "ab") as more:
                more.write(b"more")

    monkeypatch.setattr(model_cache.shutil, "copyfileobj", still_being_written)
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(local, REPO, SHA, cache_dir=cache)
    assert hub == [(REPO, SHA, str(out))] and "changed during the copy" in caplog.text
    assert [p.name for p in local.iterdir()] == [NAME]


def test_existing_destination_is_refused_before_anything_is_copied(tmp_path, monkeypatch):
    src, dst = _fill(tmp_path / "src"), tmp_path / "dst"
    dst.mkdir()
    (dst / "config.json").write_text("{}")
    monkeypatch.setattr(model_cache.shutil, "copyfileobj", lambda *a: pytest.fail("copied"))
    monkeypatch.setattr(model_cache.tempfile, "mkdtemp", lambda **kw: pytest.fail("temp folder"))
    with pytest.raises(OSError, match="already exists"):
        model_cache.copy_tree(src, dst)
    (dst / "config.json").unlink()
    dst.rmdir()
    dst.write_text("a file")
    with pytest.raises(OSError, match="already exists"):
        model_cache.copy_tree(src, dst)
    monkeypatch.undo()
    # an empty folder is fine
    dst.unlink()
    dst.mkdir()
    assert model_cache.copy_tree(src, dst) == (3, 1004)


def test_copy_onto_itself_or_into_itself_is_refused(tmp_path):
    src = _fill(tmp_path / "src")
    for dst in (src, src / "sub" / "copy", tmp_path):
        with pytest.raises(OSError, match="same folder or one is inside the other"):
            model_cache.copy_tree(src, dst)
    assert sorted(p.name for p in src.iterdir()) == [
        ".cache",
        "config.json",
        "model.safetensors",
        "tokenizer_config.json",
    ]
    # the same folder reached through a link
    (tmp_path / "alias").symlink_to(src, target_is_directory=True)
    with pytest.raises(OSError, match="same folder"):
        model_cache.copy_tree(src, tmp_path / "alias")
    with pytest.raises(OSError, match="destination itself"):
        model_cache.copy_file(src / "config.json", tmp_path / "alias" / "config.json")
    assert (src / "config.json").read_text() == "{}"


def test_cache_equal_to_the_model_folder_downloads(tmp_path, hub, caplog):
    both = tmp_path / "models"
    _fill(both / NAME, weights=None)  # incomplete: neither local nor cache
    (both / NAME / "model.safetensors").write_bytes(b"")
    with caplog.at_level(logging.WARNING, logger="phishlens.text_model"):
        out = text_model.ensure_model_available(both, REPO, SHA, cache_dir=both)
    assert hub == [(REPO, SHA, str(out))] and "not used" in caplog.text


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
    empty = tmp_path / "empty.skops"
    empty.write_bytes(b"")
    with pytest.raises(OSError, match="is empty"):
        model_cache.copy_file(empty, tmp_path / "out" / "d.skops")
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


def test_linked_agent_file_asks_the_hub(agents, tmp_path, caplog):
    real = tmp_path / "real.skops"
    real.write_bytes(b"forest")
    (agents.cache / "url_agent.skops").symlink_to(real)
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        assert sa._resolve_agent_file("url_agent", "URL_AGENT_PATH") is None
    assert agents.hub == ["url_agent.skops"] and "not a regular file" in caplog.text
    assert not agents.local.exists()


def test_linked_agents_folder_asks_the_hub(agents, tmp_path, caplog):
    real = tmp_path / "real"
    real.mkdir()
    (real / "url_agent.skops").write_bytes(b"forest")
    agents.cache.rmdir()
    agents.cache.symlink_to(real, target_is_directory=True)
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        assert sa._resolve_agent_file("url_agent", "URL_AGENT_PATH") is None
    assert agents.hub == ["url_agent.skops"] and "is not a folder" in caplog.text
    assert not agents.local.exists()


def test_empty_agent_file_asks_the_hub(agents, caplog):
    (agents.cache / "url_agent.skops").write_bytes(b"")
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        assert sa._resolve_agent_file("url_agent", "URL_AGENT_PATH") is None
    assert agents.hub == ["url_agent.skops"] and "is empty" in caplog.text
    assert not (agents.local / "owner--agents@0123456789ab" / "url_agent.skops").exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no named pipes here")
def test_agent_file_that_is_a_named_pipe_asks_the_hub(agents, caplog):
    os.mkfifo(agents.cache / "url_agent.skops")
    with caplog.at_level(logging.WARNING, logger="phishlens.structured_agents"):
        assert sa._resolve_agent_file("url_agent", "URL_AGENT_PATH") is None
    assert agents.hub == ["url_agent.skops"] and "not a regular file" in caplog.text


def test_settings_read_the_environment(monkeypatch):
    import importlib

    import settings

    try:
        monkeypatch.setenv("MODEL_CACHE_DIR", "/model-cache/text")
        monkeypatch.setenv("AGENTS_CACHE_DIR", "")
        fresh = importlib.reload(settings)
        assert str(fresh.MODEL_CACHE_DIR) == "/model-cache/text" and fresh.AGENTS_CACHE_DIR is None
        # spaces around the value are dropped, spaces alone mean unset
        monkeypatch.setenv("MODEL_CACHE_DIR", "   ")
        monkeypatch.setenv("AGENTS_CACHE_DIR", " /model-cache/agents\n")
        fresh = importlib.reload(settings)
        assert fresh.MODEL_CACHE_DIR is None
        assert str(fresh.AGENTS_CACHE_DIR) == "/model-cache/agents"
    finally:
        monkeypatch.undo()
        importlib.reload(settings)


# Removing a copy that does not load
def test_remove_renames_the_folder_before_deleting_it(tmp_path, monkeypatch):
    folder = _fill(tmp_path / "local" / NAME)
    seen = []

    def rmtree(path, ignore_errors=False):
        # What another process would see while the files go one by one.
        seen.append((str(path), folder.exists()))
        real_rmtree(path, ignore_errors=ignore_errors)

    real_rmtree = model_cache.shutil.rmtree
    monkeypatch.setattr(model_cache.shutil, "rmtree", rmtree)
    model_cache.remove(folder)
    [(deleted, model_still_there)] = seen
    assert deleted != str(folder) and not model_still_there
    assert deleted.startswith(str(folder.parent / f".{NAME}.")) and deleted.endswith(".removed")
    assert list((tmp_path / "local").iterdir()) == []


def test_remove_uses_a_new_name_each_time(tmp_path, monkeypatch):
    names = []
    real_replace = os.replace
    monkeypatch.setattr(
        model_cache.os, "replace", lambda a, b: names.append(str(b)) or real_replace(a, b)
    )
    for _ in range(2):
        model_cache.remove(_fill(tmp_path / "local" / NAME))
    assert len(set(names)) == 2


def test_remove_takes_a_file_too(tmp_path):
    f = tmp_path / "url_agent.skops"
    f.write_bytes(b"x")
    model_cache.remove(f)
    assert list(tmp_path.iterdir()) == []


def test_remove_without_a_rename_deletes_in_place(tmp_path, monkeypatch):
    folder = _fill(tmp_path / "local" / NAME)

    def no_rename(a, b):
        raise PermissionError("read-only")

    monkeypatch.setattr(model_cache.os, "replace", no_rename)
    model_cache.remove(folder)
    assert not folder.exists()


def test_remove_of_nothing_is_quiet(tmp_path):
    model_cache.remove(tmp_path / "absent")
    assert list(tmp_path.iterdir()) == []
