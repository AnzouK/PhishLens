"""
Optional model cache: start without Hugging Face.

MODEL_CACHE_DIR and AGENTS_CACHE_DIR (settings.py) can point at a folder
that already holds the model files, for example a read-only network
mount. At startup the files are copied from there to the local disk and
loaded from the local copy, because the weights are read again at
inference: a model left on a network mount makes every analysis wait
for the network.

The copy is plain and sequential: every file goes to a temporary name
next to the destination, its size is checked, and one rename puts it in
place, so a copy that stops half way never looks complete. Symbolic
links and special files are refused. The callers treat any error as "no
cache" and download from Hugging Face as before.
"""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
from pathlib import Path

CHUNK = 8 * 1024 * 1024
# Download metadata of huggingface_hub: useless in a copy.
SKIP_DIRS = frozenset({".cache"})


def folder_name(repo: str, revision: str | None) -> str:
    """<owner>--<name>, plus @<first 12 characters of the revision> when
    it is pinned: the folder of one model, locally and in the cache."""
    return repo.replace("/", "--") + (f"@{revision[:12]}" if revision else "")


def single_component(name: str) -> bool:
    """True when `name` is one plain folder name, so cache/<name> cannot
    leave the cache folder whatever the repository and revision settings
    hold."""
    return bool(name) and name not in (".", "..") and not any(c in name for c in "/\\\0")


def _regular_files(src: Path) -> list[tuple[Path, int]]:
    """(path relative to src, size) of every file under src. Raises
    OSError on a symbolic link or a special file."""
    found: list[tuple[Path, int]] = []
    todo = [Path()]
    while todo:
        rel = todo.pop()
        with os.scandir(src / rel) as entries:
            for entry in sorted(entries, key=lambda e: e.name):
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if not (rel == Path() and entry.name in SKIP_DIRS):
                        todo.append(rel / entry.name)
                elif stat.S_ISREG(info.st_mode):
                    found.append((rel / entry.name, info.st_size))
                else:
                    raise OSError(f"{src / rel / entry.name} is not a regular file")
    return found


def _copy(src: Path, dst: Path, size: int) -> None:
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        shutil.copyfileobj(fin, fout, CHUNK)
    copied = dst.stat().st_size
    if copied != size:
        raise OSError(f"{src}: {copied} bytes copied, {size} expected")


def copy_file(src: Path, dst: Path) -> int:
    """Copy one regular file to dst and return its size."""
    info = os.lstat(src)
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"{src} is not a regular file")
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=dst.parent)
    os.close(fd)
    try:
        _copy(src, Path(tmp), info.st_size)
        os.replace(tmp, dst)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return info.st_size


def copy_tree(src: Path, dst: Path) -> tuple[int, int]:
    """Copy the folder src to dst (the top-level .cache folder left out)
    and return (files, bytes). dst appears only once every file is
    there; if it already exists and is not empty, OSError is raised and
    it is left as it is."""
    files = _regular_files(src)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{dst.name}.", suffix=".tmp", dir=dst.parent))
    try:
        for rel, size in files:
            (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            _copy(src / rel, tmp / rel, size)
        os.replace(tmp, dst)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return len(files), sum(size for _, size in files)
