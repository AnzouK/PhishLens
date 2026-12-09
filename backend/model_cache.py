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
links (the model folder itself included), special files, empty files
and files that change while they are read are refused. Sizes are
compared, not checksums. The callers treat any error as "no cache" and
download from Hugging Face as before.
"""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
import uuid
from pathlib import Path
from typing import BinaryIO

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
    OSError when src is not a real folder (a symbolic link to one is
    refused), and on a symbolic link or a special file inside it."""
    if not stat.S_ISDIR(os.lstat(src).st_mode):
        raise OSError(f"{src} is not a folder")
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


def _open(src: Path) -> BinaryIO:
    """Open src for reading, and only if it is a regular file. The file
    was listed a moment ago and may have been replaced since: a symbolic
    link is not followed (O_NOFOLLOW), a named pipe does not make the
    start wait for a writer (O_NONBLOCK), and the type is checked on the
    open file, not on the name."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(src, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"{src} is not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _copy(src: Path, fout: BinaryIO, size: int) -> None:
    """Copy src into the open file fout. Raises OSError when the number
    of bytes written is not `size`, or when src changed while it was
    read (someone is still filling the cache)."""
    with _open(src) as fin:
        before = os.fstat(fin.fileno())
        shutil.copyfileobj(fin, fout, CHUNK)
        after = os.fstat(fin.fileno())
    fout.flush()
    copied = os.fstat(fout.fileno()).st_size
    if copied != size:
        raise OSError(f"{src}: {copied} bytes copied, {size} expected")
    if (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns):
        raise OSError(f"{src} changed during the copy")


def copy_file(src: Path, dst: Path) -> int:
    """Copy one regular, non-empty file to dst and return its size."""
    info = os.lstat(src)
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"{src} is not a regular file")
    if info.st_size == 0:
        raise OSError(f"{src} is empty")
    if src.resolve() == dst.resolve():
        raise OSError(f"{src} is the destination itself")
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=dst.parent)
    try:
        with os.fdopen(fd, "wb") as fout:
            _copy(src, fout, info.st_size)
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
    a, b = src.resolve(), dst.resolve()
    if a == b or a in b.parents or b in a.parents:
        raise OSError(f"{src} and {dst} are the same folder or one is inside the other")
    # Said before anything is read: the rename below would refuse a
    # folder that is in use, but only after the whole model was copied.
    if os.path.lexists(dst) and (dst.is_symlink() or not dst.is_dir() or any(dst.iterdir())):
        raise OSError(f"{dst} already exists and is not an empty folder")
    files = _regular_files(src)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{dst.name}.", suffix=".tmp", dir=dst.parent))
    try:
        for rel, size in files:
            (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            with open(tmp / rel, "wb") as fout:
                _copy(src / rel, fout, size)
        os.replace(tmp, dst)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return len(files), sum(size for _, size in files)


def remove(path: Path) -> None:
    """Remove a local copy (a folder or a file) that does not load.

    It is first renamed to a unique name next to it, which is one step
    for everyone else, and deleted under that name. Deleting a model
    folder in place takes a while, and another process starting at that
    moment could find it half empty: this way it sees the whole folder
    or none. Nothing is raised: what cannot be removed is left there and
    the caller's download says what is wrong.
    """
    aside = path.with_name(f".{path.name}.{uuid.uuid4().hex}.removed")
    try:
        os.replace(path, aside)
    except OSError:
        # No rename possible (a read-only parent, say): as before.
        aside = path
    if aside.is_dir() and not aside.is_symlink():
        shutil.rmtree(aside, ignore_errors=True)
    else:
        try:
            aside.unlink(missing_ok=True)
        except OSError:
            pass
