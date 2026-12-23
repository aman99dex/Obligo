"""Paths that come from a scanned project, which may be hostile.

On Windows, merely asking whether `//host/share/x` exists sends the user's
credentials to that host. So whether a path is acceptable is decided from its
spelling and from where links say they lead, before anything outside the
scanned directory is touched. Path.resolve() does it the other way round.
"""

import os
import stat
from collections.abc import Iterator
from pathlib import Path, PureWindowsPath

_MAX_LINKS = 40  # as Linux


def is_link(path: Path | os.DirEntry) -> bool:
    """A symlink or a Windows junction. Does not follow it."""
    try:
        info = path.stat(follow_symlinks=False) if isinstance(path, os.DirEntry) else path.lstat()
    except (OSError, ValueError):
        return False
    junction = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", None)
    return stat.S_ISLNK(info.st_mode) or (
        junction is not None and getattr(info, "st_reparse_tag", 0) == junction
    )


def inside(root: Path, base: Path, value: str = "") -> Path | None:
    """The real path of `value`, relative to `base` (a directory or file under
    `root`), or None if it is absolute or leads out of `root`, also by a link."""
    if "\0" in value or value.startswith("/") or PureWindowsPath(value).anchor:
        return None  # on every platform, so that a scan means the same everywhere
    top = os.path.realpath(root)  # chosen by the user, so safe to look at
    spellings = (top, os.path.abspath(root))
    current = top
    start = _below(os.path.abspath(base), spellings)
    if start is None:
        return None
    todo = [*_parts(start), *_parts(value.replace("\\", "/"))][::-1]
    links = 0
    while todo:
        part = todo.pop()
        if os.name == "nt" and ":" in part:
            return None  # "x/C:y" is a path on another drive
        if part == "..":
            if current == top:
                return None
            current = os.path.dirname(current)  # `current` has no links left in it
            continue
        candidate = os.path.join(current, part)
        if not is_link(Path(candidate)):
            current = candidate
            continue
        links += 1
        try:
            target = os.readlink(candidate)
        except (OSError, ValueError):
            return None
        if links > _MAX_LINKS:
            return None
        if os.name == "nt" and target.startswith("\\\\?\\") and target[5:6] == ":":
            target = target[4:]
        if target.startswith("/") or (os.name == "nt" and PureWindowsPath(target).anchor):
            below = _below(target, spellings)
            if below is None:
                return None
            current, target = top, below
        todo += _parts(target)[::-1]
    return Path(current)


def _parts(path: str) -> list[str]:
    if os.name == "nt":
        path = path.replace("\\", "/")
    return [p for p in path.split("/") if p not in ("", ".")]


def _below(path: str, tops: tuple[str, ...]) -> str | None:
    """`path` relative to one of `tops`, compared as text."""
    path = os.path.normpath(path)
    for top in tops:
        prefix = os.path.normcase(top).rstrip(os.sep) + os.sep
        if (os.path.normcase(path) + os.sep).startswith(prefix):
            return path[len(prefix) :]
    return None


def subfolders(folder: Path) -> Iterator[Path]:
    """Real directories in `folder`; links are left out."""
    try:
        with os.scandir(folder) as entries:
            found = sorted(e.name for e in entries if not is_link(e) and e.is_dir())
    except OSError:
        return
    for name in found:
        yield folder / name


def is_real_file(path: Path) -> bool:
    return not is_link(path) and path.is_file()
