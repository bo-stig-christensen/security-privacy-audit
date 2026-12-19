"""Common input and output boundaries for the optional local inspection tools.

Use a stable local snapshot. Checks on mutable paths cannot exclude concurrent
changes to a parent directory, network-backed mounts or host-side logging.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import BinaryIO

_DEVICES = frozenset({"con", "aux", "prn", "nul", "conin$", "conout$", "clock$"} |
                     {f"{kind}{n}" for kind in ("com", "lpt") for n in "0123456789¹²³"})
_PRIVATE_FILES = frozenset({
    ".env", ".netrc", "_netrc", ".npmrc", ".pypirc", ".git-credentials",
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials.json",
    "credentials", "secrets.json", "auth.json", "kubeconfig",
})
_PRIVATE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx", ".keystore")
_PRIVATE_LABEL = re.compile(
    r"secret|private|credential|confidential|token|password|passwd|api[-_]?key|"
    r"bearer|sensitive|[a-z0-9]{28,}|[0-9]{8,}|(?:^|[.])(?:env|netrc)(?:[.]|$)",
    re.IGNORECASE | re.ASCII,
)
_SAFE_PART = re.compile(r"[A-Za-z0-9_.-]{1,96}\Z")
# Ordinary source suffixes are useful evidence. Other dotted names may be hosts.
_SOURCE_SUFFIXES = frozenset(
    "js jsx ts tsx mjs cjs py sh bash ps1 psm1 go rs cs java kt rb php md mdx json "
    "jsonc yaml yml toml ini cfg xml dockerfile gradle txt tf hcl sql html css "
    "lock svg map bin exe dll so node dylib wasm pyc whl zip tar gz tgz nupkg".split()
)


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Ambiguous manifest fields")
    return obj


def _invalid_constant(_):
    raise ValueError("Unexpected JSON constant")


def manifest_scripts(text: str) -> dict:
    # Numeric values are immaterial. Avoid expensive conversions on older Python.
    obj = json.loads(text, parse_int=lambda _: 0, parse_float=lambda _: 0,
                     parse_constant=_invalid_constant, object_pairs_hook=_unique_object)
    if not isinstance(obj, dict):
        raise ValueError
    scripts = obj.get("scripts", {})
    if not isinstance(scripts, dict) or any(not isinstance(cmd, str) for cmd in scripts.values()):
        raise ValueError
    return scripts


def sensitive_name(name: str) -> bool:
    lower = name.casefold()
    return (lower in _PRIVATE_FILES or lower.startswith((".env.", ".env-", "id_rsa.", "id_ed25519."))
            or lower.endswith(_PRIVATE_SUFFIXES))


def valid_component(name: str) -> bool:
    """Reject ambiguous Win32 interpretations even when running on Unix."""
    return (0 < len(name) <= 255 and not name.endswith((" ", "."))
            and not any(c in '<>:"/\\|?*' or ord(c) < 32 or ord(c) == 127 for c in name)
            and name.split(".", 1)[0].rstrip(" ").casefold() not in _DEVICES)


def display_path(relative: str) -> str:
    """Replace sensitive labels with a stable local pseudonym, never a raw exception."""
    parts = relative.replace("\\", "/").split("/")
    if len(relative) <= 240 and len(parts) <= 24:
        for i, part in enumerate(parts):
            if part == ".env" and i == len(parts) - 1:
                continue
            if (not _SAFE_PART.fullmatch(part) or not valid_component(part)
                    or sensitive_name(part) or _PRIVATE_LABEL.search(part)):
                break
            segments = part.lstrip(".").lower().split(".")
            if len(segments) > 1 and (i != len(parts) - 1 or segments[-1] not in _SOURCE_SUFFIXES
                    or any(s not in {"test", "spec", "min", "config", "d"} for s in segments[1:-1])):
                break
        else:
            return "/".join(parts)
    code = hashlib.sha256(relative.encode("utf-8", "surrogatepass")).hexdigest()[:12]
    return f"<redacted-{code}>"


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostics interpolate arbitrary paths and values.
        super().error("Invalid arguments, limits or input. Check local paths and --help.")


def safe_parser(description: str) -> argparse.ArgumentParser:
    return _Parser(description=description, allow_abbrev=False, prog="audit-helper")


def _ordinary(info: os.stat_result) -> None:
    if ((getattr(info, "st_file_attributes", 0) or 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or getattr(info, "st_reparse_tag", 0)):
        raise ValueError("Reparse point excluded")
    if stat.S_ISDIR(info.st_mode):
        return
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Link, special file or unverifiable entry excluded")


def check_entry(path: Path) -> os.stat_result:
    """Check a child of a previously checked directory without following its leaf."""
    if os.name == "nt" and path.name and not valid_component(path.name):
        raise ValueError("Ambiguous Windows name")
    info = path.lstat()
    _ordinary(info)
    return info


def _local_anchor(path: Path) -> None:
    if path.anchor.startswith(("//", "\\\\")):
        raise ValueError("Network and device roots excluded")
    if os.name == "nt":
        if not re.fullmatch(r"[a-zA-Z]:", path.drive):
            raise ValueError("Local drive required")
        import ctypes
        # Reject remote, unknown and unavailable volumes before walking components.
        if ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(path.anchor)) not in (2, 3, 5, 6):
            raise ValueError("Local drive required")


def checked_root(path: Path, *, directory: bool) -> Path:
    """Check all components before dereferencing any child, including user roots."""
    path = Path(path)
    if str(path).startswith("\\\\") or ".." in path.parts or (path.anchor and not path.is_absolute()):
        raise ValueError("Ambiguous root")
    if not path.is_absolute():
        path = Path.cwd() / path
    _local_anchor(path)
    current = Path(path.anchor)
    info = check_entry(current)
    for part in path.parts[1:]:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Invalid parent")
        current /= part
        info = check_entry(current)
    if stat.S_ISDIR(info.st_mode) != directory:
        raise ValueError("Unexpected input type")
    return current


def open_regular(path: Path) -> BinaryIO:
    """Recheck the path, refuse special files, and verify identity after opening."""
    path = checked_root(path, directory=False)
    before = check_entry(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    try:
        after = os.fstat(fd)
        _ordinary(after)
        if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
            raise ValueError("File identity changed")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
