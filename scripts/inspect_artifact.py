#!/usr/bin/env python3
"""Read a local ZIP or TAR inventory and optionally compare packaged source.

Use a stable, private snapshot. No extraction, installation or execution is needed.
Check coverage and safety flags before using the results.
"""
from __future__ import annotations

import hashlib
import io
import json
import lzma
import os
import stat
import struct
import sys
import tarfile
import zipfile
import zlib
from collections import Counter
from pathlib import Path

if __package__:
    from . import archive_limits as limits, audit_safety as safety
else:
    if __name__ == "__main__":
        sys.dont_write_bytecode = True
    sys.path.insert(0, str(Path(__file__).absolute().parent))
    try:
        import archive_limits as limits
        import audit_safety as safety
    finally:
        sys.path.pop(0)


LIFECYCLE_NAMES = {"preinstall", "install", "postinstall", "prepare", "prepack",
                   "postpack", "prepublish", "prepublishOnly"}
ROOT_PREFIXES = ("package/", "nodejs/", "app/")
PRIVATE_DIRS = {".git", ".ssh", ".aws", ".azure", ".kube", ".gnupg", ".docker"}
MAX_FLAGS = 300
MAX_DIFFS = 200
MAX_COMPILED = 100
MAX_MANIFEST = 2_000_000
READ_ERRORS = (ValueError, EOFError, OSError, RuntimeError, OverflowError, UnicodeError,
               zipfile.BadZipFile, tarfile.TarError, zlib.error, lzma.LZMAError, struct.error)


def unsafe_name(name: str) -> bool:
    # Split before constructing a Path. Normalizing first would hide empty parts.
    if not name or len(name) > limits.MAX_PATH:
        return True
    parts = name.replace("\\", "/").split("/")
    return len(parts) > limits.MAX_COMPONENTS or any(not safety.valid_component(p) for p in parts)


def mapped_path(name: str) -> str:
    normalized = name.replace("\\", "/")
    for prefix in ROOT_PREFIXES:
        if normalized.startswith(prefix):
            return normalized[len(prefix):]
    return normalized


def _snapshot(path: Path) -> bytes:
    # Hash and inspect exactly the same bytes. Do not let a path change between
    # deciding the ZIP index is bounded and asking the stdlib to parse it.
    with safety.open_regular(path) as source:
        size = os.fstat(source.fileno()).st_size
        if not 0 <= size <= limits.MAX_ARCHIVE_BYTES:
            raise ValueError("Archive outside the supported size range")
        data = source.read(size)
        if len(data) != size or os.fstat(source.fileno()).st_size != size:
            raise ValueError("Archive size changed")
        return data


class _Inventory:
    def __init__(self, source, max_members, max_member_bytes, max_total_bytes, max_reported):
        self.source = source
        self.max_members, self.member_limit = max_members, max_member_bytes
        self.total_limit, self.report_limit = max_total_bytes, max_reported
        self.charged = self.source_charged = self.compiled_count = 0
        self.totals_known = True
        self.counts = Counter()
        self.reasons = Counter()
        self.files, self.flags, self.diffs, self.compiled = [], [], [], []
        self.scripts = set()
        self.seen = set()

    def gap(self, code, label=None, *, unknown=False):
        self.counts[code] += 1
        self.reasons[code] += 1
        if unknown:
            self.totals_known = False
        if len(self.flags) < MAX_FLAGS:
            reason = {"unsafe_paths": "unsafe archive member path",
                      "links": "archive link excluded"}.get(code, code)
            self.flags.append({"path": label or "<archive>", "reason": reason})

    def compare(self, name, mapped, digest):
        # Both path spellings have passed lexical checks. Test components
        # top-down so an unsafe parent is rejected before looking up a child.
        label = safety.display_path(name)
        try:
            path = safety.checked_root(self.source.joinpath(*mapped.split("/")), directory=False)
            size = safety.check_entry(path).st_size
            if (size < 0 or size > self.member_limit or
                    self.source_charged + size > self.total_limit):
                self.gap("source_limit_exceeded", label)
                return
            self.source_charged += size
            with safety.open_regular(path) as reader:
                raw = reader.read(size)
                if len(raw) != size or os.fstat(reader.fileno()).st_size != size:
                    self.gap("source_read_failed", label)
                    return
            other = hashlib.sha256(raw).hexdigest()
        except FileNotFoundError:
            self.gap("no_matching_local_source", label)
            return
        except (ValueError, OSError):
            self.gap("source_read_failed", label)
            return
        if other == digest:
            self.counts["source_match"] += 1
        else:
            self.counts["source_mismatch"] += 1
            if len(self.diffs) < MAX_DIFFS:
                self.diffs.append({"archive_path": label, "source_path": safety.display_path(mapped),
                                   "archive_sha256": digest, "source_sha256": other})

    def manifest(self, data, label):
        if len(data) > MAX_MANIFEST:
            self.gap("manifest_too_large", label)
            return
        try:
            self.scripts.update(LIFECYCLE_NAMES.intersection(safety.manifest_scripts(data.decode("utf-8"))))
        except (ValueError, RecursionError, OverflowError):
            self.gap("manifest_parse_failed", label)

    def visit(self, name, kind, size, factory, *, allowed=True):
        if self.counts["members"] >= self.max_members:
            raise limits.Incomplete("members_limit_exceeded")
        self.counts["members"] += 1
        name = name.replace("\\", "/").removeprefix("./")
        if kind == "dir":
            name = name.removesuffix("/")
        label = safety.display_path(name)
        entry = {"path": label, "type": kind, "declared_bytes": size, "sha256": None}
        if len(self.files) < self.report_limit:
            self.files.append(entry)
        if kind == "dir" and name == ".":
            return
        mapped = mapped_path(name)
        if unsafe_name(name) or unsafe_name(mapped):
            self.gap("unsafe_paths", label)
            return
        if kind in ("symlink", "hardlink"):
            self.gap("links", label)
            return
        if kind == "dir":
            return
        if kind != "file" or not allowed:
            self.gap("unsupported_member", label)
            return
        parts = mapped.split("/")
        if any(safety.sensitive_name(p) or p.casefold() in PRIVATE_DIRS for p in parts):
            self.gap("sensitive_name", label)
            return
        if (mapped.lower().endswith((".js", ".node", ".dll", ".so", ".dylib", ".wasm", ".exe", ".bin", ".pyc"))
                or any(p in {"dist", "build"} for p in parts[:-1])):
            self.compiled_count += 1
            if len(self.compiled) < MAX_COMPILED:
                self.compiled.append(label)
        # Keep a bounded set of fixed-size keys. Never allow a second member to
        # silently replace the first comparison for a case-insensitive path.
        key = hashlib.sha256(mapped.casefold().encode("utf-8", "surrogatepass")).digest()
        if key in self.seen:
            self.gap("duplicate_mapped_path", label)
            return
        self.seen.add(key)
        if size < 0 or size > self.member_limit or self.charged + size > self.total_limit:
            self.gap("content_skipped_due_to_limits", label)
            return
        # Account for failed reads. Reuse bytes for manifest parsing.
        self.charged += size
        try:
            with factory() as reader:
                data = reader.read(size)
                if len(data) != size or reader.read(1):
                    self.gap("read_incomplete", label)
                    return
        except READ_ERRORS:
            self.gap("read_failed", label)
            return
        entry["sha256"] = hashlib.sha256(data).hexdigest()
        self.counts["hashed_files"] += 1
        if self.source is not None:
            self.compare(name, mapped, entry["sha256"])
        if parts[-1] == "package.json":
            self.manifest(data, label)

    def read_zip(self, data):
        limits.check_zip_index(data, self.max_members)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for info in archive.infolist():
                typ = stat.S_IFMT(info.external_attr >> 16)
                if typ == stat.S_IFLNK:
                    kind = "symlink"
                elif typ not in (0, stat.S_IFREG, stat.S_IFDIR):
                    kind = "special"
                elif info.is_dir():
                    kind = "dir" if not info.file_size else "special"
                else:
                    kind = "file" if typ != stat.S_IFDIR else "special"
                if info.orig_filename != info.filename:
                    kind = "special"
                # Avoid methods whose decoders cannot enforce memory ceilings
                # on every supported version of Python.
                allowed = (info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                           and not info.flag_bits & 1 and info.compress_size <= len(data))
                self.visit(info.orig_filename, kind, info.file_size,
                           lambda: archive.open(info), allowed=allowed)

    def read_tar(self, data):
        with limits.open_tar(data, self.total_limit) as archive:
            while (info := archive.next()) is not None:
                # Links are never resolved. Older tarfile versions still cache
                # every member and its PAX metadata even in streaming mode.
                archive.members.clear()
                if info.issym():
                    kind = "symlink"
                elif info.islnk():
                    kind = "hardlink"
                elif info.isfile() and info.sparse is None:
                    kind = "file"
                elif info.isdir():
                    kind = "dir"
                else:
                    kind = "special"
                if info.size < 0 or (kind != "file" and info.size != 0):
                    raise limits.Incomplete("invalid_tar_size")
                self.visit(info.name, kind, info.size, lambda: archive.extractfile(info))

    def result(self, digest):
        return {
            "schema": "offline-artifact-inventory/v1", "archive": "<archive>",
            "archive_sha256": digest, "source_dir": "<source>" if self.source else None,
            "files": self.files, "counts": dict(sorted(self.counts.items())),
            "files_not_reported": self.counts["members"] - len(self.files),
            "source_comparison": {
                "matches": self.counts["source_match"], "mismatches": self.counts["source_mismatch"],
                "unmatched_paths": self.counts["no_matching_local_source"],
                "mismatch_examples": self.diffs,
                "mismatches_truncated": self.counts["source_mismatch"] > len(self.diffs),
                "note": "Matching bytes only establish equality of the files compared.",
            },
            "safety_flags": self.flags, "flags_truncated": sum(self.reasons.values()) > len(self.flags),
            "lifecycle_scripts": sorted(self.scripts),
            "unreviewed_compiled_outputs": self.compiled,
            "compiled_paths_truncated": self.compiled_count > len(self.compiled),
            "coverage": {"status": "partial" if self.reasons else "complete",
                         "reasons": dict(sorted(self.reasons.items())), "totals_known": self.totals_known},
            "limits": {"max_members": self.max_members, "max_member_bytes": self.member_limit,
                       "max_total_bytes": self.total_limit, "max_reported": self.report_limit,
                       "max_archive_bytes": limits.MAX_ARCHIVE_BYTES,
                       "max_index_bytes": limits.MAX_INDEX_BYTES,
                       "max_tar_stream_bytes": self.total_limit + limits.MAX_TAR_OVERHEAD,
                       "max_tar_extension_bytes": limits.MAX_TAR_EXTENSION,
                       "max_tar_global_bytes": limits.MAX_GLOBAL_METADATA,
                       "max_tar_extensions": limits.MAX_TAR_EXTENSIONS,
                       "max_path_chars": limits.MAX_PATH, "max_components": limits.MAX_COMPONENTS,
                       "max_manifest_bytes": MAX_MANIFEST, "max_flags": MAX_FLAGS,
                       "max_mismatches": MAX_DIFFS, "max_compiled_paths": MAX_COMPILED},
            "member_bytes_charged": self.charged, "source_bytes_charged": self.source_charged,
            "notes": [
                "Local inventory only. Network activity was not measured.",
                "Coverage applies to inventory and requested comparisons, not software safety.",
                "Inspect compiled outputs and dependencies separately. Check gaps before approval.",
                "Review relative paths, optional details and digests before sharing.",
            ],
        }


def inspect(path: Path, *, source_dir: Path | None = None,
            max_members: int = 12000, max_member_bytes: int = 8_000_000,
            max_total_bytes: int = 80_000_000, max_reported: int = 400) -> dict:
    for limit, ceiling in ((max_members, limits.MAX_MEMBERS), (max_member_bytes, limits.MAX_MEMBER_BYTES),
                           (max_total_bytes, limits.MAX_TOTAL_BYTES), (max_reported, limits.MAX_REPORTED)):
        if type(limit) is not int or not 1 <= limit <= ceiling:
            raise ValueError("Invalid archive inspection limit")
    try:
        root = safety.checked_root(source_dir, directory=True) if source_dir is not None else None
        data = _snapshot(path)
    except (ValueError, OSError):
        raise ValueError("An accessible bounded local archive and valid source root are required") from None
    work = _Inventory(root, max_members, max_member_bytes, max_total_bytes, max_reported)
    try:
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            work.read_zip(data)
        else:
            work.read_tar(data)
    except limits.Incomplete as exc:
        work.gap(str(exc), unknown=True)
    except READ_ERRORS:
        if not work.counts["members"]:
            raise ValueError("Unsupported or malformed archive") from None
        work.gap("archive_error", unknown=True)
    return work.result(hashlib.sha256(data).hexdigest())


def main() -> int:
    parser = safety.safe_parser(__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--source-dir", type=Path)
    parser.add_argument("--max-members", type=int, default=12000)
    parser.add_argument("--max-member-bytes", type=int, default=8_000_000)
    parser.add_argument("--max-total-bytes", type=int, default=80_000_000)
    parser.add_argument("--max-reported", type=int, default=400)
    args = parser.parse_args()
    try:
        out = inspect(args.archive, source_dir=args.source_dir, max_members=args.max_members,
                      max_member_bytes=args.max_member_bytes, max_total_bytes=args.max_total_bytes,
                      max_reported=args.max_reported)
    except (ValueError, OSError):
        parser.error("Invalid input or limits")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
