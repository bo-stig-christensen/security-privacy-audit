"""Small, deterministic fixtures for archive work limits, coverage and private output."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import inspect_artifact as audit  # noqa: E402
from inspect_artifact import inspect  # noqa: E402


class ArchiveLimits(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / "PRIVATE_MARKER"
        self.root.mkdir()
        self.src = self.root / "source"
        self.src.mkdir()

    def zipped(self, items, compression=zipfile.ZIP_DEFLATED):
        path = self.root / "PRIVATE_MARKER.zip"
        with zipfile.ZipFile(path, "w", compression=compression) as dest:
            for name, data in items:
                dest.writestr(name, data)
        return path

    def tarred(self, items, mode="w:gz", **kwargs):
        path = self.root / "PRIVATE_MARKER.tar"
        with tarfile.open(path, mode, **kwargs) as dest:
            for name, data in items:
                f = tarfile.TarInfo(name)
                f.size = len(data)
                if name in (".", "./"):
                    f.type = tarfile.DIRTYPE
                dest.addfile(f, io.BytesIO(data))
        return path

    def test_sanitized_paths_lifecycle_and_digest(self):
        body = b'{"scripts":{"install":"PRIVATE_MARKER"}}'
        (self.src / "PRIVATE_MARKER.js").write_bytes(b"old")
        path = self.zipped([("src/PRIVATE_MARKER.js", b"new"),
                            ("package/PRIVATE_MARKER.js", b"new"),
                            ("package/package.json", body),
                            (".env.PRIVATE_MARKER", b"sensitive"),
                            ("src/plain.ts", b"ok")])
        r = inspect(path, source_dir=self.src)
        self.assertNotIn("PRIVATE_MARKER", json.dumps(r))
        self.assertIn("src/plain.ts", json.dumps(r))
        self.assertEqual(r["archive_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        self.assertEqual(r["source_comparison"]["mismatches"], 1)
        self.assertEqual(r["counts"]["sensitive_name"], 1)
        self.assertEqual(r["lifecycle_scripts"], ["install"])
        self.assertEqual(r["coverage"]["status"], "partial")
        self.assertNotIn("zero network", json.dumps(r))

    def test_package_json_validation_is_consistent(self):
        for raw in (b"[]", b'{"scripts": 2}', b'{"scripts":{"install":5}}',
                    b'{"scripts":{},"scripts":{}}', b'{"unknown":NaN}', b"[" * 1500):
            r = inspect(self.zipped([("package.json", raw)]))
            self.assertEqual(r["counts"]["manifest_parse_failed"], 1)
            self.assertEqual(r["coverage"]["status"], "partial")
        for size in (6, 7, 8):
            with patch.object(audit, "MAX_MANIFEST", 7):
                r = inspect(self.zipped([("package.json", b"{}".ljust(size))]))
            self.assertEqual("manifest_too_large" in r["counts"], size > 7)

    def test_raw_input_ceiling_and_cli_errors(self):
        path = self.zipped([("safe.js", b"hi")])
        size = path.stat().st_size
        for ceiling in (size, size+1):
            with patch.object(audit.limits, "MAX_ARCHIVE_BYTES", ceiling):
                self.assertEqual(inspect(path)["counts"]["hashed_files"], 1)
        with patch.object(audit.limits, "MAX_ARCHIVE_BYTES", size-1), self.assertRaises(ValueError):
            inspect(path)
        for args in ([self.root / "absent"], [path, "--max-total-bytes", "PRIVATE_MARKER"],
                     [path, "--max-member-bytes", "0"], [path, "--source-dir", path],
                     [path, "--PRIVATE_MARKER"], [path]):
            result = subprocess.run([sys.executable, "-I", "-B", SCRIPTS / "inspect_artifact.py", *args],
                                    cwd=self.root, timeout=10, capture_output=True)
            self.assertNotIn(b"PRIVATE_MARKER", result.stdout + result.stderr)
            self.assertEqual(result.returncode, 0 if args == [path] else 2, result.stderr)
        self.assertEqual(json.loads(result.stdout)["schema"], "offline-artifact-inventory/v1")

    def test_member_and_total_bytes(self):
        for factory in (self.zipped, self.tarred):
            for size in (7, 8, 9):
                r = inspect(factory([("one", b"x"*size)]), max_member_bytes=8)
                self.assertEqual(r["member_bytes_charged"], size if size <= 8 else 0)
                self.assertEqual(r["coverage"]["status"], "complete" if size <= 8 else "partial")
                r = inspect(factory([("one", b"x"*4), ("two", b"y"*(size-4))]), max_total_bytes=8)
                self.assertLessEqual(r["member_bytes_charged"], 8)
                self.assertEqual(r["counts"].get("content_skipped_due_to_limits", 0), int(size > 8))

    def test_source_has_a_separate_budget(self):
        for name in ("one", "two"):
            (self.src / name).write_bytes(b"larger")
        r = inspect(self.zipped([("one", b"1"), ("two", b"2")]), source_dir=self.src, max_total_bytes=7)
        self.assertEqual(r["counts"]["source_limit_exceeded"], 1)
        self.assertEqual(r["source_bytes_charged"], 6)
        self.assertEqual(r["member_bytes_charged"], 2)
        self.assertEqual(r["coverage"]["status"], "partial")

    def test_limits_apply_before_zip_index_materialization(self):
        for n in (1, 2):
            r = inspect(self.zipped([(str(i), b"") for i in range(n)]), max_members=2)
            self.assertEqual(r["counts"]["members"], n)
        over = self.zipped([(str(i), b"") for i in range(3)])
        with patch.object(zipfile, "ZipFile", side_effect=AssertionError("Index already too large")):
            r = inspect(over, max_members=2)
        self.assertIn("members_limit_exceeded", r["counts"])
        self.assertFalse(r["coverage"]["totals_known"])
        # A small dishonest count must not disable the byte-level preflight.
        data = bytearray(over.read_bytes())
        struct.pack_into("<HH", data, len(data)-14, 1, 1)
        over.write_bytes(data)
        with patch.object(zipfile, "ZipFile", side_effect=AssertionError("Untrusted count")):
            self.assertIn("members_limit_exceeded", inspect(over, max_members=2)["counts"])

    def test_zip_index_byte_limit(self):
        path = self.zipped([("a", b"")])
        size = 46 + 1
        for ceiling in (size-1, size, size+1):
            with patch.object(audit.limits, "MAX_INDEX_BYTES", ceiling):
                self.assertEqual("max_index_bytes" in inspect(path)["counts"], ceiling < size)

    def test_incomplete_tar_is_reported(self):
        path = self.tarred([("plain", b"ok")], "w")
        data = path.read_bytes()
        for unsafe in (data[:1024], data[:1024]+b"z"*512, data+b"uninspected"):
            path.write_bytes(unsafe)
            r = inspect(path)
            self.assertEqual(r["coverage"]["status"], "partial")
            self.assertFalse(r["coverage"]["totals_known"])

    def test_tar_expansion_bound_counts_skipped_content(self):
        path = self.tarred([("big", b"x"*40_000)])
        with patch.object(audit.limits, "MAX_TAR_OVERHEAD", 12000):
            r = inspect(path, max_total_bytes=1)
        self.assertIn("max_tar_stream_bytes", r["coverage"]["reasons"])
        self.assertFalse(r["coverage"]["totals_known"])

    def test_tar_extended_header_bounds(self):
        for n in (1, 2, 3):
            path = self.tarred([(str(i), b"x") for i in range(n)], pax_headers={"comment": "ok"})
            r = inspect(path, max_members=2)
            self.assertEqual(r["counts"]["members"], min(2, n))
            self.assertEqual(r["coverage"]["totals_known"], n <= 2)
        with patch.object(audit.limits, "MAX_TAR_EXTENSION", 2):
            self.assertIn("max_tar_metadata", inspect(path)["counts"])

    def test_normal_tar_layout_and_compression_modes(self):
        body = b'{"scripts":{"prepare":"example"}}'
        (self.src / "package.json").write_bytes(body)
        for mode in ("w", "w:gz", "w:bz2", "w:xz"):
            with self.subTest(mode=mode):
                path = self.tarred([("./", b""), ("./package/package.json", body)], mode)
                r = inspect(path, source_dir=self.src)
                self.assertEqual(r["coverage"]["status"], "complete")
                self.assertEqual(r["lifecycle_scripts"], ["prepare"])
                self.assertEqual(r["source_comparison"]["matches"], 1)

    def test_display_truncation_is_independent_of_inspection(self):
        for n in (1, 2, 3):
            names = [f"file{i}.js" for i in range(n)]
            for name in names:
                (self.src / name).write_bytes(b"original")
            path = self.zipped([(name, b"changed") for name in names])
            with patch.object(audit, "MAX_COMPILED", 2), patch.object(audit, "MAX_DIFFS", 2):
                r = inspect(path, max_reported=2, source_dir=self.src)
            self.assertEqual(len(r["files"]), min(n, 2))
            self.assertEqual(r["files_not_reported"], max(0, n-2))
            self.assertEqual(r["compiled_paths_truncated"], n > 2)
            self.assertEqual(r["source_comparison"]["mismatches_truncated"], n > 2)
            self.assertEqual(r["source_comparison"]["mismatches"], n)
            self.assertEqual(r["coverage"]["status"], "complete")

    def test_flags_are_bounded_and_ambiguity_is_visible(self):
        path = self.zipped([("file.js", b"a"), ("app/file.js", b"b"), (".env", b""),
                            ("CON.txt", b"")])
        with patch.object(audit, "MAX_FLAGS", 2):
            r = inspect(path)
        self.assertEqual(r["counts"]["duplicate_mapped_path"], 1)
        self.assertEqual(r["counts"]["hashed_files"], 1)
        self.assertEqual(len(r["safety_flags"]), 2)
        self.assertTrue(r["flags_truncated"])
        self.assertEqual(r["coverage"]["status"], "partial")

    def test_invalid_limits_and_unsupported_compression(self):
        for name in ("max_members", "max_member_bytes", "max_total_bytes", "max_reported"):
            for value in (0, -1, True, 1.5, 10**10):
                with self.assertRaises(ValueError):
                    inspect(self.root / "absent", **{name: value})
        path = self.zipped([("safe.txt", b"ok")], compression=zipfile.ZIP_BZIP2)
        self.assertIn("unsupported_member", inspect(path)["counts"])

    def test_global_pax_budget(self):
        path = self.tarred([("plain.txt", b"ok")], "w", pax_headers={"comment": "abc"})
        header = tarfile.TarInfo.frombuf(path.read_bytes()[:512], "utf-8", "strict")
        for cap in (header.size-1, header.size, header.size+1):
            with patch.object(audit.limits, "MAX_GLOBAL_METADATA", cap):
                r = inspect(path)
                self.assertEqual("max_tar_global_metadata" in r["counts"], cap < header.size)

    def test_untrusted_path_metadata_cannot_be_followed(self):
        for count in (63, 64, 65):
            name = "/".join(["a"] * count)
            r = inspect(self.zipped([(name, b"data")]))
            self.assertEqual("unsafe_paths" in r["counts"], count > 64)
        path = self.tarred([(".//absolute", b"x"), ("./package//root", b"x"),
                            ("./src/plain.txt", b"ok")])
        r = inspect(path, source_dir=self.src)
        self.assertEqual(r["counts"]["unsafe_paths"], 2)
        self.assertEqual(r["counts"]["hashed_files"], 1)

    def test_comparison_never_reads_known_secret_material(self):
        path = self.zipped([("package/.ssh/id_rsa", b"private"),
                            ("nodejs/.npmrc", b"private"), ("app/auth.json", b"private")])
        real = audit.safety.open_regular
        with patch.object(audit.safety, "open_regular", wraps=real) as opened:
            report = inspect(path, source_dir=self.src)
        opened.assert_called_once_with(path)
        self.assertEqual(report["counts"]["sensitive_name"], 3)
        self.assertTrue(all(x["sha256"] is None for x in report["files"]))
