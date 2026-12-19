"""Synthetic source-tree fixtures. Never execute the inspected source."""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import audit_static as audit  # noqa: E402


class StaticLimits(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "PRIVATE_MARKER"
        self.root.mkdir()

    def write(self, name, text="fetch('https://docs.example.invalid')"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
        return path

    def test_exact_and_exceeded_file_count(self):
        for size in (1, 2, 3):
            self.write(f"{size}.js")
            result = audit.scan(self.root, max_files=2)
            self.assertEqual(result["scanned_files"], min(size, 2))
            self.assertEqual(result["coverage"]["status"], "complete" if size <= 2 else "partial")
        self.assertIn("max_files", result["coverage"]["reasons"])
        self.assertFalse(result["coverage"]["totals_known"])

    def test_single_file_and_total_bytes(self):
        for size in (7, 8, 9):
            self.write("one.js", "x" * size)
            result = audit.scan(self.root, max_file_bytes=8)
            self.assertEqual(result["bytes_read"], size if size <= 8 else 0)
            self.assertEqual(result["coverage"]["status"], "complete" if size <= 8 else "partial")
        self.assertIn("max_file_bytes", result["coverage"]["reasons"])
        with patch.object(audit, "MAX_TOTAL_BYTES", 8):
            self.write("one.js", "1234")
            for size in (3, 4, 5):
                self.write("two.js", "x" * size)
                result = audit.scan(self.root)
                self.assertLessEqual(result["bytes_read"], 8)
                self.assertEqual(result["coverage"]["status"], "complete" if size <= 4 else "partial")
            self.assertIn("max_total_bytes", result["coverage"]["reasons"])

    def test_entry_budget_counts_exclusions_and_has_one_lookahead(self):
        for i in range(10):
            self.write(f"skip-{i}.unrecognized")
        original = os.scandir
        observed = []

        class Guarded:
            def __enter__(self):
                self.scan = original(self_root)
                return self

            def __exit__(self, *exc):
                self.scan.close()

            def __iter__(self):
                for entry in self.scan:
                    observed.append(entry.name)
                    yield entry

        self_root = self.root
        with patch.object(audit, "MAX_ENTRIES", 3), patch.object(os, "scandir", return_value=Guarded()):
            result = audit.scan(self.root)
        self.assertEqual(len(observed), 4)
        self.assertEqual(result["entries_seen"], 3)
        self.assertEqual(result["coverage"]["reasons"]["unsupported_file"], 3)
        self.assertIn("max_entries", result["coverage"]["reasons"])
        self.assertFalse(result["coverage"]["totals_known"])

    def test_skipped_display_has_bounded_examples_and_complete_counts(self):
        with patch.object(audit, "MAX_SKIPPED", 2):
            for size in (1, 2, 3):
                self.write(f"ignored-{size}.other")
                result = audit.scan(self.root)
                self.assertEqual(result["skipped_total"], size)
                self.assertEqual(len(result["skipped"]), min(2, size))
                self.assertEqual(result["skipped_truncated"], size > 2)
                self.assertEqual(result["coverage"]["status"], "partial")

    def test_directory_exclusions_and_depth_are_visible(self):
        self.write("node_modules/name/main.js")
        self.write("first/second/third/main.js")
        self.write("first/first.js")
        with patch.object(audit, "MAX_DEPTH", 2):
            result = audit.scan(self.root)
        self.assertEqual(result["scanned_files"], 1)
        self.assertIn("excluded_directory", result["coverage"]["reasons"])
        self.assertIn("max_depth", result["coverage"]["reasons"])
        self.assertFalse(result["coverage"]["totals_known"])

    def test_clipped_lines_mark_coverage_preserve_earlier_findings(self):
        with patch.object(audit, "MAX_LINE_CHARS", 20):
            for size in (19, 20, 21):
                self.write("one.js", "fetch()".ljust(size))
                result = audit.scan(self.root)
                self.assertEqual(result["counts_by_rule"]["NETWORK_CLIENT"], 1)
                self.assertEqual(result["coverage"]["status"], "complete" if size <= 20 else "partial")
        self.assertIn("line_too_long", result["coverage"]["reasons"])

    def test_tiny_lines_have_a_separate_budget(self):
        with patch.object(audit, "MAX_LINES", 3):
            for count in (2, 3, 4):
                self.write("one.js", "fetch()\r\n" * count)
                result = audit.scan(self.root)
                self.assertEqual(result["counts_by_rule"]["NETWORK_CLIENT"], min(count, 3))
                self.assertEqual(result["coverage"]["status"], "complete" if count <= 3 else "partial")
        self.assertIn("max_lines", result["coverage"]["reasons"])

    def test_display_truncation_retains_totals_and_full_content_coverage(self):
        with patch.object(audit, "MAX_HOSTS", 2):
            for size in (1, 2, 3):
                self.write(f"{size}.js", f"fetch('https://h{size}.example/?key=PRIVATE_MARKER')")
                result = audit.scan(self.root, show_hosts=True, max_findings=2)
                self.assertEqual(result["findings_total"], size)
                self.assertEqual(result["findings_reported"], min(size, 2))
                self.assertEqual(result["findings_truncated"], size > 2)
                self.assertEqual(len(result["literal_url_hostnames"]), min(size, 2))
                self.assertEqual(result["hosts_truncated"], size > 2)
                self.assertEqual(result["coverage"]["status"], "complete")
                self.assertNotIn("PRIVATE_MARKER", json.dumps(result))

    def test_malformed_manifests_are_reported_without_echoing_input(self):
        for text in ("[]", "null", '{"scripts":[]}', '{"scripts":"PRIVATE_MARKER"}',
                     '{"scripts":{"install":{}}}', '{"scripts":{},"scripts":{}}', '{"data":NaN}',
                     '{"bad"', "[" * 2_000 + "]" * 2_000):
            with self.subTest(length=len(text)):
                self.write("package.json", text)
                result = audit.scan(self.root)
                self.assertIn("manifest_parse_failed", result["coverage"]["reasons"])
                self.assertNotIn("PRIVATE_MARKER", json.dumps(result))

    def test_manifest_budget_keeps_text_review(self):
        raw = '{"scripts":{"install":"fetch()"}}'
        self.write("package.json", raw)
        for limit in (len(raw)-1, len(raw), len(raw)+1):
            with patch.object(audit, "MAX_MANIFEST_BYTES", limit):
                result = audit.scan(self.root)
            self.assertIn("NETWORK_CLIENT", result["counts_by_rule"])
            self.assertEqual("PACKAGE_LIFECYCLE_SCRIPT" in result["counts_by_rule"], len(raw) <= limit)
            self.assertEqual("manifest_too_large" in result["coverage"]["reasons"], len(raw) > limit)

    def test_filename_and_error_redaction_and_host_opt_in(self):
        self.write("src/example.ts", 'fetch("https://docs.example.invalid:443/?token=PRIVATE_MARKER")\n'
                  'fetch("https://PRIVATE_MARKER:pass@private.invalid/")')
        self.write(".env.PRIVATE_MARKER", "sensitive")
        self.write("node_modules/private.js")
        result = audit.scan(self.root)
        self.assertIsNone(result["literal_url_hostnames"])
        self.assertNotIn("PRIVATE_MARKER", json.dumps(result))
        self.assertNotIn("docs.example.invalid", json.dumps(result))
        self.assertEqual(result["findings"][0]["file"], "src/example.ts")
        self.assertEqual(audit.scan(self.root, show_hosts=True)["literal_url_hostnames"],
                         ["docs.example.invalid"])

    def test_special_files_and_unreadable_inputs(self):
        self.write("safe.js")
        (self.root / "binary.ts").write_bytes(b"\x00")
        (self.root / "broken.txt").write_bytes(b"\xff")
        result = audit.scan(self.root)
        self.assertEqual(result["scanned_files"], 1)
        self.assertIn("binary_file", result["coverage"]["reasons"])
        self.assertIn("invalid_utf8", result["coverage"]["reasons"])
        with patch.object(audit.safety, "open_regular", side_effect=PermissionError("PRIVATE_MARKER")):
            result = audit.scan(self.root)
        self.assertIn("read_failed", result["coverage"]["reasons"])
        self.assertNotIn("PRIVATE_MARKER", json.dumps(result))

    def test_read_is_bounded_even_if_size_changes(self):
        self.write("file.js", "x")
        stream = io.BytesIO(b"X" * 5000)
        with patch.object(audit.safety, "open_regular", return_value=stream):
            result = audit.scan(self.root, max_file_bytes=8)
        self.assertLessEqual(result["bytes_read"], 8)
        self.assertEqual(result["scanned_files"], 0)
        self.assertEqual(result["coverage"]["status"], "partial")

    def test_profile_limits(self):
        for option in ("max_files", "max_file_bytes", "max_findings"):
            for value in (0, -1, True, 1.5, 10**10):
                with self.subTest(option=option, value=value), self.assertRaises(ValueError):
                    audit.scan(self.root, **{option: value})

    def test_remote_loader_rule_accepts_prefixed_identifiers(self):
        self.write("code.js", "load" * 5000 + "\npreloadModule('https://docs.example.invalid')")
        result = audit.scan(self.root)
        self.assertEqual(result["counts_by_rule"]["REMOTE_CODE_IMPORT"], 1)
        self.assertEqual(result["findings"][0]["line"], 2)

    def test_entry_budget_at_boundary_and_unreadable_directory(self):
        with patch.object(audit, "MAX_ENTRIES", 2):
            for size in (1, 2, 3):
                self.write(f"{size}.ts")
                result = audit.scan(self.root)
                self.assertEqual(result["entries_seen"], min(size, 2))
                self.assertEqual(result["coverage"]["status"], "complete" if size <= 2 else "partial")
        with patch.object(os, "scandir", side_effect=PermissionError("PRIVATE_MARKER")):
            result = audit.scan(self.root)
            self.assertIn("directory_read_failed", result["coverage"]["reasons"])
            self.assertFalse(result["coverage"]["totals_known"])
            self.assertNotIn("PRIVATE_MARKER", json.dumps(result))

    def test_depth_below_at_and_above_boundary(self):
        with patch.object(audit, "MAX_DEPTH", 2):
            for depth in (1, 2, 3):
                self.write(("dir/" * depth) + "example.js")
                result = audit.scan(self.root)
                self.assertEqual(result["scanned_files"], min(depth, 2))
                self.assertEqual(result["coverage"]["status"], "complete" if depth <= 2 else "partial")

    def test_isolated_cli(self):
        self.write("main.js", "fetch()\n")
        self.write("ignored.dat")
        for options, status in [([], 0), (["--format", "summary"], 0),
                                (["--format", "PRIVATE_MARKER"], 2),
                                (["--max-files", "PRIVATE_MARKER"], 2),
                                (["--max-files", "0"], 2)]:
            proc = subprocess.run([sys.executable, "-I", "-B", str(SCRIPTS / "audit_static.py"),
                                   str(self.root), *options], text=True, capture_output=True,
                                  cwd=self.root, timeout=10)
            self.assertEqual(proc.returncode, status, proc.stderr)
            self.assertNotIn("PRIVATE_MARKER", proc.stdout + proc.stderr)
            if not status:
                self.assertIn("partial", proc.stdout)
                self.assertIn("NETWORK_CLIENT", proc.stdout)
