"""Defensive checks for the output and execution boundaries shared by both tools."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import audit_safety as safety  # noqa: E402
from audit_static import scan  # noqa: E402
from inspect_artifact import inspect  # noqa: E402


class HelperPrivacy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.archive = self.root / "target.zip"

    def test_scoped_inspection_preserves_inputs_and_makes_no_tool_calls(self):
        contents = {
            "script.py": b"raise AssertionError('static input only')",
            "app.ts": b'fetch("https://docs.example.invalid?token=PRIVATE_MARKER")',
            "package.json": b'{"scripts":{"install":"PRIVATE_MARKER"}}',
            "runner.team.invalid.json": b"{}",
            "main.spec.ts": b"fetch('https://localhost.invalid')",
        }
        with zipfile.ZipFile(self.archive, "w") as archive:
            for name, data in contents.items():
                (self.source / name).write_bytes(data)
                archive.writestr("package/" + name, data)
        def snapshot():
            return {p.relative_to(self.root): hashlib.sha256(p.read_bytes()).digest()
                    for p in self.root.rglob("*") if p.is_file()}
        before = snapshot()
        with ExitStack() as stack:
            for api, method in ((socket, "socket"), (socket, "getaddrinfo"),
                                (socket, "create_connection"), (subprocess, "Popen"),
                                (os, "system"), (zipfile.ZipFile, "extract"), (zipfile.ZipFile, "extractall")):
                stack.enter_context(patch.object(api, method, side_effect=AssertionError(method)))
            report = scan(self.source)
            inventory = inspect(self.archive, source_dir=self.source)
        self.assertEqual(snapshot(), before)
        self.assertEqual(inventory["source_comparison"]["matches"], len(contents))
        self.assertIn("main.spec.ts", json.dumps(report))
        for result in (report, inventory):
            encoded = json.dumps(result)
            for hidden in ("PRIVATE_MARKER", "runner.team.invalid", "docs.example.invalid", "localhost.invalid"):
                self.assertNotIn(hidden, encoded)
        self.assertEqual(report["schema"], "offline-static-triage/v1")

    def test_relative_path_display_rules(self):
        for name in ("src/main.js", "src/main.test.ts", "src/app.min.js", ".env", "package.json"):
            self.assertEqual(safety.display_path(name), name)
        for name in ("host.local.json", "docs.team.invalid.ts", "X-API-KEY.js", "src/.env.local",
                     "token-123", "id_ed25519", "user@example.invalid", "unsafe\nlabel.txt"):
            self.assertTrue(safety.display_path(name).startswith("<redacted-"))

    def test_reject_unsafe_names_portably(self):
        for part in (".", "..", "aux.log", "NUL", "con .txt", "COM¹", "n:", "one/two",
                     "trailing.", "trailing ", "AUX.txt", "a" * 256):
            self.assertFalse(safety.valid_component(part), part)
        self.assertTrue(safety.valid_component("a" * 255))
        self.assertTrue(safety.valid_component("console.ts"))

    def test_unstable_file_identity_blocks_reads(self):
        path = self.source / "main.js"
        path.write_bytes(b"fixture")
        with patch.object(os.path, "samestat", return_value=False), self.assertRaises(ValueError):
            safety.open_regular(path)

    def test_cli_will_not_import_code_from_the_target(self):
        # The target contains names that overlap with trusted helper modules.
        for name in ("audit_safety.py", "archive_limits.py", "json.py"):
            (self.source / name).write_text("raise RuntimeError('PRIVATE_MARKER')")
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr("sample.js", b"sample")
        for script, arg in (("audit_static.py", self.source), ("inspect_artifact.py", self.archive)):
            result = subprocess.run([sys.executable, "-I", "-B", SCRIPTS / script, arg],
                                    cwd=self.source, timeout=10, capture_output=True,
                                    env=dict(os.environ, PYTHONPATH=str(self.source)))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(b"PRIVATE_MARKER", result.stdout + result.stderr)
