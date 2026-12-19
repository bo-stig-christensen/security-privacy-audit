"""Synthetic, local regression cases for member names and filesystem boundaries."""
import builtins
import io
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
from audit_static import scan  # noqa: E402
from inspect_artifact import inspect  # noqa: E402


@contextmanager
def deny_lookups(*markers, open_only=False):
    """Block marked paths before even an existence check, or deny opens only."""
    attempts = []

    def guard(fn):
        def guarded(path, *args, **kwargs):
            if path is not None and not isinstance(path, int):
                label = os.fsdecode(path).lower().replace("\\", "/")
                if any(marker in label for marker in markers):
                    attempts.append((fn.__name__, label))
                    raise PermissionError("Blocked by the filesystem test guard")
            return fn(path, *args, **kwargs)
        return guarded

    with ExitStack() as stack:
        for module, methods in (
            (os, ("stat", "lstat", "open", "readlink", "scandir", "listdir")),
            (os.path, ("realpath", "isfile", "isdir", "exists")),
            (builtins, ("open",)),
            (io, ("open",)),
        ):
            for name in methods:
                if not open_only or name == "open":
                    stack.enter_context(patch.object(module, name, guard(getattr(module, name))))
        yield
    if attempts:
        raise AssertionError(f"Forbidden filesystem operations: {attempts}")


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.outside = self.root / "outside-sentinel"
        self.outside.mkdir()
        (self.outside / "unreachable.ts").write_bytes(b"synthetic")
        (self.source / "valid.ts").write_bytes(b"ok")

    def archive(self, members, *, tar=False):
        path = self.root / ("sample.tar" if tar else "sample.zip")
        if tar:
            with tarfile.open(path, "w") as archive:
                for name, data in members.items():
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    archive.addfile(item, io.BytesIO(data))
        else:
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in members.items():
                    archive.writestr(name, data)
        return path

    def test_invalid_members_never_reach_filesystem_even_after_remapping(self):
        # The synthetic marker is the first component after any root or drive.
        bad = [
            "../blocked-fixture.ts", "/blocked-fixture.ts", "C:/blocked-fixture.ts",
            "package/../blocked-fixture.ts", "nodejs//blocked-fixture.ts",
            "app///blocked-fixture.invalid/share/file.ts",
            r"package/\\blocked-fixture.invalid\share\file.ts",
            "package/C:/blocked-fixture.ts", "app/C:blocked-fixture.ts",
            "nodejs/blocked-fixture.txt:stream", "blocked-fixture/NUL.txt",
        ]
        for tar in (False, True):
            with self.subTest(tar=tar):
                members = dict.fromkeys(bad, b"synthetic")
                members["package/valid.ts"] = b"ok"
                path = self.archive(members, tar=tar)
                with deny_lookups("blocked-fixture"):
                    report = inspect(path, source_dir=self.source)
                self.assertEqual(report["counts"]["unsafe_paths"], len(bad))
                self.assertEqual(report["source_comparison"]["matches"], 1)
                self.assertEqual(report["source_comparison"]["mismatches"], 0)
                self.assertGreaterEqual(len(report["safety_flags"]), len(bad))
                self.assertEqual(report["coverage"]["status"], "partial")
                self.assertEqual(list(self.source.iterdir()), [self.source / "valid.ts"])

    def test_valid_paths_distinguish_matches_mismatches_and_missing_sources(self):
        for prefix in ("", "package/", "nodejs/", "app/"):
            with self.subTest(prefix=prefix):
                (self.source / "src").mkdir(exist_ok=True)
                (self.source / "src" / "changed.ts").write_bytes(b"old")
                path = self.archive({prefix + "valid.ts": b"ok",
                                     prefix + "src/changed.ts": b"new",
                                     prefix + "missing.ts": b"absent"})
                comparison = inspect(path, source_dir=self.source)["source_comparison"]
                self.assertEqual(comparison["matches"], 1)
                self.assertEqual(comparison["mismatches"], 1)
                self.assertEqual(comparison["unmatched_paths"], 1)
                self.assertEqual(len(comparison["mismatch_examples"]), 1)
                self.assertEqual((self.source / "src" / "changed.ts").read_bytes(), b"old")

    def assert_redirect_skipped(self):
        path = self.archive({"package/redirect/unreachable.ts": b"synthetic",
                             "package/valid.ts": b"ok"})
        with deny_lookups("outside-sentinel", "unreachable.ts"):
            scanned = scan(self.source)
            report = inspect(path, source_dir=self.source)
            for operation in (lambda: scan(self.source / "redirect"),
                              lambda: inspect(path, source_dir=self.source / "redirect")):
                with self.assertRaises((ValueError, OSError)):
                    operation()
        self.assertEqual(scanned["scanned_files"], 1)
        self.assertTrue(scanned["skipped"])
        self.assertEqual(scanned["coverage"]["status"], "partial")
        self.assertEqual(report["coverage"]["status"], "partial")
        self.assertEqual(report["source_comparison"]["matches"], 1)
        self.assertEqual(report["source_comparison"]["mismatches"], 0)

    def symlink(self, link, target):
        try:
            link.symlink_to(target, target_is_directory=target.is_dir())
        except OSError as error:
            if os.name == "nt" and error.winerror in (1, 50, 1314):
                self.skipTest("Symbolic links unsupported or unavailable to this account")
            raise

    def test_symlink_directory_and_root_rejected_before_target_access(self):
        self.symlink(self.source / "redirect", self.outside)
        self.assert_redirect_skipped()

    def test_reparse_metadata_is_sufficient_without_a_junction_api(self):
        # A reparse point can look like an ordinary directory to the scanner.
        # Exercise its metadata separately from native Windows integration.
        redirect = self.source / "redirect"
        redirect.mkdir()
        (redirect / "unreachable.ts").write_bytes(b"synthetic")
        real_lstat = Path.lstat

        def metadata(path):
            info = real_lstat(path)
            if path != redirect:
                return info
            return SimpleNamespace(st_mode=info.st_mode, st_nlink=info.st_nlink,
                                   st_dev=info.st_dev, st_ino=info.st_ino,
                                   st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)

        with patch.object(Path, "lstat", metadata):
            self.assert_redirect_skipped()

    @unittest.skipUnless(os.name == "nt", "Real junctions require Windows")
    def test_native_windows_junction(self):
        # cmd.exe receives only constant, local fixture names. Junctions do not
        # require the symbolic-link privilege. Remove the junction before cleanup.
        cmd = Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"
        subprocess.run([cmd, "/d", "/c", "mklink", "/J",
                        r"source\redirect", "outside-sentinel"],
                       cwd=self.root, timeout=10, check=True, capture_output=True)
        self.addCleanup(os.rmdir, self.source / "redirect")
        self.assert_redirect_skipped()

    def test_input_aliases_and_intermediate_redirects_are_invalid(self):
        path = self.archive({"valid.ts": b"ok"})
        alias = self.root / "alias.zip"
        self.symlink(alias, path)
        indirect = self.root / "indirect"
        self.symlink(indirect, self.root)
        for operation in (lambda: inspect(alias),
                          lambda: inspect(indirect / path.name),
                          lambda: inspect(path, source_dir=indirect / self.source.name),
                          lambda: scan(indirect / self.source.name)):
            with self.assertRaises((ValueError, OSError)):
                operation()
        for script, args in (
            ("audit_static.py", [indirect / self.source.name]),
            ("inspect_artifact.py", [alias]),
            ("inspect_artifact.py", [path, "--source-dir", indirect / self.source.name]),
        ):
            with self.subTest(script=script, args=args):
                result = subprocess.run([sys.executable, "-I", "-B", SCRIPTS / script, *args],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertNotIn(os.fsencode(self.root), result.stderr)

    def test_file_symlinks_and_hardlinks_are_excluded(self):
        for kind in ("hardlink", "symlink"):
            with self.subTest(kind=kind):
                link = self.source / (kind + "-alias.ts")
                sentinel = self.outside / "unreachable.ts"
                if kind == "hardlink":
                    os.link(sentinel, link)
                else:
                    self.symlink(link, sentinel)
                path = self.archive({link.name: b"synthetic", "valid.ts": b"ok"})
                with (deny_lookups("outside-sentinel", "unreachable.ts"),
                      deny_lookups(link.name, open_only=True)):
                    scanned = scan(self.source)
                    report = inspect(path, source_dir=self.source)
                self.assertEqual(scanned["scanned_files"], 1)
                self.assertTrue(scanned["skipped"])
                self.assertEqual(report["source_comparison"]["matches"], 1)
                self.assertEqual(report["source_comparison"]["mismatches"], 0)
                link.unlink()

    @unittest.skipUnless(hasattr(os, "mkfifo"), "Named FIFOs require POSIX")
    def test_fifo_is_never_opened(self):
        os.mkfifo(self.source / "pipe.ts")
        path = self.archive({"pipe.ts": b"synthetic", "valid.ts": b"ok"})
        # A blocking read of a FIFO would hang the suite. Trap opens first.
        with deny_lookups("pipe.ts", open_only=True):
            scanned = scan(self.source)
            report = inspect(path, source_dir=self.source)
        self.assertEqual(scanned["scanned_files"], 1)
        self.assertTrue(scanned["skipped"])
        self.assertEqual(report["source_comparison"]["matches"], 1)
        self.assertEqual(report["source_comparison"]["mismatches"], 0)


if __name__ == "__main__":
    unittest.main()
