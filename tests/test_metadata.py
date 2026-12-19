"""Check this package's intentionally small metadata subset without a YAML dependency."""
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class SkillMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
        if not skill.startswith("---\n"):
            raise AssertionError("Missing opening frontmatter delimiter")
        cls.header, delimiter, cls.body = skill[4:].partition("\n---\n")
        if not delimiter:
            raise AssertionError("Missing closing frontmatter delimiter")

    def test_portable_frontmatter(self):
        # A validator rejects the otherwise optional compatibility key. Keep
        # requirements in the body and avoid adding pre-authorized tools.
        keys = re.findall(r"^([^\s:]+):", self.header, re.MULTILINE)
        self.assertCountEqual(keys, ["name", "description", "license", "metadata"])
        self.assertIn("name: security-privacy-audit", self.header.splitlines())
        self.assertIn("license: MIT", self.header.splitlines())
        self.assertRegex(self.header, r'(?m)^  version: "[0-9]+\.[0-9]+\.[0-9]+"$')
        self.assertRegex(self.header, r"(?m)^description: [^<>\n]{1,1024}$")

    def test_manual_review_and_optional_helper_requirements_are_visible(self):
        self.assertIn("without Python", self.body)
        self.assertIn("Python 3.10+", self.body)
        self.assertIn("standard library", self.body)

    def test_referenced_files_ship_together(self):
        helper_guide = (ROOT / "references/supply-chain.md").read_text(encoding="utf-8")
        paths = re.findall(r"\b(?:references|templates|scripts)/[\w.-]+", self.body + "\n" + helper_guide)
        self.assertIn("templates/audit-report.md", paths)
        self.assertIn("scripts/archive_limits.py", paths)
        self.assertIn("scripts/audit_safety.py", paths)
        self.assertIn("scripts/audit_static.py", paths)
        self.assertIn("scripts/inspect_artifact.py", paths)
        for path in set(paths):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).is_file())
