"""Packaging metadata: single-sourced version and wheel configuration."""

import re
import tomllib
import unittest
from pathlib import Path

import neonrea
from neonrea import http_client

ROOT = Path(__file__).resolve().parents[1]
# PEP 440 public version (release, optional pre/post/dev segments).
PEP440 = re.compile(r"^\d+(\.\d+)*((a|b|rc)\d+)?(\.post\d+)?(\.dev\d+)?$")


class PackagingTests(unittest.TestCase):
    def setUp(self):
        self.project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    def test_version_is_pep440(self):
        self.assertRegex(neonrea.__version__, PEP440)

    def test_version_is_single_sourced(self):
        self.assertIn("version", self.project["project"]["dynamic"])
        self.assertNotIn("version", self.project["project"])
        attr = self.project["tool"]["setuptools"]["dynamic"]["version"]["attr"]
        self.assertEqual(attr, "neonrea.__version__")

    def test_user_agent_uses_package_version(self):
        self.assertIn(f"NeonREA/{neonrea.__version__} ", http_client.USER_AGENT)

    def test_license_files_are_shipped(self):
        files = self.project["project"]["license-files"]
        for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
            self.assertIn(name, files)
            self.assertTrue((ROOT / name).is_file(), name)

    def test_console_script_target_exists(self):
        target = self.project["project"]["scripts"]["neonrea"]
        module, func = target.split(":")
        self.assertEqual(module, "neonrea.cli")
        from neonrea import cli

        self.assertTrue(callable(getattr(cli, func)))

    def test_wheel_includes_only_the_package(self):
        find = self.project["tool"]["setuptools"]["packages"]["find"]
        self.assertEqual(find["where"], ["src"])
        self.assertEqual(find["include"], ["neonrea", "neonrea.*"])


if __name__ == "__main__":
    unittest.main()
