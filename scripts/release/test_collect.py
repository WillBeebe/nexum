"""Test transcript validation with local, disposable inputs."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import collect


class CollectTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.src = self.base / "check" / "nexum"
        self.src.mkdir(parents=True)
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()
        for idx, name in enumerate(collect.SOURCE_PROJECTS):
            (self.evidence / f"{name}.sha").write_text(str(idx + 1) * 40)
        for suffix, text in {
            "log": "ok  app  2.05s\n?  app/docs  [no test files]\n",
            "started": "start",
            "ended": "end",
            "vet.exit": "0",
            "test.exit": "0",
            "vet": "",
            "python.exit": "0",
            "python": "Ran 3 tests in 1.000s\n\nOK\n",
        }.items():
            self.write(suffix, text)
        self.dependency = self.src
        mock = patch.object(collect.subprocess, "check_output", side_effect=self.go)
        mock.start()
        self.addCleanup(mock.stop)

    def write(self, suffix, text):
        (self.evidence / f"comlink-client.{suffix}").write_text(text)

    def go(self, args, **kwargs):
        if args[1] == "version":
            return "go version go1.26.0"
        if "-m" in args:
            return str(self.dependency)
        self.assertEqual(args[1:], ["list", "-race", "./..."])
        return "app\napp/docs\n"

    def collect(self):
        return collect.report(self.base, "comlink-client")

    def test_package_counts_and_pins(self):
        result = self.collect()["result"]
        self.assertEqual(result["tested_packages"], 1)
        self.assertEqual(result["packages_without_tests"], 1)
        self.assertEqual(result["python_tests"], 3)
        self.assertEqual(result["source_revision"], "2" * 40)
        self.assertEqual(result["nexum_revision"], "1" * 40)

    def test_wrong_dependency(self):
        self.dependency = self.base
        with self.assertRaises(collect.GateError):
            self.collect()

    def test_failed_incomplete_and_cached_runs(self):
        for suffix, replacement in [
            ("test.exit", "1"),
            ("vet.exit", "1"),
            ("python.exit", "1"),
            ("log", "ok  app  2.05s\n"),
            ("log", "ok  app  (cached)\n?  app/docs  [no test files]\n"),
            ("log", "ok  app  1.0s\n?  app/docs  [no test files]\nWARNING: DATA RACE\n"),
            ("python", "Ran 3 tests in 0.1s\n\nOK (skipped=2)\n"),
        ]:
            with self.subTest(suffix=suffix, replacement=replacement):
                before = (self.evidence / f"comlink-client.{suffix}").read_text()
                self.write(suffix, replacement)
                try:
                    with self.assertRaises(collect.GateError):
                        self.collect()
                finally:
                    self.write(suffix, before)
