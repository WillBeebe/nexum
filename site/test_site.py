"""Exercise the published document and compare the walkthrough to the Go program."""
import hashlib
import html
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import build


class SiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out = Path(tmp.name)
        build.build(cls.out)
        cls.page = (cls.out / "index.html").read_text()

    def test_public_files_and_brief(self):
        self.assertEqual({p.name for p in self.out.iterdir()},
                         {"index.html", "site.js", "style.css", "agents.md",
                          "favicon.png", "favicon.ico", "vercel.json"})
        brief = re.search(r'<textarea id="agent-instructions"[^>]*>(.*?)</textarea>',
                          self.page, re.S).group(1)
        self.assertEqual(html.unescape(brief).encode(), (self.out / "agents.md").read_bytes())
        self.assertIn("v3.5.0", brief)
        self.assertNotIn("nexum/v2/", self.page)
        self.assertNotRegex(self.page, r"\{\{[A-Z_]+\}\}|v2-kit\.")
        self.assertEqual(json.loads((self.out / "vercel.json").read_text())["redirects"][0]["source"],
                         "/nectere")

    def test_navigation_and_ids(self):
        ids = re.findall(r'\bid="([^"]+)"', self.page)
        self.assertEqual(len(ids), len(set(ids)))
        for view in ("agreement", "inspector", "guide"):
            self.assertIn(view, ids)
        for key in ("node", "step", "caption", "record"):
            self.assertEqual(re.findall(fr'data-{key}="([^"]+)"', self.page),
                             ["plan", "patch", "window", "safety", "decision"])
        self.assertEqual(re.findall(r'data-chapter="([^"]+)"', self.page),
                         ["start", "demo", "review"])

    def test_artifact_examples(self):
        artifacts = re.findall(
            r'data-size="(\d+)" data-digest="([0-9a-f]+)".*?<textarea[^>]*>(.*?)</textarea>',
            self.page, re.S)
        self.assertEqual(len(artifacts), 4)
        for size, digest, encoded in artifacts:
            payload = html.unescape(encoded).encode()
            self.assertEqual(len(payload), int(size))
            self.assertEqual(hashlib.sha256(payload).hexdigest(), digest)

    def test_coordination_output(self):
        sample = re.search(r'<details id="example-output".*?<pre><code>(.*?)</code>',
                           self.page, re.S).group(1)
        result = subprocess.check_output(["go", "run", "./examples/coordination"],
                                         cwd=build.ROOT.parent, timeout=120)
        self.assertEqual(json.loads(sample), json.loads(result))
        self.assertEqual(json.loads(result)["decision"], build.DECISION)


if __name__ == "__main__":
    unittest.main()
