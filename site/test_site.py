"""Exercise the published Nexum site, engineering blueprints, and Go example parity."""
import hashlib
import html
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import build


EXPECTED_FILES = {
    "index.html",
    "engineering.html",
    "tokens.css",
    "shell.css",
    "blueprint.css",
    "ecosystem.js",
    "site.js",
    "style.css",
    "agents.md",
    "favicon.png",
    "favicon.ico",
    "vercel.json",
}


class SiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out = Path(tmp.name)
        build.build(cls.out)
        cls.page = (cls.out / "index.html").read_text(encoding="utf-8")
        cls.eng = (cls.out / "engineering.html").read_text(encoding="utf-8")

    def test_public_files_and_brief(self):
        self.assertEqual({p.name for p in self.out.iterdir()}, EXPECTED_FILES)
        brief = re.search(
            r'<textarea id="agent-instructions"[^>]*>(.*?)</textarea>',
            self.page,
            re.S,
        ).group(1)
        self.assertEqual(html.unescape(brief).encode("utf-8"), (self.out / "agents.md").read_bytes())
        self.assertIn("v3.5.0", brief)
        self.assertIn("engineering.html", brief)
        self.assertIn("GenerateThresholdKey", brief)
        self.assertNotIn("nexum/v2/", self.page)
        self.assertNotRegex(self.page, r"\{\{[A-Z_]+\}\}|v2-kit\.")
        self.assertEqual(
            json.loads((self.out / "vercel.json").read_text(encoding="utf-8"))["redirects"][0]["source"],
            "/nectere",
        )

    def test_homepage_ecosystem_nav_and_views(self):
        ids = re.findall(r'\bid="([^"]+)"', self.page)
        self.assertEqual(len(ids), len(set(ids)))
        for view in ("agreement", "inspector", "guide"):
            self.assertIn(view, ids)
        for key in ("node", "step", "caption", "record"):
            self.assertEqual(
                re.findall(fr'data-{key}="([^"]+)"', self.page),
                ["plan", "patch", "window", "safety", "decision"],
            )
        self.assertEqual(
            re.findall(r'data-chapter="([^"]+)"', self.page),
            ["start", "demo", "review"],
        )
        rail = re.search(r'<nav class="network" aria-label="Catena ecosystem">(.*?)</nav>', self.page, re.S).group(1)
        self.assertEqual(
            re.findall(r">([^<]+)</a>", rail),
            ["Catena", "Comlink", "Nexum", "Fari", "Nectere"],
        )
        self.assertIn("./engineering.html", self.page)
        self.assertIn('id="theme-toggle"', self.page)

    def test_engineering_page_contract_and_plates(self):
        for asset in ("./tokens.css", "./shell.css", "./blueprint.css", "./ecosystem.js"):
            self.assertIn(asset, self.eng)
        self.assertNotIn("../shared/", self.eng)
        self.assertNotIn('id="agent-brief"', self.eng)
        self.assertNotIn("data-eco-brief-open", self.eng)
        self.assertRegex(self.eng, r'<body\b[^>]*data-root="\."[^>]*data-project="nexum"[^>]*data-page="engineering"')
        self.assertIn('href="./index.html"', self.eng)

        ids = re.findall(r'\bid="([^"]+)"', self.eng)
        self.assertEqual(len(ids), len(set(ids)))
        for plate in ("cat-nex-001", "cat-nex-002", "cat-nex-003", "cat-nex-004"):
            self.assertIn(f'data-bp-id="{plate}"', self.eng)
        self.assertEqual(len(re.findall(r"data-bp-theme-controls\b", self.eng)), 4)
        self.assertEqual(len(re.findall(r'class="bp-callout-panel"', self.eng)), 4)
        self.assertEqual(len(re.findall(r'class="bp-title-block"', self.eng)), 4)

    def test_handoff_stepper_state_fencing_and_wording(self):
        # Static aria-selected must match the default loaded index (4).
        selected = re.findall(r'data-handoff-idx="(\d+)"[^>]*aria-selected="(true|false)"', self.eng)
        self.assertEqual(selected, [("0", "false"), ("1", "false"), ("2", "false"), ("3", "false"), ("4", "true")])
        self.assertIn("loadRecord(4);", self.eng)
        self.assertIn("patch · Gen 2 (Gen 1 fenced)", self.eng)
        self.assertIn("window · Gen 1 Handoff", self.eng)
        self.assertIn("Illustrative Byte Check Passed", self.eng)
        self.assertNotIn("VERIFIED OFFLINE", self.eng)

    def test_truth_guardrails_and_no_private_or_mock_claims(self):
        combined = self.page + "\n" + self.eng
        self.assertIn("GenerateThresholdKey", combined)
        self.assertIn("trusted-dealer", combined.lower())
        stripped = re.sub(r"(?:not|rather than)\s+interactive multi-party DKG", "", combined, flags=re.I)
        self.assertNotIn("interactive multi-party DKG", stripped)
        self.assertIn("not yet received an independent third-party", combined)
        self.assertIn("golang.org/x/sys", combined)
        for forbidden in (
            "~/repos/",
            "/tmp/",
            "Board #",
            "Catena/nexum/",
            "SOURCE VERIFIED",
            "CUSTODY VERIFIED",
            "fairi.fyi",
            "8440b9a",
            "zero external dependencies",
        ):
            self.assertNotIn(forbidden, combined)

    def test_artifact_examples(self):
        artifacts = re.findall(
            r'data-size="(\d+)" data-digest="([0-9a-f]+)".*?<textarea[^>]*>(.*?)</textarea>',
            self.page,
            re.S,
        )
        self.assertEqual(len(artifacts), 4)
        for size, digest, encoded in artifacts:
            payload = html.unescape(encoded).encode("utf-8")
            self.assertEqual(len(payload), int(size))
            self.assertEqual(hashlib.sha256(payload).hexdigest(), digest)

    def test_coordination_output(self):
        sample = re.search(
            r'<details id="example-output".*?<pre><code>(.*?)</code>',
            self.page,
            re.S,
        ).group(1)
        result = subprocess.check_output(
            ["go", "run", "./examples/coordination"],
            cwd=build.ROOT.parent,
            timeout=120,
        )
        self.assertEqual(json.loads(sample), json.loads(result))
        self.assertEqual(json.loads(result)["decision"], build.DECISION)


if __name__ == "__main__":
    unittest.main()
