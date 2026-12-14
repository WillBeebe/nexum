#!/usr/bin/env python3
"""Stdlib unittest suite for release_claims.py."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HARNESS_DIR = Path(__file__).resolve().parent
SCRIPT_PATH = HARNESS_DIR / "release_claims.py"
DEFAULT_VESTIGIUM = Path(os.environ.get("VESTIGIUM", HARNESS_DIR.parent / "tools" / "vestigium"))
DEFAULT_LEGATUS = Path(os.environ.get("LEGATUS", HARNESS_DIR.parent / "tools" / "legatus"))

if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import release_claims  # noqa: E402

SAMPLE_SHAS = {
    "nexum": "1111111111111111111111111111111111111111",
    "comlink-client": "2222222222222222222222222222222222222222",
    "nectere": "3333333333333333333333333333333333333333",
}


def make_report(
    project: str,
    status: str = "ok",
    schema: str = "agent-report/v1",
    summary: str | None = None,
    result: object = None,
) -> dict[str, object]:
    return {
        "schema": schema,
        "project": project,
        "status": status,
        "summary": f"{project} verification passed" if summary is None else summary,
        "result": {"verified": True} if result is None else result,
    }


def populate_valid_evidence(evidence_dir: Path) -> None:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    for project, sha in SAMPLE_SHAS.items():
        (evidence_dir / f"{project}.sha").write_text(f"{sha}\n", encoding="utf-8")
    for project in release_claims.REPORT_PROJECTS:
        report = make_report(project)
        if project in SAMPLE_SHAS:
            report["result"] = dict(
                source_revision=SAMPLE_SHAS[project],
                nexum_revision=SAMPLE_SHAS["nexum"],
                test_exit=0,
                vet_exit=0,
                race=True,
                tested_packages=1,
                test_log_sha256="a" * 64,
                python_exit=0,
                python_tests=1,
            )
        elif project == "fabrica":
            report["result"] = {"metrics": dict(granted=4, events_processed=4, overcommit_detected=False)}
        else:
            builds = {
                name: dict(
                    source_revision=SAMPLE_SHAS[repo],
                    nexum_revision=SAMPLE_SHAS["nexum"],
                    verdict="reproduced",
                    files_compared=True,
                    distinct_signers=True,
                    artifact_sha256="a" * 64,
                    artifact_sha256_a="a" * 64,
                    artifact_sha256_b="a" * 64,
                )
                for name, repo in zip(("nex", "comlink", "dag-ctl"), SAMPLE_SHAS, strict=True)
            }
            report["result"] = dict(verdict="reproduced", binaries=builds)
        (evidence_dir / f"{project}.json").write_text(
            json.dumps(report, indent=2) + "\n",
            encoding="utf-8",
        )


class ReleaseClaimsUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="test-release-claims-")
        self.tmp_dir = Path(self._tmp.name)
        self.evidence_dir = self.tmp_dir / "evidence"
        self.out_dir = self.tmp_dir / "out"
        populate_valid_evidence(self.evidence_dir)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(
        self,
        vestigium: Path | None = None,
        evidence: Path | None = None,
        out: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT_PATH),
                "--vestigium",
                str(vestigium or DEFAULT_VESTIGIUM),
                "--evidence",
                str(evidence or self.evidence_dir),
                "--out",
                str(out or self.out_dir),
            ],
            shell=False,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    def test_load_git_sha_rejects_malformed_values(self) -> None:
        bad_payloads = [
            b"",
            b"   \n",
            b"1111111\n",  # short SHA
            b"1" * 39 + b"\n",
            b"1" * 41 + b"\n",
            b"1" * 64 + b"\n",
            b"g" * 40 + b"\n",  # non-hex
            b" " + b"1" * 40 + b"\n",
            b"1" * 40 + b" \n",
            b"1" * 40 + b"\n" + b"2" * 40 + b"\n",  # multiple lines
            b"1" * 40 + b"\n\n",
            b"\xff\xfe" + b"1" * 38,  # invalid UTF-8
        ]
        for idx, payload in enumerate(bad_payloads):
            with self.subTest(case=idx, payload=payload):
                (self.evidence_dir / "nexum.sha").write_bytes(payload)
                with self.assertRaises(release_claims.GateError):
                    release_claims.load_evidence_bundle(self.evidence_dir)

    def test_load_git_sha_accepts_uppercase_and_crlf(self) -> None:
        upper_sha = "A1B2C3D4E5" * 4
        (self.evidence_dir / "nexum.sha").write_bytes(f"{upper_sha}\r\n".encode())
        pin, _ = release_claims.load_git_sha_file(self.evidence_dir, "nexum")
        self.assertEqual(pin, upper_sha.lower())

    def test_load_agent_report_rejects_invalid_envelopes(self) -> None:
        cases: list[tuple[str, str]] = [
            ("status_attention", json.dumps(make_report("speculum", status="attention"))),
            ("status_error", json.dumps(make_report("speculum", status="error"))),
            ("status_uppercase", json.dumps(make_report("speculum", status="OK"))),
            ("project_mismatch", json.dumps(make_report("nexum", status="ok"))),
            ("wrong_schema", json.dumps(make_report("speculum", schema="agent-report/v2"))),
            ("empty_summary", json.dumps(make_report("speculum", summary="   "))),
            ("result_not_object", json.dumps(make_report("speculum", result=["list"]))),
            (
                "result_null",
                json.dumps(make_report("speculum", result=None)).replace('{"verified": true}', "null"),
            ),
            ("top_level_array", "[{}]"),
            ("malformed_json", '{"schema": "agent-report/v1",'),
            (
                "nan_constant",
                '{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"x","result":{"n":NaN}}',
            ),
            (
                "duplicate_key_smuggling",
                '{"schema":"agent-report/v1","project":"speculum","status":"error","status":"ok","summary":"x","result":{}}',
            ),
            (
                "case_variant_envelope_key",
                '{"schema":"agent-report/v1","project":"speculum","Status":"error","status":"ok","summary":"x","result":{}}',
            ),
            (
                "unpaired_surrogate",
                '{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"bad \\ud800","result":{}}',
            ),
        ]
        for name, raw_text in cases:
            with self.subTest(case=name):
                (self.evidence_dir / "speculum.json").write_text(raw_text, encoding="utf-8")
                with self.assertRaises(release_claims.GateError):
                    release_claims.load_evidence_bundle(self.evidence_dir)

    def test_mismatched_or_incomplete_success_is_refused(self):
        for name, keys, value in (
            ("nectere", ("nexum_revision",), "f" * 40),
            ("nexum", ("source_revision",), "b" * 40),
            ("comlink-client", ("python_exit",), 1),
            ("comlink-client", ("test_exit",), False),
            ("fabrica", ("metrics", "granted"), 3),
            ("speculum", ("binaries", "dag-ctl", "nexum_revision"), "0" * 40),
            ("speculum", ("binaries", "comlink", "source_revision"), "0" * 40),
            ("speculum", ("binaries", "nex", "artifact_sha256_a"), "0" * 64),
        ):
            with self.subTest(project=name, fields=keys):
                populate_valid_evidence(self.evidence_dir)
                path = self.evidence_dir / f"{name}.json"
                doc = json.loads(path.read_bytes())
                target = doc["result"]
                for key in keys[:-1]:
                    target = target[key]
                target[keys[-1]] = value
                path.write_text(json.dumps(doc))
                with self.assertRaises(release_claims.GateError):
                    release_claims.load_evidence_bundle(self.evidence_dir)

    def test_missing_required_file_fails(self) -> None:
        required_files = [
            *(f"{p}.sha" for p in release_claims.SOURCE_PROJECTS),
            *(f"{p}.json" for p in release_claims.REPORT_PROJECTS),
        ]
        for filename in required_files:
            with self.subTest(missing=filename):
                sub_dir = self.tmp_dir / f"ev-{filename}"
                populate_valid_evidence(sub_dir)
                (sub_dir / filename).unlink()
                with self.assertRaises(release_claims.GateError):
                    release_claims.load_evidence_bundle(sub_dir)

    @unittest.skipUnless(DEFAULT_VESTIGIUM.is_file(), "vestigium binary not present")
    def test_cli_end_to_end_real_vestigium(self) -> None:
        proc = self._run_cli()
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr!r}")

        memory_path = self.out_dir / "memory.json"
        report_path = self.out_dir / "vestigium.json"
        self.assertTrue(memory_path.is_file())
        self.assertTrue(report_path.is_file())

        report_text = report_path.read_text(encoding="utf-8")
        memory_text = memory_path.read_text(encoding="utf-8")
        report = json.loads(report_text)

        self.assertEqual(report["schema"], "agent-report/v1")
        self.assertEqual(report["project"], "vestigium")
        self.assertEqual(report["status"], "ok")
        self.assertTrue(report["summary"].strip())

        result = report["result"]
        self.assertEqual(result["graph_file"], "memory.json")
        self.assertEqual(result["graph_schema"], "vestigium/v1")
        self.assertEqual(result["total_claims"], 9)
        self.assertEqual(result["stale_before_revision"], 0)
        self.assertTrue(result["original_graph_preserved"])
        self.assertEqual(result["revised_claim_id"], "source-nexum")
        self.assertEqual(result["revised_revision"], 2)
        self.assertNotEqual(result["previous_evidence_sha256"], result["revised_evidence_sha256"])

        affected = result["affected_claim_ids"]
        self.assertEqual(set(affected), release_claims.EXPECTED_AFFECTED_IDS)
        self.assertEqual(affected[-1], "release-conclusion")
        self.assertEqual(set(result["unaffected_claim_ids"]), release_claims.EXPECTED_UNAFFECTED_IDS)

        # Verify persisted memory.json is genuinely fresh and untouched by scratch probe.
        self.assertEqual(
            hashlib.sha256(memory_path.read_bytes()).hexdigest(),
            result["graph_sha256"],
        )
        stale_proc = subprocess.run(
            [str(DEFAULT_VESTIGIUM), "stale", "-file", str(memory_path), "-at", result["evaluated_at"]],
            shell=False,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(stale_proc.returncode, 0, msg=stale_proc.stderr)
        stale_doc = json.loads(stale_proc.stdout)
        self.assertEqual(stale_doc["total_claims"], 9)
        self.assertEqual(stale_doc["stale_count"], 0)
        self.assertEqual(stale_doc["revalidation_queue"], [])

        memory_doc = json.loads(memory_text)
        claims_by_id = {c["id"]: c for c in memory_doc["claims"]}
        self.assertEqual(claims_by_id["source-nexum"]["revision"], 1)
        self.assertEqual(
            claims_by_id["source-nexum"]["evidence_sha256"],
            hashlib.sha256((self.evidence_dir / "nexum.sha").read_bytes()).hexdigest(),
        )
        for claim in memory_doc["claims"]:
            self.assertFalse(claim["stale"])
            self.assertEqual(claim["revision"], 1)

        # Verify no private filesystem paths appear anywhere in generated outputs.
        forbidden_fragments = (
            str(self.tmp_dir),
            str(self.evidence_dir),
            str(self.out_dir),
            str(DEFAULT_VESTIGIUM),
            "/Users/",
            "/private/tmp/",
            "/var/",
        )
        for fragment in forbidden_fragments:
            self.assertNotIn(
                fragment, report_text, msg=f"private path leaked into vestigium.json: {fragment}"
            )
            self.assertNotIn(fragment, memory_text, msg=f"private path leaked into memory.json: {fragment}")

        # Verify Legatus validator accepts emitted vestigium.json when present.
        if DEFAULT_LEGATUS.is_file():
            legatus_proc = subprocess.run(
                [str(DEFAULT_LEGATUS), "validate", str(report_path)],
                shell=False,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(legatus_proc.returncode, 0, msg=legatus_proc.stderr or legatus_proc.stdout)

    @unittest.skipUnless(DEFAULT_VESTIGIUM.is_file(), "vestigium binary not present")
    def test_cli_idempotent_and_shared_evidence_out_dir(self) -> None:
        # Running with --out == --evidence must succeed twice without corrupting evidence inputs.
        for _ in range(2):
            proc = self._run_cli(out=self.evidence_dir)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue((self.evidence_dir / "memory.json").is_file())
            self.assertTrue((self.evidence_dir / "vestigium.json").is_file())

    @unittest.skipUnless(DEFAULT_VESTIGIUM.is_file(), "vestigium binary not present")
    def test_cli_nonzero_on_failed_report_and_emits_no_report(self) -> None:
        (self.evidence_dir / "fabrica.json").write_text(
            json.dumps(make_report("fabrica", status="error")) + "\n",
            encoding="utf-8",
        )
        proc = self._run_cli()
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((self.out_dir / "vestigium.json").exists())
        self.assertFalse((self.out_dir / "memory.json").exists())

    @unittest.skipUnless(DEFAULT_VESTIGIUM.is_file(), "vestigium binary not present")
    def test_cli_rejects_symlink_output_target(self) -> None:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        victim = self.tmp_dir / "victim.txt"
        victim.write_text("do-not-clobber", encoding="utf-8")
        (self.out_dir / "vestigium.json").symlink_to(victim)
        proc = self._run_cli()
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(victim.read_text(encoding="utf-8"), "do-not-clobber")

    def test_cli_rejects_fake_vestigium_that_skips_invalidation(self) -> None:
        fake_bin = self.tmp_dir / "fake-vestigium"
        fake_bin.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "cmd = sys.argv[1] if len(sys.argv) > 1 else ''\n"
            "if cmd == 'add':\n"
            "    idx_id = sys.argv.index('-id') + 1\n"
            "    idx_sha = sys.argv.index('-sha256') + 1\n"
            "    print(json.dumps({'id': sys.argv[idx_id], 'evidence_sha256': sys.argv[idx_sha], 'revision': 1, 'stale': False}))\n"
            "elif cmd == 'stale':\n"
            "    print(json.dumps({'total_claims': 9, 'stale_count': 0, 'revalidation_queue': []}))\n"
            "else:\n"
            "    print(json.dumps({}))\n",
            encoding="utf-8",
        )
        fake_bin.chmod(stat.S_IRWXU)
        proc = self._run_cli(vestigium=fake_bin)
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse((self.out_dir / "vestigium.json").exists())

    def test_cli_rejects_nonexistent_vestigium_and_file_out(self) -> None:
        missing = self.tmp_dir / "no-such-vestigium"
        proc = self._run_cli(vestigium=missing)
        self.assertNotEqual(proc.returncode, 0)

        out_as_file = self.tmp_dir / "not-a-dir"
        out_as_file.write_text("x", encoding="utf-8")
        proc2 = self._run_cli(out=out_as_file)
        self.assertNotEqual(proc2.returncode, 0)


if __name__ == "__main__":
    unittest.main()
