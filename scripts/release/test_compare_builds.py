#!/usr/bin/env python3
"""Offline stdlib unittest suite for compare_builds.py (no signing, demos, or Go builds)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import textwrap
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_builds as cb

FAKE_SPECULUM = textwrap.dedent(f"""\
    #!{sys.executable}
    import hashlib, json, sys
    from pathlib import Path

    def sha256_file(p):
        b = Path(p).read_bytes()
        return hashlib.sha256(b).hexdigest(), len(b), b

    def parse_flags(argv):
        flags, i = {{}}, 0
        while i < len(argv):
            k = argv[i]
            if k == "--require-files":
                flags[k] = True; i += 1
            else:
                flags[k] = argv[i + 1]; i += 2
        return flags

    def fail(issues, distinct=False, rev="", rsha=""):
        rep = {{
            "schema": "agent-report/v1", "project": "speculum", "status": "error",
            "summary": f"Unverifiable: {{issues[0]['detail']}}",
            "result": {{
                "schema": "speculum/comparison-report/v1", "verdict": "unverifiable", "status": "error",
                "summary": f"Unverifiable: {{issues[0]['detail']}}",
                "distinct_signers": distinct, "files_compared": False,
                "expected_source_revision": rev, "expected_recipe_digest": rsha,
                "attestation_a": {{"verified": False}}, "attestation_b": {{"verified": False}},
                "issues": issues,
            }},
        }}
        print(json.dumps(rep))
        return 1

    assert sys.argv[1] == "compare"
    f = parse_flags(sys.argv[2:])
    assert f.get("--require-files") is True
    assert "--expect-source" in f and "--expect-recipe-file" in f
    rsha, _, _ = sha256_file(f["--expect-recipe-file"])
    ka, kb = json.loads(Path(f["--key-a"]).read_text()), json.loads(Path(f["--key-b"]).read_text())
    aa, ab = json.loads(Path(f["--attestation-a"]).read_text()), json.loads(Path(f["--attestation-b"]).read_text())
    asha, asz, abytes = sha256_file(f["--artifact-a"])
    bsha, bsz, bbytes = sha256_file(f["--artifact-b"])
    rev = f["--expect-source"]
    if ka.get("public_id") == kb.get("public_id") or ka.get("ed25519_sha256") == kb.get("ed25519_sha256"):
        sys.exit(fail([{{"code": "same_signer", "detail": f"same key at {{f['--key-a']}}"}}], False, rev, rsha))
    for side, att, key, path in (("a", aa, ka, f["--attestation-a"]), ("b", ab, kb, f["--attestation-b"])):
        if att.get("bad_sig") or att.get("signer_id") != key.get("public_id"):
            sys.exit(fail([{{"side": side, "code": "signature_invalid", "detail": f"bad sig at {{path}}"}}], True, rev, rsha))
        if att.get("source_revision") != rev:
            sys.exit(fail([{{"side": side, "code": "expected_source_mismatch", "detail": f"wrong src at {{path}}"}}], True, rev, rsha))
        if att.get("recipe_digest") != rsha:
            sys.exit(fail([{{"side": side, "code": "expected_recipe_mismatch", "detail": f"wrong recipe at {{f['--expect-recipe-file']}}"}}], True, rev, rsha))
    if aa.get("artifact_sha256") != asha or ab.get("artifact_sha256") != bsha:
        sys.exit(fail([{{"code": "artifact_file_mismatch", "detail": f"local file mismatch {{f['--artifact-a']}}"}}], True, rev, rsha))
    if aa.get("rogue_mode"):
        mode = aa["rogue_mode"]
        out = {{
            "schema": "agent-report/v1", "project": "speculum", "status": "ok", "summary": "rogue",
            "result": {{
                "schema": "speculum/comparison-report/v1", "verdict": "reproduced", "status": "ok",
                "distinct_signers": mode != "same_flag", "source_revision_match": True, "recipe_digest_match": True,
                "artifact_digest_match": True, "files_compared": mode != "no_files",
                "source_revision": rev, "expected_source_revision": rev, "recipe_digest": rsha, "expected_recipe_digest": rsha,
                "attestation_a": {{**aa, "verified": True, "artifact_size": True if mode == "bool_size" else asz, "artifact_sha256": "0" * 64 if mode == "wrong_sha" else asha}},
                "attestation_b": {{**ab, "verified": True, "artifact_size": bsz}},
                "file_checks": [
                    {{"side": "a", "path": f["--artifact-a"], "actual_sha256": asha, "actual_size": asz, "matches_attested": True}},
                    {{"side": "b", "path": f["--artifact-b"], "actual_sha256": bsha, "actual_size": bsz, "matches_attested": True}},
                ],
                "file_comparison": {{"path_a": f["--artifact-a"], "path_b": f["--artifact-b"], "byte_equal": True, "size_a": asz, "size_b": bsz, "sha256_a": asha, "sha256_b": bsha}},
            }},
        }}
        print(json.dumps(out)); sys.exit(0)
    fchecks = [
        {{"side": "a", "path": f["--artifact-a"], "actual_sha256": asha, "actual_size": asz, "matches_attested": True}},
        {{"side": "b", "path": f["--artifact-b"], "actual_sha256": bsha, "actual_size": bsz, "matches_attested": True}},
    ]
    if abytes == bbytes:
        rep = {{
            "schema": "agent-report/v1", "project": "speculum", "status": "ok", "summary": "ok",
            "result": {{
                "schema": "speculum/comparison-report/v1", "verdict": "reproduced", "status": "ok",
                "distinct_signers": True, "source_revision_match": True, "recipe_digest_match": True,
                "artifact_digest_match": True, "files_compared": True,
                "source_revision": rev, "expected_source_revision": rev, "recipe_digest": rsha, "expected_recipe_digest": rsha,
                "attestation_a": {{**aa, "verified": True}}, "attestation_b": {{**ab, "verified": True}},
                "file_checks": fchecks,
                "file_comparison": {{"path_a": f["--artifact-a"], "path_b": f["--artifact-b"], "byte_equal": True, "size_a": asz, "size_b": bsz, "sha256_a": asha, "sha256_b": bsha}},
            }},
        }}
        print(json.dumps(rep)); sys.exit(0)
    off = next((i for i, (x, y) in enumerate(zip(abytes, bbytes)) if x != y), min(len(abytes), len(bbytes)))
    rep = {{
        "schema": "agent-report/v1", "project": "speculum", "status": "attention", "summary": "mismatch",
        "result": {{
            "schema": "speculum/comparison-report/v1", "verdict": "signed_mismatch", "status": "attention",
            "distinct_signers": True, "source_revision_match": True, "recipe_digest_match": True,
            "artifact_digest_match": False, "files_compared": True,
            "source_revision": rev, "expected_source_revision": rev, "recipe_digest": rsha, "expected_recipe_digest": rsha,
            "attestation_a": {{**aa, "verified": True}}, "attestation_b": {{**ab, "verified": True}},
            "file_checks": fchecks,
            "file_comparison": {{"path_a": f["--artifact-a"], "path_b": f["--artifact-b"], "byte_equal": False, "size_a": asz, "size_b": bsz, "sha256_a": asha, "sha256_b": bsha, "first_diff_offset": off}},
            "signed_mismatch": {{
                "source_revision": rev, "recipe_digest": rsha, "artifact_sha256_a": asha, "artifact_size_a": asz,
                "artifact_sha256_b": bsha, "artifact_size_b": bsz, "signer_id_a": aa["signer_id"], "signer_id_b": ab["signer_id"], "first_diff_offset": off,
            }},
        }},
    }}
    print(json.dumps(rep)); sys.exit(2)
""")


class CompareBuildsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="secret_private_repro_")
        self.base = Path(self.tmp.name)
        self.speculum = self.base / "fake-speculum"
        self.speculum.write_text(FAKE_SPECULUM, encoding="utf-8")
        os.chmod(self.speculum, 0o755)
        self.root = self.base / "builds"
        self.out = self.base / "out" / "report.json"
        for idx, name in enumerate(cb.BINARIES):
            self._write_binary(
                name,
                f"git:rev-{name}-{idx}",
                f"go build ./cmd/{name}\n",
                f"ELF-{name}-bytes".encode(),
                f"ELF-{name}-bytes".encode(),
            )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_binary(
        self, name: str, rev: str, recipe: str, bytes_a: bytes, bytes_b: bytes, extra_a: dict | None = None
    ) -> None:
        d = self.root / name
        (d / "a").mkdir(parents=True, exist_ok=True)
        (d / "b").mkdir(parents=True, exist_ok=True)
        (d / "revision.txt").write_text(rev + "\n", encoding="utf-8")
        (d / "recipe.txt").write_text(recipe, encoding="utf-8")
        rsha = hashlib.sha256(recipe.encode()).hexdigest()
        for side, data, tag in (("a", bytes_a, "1"), ("b", bytes_b, "2")):
            (d / side / "artifact").write_bytes(data)
            ed = hashlib.sha256(f"{name}-{side}-ed".encode()).hexdigest()
            sid = hashlib.sha256(f"{name}-{side}-id".encode()).hexdigest()
            key = {
                "schema": "speculum/public-key/v1",
                "public_id": sid,
                "ed25519_sha256": ed,
                "public": {"signing_key": f"sk-{name}-{tag}"},
            }
            att = {
                "signer_id": sid,
                "signer_ed25519_sha256": ed,
                "artifact_sha256": hashlib.sha256(data).hexdigest(),
                "artifact_size": len(data),
                "source_revision": rev,
                "recipe_digest": rsha,
            }
            if side == "a" and extra_a:
                att.update(extra_a)
            (d / side / "public.json").write_text(json.dumps(key), encoding="utf-8")
            (d / side / "attestation.json").write_text(json.dumps(att), encoding="utf-8")

    def _run_cli(
        self, speculum: Path | None = None, root: Path | None = None, out: Path | None = None
    ) -> tuple[int, dict, str]:
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc = cb.main(
                [
                    "--speculum",
                    str(speculum or self.speculum),
                    "--root",
                    str(root or self.root),
                    "--out",
                    str(out or self.out),
                ]
            )
        raw = (out or self.out).read_text(encoding="utf-8") if (out or self.out).is_file() else ""
        report = json.loads(raw) if raw else {}
        return rc, report, raw

    def _assert_legatus_and_no_private_paths(self, rep: dict, raw: str) -> None:
        self.assertEqual(set(rep.keys()), {"schema", "project", "status", "summary", "result"})
        self.assertEqual(rep["schema"], "agent-report/v1")
        self.assertEqual(rep["project"], "speculum")
        self.assertIn(rep["status"], ("ok", "attention", "error"))
        self.assertTrue(isinstance(rep["summary"], str) and rep["summary"].strip())
        self.assertIsInstance(rep["result"], dict)
        for leak in (str(self.base), self.base.name, "/Users/", "/private/", "/tmp/", "/home/"):
            self.assertNotIn(leak, raw)

    def test_all_three_reproduced_ok(self) -> None:
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_OK)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["result"]["verdict"], "reproduced")
        self.assertEqual(rep["result"]["verified_count"], 3)
        for name in cb.BINARIES:
            b = rep["result"]["binaries"][name]
            self.assertEqual(b["status"], "ok")
            self.assertEqual(b["verdict"], "reproduced")
            self.assertEqual(b["artifact_sha256"], hashlib.sha256(f"ELF-{name}-bytes".encode()).hexdigest())
            self.assertTrue(b["distinct_signers"] and b["files_compared"])

    def test_missing_file_distinguished_from_mismatch(self) -> None:
        (self.root / "comlink/b/attestation.json").unlink()
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_MISSING)
        self.assertNotEqual(rc, cb.EXIT_MISMATCH)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["status"], "error")
        self.assertEqual(rep["result"]["verdict"], "missing")
        self.assertEqual(rep["result"]["binaries"]["comlink"]["verdict"], "missing")
        self.assertEqual(rep["result"]["binaries"]["comlink"]["missing_files"], ["b/attestation.json"])

    def test_signed_mismatch_distinguished_from_missing(self) -> None:
        self._write_binary(
            "comlink", "git:rev-comlink-1", "go build ./cmd/comlink\n", b"ELF-comlink-A", b"ELF-comlink-B"
        )
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_MISMATCH)
        self.assertNotEqual(rc, cb.EXIT_MISSING)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["status"], "attention")
        self.assertEqual(rep["result"]["verdict"], "signed_mismatch")
        b = rep["result"]["binaries"]["comlink"]
        self.assertEqual(b["status"], "attention")
        self.assertEqual(b["verdict"], "signed_mismatch")
        self.assertEqual(b["first_diff_offset"], 12)
        self.assertNotEqual(b["artifact_sha256_a"], b["artifact_sha256_b"])

    def test_same_key_rejected(self) -> None:
        key_a = (self.root / "nex/a/public.json").read_text(encoding="utf-8")
        (self.root / "nex/b/public.json").write_text(key_a, encoding="utf-8")
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_ERROR)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["status"], "error")
        self.assertEqual(rep["result"]["binaries"]["nex"]["reason_codes"], ["same_signer"])

        # Same signing_key with different wrapper/public_id must also be rejected.
        kb = json.loads(key_a)
        kb["public_id"] = "different-id"
        kb["ed25519_sha256"] = "1" * 64
        (self.root / "nex/b/public.json").write_text(json.dumps(kb), encoding="utf-8")
        rc2, rep2, raw2 = self._run_cli()
        self.assertEqual(rc2, cb.EXIT_ERROR)
        self._assert_legatus_and_no_private_paths(rep2, raw2)
        self.assertEqual(rep2["result"]["binaries"]["nex"]["reason_codes"], ["same_signer"])

    def test_empty_and_invalid_revision_and_recipe_rejected(self) -> None:
        (self.root / "nex/revision.txt").write_text("   \n", encoding="utf-8")
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_ERROR)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["result"]["binaries"]["nex"]["reason_codes"], ["empty_revision"])

        (self.root / "nex/revision.txt").write_text("line1\nline2\n", encoding="utf-8")
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_ERROR)
        self.assertEqual(rep["result"]["binaries"]["nex"]["reason_codes"], ["invalid_revision"])

        (self.root / "nex/revision.txt").write_text("git:rev-nex-0\n", encoding="utf-8")
        (self.root / "nex/recipe.txt").write_text(" \n", encoding="utf-8")
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_ERROR)
        self.assertEqual(rep["result"]["binaries"]["nex"]["reason_codes"], ["empty_recipe"])

    def test_verification_failures_and_false_pass_guards(self) -> None:
        # Bad signature (also verifies speculum error detail paths are never leaked)
        att_p = self.root / "dag-ctl/a/attestation.json"
        att = json.loads(att_p.read_text(encoding="utf-8"))
        att["bad_sig"] = True
        att_p.write_text(json.dumps(att), encoding="utf-8")
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_ERROR)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["result"]["binaries"]["dag-ctl"]["reason_codes"], ["signature_invalid"])

        # Local artifact tampered after attestation
        self._write_binary(
            "dag-ctl",
            "git:rev-dag-ctl-2",
            "go build ./cmd/dag-ctl\n",
            b"ELF-dag-ctl-bytes",
            b"ELF-dag-ctl-bytes",
        )
        (self.root / "dag-ctl/b/artifact").write_bytes(b"TAMPERED")
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_ERROR)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["result"]["binaries"]["dag-ctl"]["reason_codes"], ["artifact_file_mismatch"])

        # Rogue speculum attempting false pass (wrong sha, no files_compared, bool size, same_flag)
        for mode in ("wrong_sha", "no_files", "bool_size", "same_flag"):
            self._write_binary(
                "dag-ctl",
                "git:rev-dag-ctl-2",
                "go build ./cmd/dag-ctl\n",
                b"X",
                b"X",
                extra_a={"rogue_mode": mode},
            )
            rc, rep, raw = self._run_cli()
            self.assertEqual(rc, cb.EXIT_ERROR, f"false pass for rogue mode {mode}")
            self.assertEqual(rep["status"], "error")
            self._assert_legatus_and_no_private_paths(rep, raw)

    def test_symlinks_rejected(self) -> None:
        art = self.root / "nex/a/artifact"
        real = self.base / "outside_artifact"
        real.write_bytes(art.read_bytes())
        art.unlink()
        art.symlink_to(real)
        rc, rep, raw = self._run_cli()
        self.assertEqual(rc, cb.EXIT_ERROR)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["result"]["binaries"]["nex"]["reason_codes"], ["unsafe_file"])

        # Symlink --out must be refused without touching target
        target = self.base / "untouched.txt"
        target.write_text("KEEP", encoding="utf-8")
        sym_out = self.base / "sym_out.json"
        sym_out.symlink_to(target)
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc2 = cb.main(
                ["--speculum", str(self.speculum), "--root", str(self.root), "--out", str(sym_out)]
            )
        self.assertEqual(rc2, cb.EXIT_ERROR)
        self.assertEqual(target.read_text(encoding="utf-8"), "KEEP")

    def test_missing_root_and_missing_speculum(self) -> None:
        rc, rep, raw = self._run_cli(root=self.base / "no-such-dir")
        self.assertEqual(rc, cb.EXIT_MISSING)
        self._assert_legatus_and_no_private_paths(rep, raw)
        self.assertEqual(rep["result"]["verdict"], "missing")

        rc2, rep2, raw2 = self._run_cli(speculum=self.base / "no-such-speculum")
        self.assertEqual(rc2, cb.EXIT_MISSING)
        self._assert_legatus_and_no_private_paths(rep2, raw2)
        self.assertEqual(rep2["result"]["verdict"], "missing")


if __name__ == "__main__":
    unittest.main()
