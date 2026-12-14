#!/usr/bin/env python3
"""Offline release build check via Speculum; emits Legatus agent-report/v1."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

BINARIES = ("nex", "comlink", "dag-ctl")
REQUIRED = (
    "revision.txt",
    "recipe.txt",
    "a/artifact",
    "a/public.json",
    "a/attestation.json",
    "b/artifact",
    "b/public.json",
    "b/attestation.json",
)
EXIT_OK, EXIT_ERROR, EXIT_MISMATCH, EXIT_MISSING = 0, 1, 2, 3
HEX64_RE, CODE_RE, SIGNER_RE = (
    re.compile(r"^[0-9a-f]{64}$"),
    re.compile(r"^[a-z0-9_]{1,64}$"),
    re.compile(r"^[A-Za-z0-9._:-]{1,128}$"),
)


def _int_eq(val: Any, expected: int) -> bool:
    return type(val) is int and val == expected


def _hash_file(path: Path) -> tuple[str, int, bool]:
    h, size, nonws = hashlib.sha256(), 0, False
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
            size += len(chunk)
            nonws = nonws or bool(chunk.strip())
    return h.hexdigest(), size, nonws


def _read_capped(path: Path, limit: int) -> bytes | None:
    with path.open("rb") as f:
        data = f.read(limit + 1)
    return None if len(data) > limit else data


def _same_pinned_key(path_a: Path, path_b: Path) -> bool:
    try:
        ra, rb = _read_capped(path_a, 1 << 20), _read_capped(path_b, 1 << 20)
        oa = json.loads(ra.decode("utf-8")) if ra is not None else None
        ob = json.loads(rb.decode("utf-8")) if rb is not None else None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not (isinstance(oa, dict) and isinstance(ob, dict) and oa and ob):
        return False
    pa, pb = oa.get("public"), ob.get("public")
    return (
        ra == rb
        or any(
            isinstance(oa.get(k), str) and oa[k] and oa[k] == ob.get(k)
            for k in ("public_id", "ed25519_sha256")
        )
        or (
            isinstance(pa, dict)
            and isinstance(pb, dict)
            and any(
                isinstance(pa.get(k), str) and pa[k] and pa[k] == pb.get(k)
                for k in ("signing_key", "signing")
            )
        )
    )


def _check_layout(bin_dir: Path) -> tuple[list[str], list[str]]:
    def kind(p: Path, is_dir: bool) -> str:
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            return "missing"
        except OSError:
            return "unsafe"
        return (
            "unsafe"
            if stat.S_ISLNK(st.st_mode)
            else ("ok" if (stat.S_ISDIR(st.st_mode) if is_dir else stat.S_ISREG(st.st_mode)) else "unsafe")
        )

    missing, unsafe, ds = [], [], {"": kind(bin_dir, True)}
    for sub in ("a", "b"):
        ds[sub] = ds[""] if ds[""] != "ok" else kind(bin_dir / sub, True)
    for rel in REQUIRED:
        par = rel.split("/", 1)[0] if "/" in rel else ""
        st = ds[par] if ds[par] != "ok" else kind(bin_dir / rel, False)
        if st != "ok":
            (missing if st == "missing" else unsafe).append(rel)
    return missing, unsafe


def _err(code: str, base: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    return {"status": "error", "verdict": "unverifiable", **(base or {}), **extra, "reason_codes": [code]}


def _verify_report(
    rc: int, out: str, rev: str, rsha: str, asha: str, asz: int, bsha: str, bsz: int, base: dict[str, Any]
) -> dict[str, Any]:
    try:
        rep = json.loads(out)
    except json.JSONDecodeError:
        return _err("invalid_speculum_report", base)
    res = rep.get("result") if isinstance(rep, dict) else None
    if not (
        isinstance(rep, dict)
        and rep.get("schema") == "agent-report/v1"
        and rep.get("project") == "speculum"
        and isinstance(res, dict)
        and res.get("schema") == "speculum/comparison-report/v1"
    ):
        return _err("invalid_speculum_report", base)
    aa, ab, fc, fks = (
        res.get("attestation_a"),
        res.get("attestation_b"),
        res.get("file_comparison"),
        res.get("file_checks"),
    )
    sid_a = aa.get("signer_id") if isinstance(aa, dict) else None
    sid_b = ab.get("signer_id") if isinstance(ab, dict) else None
    ed_a = aa.get("signer_ed25519_sha256") if isinstance(aa, dict) else None
    ed_b = ab.get("signer_ed25519_sha256") if isinstance(ab, dict) else None
    fks_ok = (
        isinstance(fks, list)
        and len(fks) == 2
        and {c.get("side") for c in fks if isinstance(c, dict)} == {"a", "b"}
        and all(
            c.get("matches_attested") is True
            and c.get("actual_sha256") == (asha if c["side"] == "a" else bsha)
            and _int_eq(c.get("actual_size"), asz if c["side"] == "a" else bsz)
            for c in fks
        )
    )
    pair_ok = (
        isinstance(aa, dict)
        and isinstance(ab, dict)
        and isinstance(fc, dict)
        and fks_ok
        and res.get("distinct_signers") is True
        and res.get("source_revision_match") is True
        and res.get("recipe_digest_match") is True
        and res.get("files_compared") is True
        and res.get("issues") in (None, [])
        and res.get("source_revision") == rev
        and res.get("expected_source_revision") == rev
        and res.get("recipe_digest") == rsha
        and res.get("expected_recipe_digest") == rsha
        and aa.get("verified") is True
        and ab.get("verified") is True
        and isinstance(sid_a, str)
        and isinstance(sid_b, str)
        and bool(SIGNER_RE.match(sid_a))
        and bool(SIGNER_RE.match(sid_b))
        and sid_a != sid_b
        and isinstance(ed_a, str)
        and isinstance(ed_b, str)
        and bool(HEX64_RE.match(ed_a))
        and bool(HEX64_RE.match(ed_b))
        and ed_a != ed_b
        and aa.get("artifact_sha256") == asha
        and ab.get("artifact_sha256") == bsha
        and _int_eq(aa.get("artifact_size"), asz)
        and _int_eq(ab.get("artifact_size"), bsz)
        and aa.get("source_revision") == rev
        and ab.get("source_revision") == rev
        and aa.get("recipe_digest") == rsha
        and ab.get("recipe_digest") == rsha
        and fc.get("sha256_a") == asha
        and fc.get("sha256_b") == bsha
        and _int_eq(fc.get("size_a"), asz)
        and _int_eq(fc.get("size_b"), bsz)
    )
    if (
        pair_ok
        and rc == EXIT_OK
        and rep.get("status") == "ok"
        and res.get("status") == "ok"
        and res.get("verdict") == "reproduced"
        and res.get("artifact_digest_match") is True
        and asha == bsha
        and asz == bsz
        and fc.get("byte_equal") is True
        and fc.get("first_diff_offset") is None
    ):
        return {
            "status": "ok",
            "verdict": "reproduced",
            **base,
            "artifact_sha256": asha,
            "artifact_size": asz,
            "signer_id_a": sid_a,
            "signer_id_b": sid_b,
            "distinct_signers": True,
            "files_compared": True,
        }
    sm, off = res.get("signed_mismatch"), (fc.get("first_diff_offset") if isinstance(fc, dict) else None)
    if (
        pair_ok
        and rc == EXIT_MISMATCH
        and rep.get("status") == "attention"
        and res.get("status") == "attention"
        and res.get("verdict") == "signed_mismatch"
        and res.get("artifact_digest_match") is False
        and (asha != bsha or asz != bsz)
        and fc.get("byte_equal") is False
        and type(off) is int
        and off >= 0
        and isinstance(sm, dict)
        and sm.get("artifact_sha256_a") == asha
        and sm.get("artifact_sha256_b") == bsha
        and sm.get("signer_id_a") == sid_a
        and sm.get("signer_id_b") == sid_b
        and _int_eq(sm.get("first_diff_offset"), off)
    ):
        return {
            "status": "attention",
            "verdict": "signed_mismatch",
            **base,
            "artifact_size_a": asz,
            "artifact_size_b": bsz,
            "first_diff_offset": off,
            "signer_id_a": sid_a,
            "signer_id_b": sid_b,
            "distinct_signers": True,
            "files_compared": True,
        }
    issues = res.get("issues") if isinstance(res.get("issues"), list) else []
    codes = list(
        dict.fromkeys(
            c
            for x in issues
            if isinstance(x, dict) and isinstance(c := x.get("code"), str) and CODE_RE.match(c)
        )
    ) or ["verification_failed"]
    return {
        "status": "error",
        "verdict": "unverifiable",
        **base,
        "distinct_signers": bool(res.get("distinct_signers")),
        "files_compared": bool(res.get("files_compared")),
        "reason_codes": codes,
    }


def _verify_binary(speculum: Path, root: Path, name: str) -> dict[str, Any]:
    d = root / name
    missing, unsafe = _check_layout(d)
    if missing:
        return {
            "status": "error",
            "verdict": "missing",
            "missing_files": missing,
            "reason_codes": ["missing_data"] + (["unsafe_file"] if unsafe else []),
        }
    if unsafe:
        return _err("unsafe_file")
    try:
        rev_raw = _read_capped(d / "revision.txt", 4096)
        rev = "" if rev_raw is None else rev_raw.decode("utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return _err("invalid_revision")
    if (
        rev_raw is None
        or len(rev.encode("utf-8")) > 256
        or any(not c.isprintable() for c in rev)
        or "/" in rev
        or chr(92) in rev
    ):
        return _err("invalid_revision")
    if not rev:
        return _err("empty_revision")
    try:
        recipe = _read_capped(d / "recipe.txt", 1 << 20)
        if recipe is None:
            return _err("oversized_recipe")
        rsha = hashlib.sha256(recipe).hexdigest()
        if not recipe.strip():
            return _err("empty_recipe", {"source_revision": rev})
        asha, asz, _ = _hash_file(d / "a/artifact")
        bsha, bsz, _ = _hash_file(d / "b/artifact")
    except OSError:
        return _err("read_error", {"source_revision": rev})
    base = {
        "source_revision": rev,
        "recipe_sha256": rsha,
        "artifact_sha256_a": asha,
        "artifact_sha256_b": bsha,
    }
    # The recipe digest in both signed attestations covers the dependency pin.
    pins = [line[6:] for line in recipe.splitlines() if line.startswith(b"nexum=")]
    if len(pins) == 1 and re.fullmatch(rb"[0-9a-f]{40}", pins[0]):
        base["nexum_revision"] = pins[0].decode("ascii")
    if _same_pinned_key(d / "a/public.json", d / "b/public.json"):
        return _err("same_signer", base, distinct_signers=False)
    cmd = [
        str(speculum),
        "compare",
        "--attestation-a",
        str(d / "a/attestation.json"),
        "--key-a",
        str(d / "a/public.json"),
        "--attestation-b",
        str(d / "b/attestation.json"),
        "--key-b",
        str(d / "b/public.json"),
        "--artifact-a",
        str(d / "a/artifact"),
        "--artifact-b",
        str(d / "b/artifact"),
        "--require-files",
        "--expect-source",
        rev,
        "--expect-recipe-file",
        str(d / "recipe.txt"),
    ]
    try:
        proc = subprocess.run(cmd, shell=False, capture_output=True, text=True, check=False, timeout=60)
    except (subprocess.TimeoutExpired, OSError) as exc:
        return _err(
            "speculum_timeout" if isinstance(exc, subprocess.TimeoutExpired) else "speculum_exec_error", base
        )
    return _verify_report(proc.returncode, proc.stdout, rev, rsha, asha, asz, bsha, bsz, base)


def _report(status: str, verdict: str, summary: str, binaries: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": "agent-report/v1",
        "project": "speculum",
        "status": status,
        "summary": summary,
        "result": {
            "schema": "speculum/release-repro-check/v1",
            "verdict": verdict,
            "verified_count": sum(1 for b in binaries.values() if b["verdict"] == "reproduced"),
            "total_count": len(BINARIES),
            "binaries": binaries,
        },
    }


def evaluate(speculum_arg: str | Path, root: Path) -> tuple[dict[str, Any], int]:
    s = str(speculum_arg)
    res = s if (os.sep in s or "/" in s) else shutil.which(s)
    if not res or not os.path.exists(res):
        return _report(
            "error",
            "missing",
            "Speculum binary not found; cannot verify release builds.",
            {
                n: {"status": "error", "verdict": "missing", "reason_codes": ["speculum_missing"]}
                for n in BINARIES
            },
        ), EXIT_MISSING
    if not (os.path.isfile(res) and os.access(res, os.X_OK)):
        return _report(
            "error",
            "unverifiable",
            "Speculum path is not an executable regular file.",
            {n: _err("speculum_unexecutable") for n in BINARIES},
        ), EXIT_ERROR
    if not os.path.exists(root):
        return _report(
            "error",
            "missing",
            "Build root directory not found; 0/3 binaries verified.",
            {
                n: {
                    "status": "error",
                    "verdict": "missing",
                    "missing_files": list(REQUIRED),
                    "reason_codes": ["missing_data"],
                }
                for n in BINARIES
            },
        ), EXIT_MISSING
    if root.is_symlink() or not os.path.isdir(root):
        return _report(
            "error",
            "unverifiable",
            "Build root path is not a directory.",
            {n: _err("invalid_root") for n in BINARIES},
        ), EXIT_ERROR
    bins = {n: _verify_binary(Path(res).resolve(), root, n) for n in BINARIES}
    vs = [b["verdict"] for b in bins.values()]
    ok_n, miss_n, mis_n, unv_n = (
        vs.count("reproduced"),
        vs.count("missing"),
        vs.count("signed_mismatch"),
        vs.count("unverifiable"),
    )
    if ok_n == len(BINARIES):
        digs = ", ".join(f"{n}={bins[n]['artifact_sha256'][:12]}" for n in BINARIES)
        return _report(
            "ok",
            "reproduced",
            f"Verified two signed, byte-identical builds for each of three commands ({digs}).",
            bins,
        ), EXIT_OK
    parts = [
        p
        for p in (
            f"{miss_n} missing" if miss_n else "",
            f"{mis_n} signed_mismatch" if mis_n else "",
            f"{unv_n} unverifiable" if unv_n else "",
        )
        if p
    ]
    if miss_n:
        return _report(
            "error", "missing", f"Build verification failed: {ok_n}/3 reproduced ({', '.join(parts)}).", bins
        ), EXIT_MISSING
    if unv_n:
        return _report(
            "error",
            "unverifiable",
            f"Build verification failed: {ok_n}/3 reproduced ({', '.join(parts)}).",
            bins,
        ), EXIT_ERROR
    return _report(
        "attention",
        "signed_mismatch",
        f"Signed build mismatch detected: {ok_n}/3 reproduced ({', '.join(parts)}).",
        bins,
    ), EXIT_MISMATCH


def _write_report(out_path: Path, report: dict[str, Any]) -> None:
    if out_path.is_symlink() or (out_path.exists() and not out_path.is_file()):
        raise OSError("refusing symlink or non-regular output path")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=out_path.parent, prefix=".compare_builds.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
        os.replace(tmp, out_path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Verify two independently signed builds of nex, comlink, and dag-ctl via Speculum."
    )
    for flag in ("--speculum", "--root", "--out"):
        p.add_argument(flag, required=True)
    a = p.parse_args(argv)
    if not (a.speculum.strip() and a.root.strip() and a.out.strip()):
        sys.stderr.write("error: --speculum, --root, and --out must be non-empty\n")
        return EXIT_ERROR
    root, output = Path(a.root).resolve(), Path(a.out).resolve()
    if output == Path(a.speculum).resolve() or output.is_relative_to(root):
        sys.stderr.write("Choose a report path outside the build tree and separate from the executable.\n")
        return EXIT_ERROR
    report, code = evaluate(a.speculum, Path(a.root))
    try:
        _write_report(Path(a.out), report)
    except OSError:
        sys.stderr.write("error: failed to write output report\n")
        return EXIT_ERROR
    sys.stdout.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
