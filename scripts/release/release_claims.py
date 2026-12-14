#!/usr/bin/env python3
"""Offline release-evidence claim graph gate powered by the Vestigium CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPORT_SCHEMA = "agent-report/v1"
GRAPH_SCHEMA = "vestigium/v1"
MAX_SHA_BYTES = 1024
MAX_JSON_BYTES = 10 * 1024 * 1024
MAX_JSON_DEPTH = 32
SUBPROCESS_TIMEOUT_S = 30

GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

SOURCE_PROJECTS = ("nexum", "comlink-client", "nectere")
REPORT_PROJECTS = ("speculum", "nexum", "comlink-client", "nectere", "fabrica")
ENVELOPE_KEYS = frozenset({"schema", "project", "status", "summary", "result"})

NEXUM_CLAIM_ID = "source-nexum"
CONCLUSION_CLAIM_ID = "release-conclusion"
EXPECTED_DIRECT_AFFECTED_IDS = frozenset(
    {"test-nexum", "test-comlink-client", "test-nectere", "build-proof-speculum"}
)
EXPECTED_AFFECTED_IDS = EXPECTED_DIRECT_AFFECTED_IDS | {CONCLUSION_CLAIM_ID}
EXPECTED_UNAFFECTED_IDS = frozenset({"source-comlink-client", "source-nectere", "capacity-fabrica"})
EXPECTED_CONCLUSION_ANCESTORS = EXPECTED_DIRECT_AFFECTED_IDS | {
    "source-nexum",
    "source-comlink-client",
    "source-nectere",
}


class GateError(Exception):
    """Raised when any evidence check, CLI invocation, or graph invariant fails."""


@dataclass(frozen=True)
class ClaimSpec:
    claim_id: str
    statement: str
    evidence_sha256: str
    author: str
    dependencies: tuple[str, ...]
    confidence: float


@dataclass(frozen=True)
class EvidenceBundle:
    source_shas: dict[str, str]
    file_digests: dict[str, str]
    claims: tuple[ClaimSpec, ...]


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise GateError(msg)


def _eq_int(value: Any, expected: int) -> bool:
    return type(value) is int and value == expected


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def format_rfc3339_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_regular_file(path: Path, max_bytes: int, label: str) -> bytes:
    try:
        st = path.lstat()
    except OSError as exc:
        raise GateError(f"{label}: missing or unreadable") from exc
    _require(stat.S_ISREG(st.st_mode), f"{label}: must be a regular file")
    _require(st.st_size <= max_bytes, f"{label}: exceeds maximum size of {max_bytes} bytes")
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise GateError(f"{label}: failed to read file") from exc
    _require(len(data) <= max_bytes, f"{label}: exceeds maximum size of {max_bytes} bytes")
    return data


def load_git_sha_file(evidence_dir: Path, project: str) -> tuple[str, str]:
    filename = f"{project}.sha"
    raw = read_regular_file(evidence_dir / filename, MAX_SHA_BYTES, filename)
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise GateError(f"{filename}: invalid UTF-8") from exc
    _require("\x00" not in text, f"{filename}: contains NUL byte")
    trimmed = text[:-2] if text.endswith("\r\n") else (text[:-1] if text.endswith("\n") else text)
    _require(bool(GIT_SHA_RE.fullmatch(trimmed)), f"{filename}: must contain one 40-char hex git SHA")
    return trimmed.lower(), sha256_bytes(raw)


def _reject_json_constant(token: str) -> Any:
    raise GateError(f"non-standard JSON constant {token!r} is not allowed")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        _require(key not in obj, f"duplicate JSON object key {key!r}")
        obj[key] = value
    return obj


def _validate_json_tree(value: Any, depth: int, label: str) -> None:
    _require(depth <= MAX_JSON_DEPTH, f"{label}: JSON nesting exceeds maximum depth {MAX_JSON_DEPTH}")
    if isinstance(value, float):
        _require(math.isfinite(value), f"{label}: non-finite number")
    elif isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise GateError(f"{label}: contains unpaired UTF-16 surrogate") from exc
    elif isinstance(value, list):
        for item in value:
            _validate_json_tree(item, depth + 1, label)
    elif isinstance(value, dict):
        for key, item in value.items():
            _validate_json_tree(key, depth + 1, label)
            _validate_json_tree(item, depth + 1, label)


def parse_strict_json_object(raw: bytes, label: str) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise GateError(f"{label}: invalid UTF-8") from exc
    _require(bool(text.strip()), f"{label}: JSON file is empty")
    try:
        parsed = json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_json_constant)
    except GateError:
        raise
    except (ValueError, RecursionError) as exc:
        raise GateError(f"{label}: invalid JSON ({exc})") from exc
    _require(isinstance(parsed, dict), f"{label}: top-level JSON value must be an object")
    _validate_json_tree(parsed, 1, label)
    return parsed


def check_results(project: str, result: dict[str, Any], pins: dict[str, str]) -> None:
    """Reject a good report from another build or an incomplete run."""
    if project in SOURCE_PROJECTS:
        _require(result.get("source_revision") == pins[project], f"{project}: wrong revision")
        _require(result.get("nexum_revision") == pins["nexum"], f"{project}: wrong Nexum revision")
        for field in ("vet_exit", "test_exit"):
            _require(_eq_int(result.get(field), 0), f"{project}: unsuccessful {field}")
        count = result.get("tested_packages")
        _require(type(count) is int and count > 0, f"{project}: no packages tested")
        _require(result.get("race") is True, f"{project}: missing race check")
        _require(
            bool(SHA256_RE.fullmatch(str(result.get("test_log_sha256")))), f"{project}: missing test digest"
        )
        if project == "comlink-client":
            _require(_eq_int(result.get("python_exit"), 0), "Python tests failed")
            n = result.get("python_tests")
            _require(type(n) is int and n > 0, "no Python tests")
        return
    if project == "fabrica":
        metrics = result.get("metrics")
        _require(
            isinstance(metrics, dict) and metrics.get("overcommit_detected") is False, "unverified capacity"
        )
        _require(
            _eq_int(metrics.get("granted"), 4) and _eq_int(metrics.get("events_processed"), 4),
            "expected four reservations",
        )
        return
    builds = result.get("binaries")
    _require(result.get("verdict") == "reproduced" and isinstance(builds, dict), "builds did not reproduce")
    for binary, repo in (("nex", "nexum"), ("comlink", "comlink-client"), ("dag-ctl", "nectere")):
        build = builds.get(binary)
        _require(
            isinstance(build, dict) and build.get("source_revision") == pins[repo],
            f"{binary}: wrong build revision",
        )
        _require(build.get("nexum_revision") == pins["nexum"], f"{binary}: wrong dependency revision")
        _require(
            build.get("verdict") == "reproduced"
            and build.get("files_compared") is True
            and build.get("distinct_signers") is True,
            f"{binary}: incomplete proof",
        )
        digest = build.get("artifact_sha256")
        _require(
            isinstance(digest, str)
            and SHA256_RE.fullmatch(digest) is not None
            and digest == build.get("artifact_sha256_a") == build.get("artifact_sha256_b"),
            f"{binary}: inconsistent build digests",
        )


def load_agent_report(evidence_dir: Path, project: str, pins: dict[str, str]) -> str:
    filename = f"{project}.json"
    raw = read_regular_file(evidence_dir / filename, MAX_JSON_BYTES, filename)
    doc = parse_strict_json_object(raw, filename)
    for key in doc:
        lower = key.lower()
        _require(not (lower in ENVELOPE_KEYS and key != lower), f"{filename}: case-variant key {key!r}")
    _require(doc.get("schema") == REPORT_SCHEMA, f"{filename}: schema must be {REPORT_SCHEMA!r}")
    _require(doc.get("project") == project, f"{filename}: project must equal {project!r}")
    _require(doc.get("status") == "ok", f"{filename}: status must be 'ok', got {doc.get('status')!r}")
    summary = doc.get("summary")
    _require(isinstance(summary, str) and bool(summary.strip()), f"{filename}: summary must be non-empty")
    _require(isinstance(doc.get("result"), dict), f"{filename}: result must be a JSON object")
    check_results(project, doc["result"], pins)
    return sha256_bytes(raw)


def load_evidence_bundle(evidence_dir: Path) -> EvidenceBundle:
    _require(
        not evidence_dir.is_symlink() and evidence_dir.is_dir(),
        "evidence directory does not exist or is not a directory",
    )
    source_shas: dict[str, str] = {}
    file_digests: dict[str, str] = {}
    for project in SOURCE_PROJECTS:
        source_shas[project], file_digests[f"{project}.sha"] = load_git_sha_file(evidence_dir, project)
    for project in REPORT_PROJECTS:
        file_digests[f"{project}.json"] = load_agent_report(evidence_dir, project, source_shas)

    conclusion_digest = sha256_bytes(
        json.dumps(
            {
                "source_revisions": {k: source_shas[k] for k in sorted(source_shas)},
                "required_reports": {
                    f"{p}.json": file_digests[f"{p}.json"]
                    for p in ("comlink-client", "nectere", "nexum", "speculum")
                },
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )

    claims = (
        ClaimSpec(
            "source-nexum",
            f"Pinned nexum source revision {source_shas['nexum']}",
            file_digests["nexum.sha"],
            "release-gate",
            (),
            1.0,
        ),
        ClaimSpec(
            "source-comlink-client",
            f"Pinned comlink-client source revision {source_shas['comlink-client']}",
            file_digests["comlink-client.sha"],
            "release-gate",
            (),
            1.0,
        ),
        ClaimSpec(
            "source-nectere",
            f"Pinned nectere source revision {source_shas['nectere']}",
            file_digests["nectere.sha"],
            "release-gate",
            (),
            1.0,
        ),
        ClaimSpec(
            "capacity-fabrica",
            "Independent Fabrica capacity verification passed (status=ok)",
            file_digests["fabrica.json"],
            "fabrica",
            (),
            0.95,
        ),
        ClaimSpec(
            "test-nexum",
            "Nexum test report passed against pinned nexum revision (status=ok)",
            file_digests["nexum.json"],
            "nexum",
            ("source-nexum",),
            0.95,
        ),
        ClaimSpec(
            "test-comlink-client",
            "Comlink-client test report passed against pinned comlink-client and nexum revisions (status=ok)",
            file_digests["comlink-client.json"],
            "comlink-client",
            ("source-comlink-client", "source-nexum"),
            0.95,
        ),
        ClaimSpec(
            "test-nectere",
            "Nectere test report passed against pinned nectere and nexum revisions (status=ok)",
            file_digests["nectere.json"],
            "nectere",
            ("source-nectere", "source-nexum"),
            0.95,
        ),
        ClaimSpec(
            "build-proof-speculum",
            "Speculum reproducible build proof passed across all pinned source revisions (status=ok)",
            file_digests["speculum.json"],
            "speculum",
            ("source-comlink-client", "source-nectere", "source-nexum"),
            0.98,
        ),
        ClaimSpec(
            CONCLUSION_CLAIM_ID,
            "Release tests and build comparisons passed for the pinned revisions",
            conclusion_digest,
            "release-gate",
            ("build-proof-speculum", "test-comlink-client", "test-nectere", "test-nexum"),
            0.95,
        ),
    )
    return EvidenceBundle(source_shas=source_shas, file_digests=file_digests, claims=claims)


def validate_vestigium_binary(path: Path) -> Path:
    try:
        st = path.stat()
    except OSError as exc:
        raise GateError("vestigium binary does not exist or is unreadable") from exc
    _require(stat.S_ISREG(st.st_mode), "vestigium path must point to an executable regular file")
    _require(os.access(path, os.X_OK), "vestigium binary is not executable")
    return path.resolve()


def run_vestigium(vestigium_bin: Path, args: list[str]) -> dict[str, Any]:
    try:
        proc = subprocess.run(
            [str(vestigium_bin), *args],
            shell=False,
            capture_output=True,
            text=False,
            timeout=SUBPROCESS_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise GateError(f"vestigium {args[0]} timed out") from exc
    except OSError as exc:
        raise GateError(f"failed to execute vestigium {args[0]}: {exc}") from exc
    if proc.returncode != 0:
        err_lines = (
            (proc.stderr or proc.stdout or b"").decode("utf-8", errors="replace").strip().splitlines()
        )
        msg = err_lines[0] if err_lines else f"exit code {proc.returncode}"
        raise GateError(f"vestigium {args[0]} failed (exit {proc.returncode}): {msg}")
    return parse_strict_json_object(proc.stdout, f"vestigium {args[0]} stdout")


def verify_persisted_graph_bytes(
    raw: bytes,
    claims: tuple[ClaimSpec, ...],
    expected_revisions: dict[str, int],
    expected_stale_ids: frozenset[str],
    expected_digests: dict[str, str],
    label: str,
) -> None:
    doc = parse_strict_json_object(raw, label)
    _require(doc.get("schema") == GRAPH_SCHEMA, f"{label}: unexpected persisted schema")
    persisted = doc.get("claims")
    _require(isinstance(persisted, list) and len(persisted) == len(claims), f"{label}: claim count mismatch")
    expected_by_id = {c.claim_id: c for c in claims}
    seen: set[str] = set()
    for claim in persisted:
        _require(isinstance(claim, dict), f"{label}: malformed claim object")
        cid = claim.get("id")
        _require(
            isinstance(cid, str) and cid in expected_by_id and cid not in seen,
            f"{label}: bad claim id {cid!r}",
        )
        seen.add(cid)
        spec = expected_by_id[cid]
        _require(
            _eq_int(claim.get("revision"), expected_revisions[cid]), f"{label}: {cid} revision mismatch"
        )
        _require(claim.get("evidence_sha256") == expected_digests[cid], f"{label}: {cid} digest mismatch")
        _require(claim.get("stale") is (cid in expected_stale_ids), f"{label}: {cid} stale mismatch")
        deps = claim.get("dependencies")
        _require(
            isinstance(deps, list) and sorted(deps) == sorted(spec.dependencies),
            f"{label}: {cid} deps mismatch",
        )
    _require(seen == set(expected_by_id), f"{label}: missing expected claims")


def compute_distinct_digest(original_digest: str) -> str:
    candidate = sha256_bytes(f"release-invalidation-probe:{original_digest}".encode())
    if candidate == original_digest:
        candidate = sha256_bytes(f"release-invalidation-probe-alt:{original_digest}".encode())
    _require(
        bool(SHA256_RE.fullmatch(candidate)) and candidate != original_digest,
        "failed to derive distinct digest",
    )
    return candidate


def verify_fresh_graph(
    vestigium_bin: Path, graph_path: Path, claims: tuple[ClaimSpec, ...], eval_at: str
) -> None:
    expected_by_id = {c.claim_id: c for c in claims}
    stale_doc = run_vestigium(vestigium_bin, ["stale", "-file", str(graph_path), "-at", eval_at])
    _require(_eq_int(stale_doc.get("total_claims"), len(claims)), "fresh graph total_claims mismatch")
    _require(
        _eq_int(stale_doc.get("stale_count"), 0) and stale_doc.get("revalidation_queue") == [],
        "fresh graph has stale claims",
    )

    list_doc = run_vestigium(vestigium_bin, ["list", "-file", str(graph_path), "-at", eval_at])
    listed = list_doc.get("claims")
    _require(
        list_doc.get("schema") == GRAPH_SCHEMA and _eq_int(list_doc.get("count"), len(claims)),
        "fresh list header mismatch",
    )
    _require(isinstance(listed, list) and len(listed) == len(claims), "fresh list missing claims")
    seen: set[str] = set()
    for entry in listed:
        _require(
            isinstance(entry, dict) and isinstance(entry.get("claim"), dict), "malformed fresh list entry"
        )
        claim = entry["claim"]
        cid = claim.get("id")
        _require(
            isinstance(cid, str) and cid in expected_by_id and cid not in seen, f"unexpected claim {cid!r}"
        )
        seen.add(cid)
        spec = expected_by_id[cid]
        _require(entry.get("stale") is False and entry.get("expired") is False, f"{cid} not fresh")
        _require(
            claim.get("stale") is False and _eq_int(claim.get("revision"), 1),
            f"{cid} unexpected revision/stale",
        )
        _require(claim.get("evidence_sha256") == spec.evidence_sha256, f"{cid} digest mismatch")
        deps = claim.get("dependencies")
        _require(
            isinstance(deps, list) and sorted(deps) == sorted(spec.dependencies), f"{cid} deps mismatch"
        )
    _require(seen == set(expected_by_id), "fresh graph missing claims")

    prov = run_vestigium(
        vestigium_bin, ["provenance", "-file", str(graph_path), "-id", CONCLUSION_CLAIM_ID, "-at", eval_at]
    )
    _require(
        prov.get("stale") is False and prov.get("expired") is False and _eq_int(prov.get("depth"), 2),
        "conclusion provenance invalid",
    )
    ancestors = prov.get("ancestors")
    _require(isinstance(ancestors, list), "conclusion provenance missing ancestors")
    ancestor_ids = {a.get("id") for a in ancestors if isinstance(a, dict)}
    _require(ancestor_ids == EXPECTED_CONCLUSION_ANCESTORS, "conclusion ancestors mismatch")


def verify_scratch_invalidation(
    vestigium_bin: Path,
    scratch_path: Path,
    claims: tuple[ClaimSpec, ...],
    probe_digest: str,
    probe_at: str,
) -> dict[str, Any]:
    expected_by_id = {c.claim_id: c for c in claims}
    orig_nexum = expected_by_id[NEXUM_CLAIM_ID]

    rev = run_vestigium(
        vestigium_bin,
        [
            "revise",
            "-file",
            str(scratch_path),
            "-id",
            NEXUM_CLAIM_ID,
            "-sha256",
            probe_digest,
            "-at",
            probe_at,
        ],
    )
    rev_claim = rev.get("claim")
    _require(
        isinstance(rev_claim, dict) and rev_claim.get("id") == NEXUM_CLAIM_ID, "revise returned wrong claim"
    )
    _require(
        _eq_int(rev.get("previous_revision"), 1) and _eq_int(rev_claim.get("revision"), 2),
        "nexum revision did not advance 1->2",
    )
    _require(
        rev.get("previous_evidence_sha256") == orig_nexum.evidence_sha256, "revise previous digest mismatch"
    )
    _require(
        rev_claim.get("evidence_sha256") == probe_digest and probe_digest != orig_nexum.evidence_sha256,
        "probe digest not applied",
    )
    _require(
        rev_claim.get("statement") == orig_nexum.statement and rev_claim.get("author") == orig_nexum.author,
        "non-digest metadata altered",
    )
    _require(rev_claim.get("stale") is False, "revised source-nexum must stay fresh")
    rev_inv = rev.get("invalidated_dependents")
    _require(
        isinstance(rev_inv, list)
        and len(rev_inv) == len(EXPECTED_AFFECTED_IDS)
        and set(rev_inv) == EXPECTED_AFFECTED_IDS,
        "invalidated_dependents mismatch",
    )

    stale_doc = run_vestigium(vestigium_bin, ["stale", "-file", str(scratch_path), "-at", probe_at])
    queue = stale_doc.get("revalidation_queue")
    _require(
        _eq_int(stale_doc.get("total_claims"), len(claims))
        and _eq_int(stale_doc.get("stale_count"), len(EXPECTED_AFFECTED_IDS)),
        "scratch stale count mismatch",
    )
    _require(
        isinstance(queue, list) and len(queue) == len(EXPECTED_AFFECTED_IDS),
        "scratch revalidation_queue length mismatch",
    )

    queue_ids: list[str] = []
    compact_queue: list[dict[str, Any]] = []
    for idx, item in enumerate(queue, start=1):
        _require(isinstance(item, dict) and isinstance(item.get("claim_id"), str), "malformed queue item")
        cid = item["claim_id"]
        _require(
            _eq_int(item.get("priority"), idx) and item.get("expired") is False,
            f"{cid} invalid priority/expiry",
        )
        reasons = item.get("reasons")
        _require(isinstance(reasons, list) and bool(reasons), f"{cid} missing stale reasons")
        for r in reasons:
            _require(
                isinstance(r, dict)
                and r.get("source_id") == NEXUM_CLAIM_ID
                and r.get("kind") in {"upstream_revised", "upstream_stale"},
                f"{cid} unexpected stale reason",
            )
        blocking = item.get("blocking_dependencies")
        _require(isinstance(blocking, list), f"{cid} missing blocking_dependencies")
        if cid == CONCLUSION_CLAIM_ID:
            _require(
                _eq_int(item.get("depth"), 2) and set(blocking) == EXPECTED_DIRECT_AFFECTED_IDS,
                "conclusion queue metadata mismatch",
            )
        else:
            _require(
                _eq_int(item.get("depth"), 1) and blocking == [],
                f"direct dependent {cid} queue metadata mismatch",
            )
        queue_ids.append(cid)
        compact_queue.append(
            {
                "priority": idx,
                "claim_id": cid,
                "depth": item["depth"],
                "blocking_dependencies": blocking,
                "reasons": [
                    {"kind": r["kind"], "source_id": r["source_id"], "via_id": r.get("via_id", "")}
                    for r in reasons
                ],
            }
        )
    _require(
        set(queue_ids) == EXPECTED_AFFECTED_IDS and queue_ids[-1] == CONCLUSION_CLAIM_ID,
        "queue order mismatch",
    )

    list_doc = run_vestigium(vestigium_bin, ["list", "-file", str(scratch_path), "-at", probe_at])
    listed = list_doc.get("claims")
    _require(
        _eq_int(list_doc.get("count"), len(claims))
        and isinstance(listed, list)
        and len(listed) == len(claims),
        "scratch list count mismatch",
    )
    stale_ids: set[str] = set()
    fresh_ids: set[str] = set()
    for entry in listed:
        _require(
            isinstance(entry, dict) and isinstance(entry.get("claim"), dict), "malformed scratch list entry"
        )
        claim = entry["claim"]
        cid = claim.get("id")
        _require(
            isinstance(cid, str) and cid in expected_by_id and entry.get("expired") is False,
            f"bad scratch claim {cid!r}",
        )
        _require(isinstance(entry.get("stale"), bool), f"{cid} non-boolean stale flag")
        (stale_ids if entry["stale"] else fresh_ids).add(cid)
        if cid != NEXUM_CLAIM_ID:
            spec = expected_by_id[cid]
            _require(
                _eq_int(claim.get("revision"), 1) and claim.get("evidence_sha256") == spec.evidence_sha256,
                f"non-target claim {cid} mutated",
            )
    _require(stale_ids == EXPECTED_AFFECTED_IDS, "scratch stale claim set mismatch")
    _require(fresh_ids == ({NEXUM_CLAIM_ID} | EXPECTED_UNAFFECTED_IDS), "scratch fresh claim set mismatch")

    prov = run_vestigium(
        vestigium_bin,
        ["provenance", "-file", str(scratch_path), "-id", CONCLUSION_CLAIM_ID, "-at", probe_at],
    )
    _require(
        prov.get("stale") is True and prov.get("expired") is False,
        "conclusion provenance not stale after revision",
    )
    prov_reasons = prov.get("stale_reasons")
    _require(
        isinstance(prov_reasons, list) and bool(prov_reasons), "conclusion provenance missing stale_reasons"
    )
    _require(
        all(isinstance(r, dict) and r.get("source_id") == NEXUM_CLAIM_ID for r in prov_reasons),
        "conclusion reason source mismatch",
    )

    scratch_bytes = read_regular_file(scratch_path, MAX_JSON_BYTES, "scratch-memory.json")
    verify_persisted_graph_bytes(
        scratch_bytes,
        claims,
        {c.claim_id: (2 if c.claim_id == NEXUM_CLAIM_ID else 1) for c in claims},
        EXPECTED_AFFECTED_IDS,
        {c.claim_id: (probe_digest if c.claim_id == NEXUM_CLAIM_ID else c.evidence_sha256) for c in claims},
        "scratch-memory.json",
    )
    return {
        "revised_claim_id": NEXUM_CLAIM_ID,
        "previous_revision": 1,
        "revised_revision": 2,
        "previous_evidence_sha256": orig_nexum.evidence_sha256,
        "revised_evidence_sha256": probe_digest,
        "affected_claim_ids": queue_ids,
        "unaffected_claim_ids": sorted(EXPECTED_UNAFFECTED_IDS),
        "revalidation_queue": compact_queue,
    }


def atomic_write_bytes(target: Path, data: bytes) -> None:
    _require(not target.is_symlink(), f"refusing to overwrite symlink output target {target.name}")
    _require(not (target.exists() and target.is_dir()), f"output target {target.name} is a directory")
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=target.parent, prefix=f".{target.name}.tmp-", delete=False
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise GateError(f"failed to write {target.name}") from exc


def execute_gate(
    vestigium_path: Path,
    evidence_dir: Path,
    out_dir: Path,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    vestigium_bin = validate_vestigium_binary(vestigium_path)
    bundle = load_evidence_bundle(evidence_dir)
    _require(
        not out_dir.is_symlink() and (not out_dir.exists() or out_dir.is_dir()),
        "output path is not a directory",
    )
    if out_dir.exists():
        for name in ("memory.json", "vestigium.json"):
            candidate = out_dir / name
            _require(not candidate.is_symlink(), f"refusing to overwrite symlink output target {name}")
            _require(not candidate.exists() or candidate.is_file(), f"invalid output target {name}")

    created_dt = (now_utc or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    created_at = format_rfc3339_utc(created_dt)
    probe_at = format_rfc3339_utc(created_dt + timedelta(minutes=1))
    expiry_at = format_rfc3339_utc(created_dt + timedelta(hours=24))
    fresh_revisions = {c.claim_id: 1 for c in bundle.claims}
    fresh_digests = {c.claim_id: c.evidence_sha256 for c in bundle.claims}

    with tempfile.TemporaryDirectory(prefix="release-claims-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        fresh_graph = tmp_dir / "memory.json"
        scratch_graph = tmp_dir / "scratch-memory.json"

        for spec in bundle.claims:
            add_args = [
                "add",
                "-file",
                str(fresh_graph),
                "-id",
                spec.claim_id,
                "-statement",
                spec.statement,
                "-sha256",
                spec.evidence_sha256,
                "-author",
                spec.author,
                "-confidence",
                f"{spec.confidence:.2f}",
                "-expiry",
                expiry_at,
                "-at",
                created_at,
            ]
            if spec.dependencies:
                add_args.extend(["-deps", ",".join(spec.dependencies)])
            added = run_vestigium(vestigium_bin, add_args)
            _require(
                added.get("id") == spec.claim_id and added.get("evidence_sha256") == spec.evidence_sha256,
                f"add mismatch for {spec.claim_id}",
            )
            _require(
                _eq_int(added.get("revision"), 1) and added.get("stale") is False,
                f"add non-fresh for {spec.claim_id}",
            )

        verify_fresh_graph(vestigium_bin, fresh_graph, bundle.claims, created_at)
        fresh_bytes = read_regular_file(fresh_graph, MAX_JSON_BYTES, "memory.json")
        verify_persisted_graph_bytes(
            fresh_bytes, bundle.claims, fresh_revisions, frozenset(), fresh_digests, "memory.json"
        )
        fresh_sha256 = sha256_bytes(fresh_bytes)

        scratch_graph.write_bytes(fresh_bytes)
        probe_digest = compute_distinct_digest(bundle.file_digests["nexum.sha"])
        probe_result = verify_scratch_invalidation(
            vestigium_bin, scratch_graph, bundle.claims, probe_digest, probe_at
        )
        _require(
            read_regular_file(fresh_graph, MAX_JSON_BYTES, "memory.json") == fresh_bytes,
            "fresh graph modified during scratch probe",
        )

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise GateError("failed to create output directory") from exc

    out_memory = out_dir / "memory.json"
    out_report = out_dir / "vestigium.json"
    atomic_write_bytes(out_memory, fresh_bytes)
    verify_fresh_graph(vestigium_bin, out_memory, bundle.claims, created_at)
    _require(
        sha256_bytes(read_regular_file(out_memory, MAX_JSON_BYTES, "memory.json")) == fresh_sha256,
        "persisted memory.json digest changed",
    )

    affected_ids = probe_result["affected_claim_ids"]
    unaffected_ids = probe_result["unaffected_claim_ids"]
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "project": "vestigium",
        "status": "ok",
        "summary": (
            f"Verified {len(bundle.claims)} fresh release claims in memory.json. "
            f"Revising {NEXUM_CLAIM_ID} digest in scratch copy invalidated {len(affected_ids)} "
            f"affected claims ({', '.join(affected_ids)}) while keeping {len(unaffected_ids)} "
            f"unrelated claims fresh ({', '.join(unaffected_ids)})."
        ),
        "result": {
            "evaluated_at": created_at,
            "probe_evaluated_at": probe_at,
            "expiry": expiry_at,
            "graph_file": "memory.json",
            "graph_schema": GRAPH_SCHEMA,
            "graph_sha256": fresh_sha256,
            "graph_bytes": len(fresh_bytes),
            "total_claims": len(bundle.claims),
            "stale_before_revision": 0,
            "original_graph_preserved": True,
            "source_revisions": {k: bundle.source_shas[k] for k in sorted(bundle.source_shas)},
            "evidence_digests": {k: bundle.file_digests[k] for k in sorted(bundle.file_digests)},
            **probe_result,
        },
    }
    atomic_write_bytes(out_report, (json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    return report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build and verify an offline Vestigium release evidence claim graph."
    )
    parser.add_argument("--vestigium", required=True, type=Path, help="Path to vestigium CLI binary")
    parser.add_argument("--evidence", required=True, type=Path, help="Directory with release evidence files")
    parser.add_argument(
        "--out", required=True, type=Path, help="Output directory for memory.json and vestigium.json"
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        execute_gate(args.vestigium, args.evidence, args.out)
    except GateError as exc:
        print(f"release_claims: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
