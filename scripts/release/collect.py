#!/usr/bin/env python3
"""Translate an isolated run's test logs and exit codes to a release report."""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from release_claims import SOURCE_PROJECTS, GateError, check_results, load_git_sha_file


def report(base: Path, name: str) -> dict:
    evidence = base / "evidence"
    checkout = base / "check" / name
    pins = {p: load_git_sha_file(evidence, p)[0] for p in SOURCE_PROJECTS}

    def read(suffix):
        return (evidence / f"{name}.{suffix}").read_bytes()

    def passed(stage):
        if read(stage + ".exit").strip() != b"0":
            raise GateError(f"{name} failed {stage}")
        return 0

    def go(*args):
        if name == "nectere" and args[0] == "list":
            args = ("list", "-modfile=../nectere.mod", *args[1:])
        return subprocess.check_output(
            ["go", *args],
            cwd=checkout,
            env=dict(os.environ, GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local", GOFLAGS="-mod=readonly"),
            text=True,
        ).strip()

    if name != "nexum":
        dependency = go("list", "-m", "-f", "{{.Dir}}", "github.com/WillBeebe/nexum/v3")
        if not dependency or not Path(dependency).samefile(base / "check" / "nexum"):
            raise GateError(f"{name} does not use the selected Nexum checkout")

    log = read("log")
    packages = go("list", "-race", "./...").splitlines()
    tested = re.findall(rb"^ok[ \t]+(\S+)[ \t]+[0-9.]+s[ \t]*$", log, re.M)
    empty = re.findall(rb"^\?[ \t]+(\S+)[ \t]+\[no test files\][ \t]*$", log, re.M)
    if sorted(p.decode() for p in tested + empty) != sorted(packages):
        raise GateError(f"{name} has missing, duplicate or failed packages")
    if re.search(rb"^(?:FAIL\b|panic:|WARNING: DATA RACE|--- FAIL:)", log, re.M):
        raise GateError(f"{name} test failure in log")

    result = {
        "source_revision": pins[name],
        "nexum_revision": pins["nexum"],
        "go": go("version"),
        "module_file": "../nectere.mod" if name == "nectere" else "go.mod",
        "started": read("started").decode().strip(),
        "finished": read("ended").decode().strip(),
        "vet_exit": passed("vet"),
        "test_exit": passed("test"),
        "race": True,
        "tested_packages": len(tested),
        "packages_without_tests": len(empty),
        "test_log_sha256": hashlib.sha256(log).hexdigest(),
        "vet_log_sha256": hashlib.sha256(read("vet")).hexdigest(),
    }
    summary = f"Go vet passed. Race tests passed in {len(tested)} packages at {pins[name][:8]}."
    if name != "nexum":
        summary += f" Tested against Nexum {pins['nexum'][:8]}."
    if name == "comlink-client":
        output = read("python")
        count = re.search(rb"^Ran ([0-9]+) tests? in .+?\n\s*OK\s*\Z", output, re.M)
        if not count or b"ResourceWarning" in output:
            raise GateError("Comlink requires the complete Python suite with no skips or resource warnings")
        n = int(count[1])
        result.update(
            python_exit=passed("python"),
            python_tests=n,
            python_log_sha256=hashlib.sha256(output).hexdigest(),
        )
        summary += f" All {n} Python tests passed."
    check_results(name, result, pins)
    return {
        "schema": "agent-report/v1",
        "project": name,
        "status": "ok",
        "summary": summary,
        "result": result,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("project", choices=SOURCE_PROJECTS)
    args = parser.parse_args()
    try:
        print(json.dumps(report(args.run.resolve(), args.project), indent=2))
    except (OSError, ValueError, GateError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
