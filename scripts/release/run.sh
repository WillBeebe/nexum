#!/usr/bin/env bash
# Run locally on trusted sources. No tag, push, or external review.
set -euo pipefail
umask 077
if [[ $# != 6 ]]; then
  echo "Usage: $0 REPOS TOOLS NEW_DIRECTORY NEXUM_REV COMLINK_REV NECTERE_REV" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd -P)
repos=$(cd "$1" && pwd -P)
tools=$(cd "$2" && pwd -P)
for tool in fabrica speculum vestigium legatus; do
  [[ -x "$tools/$tool" ]] || { echo "Missing executable: $tool" >&2; exit 1; }
done
python3 -B -c 'import sys, importlib.metadata as m; sys.exit(0 if sys.version_info >= (3,11) and m.version("github-copilot-sdk") else 1)'
mkdir -- "$3"
cd "$3"
base=$(pwd -P)
mkdir builds check evidence scratch
export GOWORK=off GOPROXY=off GOENV=off GOTOOLCHAIN=local GOMAXPROCS=2
export GOFLAGS="-mod=readonly -p=2" PYTHONDONTWRITEBYTECODE=1

# This is a plan. The Go settings limit parallelism per process.
python3 - <<'PY'
from datetime import datetime, UTC
import json
from pathlib import Path
start = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
machine = {"id":"local","cpu_milli":6000,"memory_mib":8192,"cost":{"base_per_sec":1}}
inventory = {"machines":[machine],"default_packing":"best_fit","total_budget":30000}
trace = {"name":"nexum-release","start_time":start,"events":[]}
for name, cpu, mem in [("nexum-tests",2000,2560), ("downstream-tests",2000,2560),
                       ("build-a",1000,1536), ("build-b",1000,1536)]:
    request = {"request_id":name,"owner":"release","cpu_milli":cpu,"memory_mib":mem,
               "duration_seconds":5400,"max_budget":5500}
    trace["events"].append({"at_sec":0,"action":"reserve","request":request})
Path("inventory.json").write_text(json.dumps(inventory))
Path("trace.json").write_text(json.dumps(trace))
PY
"$tools/fabrica" simulate --inventory inventory.json --trace trace.json --strict > evidence/fabrica.json

resolve_revision() {
  git -C "$repos/$1" rev-parse --verify --end-of-options "$2^{commit}" > "evidence/$1.sha"
}
resolve_revision nexum "$4"
resolve_revision comlink-client "$5"
resolve_revision nectere "$6"

prepare_sources() {
  local dir=$1 mod
  for mod in nexum comlink-client nectere; do
    mkdir -p "$dir/$mod"
    git -C "$repos/$mod" archive "$(cat "$base/evidence/$mod.sha")" | tar -xf - -C "$dir/$mod"
    if [[ "$mod" != nexum ]]; then
      (cd "$dir/$mod"
       modfile=go.mod
       # The Nectere test suite scans the entire source tree for local replacements.
       if [[ "$dir" == "$base/check" && "$mod" == nectere ]]; then
         cp go.mod ../nectere.mod
         cp go.sum ../nectere.sum
         modfile=../nectere.mod
       fi
       go mod edit -modfile="$modfile" -replace=github.com/WillBeebe/nexum/v3=../nexum
       test "$(go list -modfile="$modfile" -m -f '{{.Dir}}' github.com/WillBeebe/nexum/v3)" = "$dir/nexum")
    fi
  done
}
prepare_sources "$base/check"

project() {
  case "$1" in
    nex) echo nexum ;;
    comlink) echo comlink-client ;;
    dag-ctl) echo nectere ;;
    *) return 1 ;;
  esac
}
for name in nex comlink dag-ctl; do
  mod=$(project "$name")
  mkdir "builds/$name"
  cp "evidence/$mod.sha" "builds/$name/revision.txt"
  {
    printf 'toolchain=%s\nmodule=%s\nrevision=%s\nnexum=%s\n' "$(go version)" "$mod" "$(cat "evidence/$mod.sha")" "$(cat evidence/nexum.sha)"
    if [[ "$mod" != nexum ]]; then echo 'go mod edit -replace=github.com/WillBeebe/nexum/v3=../nexum'; fi
    echo "CGO_ENABLED=0 GOWORK=off GOENV=off GOPROXY=off GOTOOLCHAIN=local GOMAXPROCS=1 go build -mod=readonly -p=1 -trimpath -buildvcs=false -ldflags=-buildid= ./cmd/$name"
  } > "builds/$name/recipe.txt"
done

build_pair_member() (
  lane=$1
  src="$base/scratch/src-$lane"
  export CGO_ENABLED=0 GOMAXPROCS=1 GOFLAGS='' GOCACHE="$base/scratch/cache-$lane"
  prepare_sources "$src"
  key="$base/scratch/signer-$lane.json"
  trap 'python3 -c "import pathlib,sys; pathlib.Path(sys.argv[1]).unlink(missing_ok=True)" "$key"' EXIT
  "$tools/speculum" keygen --out-private "$key" --out-public "$base/builds/$lane.pub.json" --label "local-build-$lane" >/dev/null
  for name in nex comlink dag-ctl; do
    cd "$src/$(project "$name")"
    dst="$base/builds/$name/$lane"
    mkdir "$dst"
    cp "$base/builds/$lane.pub.json" "$dst/public.json"
    go build -mod=readonly -p=1 -trimpath -buildvcs=false -ldflags=-buildid= -o "$dst/artifact" "./cmd/$name"
    "$tools/speculum" attest --key "$key" --artifact "$dst/artifact" --artifact-name "$name" \
      --source-revision "$(cat "$dst/../revision.txt")" --recipe-file "$dst/../recipe.txt" --out "$dst/attestation.json" >/dev/null
  done
)

run_tests() (
  for project_name in "$@"; do
    cd "$base/check/$project_name"
    prefix="$base/evidence/$project_name"
    date -u > "$prefix.started"
    modfile=go.mod
    if [[ "$project_name" == nectere ]]; then modfile=../nectere.mod; fi
    go vet -modfile="$modfile" ./... > "$prefix.vet" 2>&1
    echo 0 > "$prefix.vet.exit"
    if [[ "$project_name" == comlink-client ]]; then
      PYTHONPATH=python python3 -W error::ResourceWarning -m unittest discover -s tests > "$prefix.python" 2>&1
      echo 0 > "$prefix.python.exit"
    fi
    go test -modfile="$modfile" -race -timeout 90m -count=1 ./... > "$prefix.log" 2>&1
    echo 0 > "$prefix.test.exit"
    date -u > "$prefix.ended"
    python3 "$here/collect.py" "$base" "$project_name" > "$prefix.json"
  done
)

build_pair_member a & a=$!
build_pair_member b & b=$!
run_tests nexum & core=$!
run_tests comlink-client nectere & downstream=$!
failed=0
for pid in "$a" "$b" "$core" "$downstream"; do
  wait "$pid" || failed=1
done
if [[ $failed != 0 ]]; then
  echo "A build or test failed. Inspect the output and evidence logs." >&2
  exit 1
fi

python3 "$here/compare_builds.py" --root builds --speculum "$tools/speculum" --out evidence/speculum.json >/dev/null
python3 "$here/release_claims.py" --vestigium "$tools/vestigium" --evidence evidence --out graph
"$tools/legatus" render -strict -title 'Nexum release checks' -out index.html \
  evidence/{nexum,comlink-client,nectere,speculum,fabrica}.json graph/vestigium.json
echo "$base/index.html"
