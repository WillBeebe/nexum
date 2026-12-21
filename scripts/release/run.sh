#!/usr/bin/env bash
# Run locally on trusted sources. No tag, push, or external review.
set -euo pipefail
umask 077
if [[ $# != 6 ]]; then
  echo "Usage: $0 REPOS TOOLS NEW_DIRECTORY NEXUM_REV COMLINK_REV NECTERE_REV" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd -P)
nexum_root=$(cd "$here/../.." && pwd -P)
repos=$(cd "$1" && pwd -P)
tools=$(cd "$2" && pwd -P)
for tool in fabrica speculum vestigium legatus; do
  [[ -x "$tools/$tool" ]] || { echo "Missing executable: $tool" >&2; exit 1; }
done
mkdir -- "$3"
cd "$3"
base=$(pwd -P)
mkdir builds check evidence scratch scratch/bin
export GOWORK=off GOPROXY=off GOENV=off GOTOOLCHAIN=local GOMAXPROCS=2
export GOFLAGS="-mod=readonly -p=2 -buildvcs=false"

for helper in collect compare_builds release_claims; do
  (cd "$nexum_root" && go build -o "$base/scratch/bin/$helper" "./scripts/release/cmd/$helper")
done

# This is a plan. The Go settings limit parallelism per process.
start=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
cat > inventory.json <<'JSON'
{"machines":[{"id":"local","cpu_milli":6000,"memory_mib":8192,"cost":{"base_per_sec":1}}],"default_packing":"best_fit","total_budget":30000}
JSON
cat > trace.json <<JSON
{"name":"nexum-release","start_time":"$start","events":[
  {"at_sec":0,"action":"reserve","request":{"request_id":"nexum-tests","owner":"release","cpu_milli":2000,"memory_mib":2560,"duration_seconds":5400,"max_budget":5500}},
  {"at_sec":0,"action":"reserve","request":{"request_id":"downstream-tests","owner":"release","cpu_milli":2000,"memory_mib":2560,"duration_seconds":5400,"max_budget":5500}},
  {"at_sec":0,"action":"reserve","request":{"request_id":"build-a","owner":"release","cpu_milli":1000,"memory_mib":1536,"duration_seconds":5400,"max_budget":5500}},
  {"at_sec":0,"action":"reserve","request":{"request_id":"build-b","owner":"release","cpu_milli":1000,"memory_mib":1536,"duration_seconds":5400,"max_budget":5500}}
]}
JSON
"$tools/fabrica" simulate --inventory inventory.json --trace trace.json --strict > evidence/fabrica.json

resolve_revision() {
  git -C "$repos/$1" rev-parse --verify --end-of-options "$2^{commit}" > "evidence/$1.sha"
}
resolve_revision nexum "$4"
resolve_revision comlink "$5"
resolve_revision nectere "$6"

# A local Go replacement reports "(devel)" to Nectere's signed extension
# checks. For a tagged release, require the selected module to be byte-for-byte
# equal to the exported kernel and keep its published version intact.
case "${NEXUM_NECTERE_MODULE:-candidate}" in
  candidate|published) ;;
  *) echo 'NEXUM_NECTERE_MODULE must be candidate or published' >&2; exit 2 ;;
esac
prepare_sources() {
  local dir=$1 mod
  for mod in nexum comlink nectere; do
    mkdir -p "$dir/$mod"
    git -C "$repos/$mod" archive "$(cat "$base/evidence/$mod.sha")" | tar -xf - -C "$dir/$mod"
    if [[ "$mod" == nectere && ${NEXUM_NECTERE_MODULE:-candidate} == published ]]; then
      (cd "$dir/$mod"
       go mod verify
       resolved=$(go list -m -f '{{if not .Replace}}{{.Dir}}{{end}}' github.com/WillBeebe/nexum/v3)
       test -n "$resolved"
       diff -qr "$dir/nexum" "$resolved")
    elif [[ "$mod" != nexum ]]; then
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
    comlink) echo comlink ;;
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
    if [[ "$mod" == nectere && ${NEXUM_NECTERE_MODULE:-candidate} == published ]]; then
      (cd check/nectere && go list -m -f 'published={{.Path}}@{{.Version}} {{.Sum}}' github.com/WillBeebe/nexum/v3)
    elif [[ "$mod" != nexum ]]; then
      echo 'go mod edit -replace=github.com/WillBeebe/nexum/v3=../nexum'
    fi
    echo "CGO_ENABLED=0 GOWORK=off GOENV=off GOPROXY=off GOTOOLCHAIN=local GOMAXPROCS=1 go build -mod=readonly -p=1 -trimpath -buildvcs=false -ldflags=-buildid= ./cmd/$name"
  } > "builds/$name/recipe.txt"
done

build_pair_member() (
  lane=$1
  src="$base/scratch/src-$lane"
  export CGO_ENABLED=0 GOMAXPROCS=1 GOFLAGS='' GOCACHE="$base/scratch/cache-$lane"
  prepare_sources "$src"
  key="$base/scratch/signer-$lane.json"
  trap 'rm -f "$key"' EXIT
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
  # This directory and its ancestors are private. Test fixtures request
  # exact permissions (including deliberately non-private modes).
  umask 022
  for project_name in "$@"; do
    cd "$base/check/$project_name"
    prefix="$base/evidence/$project_name"
    date -u > "$prefix.started"
    modfile=go.mod
    if [[ "$project_name" == nectere && ${NEXUM_NECTERE_MODULE:-candidate} == candidate ]]; then modfile=../nectere.mod; fi
    go vet -modfile="$modfile" ./... > "$prefix.vet" 2>&1
    echo 0 > "$prefix.vet.exit"
    if [[ "$project_name" == comlink ]]; then
      go test -modfile="$modfile" -race -timeout 10m -count=1 -json ./adapter/... > "$prefix.adapter"
      echo 0 > "$prefix.adapter.exit"
    elif [[ "$project_name" == nectere ]]; then
      go test -modfile="$modfile" -race -tags=nexum_integration -count=1 -v \
        -run '^TestNexumRequiredMethods$' ./internal/swarm > "$prefix.handoff" 2>&1
      echo 0 > "$prefix.handoff.exit"
    fi
    go test -modfile="$modfile" -race -timeout 90m -count=1 ./... > "$prefix.log" 2>&1
    echo 0 > "$prefix.test.exit"
    date -u > "$prefix.ended"
    "$base/scratch/bin/collect" "$base" "$project_name" > "$prefix.json"
  done
)

build_pair_member a & a=$!
build_pair_member b & b=$!
run_tests nexum & core=$!
run_tests comlink nectere & downstream=$!
failed=0
for pid in "$a" "$b" "$core" "$downstream"; do
  wait "$pid" || failed=1
done
if [[ $failed != 0 ]]; then
  echo "A build or test failed. Inspect the output and evidence logs." >&2
  exit 1
fi

"$base/scratch/bin/compare_builds" --root builds --speculum "$tools/speculum" --out evidence/speculum.json >/dev/null
"$base/scratch/bin/release_claims" --vestigium "$tools/vestigium" --evidence evidence --out graph
"$tools/legatus" render -strict -title 'Nexum release checks' -out index.html \
  evidence/{nexum,comlink,nectere,speculum,fabrica}.json graph/vestigium.json
echo "$base/index.html"
