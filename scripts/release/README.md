# Checking a Nexum release

Run one candidate against Comlink and Nectere before tagging it. The runner
creates a new local directory, resolves the three Git revisions to commits
and uses `git archive` to export each tree. Changes in the working directories
stay out of the run. By default both consumers resolve
Nexum through a temporary `replace` directive. For Nectere tests this lives
in an alternate module file outside the exported source tree so the repository
scan can verify the original `go.mod`. No repository checkout is edited.

## Prepare a trusted machine

Use Bash, Git, tar and Go 1.26 or newer with race support. Select Comlink
with the native Go adapter and Nectere with its tagged Nexum handoff test.
The test runner executes code from all three revisions.
Review them first and use a host that permits test loopback
connections. Go downloads are disabled during the run.

Place these projects in sibling directories under `$repos` and use the
versions you intend to check. Download modules for your target revisions
before going offline. This example assumes the checkouts already point at
those versions.

```sh
set -e
repos=$(cd .. && pwd)
tools=$(mktemp -d)
for project in nexum comlink nectere; do
  (cd "$repos/$project" && GOWORK=off go mod download)
done
for tool in speculum vestigium fabrica legatus; do
  (cd "$repos/$tool" && GOWORK=off go build -o "$tools/$tool" "./cmd/$tool")
done
```

From Nexum, run the checks using a new output directory. Pass tags or full
commit IDs in place of `HEAD` to select specific revisions.

```sh
out=$(mktemp -d)/release
bash scripts/release/run.sh "$repos" "$tools" "$out" HEAD HEAD HEAD
```

### Test a published Nexum dependency

The local replacement used in a candidate rehearsal appears to Go as
`(devel)`. Signed Nectere extensions require a released Nexum version.
When Nectere already pins the exact kernel release, run with
`NEXUM_NECTERE_MODULE=published` and an installed `diff` utility.

```sh
NEXUM_NECTERE_MODULE=published bash scripts/release/run.sh "$repos" "$tools" "$out" v3.7.0 v1.6.0 "$nectere_rev"
```

This mode uses the checked-in Nectere module files for tests and both builds.
It rejects a replaced Nexum dependency. Each lane runs `go mod verify` and
compares the resolved module tree with the Git export before continuing.
The collector repeats the comparison and records the selected version and
module checksum. This requires identical file inventories, including docs.
Comlink keeps its temporary replacement.

## Read the result

Open `index.html` only after the command succeeds. The runner never publishes
a tag or a release. Verify the candidate commit and its CI independently
before publishing. After tagging, test the published module with the local
replacement removed.

- **Fabrica** models the four jobs against an example budget of six CPU cores
  and 8 GiB of RAM. A denied reservation stops the run. Go limits parallelism
  per process. The model supplies no operating system resource isolation.
- **Go** reports in `evidence/` include revision pins, counts and
  log digests. Each Go package has a 90-minute timeout to accommodate
  cryptographic tests under the race detector on slower machines. The collector checks package coverage against `go list -race`
  and rejects failed, cached or incomplete test output. Comlink’s adapter suite
  must pass without skips. The tagged Nectere handoff must pass the
  reproduction, aggregation and counterexample cases exactly once. Each
  report records the digest of its additional test log. The runner keeps
  the output directory private and uses a 022 mask in the test subshells
  so deliberately permissive file fixtures retain the requested modes.
- **Speculum** checks both files and attestations against the revision,
  recipe and public keys for each command. Two builds use separate source
  trees, caches and ephemeral signing keys on one host. This tests local
  reproducibility. An operator controlling the host controls both signers.
- **Vestigium** records the claims in `graph/memory.json` and changes the
  Nexum input in a disposable copy. Exactly the three test claims, the build
  proof and the conclusion must become stale. The original graph stays
  intact. The 24-hour claim expiry applies to reuse decisions. Use the
  evaluation time in `graph/vestigium.json` to inspect the historical result.
- **Legatus** renders the six reports. The dashboard is a local summary.
  Keep the original evidence and independently retain the pins for later
  verification. Reports from an untrusted directory can be replaced together.

If the command fails, inspect the logs under `evidence/` and use a fresh
directory for the next run. Keep the entire run private by default. It
contains source trees, caches, logs and binaries. A forced shutdown can
also leave temporary signing keys in `scratch/`.

## Recheck a completed run

The comparison command returns 0 for three matches, 1 for unverifiable
evidence, 2 for a signed difference, and 3 for missing input. Inspect the
individual verdicts when several checks fail. Run the following from Nexum
with the same tool versions and the original pins.

```sh
review=$(mktemp -d)
go run ./scripts/release/cmd/compare_builds --speculum "$tools/speculum" \
  --root "$out/builds" --out "$review/speculum.json"
cmp "$out/evidence/speculum.json" "$review/speculum.json"
go run ./scripts/release/cmd/release_claims --vestigium "$tools/vestigium" \
  --evidence "$out/evidence" --out "$review/graph"
```

The second command checks the saved comparison. Rebuilding the graph gives
it a new evaluation time. It does not rerun the tests.

Pure claim-verdict and build-comparison policies live in `scripts/release/policy.fari`
and compile to `scripts/release/policy_fari_gen.go` via `faric go -package release`.

## Test the runner

```sh
VESTIGIUM="$tools/vestigium" LEGATUS="$tools/legatus" \
  go test -v ./scripts/release/...
```

The real-binary Vestigium CLI integration test skips when `VESTIGIUM` is unset or absent.
