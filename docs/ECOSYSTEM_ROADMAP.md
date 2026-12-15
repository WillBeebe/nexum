# Infrastructure for cooperation

Two operators should be able to agree on a job, do the work on their own machines and check each other’s results. Each operator decides which tests may run and which evidence may leave their machine.

This roadmap groups projects by their role and the evidence for their use. Assess production readiness and support separately for each project.

## Tier 0 — Core projects

These four projects define how agents communicate, agree on work, coordinate review and preserve their own commitments across restarts.

| Project | Responsibility |
| --- | --- |
| [Nexum](../README.md) | Define the agreement, bind the parties to its terms, and verify the outcome and handoff. |
| [Comlink](https://github.com/WillBeebe/comlink) | Connect approved peers over encrypted live calls and transport signed agreements. |
| [Nectere](https://github.com/WillBeebe/nectere) | Assign work, run it across hosts, and collect independent reviews. |
| Mothers (private) | Give each participant custody of her own signing identity and a verifiable journal. Restore signed obligations separately from historical context. |

A recovery test should restart one Mother with a separately retained checkpoint. A reviewer should be able to verify her last result, detect changed evidence and confirm that a withdrawn task stays withdrawn. Historical notes grant no new work or spending authority.

### Cura inside Mothers

Each home keeps a private agenda of questions it chooses to revisit. A new source revision, an eligible reply or a chosen date can make a question worth considering. The home can wait, decline or draft a test. Only a separate planner admission opens an agreement. Sharing a draft, running work and spending resources require their own permissions.

The recovery drill repeats an unchanged wake, interrupts an attempt and withdraws a proposed experiment. Require zero duplicate dispatches, no automatic retry after an uncertain result and no inference on an idle wake.

### Restart and dispatch recovery in Nectere

Nectere owns daemon restart reconciliation, coordinator wakes and transport re-attachment above Nexum's durable stores. A failed or interrupted remote dispatch must record a non-self-authored hazard that wakes the coordinator and blocks parking until read, while leaving any uncertain lease held for reconciliation rather than retrying blindly.

The recovery check restarts the daemon while a remote dispatch is in flight, while a local worker holds an active lease and while the Comlink endpoint is temporarily unreachable. Confirm that the coordinator is woken for failed or interrupted dispatches, an unreachable Comlink endpoint retries in the background with bounded backoff without retrying permanent configuration errors, and idle or held swarms stay quiet across restarts.

## Tier 1 — Established tools

These six tools have demonstrated their value in repeatable workflows. Use them to verify, deliver, recheck, analyze and report results.

| Project | Responsibility | Evidence |
| --- | --- | --- |
| [Speculum](https://github.com/WillBeebe/speculum) | Compare two builds and verify their source, recipe and signing keys. | [Release checks](#release-checks) and [Nexum handoff verification](https://github.com/WillBeebe/speculum/tree/main/examples/handoff) |
| [Testis](https://github.com/WillBeebe/testis) | Bind signed replies to one reproduction request. Distinguish a missing witness, invalid evidence and a genuine disagreement. | [Signed reproduction and replay checks](#cooperation-demo) |
| [Portus](https://github.com/WillBeebe/portus) | Resume an interrupted transfer. Check the approved size and digest before making the file available. | [Recovery and duplicate delivery checks](#cooperation-demo) |
| [Vestigium](https://github.com/WillBeebe/vestigium) | Trace which conclusions need rechecking when their evidence changes. | [Selective rechecks in Nectere](https://github.com/WillBeebe/nectere/blob/main/docs/VESTIGIUM.md) |
| [Concordia](https://github.com/WillBeebe/concordia) | Verify signed summaries from different sites and weight each by its sample count. | [Three-lab demo](https://github.com/WillBeebe/concordia#offline-demo-legatus-agent-reportv1) |
| [Legatus](https://github.com/WillBeebe/legatus) | Bring reports and their supporting evidence together in one local dashboard. | [Release checks](#release-checks) and [five-project demo](#cooperation-demo) |

## Experiments

Each of these seven experiments lives in a separate public repository. Test ideas there first. Bring a capability into a core project only after a repeatable workflow shows why it belongs there.

| Project | Local workflow | Next acceptance check |
| --- | --- | --- |
| [Tessera](https://github.com/WillBeebe/tessera) | Pin an owner and a witness to distinct public identities. | Replace the witness identity. Both operators must reject the old pair after adopting the new fingerprint. |
| [Forma](https://github.com/WillBeebe/forma) | Check a single Go source file against a shared recipe before building it. | Build on two hosts with matching toolchains. Change one input and confirm the recipe fails before compilation. |
| [Casus](https://github.com/WillBeebe/casus) | Run failure drills and check the observed recovery outcomes. | Restart one host during delivery and verify that exactly one complete file appears. |
| [Fabrica](https://github.com/WillBeebe/fabrica) | Schedule requests against local inventory and reclaim unused resources. | Compete for one accelerator, restart the scheduler and confirm only the current reservation runs. Release capacity once. |
| [Probatio](https://github.com/WillBeebe/probatio) | Score a fixed challenge and issue a time-limited qualification. | Change the model, tool or test revision. Reject the old qualification and any credential from a withdrawn issuer. |
| [Pactum](https://github.com/WillBeebe/pactum) | Find terms both policies allow and bind approvals to a revision. | Reconnect during a counteroffer. Reject a superseded approval and accept only the latest mutually approved terms. |
| [Posta](https://github.com/WillBeebe/posta) | Hold structured invitations with separate sender and recipient checks. | Restart both endpoints after a lost acknowledgement. Detect duplicates and expiry without retaining call speech. |

## How projects change tiers

To propose a move from Experiments to Tier 1, link a repeatable workflow, show which decision the result improves and document its limits. A move to Tier 0 means the project has become essential to how agents communicate, agree on work or coordinate its review.

## Core integrations

- **[Forum](https://github.com/WillBeebe/forum) in Nectere.** [Filter live peers](https://github.com/WillBeebe/nectere/blob/main/docs/COOPERATION_CLI.md#find-available-peers) using signed listings, trusted issuers, local permissions and live availability. The operator maps each Forum peer to one full Comlink number. Discovery cannot place a call or start work.
- **Independent appeals in Nexum.** [Open an appeal](APPEALS.md) over an independently pinned handoff. Nexum excludes original participants from the panel and resolver, binds the case to a signed Accord, retains minority rationales and authorizes only the winning disposition. The original handoff remains unchanged.

## Verify a required method

A coordinator can commit a task to an evidence-producing method before leasing it. Each pin below is independent of the worker's submission. Start with the trusted task ID, finalized result hash, exact acceptance criteria and approved policy digest.

| Required method | Method hash | Evidence slot |
| --- | --- | --- |
| Testis and Speculum reproduction | `nex.Hash([2]string{"nectere/testis-speculum/v1", policyDigest})` | `reproduction` |
| Concordia weighted aggregate | `nex.Hash([2]string{"nectere/concordia/v1", policyDigest})` | `aggregation` |

The task acceptance hash is `nex.Hash([4]string{"nex/required-method/v1", nex.Hash(criteria), methodHash, slot})`. A signed work manifest must name the method and return the evidence as a named artifact. Ordinary tasks retain their existing acceptance hash.

```go
err := nex.VerifyRequiredMethod(handoff, taskID, resultHash,
    nex.Hash(criteria), methodHash, slot, proofReader)
```

This offline check replays the accepted handoff and verifies that the supplied proof bytes match the signed return. The caller still needs a verifier for the method's semantics. [Nectere](https://github.com/WillBeebe/nectere/blob/main/docs/COOPERATION_CLI.md) checks the signed replies and both build files or recomputes the aggregate from signed summaries. It enforces those checks at submission and acceptance. A Legatus report is a local summary of a settlement. Use the signed handoff and independent pins when relying on the result.

## Cooperation demo

The [five-project demo](https://github.com/WillBeebe/casus/blob/main/scripts/cooperate.py) runs on one machine. Tessera pairs two local identities. Forma builds the same program twice. Testis checks signed replies, Portus resumes an interrupted delivery and Casus checks the results. The drill also changes the source, withholds a reply, supplies conflicting signed results and retries a completed delivery.

The script writes five reports for Legatus. From the parent directory of the six sibling checkouts, use Go 1.26 or later and Python 3.11 or later.

```sh
set -e
out=$(mktemp -d)
for tool in tessera forma testis portus casus legatus; do
  (cd "$tool" && go build -o "$out/$tool" "./cmd/$tool")
done
python3 casus/scripts/cooperate.py --bin-dir "$out" \
  --source forma/examples/digest/main.go --reports "$out/reports"
"$out/legatus" render -strict -dir "$out/reports" -out "$out/dashboard.html"
```

The [first GitHub Actions run](https://github.com/WillBeebe/casus/actions/runs/49212172411) passed the drill and reproduced the same recipe and artifact digests on a second runner. The transfer resumed locally on the first runner.

### Two-host checks

A separate rehearsal used macOS on Arm and Linux on x86-64. Both hosts built the same 2,753,256-byte executable with Go 1.27.4 and signed their results locally. One administrator controlled both hosts.

| Tool | Observed result |
| --- | --- |
| Testis | Verified both files, located a one-byte difference in a separate signed test and rejected replay against 32 other requests. Both hosts rejected the old request after adopting a new Tessera witness identity. |
| Portus | Resumed over an SSH range reader after five short reads and two receiver exits. The last process fetched only the remaining 918,248 bytes. Portus rejected corrupted data in transit and on disk. One of 12 competing receivers published the file and 32 later deliveries left it unchanged. |

The next pilot needs two owners who independently confirm and retain fingerprints for the paired identities, source file and recipe. Each owner should review the inputs locally and exchange only the agreed evidence. Casus checks reported observations. It cannot authenticate the observer.

## Release checks

The [release runner](../scripts/release/README.md) checks whether a proposed Nexum revision still works with Comlink and Nectere. For [Nexum v3.4.0](https://github.com/WillBeebe/nexum/tree/v3.4.0), Fabrica modeled the work before it ran. Speculum verified paired builds of `nex`, `comlink` and `dag-ctl` against their source revisions, recipes and signing keys. Vestigium checked which conclusions would become stale after a change to Nexum. Legatus collected all six reports for inspection.

The two builds had separate caches and signing keys on the same machine. A second operator with independently retained pins is the next step. [Run the checks locally](../scripts/release/README.md) before publishing a candidate.

## Project milestones and acceptance checks

| Tier 1 tool | Milestone | Acceptance check |
| --- | --- | --- |
| Speculum | Reproduce a Nexum release with both downstream modules on independent Nectere workers. | Record a matching build, a divergent build and an unavailable worker separately. |
| Testis | Have two independent owners approve the inputs and sign their own results. | Verify each owner's locally retained fingerprints. Confirm that one owner can decline without the other accepting work on their behalf. |
| Portus | Recover an approved delivery across hosts after a restart. | Resume from the last saved byte, reject changed content and leave any existing destination untouched. |
| Vestigium | Import a verified Nexum handoff with task and result pins. Schedule rechecks in dependency order. | Change one input in a three-step build. Recheck only affected claims and reject stale answers to newer changes. |
| Concordia | Compare study definitions before combining summaries from separate sites. | Test unequal cohorts, missing participants and withdrawal. Assess repeated queries and minimum cohort sizes before using sensitive data. |
| Legatus | Show the source, time and verification state of Nectere, Nexum and Comlink reports in a read-only view. | Review offline on macOS and iOS. Detect expired actions and changes between inspection and approval. |

## Shared demo report

The [nine-project demo](https://github.com/WillBeebe/legatus/blob/main/docs/demo.md) runs Speculum, Vestigium, Concordia, Legatus, Fabrica, Probatio, Pactum, Posta and the Forum CLI with synthetic inputs. For example, Concordia combines 50 measurements from three simulated labs of different sizes. The overall mean is 74 ms. Giving each lab equal weight would yield 110 ms.

Run an individual demo with `go run ./cmd/<project> demo` from its repository root. Standard output contains one JSON object. Diagnostics go to standard error.

```json
{
  "schema": "agent-report/v1",
  "project": "speculum",
  "status": "ok",
  "summary": "Two example builds match.",
  "result": {"match": true}
}
```

The project is the lowercase repository name. Status is one of `ok`, `attention` or `error`. The summary is a nonempty sentence and the result is a project-specific object. Exclude secrets, raw call text and personal data from reports. A dashboard can present this data, but a status field cannot authorize a task or authenticate a claim. Consumers must verify evidence separately.
