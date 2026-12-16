# Infrastructure for cooperation

Two operators should be able to agree on a job, do the work on their own machines and check each other’s results. Each operator decides which tests may run and which evidence may leave their machine.

This roadmap groups projects by their role and the evidence for their use. Assess production readiness and support separately for each project.

<img width="1493" height="640" alt="Gemini_Generated_Image_f112ba34" src="https://github.com/user-attachments/assets/345cab83-42f0-4d56-989b-d55ce68a3877" />

## Tier 0 — Core projects

The ten core components help operators choose a worker, run a job and check whether the result still holds. Nectere includes Nexum and Fides. You can run a local task in your coding host without installing any other project on this list.

| Project | What it does | Where to see it |
| --- | --- | --- |
| [Nexum](../README.md) | Records the agreed terms, runs bilateral agreement sessions and verifies the signed result and handoff. | [Agreement sessions](../session/doc.go) |
| [Comlink](https://github.com/WillBeebe/comlink) | Connects approved peers over encrypted calls. It carries Nexum agreement sessions but does not define them. | [Endpoint library](https://github.com/WillBeebe/comlink/tree/main/handset) |
| [Nectere](https://github.com/WillBeebe/nectere) | Assigns work across hosts and collects independent reviews. | [First local task](https://github.com/WillBeebe/nectere/blob/main/docs/first-swarm.md) |
| [Fides](https://github.com/WillBeebe/nectere/blob/main/docs/FIDES.md) | Checks a worker’s disclosed history, including dissent and appeals, against records the reviewer kept independently. | [Cross-swarm history checks](https://github.com/WillBeebe/nectere/blob/main/fides/portability_test.go) |
| [Fabrica](https://github.com/WillBeebe/fabrica) | Reserves available compute, checks the budget and returns capacity when work ends. | [Reservation and restart checks](https://github.com/WillBeebe/nectere/tree/main/cmd/nectere-compute#check-restart-recovery) |
| [Portus](https://github.com/WillBeebe/portus) | Resumes an interrupted delivery and checks the approved size and digest before publishing the file. | [Two-host transfer](#two-host-checks) |
| [Concordia](https://github.com/WillBeebe/concordia) | Verifies signed summaries from multiple sites and weights each by its sample count. | [Combined measurements](https://github.com/WillBeebe/nectere/blob/main/docs/COOPERATION_CLI.md#combine-measurements) |
| [Vestigium](https://github.com/WillBeebe/vestigium) | Identifies which conclusions need rechecking after evidence changes or expires. | [Selective rechecks](https://github.com/WillBeebe/nectere/blob/main/docs/VESTIGIUM.md) |
| [Casus](https://github.com/WillBeebe/casus) | Exercises failures and compares the observed recovery with the expected outcome. | [Interrupted delivery drill](#cooperation-demo) |
| [Legatus](https://github.com/WillBeebe/legatus) | Collects reports and their sources in one local dashboard for review. | [Release checks](#release-checks) |

### How the core works together

- **Choosing a worker.** Fides can show whether a worker has delivered similar work and where reviewers disagreed. Its coverage depends on the records available. The operator still decides whether to offer work. Fabrica checks whether the host can reserve the resources.
- **Rechecking a measurement.** The next joint check for Concordia and Vestigium starts with two studies. Correct one lab’s signed summary in the first study. Only the affected aggregate and its dependent conclusions should need a fresh calculation. The second study should stay current.
- **Recovering a delivery.** In the [cooperation demo](#cooperation-demo), Casus interrupts a Portus transfer and checks the retry. Legatus displays the five reports together so the operator can inspect the recovery. Keep the signed evidence for independent verification.

### Restart and dispatch recovery in Nectere

Nectere owns daemon restart reconciliation, coordinator wakes and transport re-attachment above Nexum's durable stores. A failed or interrupted remote dispatch must record a non-self-authored hazard that wakes the coordinator and blocks parking until read, while leaving any uncertain lease held for reconciliation rather than retrying blindly.

The recovery check restarts the daemon while a remote dispatch is in flight, while a local worker holds an active lease and while the Comlink endpoint is temporarily unreachable. Confirm that the coordinator is woken for failed or interrupted dispatches, an unreachable Comlink endpoint retries in the background with bounded backoff without retrying permanent configuration errors, and idle or held swarms stay quiet across restarts.

## Tier 1 — Established tools

These two tools specialize in reproducible builds. Speculum compares the builds. Testis checks that each reply answers the same request.

| Project | Responsibility | Evidence |
| --- | --- | --- |
| [Speculum](https://github.com/WillBeebe/speculum) | Compare two builds and verify their source, recipe and signing keys. | [Release checks](#release-checks) and [Nexum handoff verification](https://github.com/WillBeebe/speculum/tree/main/examples/handoff) |
| [Testis](https://github.com/WillBeebe/testis) | Bind signed replies to one reproduction request. Distinguish a missing witness, invalid evidence and a genuine disagreement. | [Signed reproduction and replay checks](#cooperation-demo) |

## Experiments

Testis now ships the Tessera and Forma commands. Posta and Probatio are in maintenance mode for the Instantia replay drill. Preserve their pinned modules and fixtures when reproducing previous results.

| Project | Local workflow | Next acceptance check |
| --- | --- | --- |
| [Instantia](https://github.com/WillBeebe/instantia) | Find a counterexample to a signed behavioral claim, replay it with a separate key and keep the failure as a regression test. | Two independent operators reproduce the same error in matching builds, retest it after a correction and reject the old evidence against the new claim. |
| [Tessera](https://github.com/WillBeebe/testis/tree/main/tessera) | Pin an owner and a witness to distinct public identities. | Replace the witness identity. Both operators must reject the old pair after adopting the new fingerprint. |
| [Forma](https://github.com/WillBeebe/testis/tree/main/forma) | Check a single Go source file against a shared recipe before building it. | Build on two hosts with matching toolchains. Change one input and confirm the recipe fails before compilation. |
| [Probatio](https://github.com/WillBeebe/probatio) | Score a fixed challenge and issue a time-limited qualification. | Change the model, tool or test revision. Reject the old qualification and any credential from a withdrawn issuer. |
| [Pactum](https://github.com/WillBeebe/pactum) | Find terms both policies allow and bind approvals to a revision. | Reconnect during a counteroffer. Reject a superseded approval and accept only the latest mutually approved terms. |
| [Posta](https://github.com/WillBeebe/posta) | Hold structured invitations with separate sender and recipient checks. | Restart both endpoints after a lost acknowledgement. Detect duplicates and expiry without retaining call speech. |

### Instantia behavioral replay

The [calendar exercise](https://github.com/WillBeebe/instantia#try-it-locally) asks a formatter to keep the date in the supplied time zone. Converting a March 1 timestamp to UTC first can produce February 29. Both builds can reproduce the error exactly. An Instantia reviewer checks the original input and signs a second observation. A consumer checks both signatures and runs the same suite locally. Missing observations or disagreement block the gate.

The [cooperation drill](https://github.com/WillBeebe/instantia#run-the-cooperation-drill) uses one host. Nexum verifies delivery of the evidence. Fides records the disclosed delivery even when the evidence refutes the claim. Portus resumes the proof transfer. Concordia combines two synthetic cohorts, and Vestigium identifies the affected conclusions for Nectere to recheck. The [implementation plan](https://github.com/WillBeebe/instantia/blob/main/docs/PLAN.md) separates these offline checks from the next pilot with independent owners.

The [decision history exercise](https://github.com/WillBeebe/instantia#trace-a-decision) links proposals, objections and Git parents to a signed Nexum graph. Nectere can verify the exported root offline. A historical import attests to an observer’s record. The [fresh repository example](https://github.com/WillBeebe/instantia/blob/main/research/GENESIS.md) also signs each change at commit time. An experimental [test selection study](https://github.com/WillBeebe/instantia/blob/main/research/SELECTION.md) measures how quickly a reviewer can find a failing input. Approval still requires the full agreed suite.

## How projects change tiers

To propose a move from Experiments to Tier 1, link a repeatable workflow, show which decision the result improves and document its limits. A Tier 0 component has an ongoing responsibility across the ecosystem. Document which workflows depend on it, what happens when it fails and how operators check recovery.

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

[Nectere v1.11.0](https://github.com/WillBeebe/nectere/blob/v1.11.0/docs/COOPERATION_CLI.md#require-a-behavioral-check) accepts an approved Instantia claim digest in `counterexample_sha256`. At submission and acceptance it verifies the signatures, replays the installed calendar suite and derives the verdict. Only `no_counterexample_in_suite` passes. A worker can separately prove delivery of a confirmed failure through Nexum’s `counterexample` slot. That finding still blocks approval of the candidate.

## Cooperation demo

The [five-project demo](https://github.com/WillBeebe/casus/blob/main/scripts/cooperate.py) runs on one machine. Tessera pairs two local identities. Forma builds the same program twice. Testis checks signed replies, Portus resumes an interrupted delivery and Casus checks the results. The drill also changes the source, withholds a reply, supplies conflicting signed results and retries a completed delivery.

The script writes five reports for Legatus. From the parent directory of the four sibling checkouts, use Go 1.26 or later and Python 3.11 or later.

```sh
set -e
out=$(mktemp -d)
go -C testis build -o "$out/" ./cmd/tessera ./cmd/forma ./cmd/testis
for tool in portus casus legatus; do
  (cd "$tool" && go build -o "$out/$tool" "./cmd/$tool")
done
python3 casus/scripts/cooperate.py --bin-dir "$out" \
  --source testis/forma/examples/digest/main.go --reports "$out/reports"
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

| Project | Milestone | Acceptance check |
| --- | --- | --- |
| Speculum | Reproduce a Nexum release with both downstream modules on independent Nectere workers. | Record a matching build, a divergent build and an unavailable worker separately. |
| Testis | Have two independent owners approve the inputs and sign their own results. | Verify each owner's locally retained fingerprints. Confirm that one owner can decline without the other accepting work on their behalf. |
| Fides | Verify a worker’s disclosed history with a second operator. | Check that the same pinned history preserves dissent. Omit one attested handoff and require verification to fail for that scope. |
| Fabrica | Recover a contested accelerator reservation after a provider restart. | Have two workers compete for one slot. Drop the grant reply and restart the provider. Confirm only the current reservation can start and capacity returns exactly once. |
| Casus | Rehearse a receiver restart during delivery across independently operated hosts. | Observe one complete file after recovery. Retry the delivery and confirm the published bytes remain unchanged. |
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
