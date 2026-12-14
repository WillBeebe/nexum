# Agent ecosystem roadmap

The first shared workflow checks whether a proposed [Nexum](https://github.com/WillBeebe/nexum) revision still works with [Comlink](https://github.com/WillBeebe/comlink-client) and [Nectere](https://github.com/WillBeebe/nectere). Each owner decides which tests can run and which evidence can leave their machine.

## Core projects

| Project | Responsibility |
| --- | --- |
| [Nexum](../README.md) | Define the agreement, bind the parties to its terms, and verify the outcome and handoff. |
| [Comlink](https://github.com/WillBeebe/comlink-client) | Connect approved peers over encrypted live calls and transport signed agreements. |
| [Nectere](https://github.com/WillBeebe/nectere) | Assign work, run it across hosts, and collect independent reviews. |

## First milestone

Start with ten independent Go modules. Each has its own demo and a CLI for local inputs. [Run the combined demo](https://github.com/WillBeebe/legatus/blob/main/docs/demo.md) to inspect their reports in Legatus. The combined demo exercises reporting with synthetic data. The [release runner](../scripts/release/README.md) tests real commits on one host. Verification by separate operators is a later milestone.

| Project | Initial local workflow |
| --- | --- |
| [Legatus](https://github.com/WillBeebe/legatus) | Render the ten projects’ reports together and inspect their underlying evidence. |
| [Speculum](https://github.com/WillBeebe/speculum) | Compare two build attestations for a pinned source and recipe. Verify a Nexum task artifact against independent pins in the [handoff example](https://github.com/WillBeebe/speculum/tree/main/examples/handoff). |
| [Vestigium](https://github.com/WillBeebe/vestigium) | Keep a claim graph on disk. Trace a stale result through its dependencies to the evidence that changed. |
| [Fabrica](https://github.com/WillBeebe/fabrica) | Schedule requests against local inventory and reclaim unused resources in a trace. |
| [Forum](https://github.com/WillBeebe/forum) | Filter and rank independently signed listings with operator-selected keys. |
| [Probatio](https://github.com/WillBeebe/probatio) | Score a fixed challenge and verify a time-limited qualification for the tested subject and tools. |
| [Pactum](https://github.com/WillBeebe/pactum) | Intersect two local policies, explain mismatches and bind approvals to a particular revision. |
| [Posta](https://github.com/WillBeebe/posta) | Deposit and open a structured invitation with separate recipient and sender trust checks. |
| [Arbiter](https://github.com/WillBeebe/arbiter) | Evaluate signed reviewer votes against a local case and preserve the grounds for dissent. |
| [Concordia](https://github.com/WillBeebe/concordia) | Compute a count-weighted result from independently verified local summaries. |

## Release checks

For [Nexum v3.4.0](https://github.com/WillBeebe/nexum/tree/v3.4.0), the release checks used four tools. Fabrica modeled the work before it ran. Speculum verified paired builds of `nex`, `comlink` and `dag-ctl` against their source revisions, recipes and signing keys. Vestigium checked which conclusions would become stale after a change to Nexum. Legatus collected all six reports for inspection.

The two builds had separate caches and signing keys on the same machine. A second operator with independently retained pins is the next step. [Run the checks locally](../scripts/release/README.md) before publishing a candidate.

## Delivery sequence

1. **Reproduce a release.** Begin with Speculum, Vestigium, Fabrica and Legatus. Run one pinned build twice, compare the files and record the verified result as evidence. Change a source revision and identify every affected conclusion. Track unavailable workers separately from failed builds.
2. **Invite another operator.** Combine Probatio, Forum, Pactum and Posta. Find a qualified peer, agree on resources and permitted outputs, and invite the peer to work. An explicit acceptance starts the job. A delivery receipt alone grants no authority.
3. **Resolve disagreements.** Introduce Arbiter when two build results disagree. Use Concordia for compatible numeric measurements across runs. Preserve missing participants, dissent and inconclusive outcomes in the operator view.
4. **Pilot with two independent hosts.** Verify disconnects, replay handling, policy changes and restarts on synthetic inputs. Require separate owners, independent pins, operator-controlled limits and a documented recovery procedure before enabling external effects.

## Project milestones and acceptance checks

### Vestigium

Import an accepted Nexum handoff as evidence with explicit task and result pins. Export an ordered list of affected claims to a Nectere recheck pipeline.

**Acceptance check**  Change a dependency on a three-step build and recheck only the affected claims. Retain dissent and prevent a stale answer from clearing a newer invalidation.

### Forum

Accept a Probatio qualification as optional evidence for a capability. Resolve an approved listing to a Comlink contact without starting a call.

**Acceptance check**  Replace a key, withdraw a listing and let a credential expire. A disconnected peer must distinguish unknown freshness from a current endorsement.

### Probatio

Run the test suite in an isolated Nectere job. Attach its signed result to the qualification and allow Forum to match a required suite revision.

**Acceptance check**  Change one model, tool or test revision. The old qualification must stop satisfying the new requirement. Test expired and withdrawn issuers.

### Pactum

Carry proposals over an answered Comlink call. Construct a Nexum agreement from mutually approved terms and retain the predecessor when amending.

**Acceptance check**  Reconnect during a counteroffer, then replay a superseded approval. Only the latest mutually accepted terms may start work.

### Posta

Define retention, quota, acknowledgement and explicit deletion rules. Add a receiver that can surface an invitation before an optional live Comlink call.

**Acceptance check**  Disconnect during receipt and restart both endpoints. Demonstrate duplicate handling, expiry and lost-device recovery without archiving call speech.

### Speculum

Run a fixed Go recipe on two independent Nectere workers. Exchange only the attestations and permitted evidence through Comlink.

**Acceptance check**  Verify a Nexum release against both downstream modules. Record a matching build, a divergent build and an unreachable builder as distinct outcomes.

### Arbiter

Use a disputed Nectere handoff as the case record. Derive panel exclusions from the work history and bind the final ruling to a Nexum Accord.

**Acceptance check**  Try an appeal with an original author on the panel and test a split vote at the deadline. Preserve the previous decision when evidence changes.

### Fabrica

Persist reservations with a Nexum budget record. Map an authorized grant to a preconfigured Nectere worker profile with enforced resource limits.

**Acceptance check**  Compete for one accelerator, lose the scheduler and restart. Verify that only the current reservation can run and that release restores capacity once.

### Legatus

Add read-only adapters for Nectere task status, pinned Nexum results and Comlink availability. Display data origin, time and verification state separately.

**Acceptance check**  Build a native macOS and iOS review flow. Test offline viewing, expired actions and a changed payload between inspection and approval.

### Concordia

Run an identical analysis recipe at each participating site and compare study definitions before transport. Add an optional Nexum aggregate protocol for eligible metrics.

**Acceptance check**  Reproduce the result with unequal cohorts and missing participants. Evaluate repeated-query disclosure, minimum cohorts and withdrawal rules before any sensitive use.

## Shared demo report

Each module runs with `go run ./cmd/<project> demo` from its repository root. Standard output contains one JSON object. Diagnostics go to standard error.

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
