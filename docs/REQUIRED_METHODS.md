# Verify a required method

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

## Related

- [Appeals](APPEALS.md) — independent panel rulings over a pinned handoff.
- [Catena roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md) — ecosystem tiers, multi-project drills, and milestone acceptance checks.
