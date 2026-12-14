# Appeals over a task handoff

Use a Nexum appeal when an operator contests a finalized task handoff. The case names the dispute, pins the original task and finalized result, and sets the independent panel, resolver, quorum and deadlines. Start from the task ID and result hash obtained through your normal authenticated handoff exchange. Keep your approved case and finalized Accord head as independent verifier inputs.

An appeal excludes the task authority, the worker and every participant named in the original signed protocol, including its witnesses. A case can pin additional interested parties. An excluded party cannot serve on the panel or act as resolver, including under a new identity that uses the same signing key.

## Open and sign an appeal

Export a finalized handoff with `CoordinationStore.ExportHandoff`. Save its JSON as `handoff.json` and the local `nex.AppealCase` as `case.json`. For a dispute about one delivered artifact, set `artifact_slot` to the slot named in the finalized result.

```sh
go run ./cmd/nex appeal spec case.json handoff.json > appeal-accord.json
```

The Go equivalent is `nex.BuildAppealAccordSpec(c, handoff)`. Start an Accord with `nex.NewAccord(spec)` and use the normal `Prepare`, `SignAccordCommand` and `Apply` sequence. The signed commands stay bound to their Accord ID and preceding head.

1. The resolver signs the first command using `nex.AppealResolverGrant` and action `attest`. Set `AttestPayload.EvidenceID` to `nex.AppealHandoffEvidence` and include the complete handoff.
2. Each reviewer signs one `vote` command before `spec.VoteByHeight`, using their role grant from the specification. For a verdict, set `VotePayload.OptionID` to `nex.AppealReject`, `nex.AppealRemand` or `nex.AppealUphold` and `Position` to `nex.BallotApprove`. For an abstention, use `nex.AppealUphold` with `nex.BallotAbstain`. Commit the exact rationale text in `RationaleHash` with `nex.AppealRationaleHash`.
3. The resolver signs `resolve` at a height from `VoteByHeight` up to, but excluding, `ResolveByHeight`. If the case is still open at `ResolveByHeight`, sign `expire` at that height or later. Accord heights use the coordination environment's logical clock.
4. Save a `nex.AppealProof` as `proof.json`. Set `Accord` to `accord.Bundle()` and `Rationales` to each cast voter's exact text keyed by their public identity ID. Retain the terminal `accord.View().Head` through your authenticated exchange.

## Verify or authorize the ruling

```sh
go run ./cmd/nex appeal verify case.json "$accord_head" proof.json
go run ./cmd/nex appeal authorize case.json "$accord_head" proof.json binding.json
```

`verify` replays the signed handoff and Accord, rejects duplicate votes, and emits the decision with all rationale text and the dissenting verdicts. A tie can produce `deadlocked`. An expired appeal preserves votes cast before the deadline.

`binding.json` contains the caller's intended `nex.OptionBinding`. The fields `kind`, `disposition`, `action_hash` and `parameters_hash` must match the winning option. If authorization succeeds, the command emits the verified decision. In Go, use `nex.VerifyAppeal` and `nex.AuthorizeAppealDisposition`. Both operate offline. The verified decision is evidence for your own downstream policy.

For example, to request remand, select that binding from the Accord specification you approved.

```sh
jq -e '.options[] | select(.id == "remand_for_rework") | .binding' appeal-accord.json > binding.json
```

| Verdict | Disposition |
| --- | --- |
| `reject_handoff` | `refuse` |
| `remand_for_rework` | `remediate` |
| `uphold_handoff` | `continue` |

Run `go test ./nex -run '^TestAppeal'` for signed 2–1 remand, 2–2 deadlock, expiry and participant exclusion checks. New cases use the Nexum handoff and logical heights described above. Preserve historical rulings with their original verifier and clock rules. Never translate a wall-clock deadline directly into an Accord height.
