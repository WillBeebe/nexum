# Try Nexum locally

Use Go 1.27 or newer and Git. Run these commands from a scratch directory to try the v3.13.0 tag.

```sh
git clone --depth 1 --branch v3.13.0 https://github.com/WillBeebe/nexum.git nexum-demo
cd nexum-demo
go run ./cmd/nex demo
go run ./examples/coordination
```

The first Go run may download `github.com/WillBeebe/mater` (`v1.0.2`) and indirect `github.com/WillBeebe/pgwire` (`v0.1.2`). Mater is the sole direct module requirement; pgwire is indirect (`pactum` remains standard-library only). This tag uses the public Go module `github.com/WillBeebe/nexum/v3`. The examples run locally without a hosted service, model key, or GPU.

Check that `go run ./cmd/nex demo` prints JSON with `mode` set to `local demonstration`, `status` set to `accepted`, a `receipt_head`, and `duplicate_settlement` set to `refused`. Check that `go run ./examples/coordination` rejects a stale claim (`stale_claim_rejected: true`), preserves an incomplete rollback check (`incomplete_blocked_as_success: true`), and verifies three portable V3 handoffs (`portable_handoffs_verified: 3`) before accepting the recommendation to hold the release. Investigate any command error or unexpected result before adapting the examples.

## Integration and the thinking loop

For integration, import `github.com/WillBeebe/nexum/v3/nex` (plus `contract/trust`, `contract/attest`, `contract/execution`, or `portus` as needed) and read `docs/INSTALL.md`, `docs/NEXUM_V3_ARCHITECTURE.md`, and `examples/coordination/README.md`. Verify signed handoffs offline with `nex.VerifyTaskHandoffV3` and `nex.TaskHandoffV3Pins` (or parallel `nex.VerifyTaskHandoffsV3` up to 64 workers), and verify returned artifact bytes with `ArtifactRef.Verify`. Typed `ReviewSlotSpec` and `ReviewSlotSession` records let you replace an unresponsive witness while preserving signed verdicts from other seats.

In Nectere 2 (`https://nectere.fyi/#loop`), the thinking loop (TurnLoop) evaluates swarm state after every model turn without calling a model and commits its decision to SQLite before acting. The loop proposes, the lease decides: a parsed or granted Fari decision never grants authority on its own, and the live Nexum lease and scope are checked again before each action runs. The owner epoch and fence are checked again when an action starts a worker.

Architectural drawings and an interactive handoff lab live at `https://nexum.fyi/engineering.html` (thinking-loop fences at `https://nexum.fyi/engineering.html#loop`). For the broader Catena family, see `https://catena.fyi` and `https://catena.fyi/agents.md`.

## Boundaries

Threshold Paillier Accords use setup-time trusted-dealer key generation (`he.GenerateThresholdKey`, not interactive multi-party DKG); once shares are distributed, no single host retains custody (`t >= 2`). The application supplies identity admission, artifact storage, review of real-world evidence, a trusted clock, and enforcement of external effects. The host OS can inspect local keys and state. Nexum is experimental software, its cryptography has not yet received an independent third-party security audit, and the independent two-person pilot is still outstanding.

## Related research

[Cogitamus](https://cogitamus.fyi/) studies whether two teachers can help a frozen listener make better decisions on new tasks. [Cogito](https://cogitamus.fyi/#cogito) studies how one model chooses which question to ask before deciding.
