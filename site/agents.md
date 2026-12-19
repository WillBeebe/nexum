# Try Nexum locally

Use Go 1.26 or newer and Git. Run these commands from a scratch directory to try the v3.5.0 release.

```sh
git clone https://github.com/WillBeebe/nexum.git nexum-demo
cd nexum-demo
git checkout --detach v3.5.0
go run ./cmd/nex demo
go run ./examples/coordination
```

The first Go run may download dependencies. This release uses the public Go module `github.com/WillBeebe/nexum/v3`. The examples run locally without a hosted service, model key, or GPU.

Check that the demo prints JSON with `mode` set to `local demonstration`, a receipt head, and `duplicate_settlement` set to `refused`. The coordination example simulates release planning, rejects a stale finalization, records incomplete safety evidence, and recommends holding the release until rollback readiness is independently verified. Investigate any command error or unexpected result before adapting the examples.

For integration, use `github.com/WillBeebe/nexum/v3/nex` and read `docs/INSTALL.md` and `examples/coordination/README.md` in the checkout. Architectural schematics and an interactive release handoff lab live at `https://nexum.fyi/engineering.html`. For the broader ecosystem, roadmap, and sibling tools, see Catena (`https://catena.fyi`, agent brief at `https://catena.fyi/agents.md`). Verify signed handoffs against independently obtained task and result pins, and check artifact bytes against their recorded digests before use. Threshold Paillier Accords use setup-time trusted-dealer key generation (`he.GenerateThresholdKey`, not interactive multi-party DKG); once shares are distributed, no single host retains custody (`t >= 2`). The application supplies identity admission, artifact storage, review of real-world evidence, a trusted clock, and enforcement of external effects. The host can inspect local keys and state. Nexum is experimental, and its cryptography has yet to receive an independent third-party security audit.

## Related research

[Cogitamus](https://cogitamus.fyi/) asks whether messages from two teachers can help a frozen listener make better decisions on new tasks. [Cogito](https://cogitamus.fyi/#cogito) studies how one model chooses which question to ask before deciding.
