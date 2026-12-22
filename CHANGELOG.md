# Changelog

## Unreleased

- Stage reports can include a signed `work_outcome`. Existing reports without it retain their encoding. **Upgrade readers before enabling it:** strict v3.7.0 readers reject the new field, including inside transcripts and handoffs. See the [mixed-version deployment rules](docs/wire-contract.md#stage-reports-and-mixed-version-deployments).
- Validate work outcomes before signing and reject inconsistent acceptance decisions, including acceptance before a required witness quorum has approved the report.

- Added `obligation` for signed responsibility, consent to transfer, independent assessment, lost capacity and verified repair. A durable local store supports Linux and macOS.
- Added `obligation.ReplayAccount` for authenticated personal journals with independent personal and helper turns.
- Added `initiative` for private questions, one-use opportunities and owner-approved release into a shared ledger.

## v3.5.0

- Added the `session` package: bilateral agreement sessions, signed envelopes, Accord handoff and peer sync, moved from Comlink's `internal/agreement` so Comlink and Nectere share one implementation.
- Bilateral offers, counters, refusals, delivery and independent confirmation are signed, and delegation liability stays with the principal until a signed completion.
- Reducers can reject a preventable loss and keep the prior head. Signed decision ledgers verify and merge nested causal histories, with selective disclosure over multiplexed streams.
- Packets carry independent signed live audio tracks.

### Breaking changes across the ecosystem

Agreement sessions now live in Nexum, not in Comlink or Nectere.

- Comlink v1.4.0 removed `internal/agreement`. Its handset carries Nexum sessions through `internal/nexumtools` and no longer defines agreement state.
- Nectere v1.12.0 talks to Comlink through a `Carrier` interface and opens agreements only where they are enforced (compute contracts). Remote swarm dispatch no longer opens a best-effort agreement per task.
- Pin `nexum/v3 v3.5.0`, `comlink v1.4.0` and `nectere v1.12.0` together. Wire constants and the agreement v1 fixture are pinned in Comlink's golden tests, so v1.0.0 peers still interoperate.

## v3.4.0

- Protocol and Accord validation now reports field-specific errors that wrap the original sentinel. Use `errors.Is` when matching errors.
- The public API adds named disposition constants and `ArtifactRef.Validate`. The [DAG orchestrator example](examples/dag-orchestrator/README.md) shows how to verify handoffs and branch on reviewed work.
- The durable outbox keeps admission closed after a failed persistence attempt and serializes gate changes.

### Upgrade checks

Review [return manifests](docs/DURABLE_AGREEMENTS.md) before upgrading.
Accepted work must return the reviewed success digests. Rejected or breached
work must return the declared failure artifacts. Reserve `hold` and
`remediate` for Accord bindings.

## v3.3.0

- Added offline verification of boundary proof claims and custody policies. Reviews are bound to the submitted claims and checked for separation of duties.

## v3.2.0

### Signed Packets, Merkle Proofs, & Streams (`nex`)

- **Signed packets & Merkle inclusion proofs (`nex/packet.go`, `nex/packet_merkle.go`, `nex/packet_stream.go`):** Added Nexum v3.2 signed packet framing, Merkle inclusion proofs, and packet streaming primitives (`nex/packet_test.go`, `nex/packet_fuzz_bench_test.go`).
- **`GradedReview` digest bindings (`nex/protocol_v3.go`, `nex/graded_review_packet_test.go`):** Added optional `assessment_digest` and `assessment_stream_id` fields validated in `validateGradedReviewShape` and covered by Ed25519 signing and verification via `gradedReviewPayload`.

### Memory & Allocation Optimizations (`nex`, `internal/consensus`, `internal/he`, `adapter`, `internal/message`, `chargeledger`)

- **Hot-path store, protocol, and consensus reductions (`nex/sharded_goal_store.go`, `nex/causal_sod.go`, `nex/accord*.go`, `nex/protocol_v3.go`, `nex/authority_cluster.go`, `nex/store.go`, `nex/sql_store.go`, `internal/consensus/cluster.go`, `internal/consensus/raft_bft.go`):** Added `unique.Handle[string]` string interning for pointer-free `noscan` task slots and byte-keyed shard hashing, precomputed review challenge digest lookup (`ComputeReviewChallengeDigestFromDigest`), stack-buffered signing inputs, validated-key verification fast paths (`protocolV3VerifyValidatedPub`), and reduced allocations across Accord, CausalSoD, consensus, outbox/vault adapters, message contracts, and ledger state.
- **Pooled crypto scratch buffers (`internal/he/paillier.go`, `internal/he/orproof.go`, `internal/he/threshold_paillier.go`, `internal/he/perf_test.go`):** Added reusable `bigIntPool` scratch management with zero-wipe hygiene across Paillier and threshold proof paths.
- **Regression guardrails (`nex/alloc_budget_test.go`, `nex/fuzz_memopt_test.go`, `nex/opt3_sql_proto_test.go`):** Added hot-path allocation budget tests, memory-optimization fuzz coverage, and SQL/protocol optimization tests.

## v3.1.0

### Zero-Lock Reads, Batch `DiscoverGoal`, & SQLite Read Pool (`nex`)

- **Lock-free file-store reads & single-transaction SQLite WAL `readDB` (`nex/store.go`, `nex/store_lock_unix.go`, `nex/store_lock_other.go`, `nex/sql_store.go`):** Eliminated per-read `flock` overhead on file-backed stores (`257 -> 0` lock acquisitions per `DiscoverGoal` sweep) via immutable CAS/snapshot reads, and added a dedicated read-only SQLite WAL pool (`readDB`) with `SQLStore.ListRecordsBatch` / single-`ro_tx` reads so concurrent readers never serialize behind writers.
- **Batch `DiscoverGoal`, warm-cache hydration, & upfront gate-state evaluation (`nex/coordination.go`, `nex/coordination_gate.go`, `nex/coordination_plan.go`, `nex/accord_store.go`, `nex/protocol_store.go`):** Batched `DiscoverGoal` record loading (`1 ro_tx/op`, up to `2.46x` faster), warmed bounded caches cleanly on hydrate, and eliminated redundant per-task gate/plan reloads (`nex/v31_phase0_test.go`, `nex/sql_store_nx6_test.go`).
- **Structured `ValidationError` diagnostics (`nex/validation_error.go`, `nex/protocol_v3.go`):** Added `ValidationError` (wrapping canonical sentinels via `Unwrap()` so `errors.Is` remains 100% compatible) with exact `Field`, `Actual`/`Limit` bounds, `Reason`, and remediation `Hint` across Protocol v3 validation paths (`nex/validation_error_test.go`).

### 3072-Bit Paillier/Threshold Crypto & WAL Acceleration (`internal/he`, `nex`)

- **Paillier & Threshold Paillier fast paths (`internal/he/paillier.go`, `internal/he/orproof.go`, `internal/he/threshold_paillier.go`, `nex/accord_threshold.go`):** Added bounded 256-entry SHA-256-keyed LRU cache for validated `parsedPaillierPublic`, lazy once-per-key GMR roots/`dN` caching, concurrent `p`/`q` prime generation, Montgomery simultaneous inversion in `verifyCompressedBit`, hoisted `thetaInv`/Lagrange coefficients, and `PartialDecryptBatch` / `CombinePartialDecryptionsBatch` while keeping 3072-bit floors and 8-round `ProveEqual` intact.
- **Incremental Accord hashing, single-compile CausalSoD, & NXWL AuthorityLog WAL (`nex/accord.go`, `nex/accord_store.go`, `nex/accord_twophase_sealed.go`, `nex/protocol_v3.go`, `nex/authority_cluster.go`):** Added `O(1)` incremental SHA-256 `accordEventsHasher` + `seenCmds` index, `CausalSoDValidator.PrepareSoD(spec)`, and incremental NXWL framed AES-256-GCM `.wal` append persistence bound to `(storeID, seq)` AAD.

## v3.0.3

### Security & Cryptographic Hardening (`internal/he`, `internal/settle`, `internal/nexum`, `nex`)

- **8-round parallel Schnorr `ProveEqual` / `VerifyEqual` (`internal/he/paillier.go`, `nex/accord_sealed.go`, `nex/accord_twophase_sealed.go`):** Upgraded Paillier equality proofs from a single round to `eqRounds = 8` parallel Fiat-Shamir Schnorr rounds (`zkProof` with `As`, `Zs`, `R` slices) bound jointly under `zkChallengeDomain = "nex/zk-equal-v3\x00"` with strict `decodeZKProof` length, canonical encoding, `DisallowUnknownFields()`, and zero-trailing-byte checks, reducing square-free small-factor forgery probability (e.g., `N = 65539 * q`) to `<= (1/65539)^8 < 2^-128`. Added `VerifyEqualSeq` alongside `verifyEqual` for outer worker-pool verification. **Wire compatibility:** legacy single-round `{"a","z","r"}` equality proofs are rejected fail-closed.
- **Raised equality proof size cap to `65536` bytes (`internal/he/paillier.go`, `internal/settle/encsum.go`, `internal/nexum/sealed_proof.go`):** Raised `maxEqualProofBytes` / `maxProofBytes` from `8192` to `65536` bytes so 8-round `ProveEqual` proofs remain accepted up through `MaxPaillierBits = 8192` (`43837` bytes verified in `TestV303_EightRoundEqualityProofRejects65539xQForgeryAnd8192BitSize`, plus `4480`-bit `settle.VerifyPublic` and `nexum.VerifySealedProofBundle` tests rejecting `65537`-byte oversized proofs fail-closed).

### Fail-Closed Protocol Serialization & Time Validation (`identity`, `circuit`, `nex`)

- **Fail-closed `identity.wire` & `time.Time.MarshalJSON()` bounds (`identity/binding.go`, `identity/status.go`):** Updated `wire(domain, v)` to panic fail-closed on `json.Marshal` errors (preventing silent fallback to an empty-JSON digest), added `validJSONTime` checking `t.MarshalJSON()` across `Binding.validateBody`, `Revoke`, and `statusResponse.valid` to reject years `< 0` / `>= 10000` and invalid timezone offsets (`>= +24:00` / `<= -24:00`), and checked `json.Marshal` errors in `RemoteResolver.read` (`ErrStale`).
- **Defense-in-depth fail-closed `json.Marshal` checks (`circuit/circuit.go`, `nex/streaming_report.go`):** Hardened `circuit.wire`, `checkpointHashBytes`, `genesisCheckpointHash`, and `computeStreamingSealedRoot` to panic fail-closed on encoding failures rather than hashing empty or partial payloads.

### Threshold Paillier Hygiene & Documentation (`internal/he`, `nex`, `docs`)

- **`coeffs[0]` wipe-before-overwrite fix (`internal/he/threshold_paillier.go`):** Moved `coeffs[0] = new(big.Int).Set(d)` once outside the `polyAttempt` retry loop under the existing `defer` `wipeBigInt` cleanup and cleared `coeffs[k] = nil` after wiping `k = 1..Threshold-1` on retries; added `TestThresholdWipeBigInt` (`internal/he/threshold_paillier_test.go`).
- **Trusted-dealer keygen & `math/big` GC wiping accuracy (`internal/he/threshold_paillier.go`, `nex/accord_threshold.go`, `docs/NEXUM_V3_ARCHITECTURE.md`, `docs/TECHNICAL_DESIGN.md`):** Clarified that `(t,n)`-Threshold Paillier (`GenerateThresholdKey`, `NewThresholdKeyDistribution`) implements setup-time **trusted-dealer** threshold keygen (not interactive multi-party DKG) with **best-effort** wiping of master intermediates under Go `math/big` GC semantics, yielding **post-distribution** zero single-host custody after share handoff (`TakeShare` / `WipeShares`), and documented that `ThresholdPublicKey.Validate` relies on the keygen dealer for safe-prime and `gcd(N, phi(N)) == 1` validity.

## v3.0.2

- Documentation, breaking-change migration notes, and `SOURCE_MANIFEST.json` alignment release superseding `v3.0.1` (`d08f4bc`, which is already cached in the Go module proxy / checksum database with the final `v3.0.1` Go source code and tests).
- Replaces stale v2 compatibility statements in `docs/NEXUM_V3_ARCHITECTURE.md`, expands `CHANGELOG.md`, `README.md`, and `docs/TECHNICAL_DESIGN.md` with explicit `v3.0.1+` breaking-change and upgrade guidance, updates version pins in `README.md` / `docs/INSTALL.md` to `v3.0.2`, and regenerates `SOURCE_MANIFEST.json` (zero Go code changes relative to `v3.0.1`).

## v3.0.1

### Breaking Changes & Migration Impact

- **Sub-3072-bit persisted Paillier & threshold state rejected fail-closed:** Because `he.FromPublic`, `he.RestorePrivate`, `settle.RestorePrivate`, `settle.VerifyPublic`, `he.ValidateThresholdPublicKey` (`ThresholdPublicKey.Validate`), `nex.RestoreSealedTallyKey`, `nexum.VerifySealedProofBundle`, and Accord / two-phase verification now require `len(N) >= 384` bytes and `N.BitLen() >= 3072`, any persisted sealed `Accord`, `TwoPhaseSealedAccord`, `TwoPhaseThresholdAccord`, `SealedProofBundle`, `EncryptedLedger` checkpoint, `PrivateCheckpoint`, or threshold key/share generated with a `512`/`1024`/`2048`-bit modulus under `v2.x` or `v3.0.0` fails validation, recovery, decryption, and replay. Drain pre-`v3.0.1` sub-3072-bit state and regenerate `>= 3072`-bit keys before upgrading.
- **`chargeledger.ChargeDigest` hash algorithm break (unchanged domains):** `internal/nexum.ChargeDigest` (`chargeledger.ChargeDigest`) switched from `v3.0.0`'s legacy non-NIST 256-bit hash (legacy Ethereum SHA3) to Go standard-library SHA-256 (`crypto/sha256`) while keeping the domains `"nexum/charge/scope-receipt/v1"` and `"nexum/charge/scope-state/v1"` unchanged. Every `v2.6.0` / `v3.0.0` `ScopeReceipt.Hash()`, `SignedScopeReceipt`, `ReceiptHead`, and `StateRoot` is wire-incompatible and fails `VerifySignedScopeReceipt` and `VerifyReceiptChain` under `v3.0.1+`.
- **Exported `chargeledger` host/batch/state symbols removed:** Removed `State`, `NewState`, `Genesis`, `Resource`, `BudgetAccount`, `Request`, `Receipt`, `Batch`, `History`, `Result`, `ChargeHeader`, `SealHeader`, `Host`, `OpenSQLHost`, `OpenMemoryHost`, `RunHeightClock`, `SQLDialect`, `DialectSQLite`, `DialectPostgres`, `HostOption`, `WithDialect`, `WithCloseDB`, `WithSkipPragmas`, `VerifyHistory`, `ErrResource`, `ErrRequest`, `ErrCapacity`, and re-exported charge-command/constant/error aliases from `chargeledger` (alongside unused charge state-machine code in `internal/nexum`). Retained 100% of the conservation-preserving `ScopeLedger` API (`NewScopeLedger`, `BudgetGrant`, `ChargeDigest`, `ChargeParty`, `Hash`, `Party`, `MaxChargeAmount`, `ScopeAccount`, `ScopeAction`, `ScopeReserve`, `ScopeCommit`, `ScopeRelease`, `ScopeTransfer`, `ScopeReclaim`, `ScopeReservation`, `ScopeReceipt`, `SignedScopeReceipt`, `ScopeSnapshot`, `SignScopeReceipt`, `VerifySignedScopeReceipt`, `VerifyBudgetGrantConservation`, `ErrBudgetCapacity`, `ErrChargeAmount`, `ErrChargeSignature`, `ErrHistory`, `ErrScopeUnknown`, `ErrScopeInvalid`, `ErrReservationExists`, `ErrReservationNotFnd`, `ErrConservation`).
- **`internal/message` fail-closed HPKE & exported wrapper removals:** `Offer.Verify`, `WrapKey`, and `Open` now enforce `HPKESuite` (`"HPKE-X25519-HKDF-SHA256-AES256GCM"`) fail-closed and reject persisted empty-`KeySuite` or non-HPKE envelopes with `ErrInvalid`; removed exported `TradeLink`, `TradePayload`, `Obligation`, `ValidateTradeSuccessor`, `SendOptions.Trade`, `Terms.Trade`, `Decision.Rekey`, `Release.KEMCiphertext`, and deprecated rekey stub symbols from `internal/message` (not exported by `nex`).
- **Deleted unused prototype & mining/batch subsystems:** Removed unused legacy prototype sibling ledgers (`internal/nexum`), deleted the vendored legacy 256-bit hash directory and removed its entries from `THIRD_PARTY.md`, and deleted unused PoW/L2 batch-sealing packages.

### 3072-Bit Paillier & Threshold Paillier Hardening (`internal/he`, `internal/settle`, `internal/nexum`, `nex`, `adapter`, `examples`)

- Raised minimum accepted modulus floor and default bit sizes to **3072 bits** (`384`-byte public modulus) across both single-host Paillier (`MinPaillierBits = 3072`, `DefaultPaillierBits = 3072`) and $(t,n)$-Threshold Paillier DKG (`MinThresholdPaillierBits = 3072`, `DefaultThresholdPaillierBits = 3072`), enforcing `len(N) >= 384` and `N.BitLen() >= 3072` in `he.FromPublic`, `he.RestorePrivate`, `he.ValidateThresholdPublicKey`, and `nexum.VerifySealedProofBundle`.
- Fails closed on any sub-3072-bit key generation or public modulus (`512`, `1024`, `2048` bits rejected with `ErrKeyGen` / `ErrThresholdParams` / `ErrThresholdPublicKey` / `ErrInvalid`).
- Upgraded `nex` (`New`, `NewSealedTallyKey`, `NewThresholdKeyDistribution`, `NewEncryptedLedger`), `adapter`, `examples` (`collective-fund`, `policy-graph`), `internal/settle`, fuzz seeds, and regression suites to `>= 3072`-bit keys with shared `sync.Once` test fixtures and explicit sub-3072 rejection checks.

### Legacy Cleanup & SHA-256 ChargeLedger Hardening (`chargeledger`, `internal/message`, `internal/nexum`, `THIRD_PARTY.md`)

- Switched `internal/nexum.ChargeDigest` (`chargeledger.ChargeDigest`) to Go standard-library `crypto/sha256` with domain-separated length-prefixed framing while preserving the full `chargeledger.ScopeLedger` and `SignedScopeReceipt` API; cleaned removed vendored hash attributions from `THIRD_PARTY.md`.
- Consolidated `internal/message` strictly onto RFC 9180 HPKE (`HPKESuite`) and removed unused prototype files across `internal/nexum`.
- Synchronized `README.md`, `docs/`, and `SOURCE_MANIFEST.json` for `v3.0.1`.

## v3.0.0

### Module upgrade & zero-dependency guarantee (`go.mod`)

- Upgraded Go module path from `github.com/WillBeebe/nexum/v2` to `github.com/WillBeebe/nexum/v3` on Go 1.26.0 while adding **0 new external dependencies** (`golang.org/x/sys v0.47.0` remains the sole module dependency in `go.mod`).

### R1a: Tier-2 Multi-Authority Consensus & `ReplicatedAuthorityLog` (`internal/consensus`, `nex`)

- Added multi-authority consensus (`internal/consensus/cluster.go`, `internal/consensus/raft_bft.go`, `nex/authority_cluster.go`) supporting Raft crash-fault majority (`QuorumMajority`, $\lfloor n/2 \rfloor + 1$) and HotStuff-style Byzantine fault tolerance (`QuorumBFT`, $\lceil (2n+1)/3 \rceil$) with two-phase `PhasePrepare` / `PhaseCommit` SafeNode locking (`AuthoritySigner`), view-independent commit digests, `ViewChangeVote.LockedQC` propagation, and recursively verified `JustifyQC` chains (`MaxJustifyChainDepth = 64`).
- Added arrival-order-independent `EquivocationDetector` (`EquivocationProposal`, `EquivocationVote`, `EquivocationLockViolation`), `DetectConflictingCommits`, and pure offline verifiers (`VerifyQuorumCertificate`, `VerifyEpochCommit`, `VerifyEpochChain`, `VerifyEpochSubchain`, `VerifyEquivocation`).
- Added `ReplicatedAuthorityLog` (`NewReplicatedAuthorityLog`, `OpenReplicatedAuthorityLog` with AES-256-GCM persistence) anchoring `CheckpointProtocol`, `CheckpointAccord`, `CheckpointGoal`, and `CheckpointBundle` heads under a deterministic cumulative SHA-256 `StateRoot` verified offline via `VerifyReplicatedCheckpoints`.

### R1b: $(t,n)$-Threshold Paillier DKG & Chaum-Pedersen Verifiable Partial Decryption (`internal/he`, `nex`)

- Added safe-prime $(t,n)$-Threshold Paillier DKG (`internal/he/threshold_paillier.go`: `GenerateThresholdKey`, `ThresholdPublicKey`, `ThresholdKeyShare`, Feldman share commitments, immediate master-secret wiping for zero single-host private key custody, Chaum-Pedersen ZK `PartialDecrypt` / `VerifyPartialDecryption` under `ThresholdShareProofDomain`, and Lagrange `CombinePartialDecryptions`).
- Added `ThresholdAccordSession` (`nex/accord_threshold.go`: `NewThresholdKeyDistribution`, `EncryptThresholdBallot` with binary `NXOR\x01` CDS94 proofs, `ComputeThresholdPartialDecryption`, `VerifyThresholdPartialDecryption`, `FinalizeThresholdTally`, and pure offline `VerifyThresholdAccordTally`).

### R2a: 100k-Task `ShardedGoalStore` & `StreamingWorkReport` (`nex`)

- Added `ShardedGoalStore` (`nex/sharded_goal_store.go`: `OpenMemoryShardedGoalStore`, `OpenLocalShardedGoalStore`, `OpenSQLShardedGoalStore`, `OpenSQLShardedGoalStoreWithReadDB`, `SetReadDB`) partitioning 100k+ tasks across `1..1024` bounded shards (`< 16 MiB`) with zero-reflection binary frame/snapshot codecs (`NXBF`/`NXBS`), atomic all-or-nothing multi-shard `AppendBatch`, $O(1)$ ready queue / in-degree tracking, and $O(\text{batch} + E_{\text{batch}})$ in-batch cycle rejection.
- Added `StreamingWorkReport` (`nex/streaming_report.go`: `NewStreamingWorkReport`, `AppendCheckpoint`, `Seal`, `SealSigned`, incremental $O(1)$ `StreamingReportVerifier`, `VerifyStreamingWorkReport`, and `VerifyStreamingWorkReportStrict` rejecting relay truncation + unsigned re-seal).

### R2b: Programmable `ProtocolSpecV3` & `TwoPhaseSealedAccord` (`nex`)

- Added `ProtocolSpecV3` (`nex/protocol_v3.go`): declarative multi-stage DAGs (Kahn acyclicity + entry reachability), `WitnessQuorum` (M-of-N cross-family quorums), `GradedReview` + `GradedReviewPolicy` pinned via `ComputeReviewChallengeDigest` and `SpecDigest`, `SpeculativeAttemptSet` (`NewSpeculativeAttemptSetForSpec`: at-most-one Ed25519 winner commitment + irreversible loser prune receipts enforcing `AllowedDeciders`, `!stageWorkers`, `SoDValidator`, and `SpecDigest` anti-replay binding), pluggable `SoDValidator` hook, and pure offline `VerifyProtocolV3Transcript`.
- Added `TwoPhaseSealedAccord` (`nex/accord_twophase_sealed.go`): canonical `TwoPhaseSealedAccordSpec.SpecDigest()` under `TwoPhaseAccordSpecDomain` covering all spec fields (including optional pinned `ThresholdPublicKey` and `ThresholdAuthorities`), bound across Phase 1 dynamic signed proposals (`ProposeOption`, `AttestEvidence`) $\rightarrow$ atomic SHA-256 + Ed25519 `FreezeOptionsCommitment` (`FreezeProposals`) $\rightarrow$ Phase 2 binary `NXOR\x01` CDS94 sealed ballots pinned via `TwoPhaseBallotContextDigest` $\rightarrow$ homomorphic tally and pure offline `VerifyTwoPhaseSealedAccord`.

### R2c: Blueprint §7.5 Hardened Causal Stage-Scoped SoD (`nex`)

- Added `CausalSoDGraph` and pure $O(|E|\cdot|P|)$ offline `VerifyCausalSoDProof` (`nex/causal_sod.go`) enforcing $\text{CausalWriters}(e) \cap (\text{Reviewers}(e) \cup \text{Deciders}(e)) = \emptyset$ across Union-Find `ForkRootConvID` / `ForkSourceConvID` KV-prefix taint equivalence classes (`ErrForkTaintViolation`), cycle-safe `SubLeaseEdge` delegator lineage, and Anti-Dissent-to-Seize-Remediation (`ErrDissentSeizeViolation`) with key-pinned coordinator or independent-voter Accord `RemediationAuthorization` (`AuthorizeRemediationTransition`, `AdmitStageAction`, `RecordBlockingDissent`, `StageRoleBlockingDissenter`, and fail-closed `verifyAccordVoterIndependence` pinning voters against registered non-tainted actors / `CausalSoDPolicy.TrustedAccordVoters`, checking `taintedActorIDs` + `taintedPubs` + missing tainted keys, and requiring independent approving votes).

### R1+R2 Integration Seams, End-to-End Suite & Documentation (`nex`, `docs`)

- Added `nex/v3_bridge.go` wiring `CausalSoDGraph` into `ProtocolSpecV3.SoDValidator` (`NewCausalSoDValidator`, non-destructive `ValidateSoD`, runtime `AdmitAction`/`AdmitStageReport`/`AdmitGradedReview`/`AdmitStageTransition`, full-replay offline `VerifyTranscriptAndProof` enforcing `!rev.Approve || rev.Severity.IsBlocking(policy)` and replaying every speculative prune & winner `DeciderID` as `StageRoleDecider`), bridging $(t,n)$-Threshold Paillier into `TwoPhaseSealedAccord` (`PrepareTwoPhaseThresholdSnapshot`, `ComputeTwoPhaseThresholdPartial`, `FinalizeTwoPhaseThresholdTally`, `VerifyTwoPhaseThresholdAccord` with pinned `ThresholdPublicKey`/`ThresholdAuthorities`, roster+`SpecDigest`-bound Chaum-Pedersen ZK contexts, and unforgeable `TalliedAt == max(partial.CreatedAt)`), and anchoring v3 artifacts into `ReplicatedAuthorityLog` (`AnchorTwoPhaseThresholdAccord`, `VerifyAnchoredTwoPhaseThresholdAccord`, `AnchorProtocolV3Transcript`, `VerifyAnchoredProtocolV3Transcript`, `AnchorStreamingWorkReport`, `VerifyAnchoredStreamingWorkReport`).
- Added end-to-end integration test suite (`nex/v3_integration_test.go`), architecture & migration documentation (`docs/NEXUM_V3_ARCHITECTURE.md`), and synchronized `SOURCE_MANIFEST.json`.

## v2.6.0

### Compact binary CDS94 proofs & legacy JSON compatibility (`internal/he`, `nex`, `adapter`)

- Added compact binary wire encoding `NXOR\x01` (`bitORBinaryMagicV1`) in `internal/he/orproof.go` for 8-round parallel CDS94 disjunctive `{0,1}` Paillier OR-proofs, omitting redundant `A0`/`A1` commitments on the wire and deterministically reconstructing them via `reconstructORCommitment` during `VerifyBit` and `VerifyBitSeq` (`~3.78x` smaller sealed ballot payloads).
- Preserved full backward compatibility with legacy JSON CDS94 proofs (`ProveBitJSON`, `decodeBitORProof` auto-detecting `{...}` vs `NXOR\x01`) across mixed binary and JSON sealed Accords (`TestSealedAccordBinaryCDS94AndLegacyJSONCompat`), and updated `adapter.Outbox` sealed-object boundary tests (`adapter/accord_authority_test.go`).

### Successor protocol authorization, guard inspection, incremental Accord snapshots & scale caps (`nex`)

- Added `nex/accord_successors.go` (`AccordSuccessorSetDomain`, `SuccessorHashesCommitment`, `SuccessorSpecsCommitment`, `ValidateSuccessorSpecs`, `AuthorizeSuccessorsFromAccord`, `CreateSuccessorsFromAccord`) to authorize 1–16 unique v2 `ProtocolSpec` successors from a decided `BindingProtocolSpec` or `"continue"`/`"retry"` `BindingDisposition`, cross-checked fail-closed against attested `ReturnManifest.SuccessorSpecs` projected onto `VerifiedEvidenceFact.SuccessorSpecs` (`nex/accord_evidence.go`).
- Added `(*Accord).EvaluateGuards() []OptionGuardStatus` (`nex/accord.go`) for deterministic per-option guard inspection against attested evidence, and hardened `CreateProtocolFromAccord` (`nex/accord_authorize.go`) with explicit `validProtocolSpecStrings`, `ProtocolVersionV2`, and `spec.validate()` checks.
- Added AEAD-protected incremental `accordSnapshot` checkpoints (`nex/accord_snapshot.go`, `nex/accord_store.go`, `AccordSnapshotHashDomain`, `AccordEventsHashDomain`) binding `AccordView` and `Events[:EventCount]` with `IntegrityDigest`, `EventsDigest`, `validateSnapshotViewAgainstPrefix` structural/projection verification, and fail-closed UTF-8/NUL/`protocolHash` validation over `VerifiedEvidenceFact.SuccessorSpecs`; `AccordStore` restores prefix state via `restoreAccordFromSnapshot` and cryptographically tail-replays only trailing events (including parallel `replaySealedAccordEvents`), while seamlessly migrating legacy snapshot-free v1 checkpoints on write.
- Raised scale ceilings for 250-agent and deep-DAG deployments: `maxAccordParticipants` (`64 -> 256`), `maxAccordRoles` (`128 -> 512`), `maxAccordEvents` (`1024 -> 4096`), and `maxAccordSpecBytes` (`256 KiB -> 1 MiB`) in `nex/accord.go`; `maxPlanTasks` (`256 -> 2048`) and `maxPlanRevision` (`4 MiB -> 8 MiB`) in `nex/coordination_plan.go`; `maxPlanGates` (`32 -> 128`) and `maxTaskGateDependencies` (`64 -> 256`) in `nex/coordination_gate.go`.

### L0–L5 signed Steering & zero-dependency `chargeledger` (`nex`, `chargeledger`, `internal/nexum`)

- Added L1–L5 signed agent context steering (`nex/steering.go`: `SteerSignatureDomain`, `SteerDirective`, `SignedSteerDirective`, `SteerAuthority`, `SteerSelector`, `AgentProfile`, `ContextLayer`, `SignSteerDirective`, `VerifySteerDirective`, `ComposeContextStack`, `SteerAppend`/`SteerReplace`/`SteerRevoke`) with shard/layer authority bounds, height expiry, SHA-256 payload binding, deterministic layer composition, and fail-closed `ErrConstitutionalLock` rejecting any Layer 0 steering attempt.
- Exported standalone, zero-external-driver `chargeledger` (`chargeledger/state.go`, `transfer.go`, backed by `internal/nexum/charge.go`, `charge_codec.go`) delivering deterministic conservation-preserving `ScopeLedger` (`Reserve`, `Commit`, `Release`, `Transfer`, `Reclaim`, Ed25519 `SignedScopeReceipt`) and `ChargeDigest` while keeping `golang.org/x/sys` v0.47.0 as the sole external module dependency in `go.mod`.

### Attenuated sub-task delegation (`SubLease`, `nex`)

- Added `ParentLeaseRef`, `AttenuatedEnvelope`, `ErrSubLease`, `CanonicalSubLeasePath`, `SubLeasePathContained`, `ValidateAttenuatedEnvelope`, `DeriveParentLeaseRef`, `NarrowAttenuatedEnvelope`, and `TaskLeasesEqual` (`nex/coordination_sublease.go`), integrated across `ClaimRequest`, `TaskLease`, `checkAttempt`, `CoordinationStore`, and `VerifyTaskHandoff` (`nex/coordination.go`, `nex/handoff.go`).
- Enforces fail-closed monotonic relative path-prefix containment, budget ceiling narrowing, delegation depth bounds (`CurrentDepth <= MaxDepth <= ParentMaxDepth`), cycle rejection, and cross-tree worker/witness lineage separation-of-duties while preserving 100% v2.4 wire compatibility when `ParentLease` and `Envelope` are nil.

### PostgreSQL verification & lock-free SQLite `readDB` scaling (`nex`, `adapter`)

- Added `OpenSQLStoreWithReadDB`, `OpenSQLProtocolStoreWithReadDB`, `OpenSQLGoalStoreWithReadDB`, `OpenSQLCoordinationStoreWithReadDB`, `OpenSQLAccordStoreWithReadDB`, and `SetReadDB` (`nex/sql_store.go`, `nex/store.go`), plus `OpenSQLCoordinatorWithReadDB` and `(*SQLCoordinator).SetReadDB` (`adapter/coordinator_sql.go`) routing read-only queries (`Store.View`, `SQLCoordinator.Current`/`Historical`/`Admission`/`ReadyForHandoff`) through `BeginTx(ctx, &sql.TxOptions{ReadOnly: true})` onto an optional `atomic.Pointer[sql.DB]` `readDB` pool (bypassing SQLite writer mutex / `nex_checkpoint_locks` and PostgreSQL exclusive advisory locks).
- Verified strict `SQLDialectPostgres` (`$1..$N` placeholders, `BYTEA`/`BIGINT` DDL, `pg_advisory_xact_lock`) and concurrent SQLite WAL / PostgreSQL `readDB` operation under `-race` with zero external SQL driver dependencies (`nex/sql_store_nx6_test.go`, `adapter/coordinator_sql_nx6_test.go`).

## v2.5.0

### Standalone Comlink circuit & identity protocol packages (`circuit`, `identity`)

- Exported pure cryptographic `circuit` (`Identity`, `Public`, `Credential`, `Packet`, `State`, E2EE handshake/framing) and `identity` (`Binding`, `BindingDraft`, `FromComlink`, `Verify`, `PublishBinding`, `ReadBindingHistory`, SQLite-agnostic `database/sql` binding store) packages into public `github.com/WillBeebe/nexum/v2`.
- Eliminates any sibling private `origin-nex` checkout requirement (`replace nexum => ../nex`) for downstream Comlink clients and exchanges while keeping `golang.org/x/sys` v0.47.0 as the sole external module dependency.

## v2.4.2

### Stdlib RFC 9180 HPKE (`internal/message`)

- Switched RFC 9180 HPKE (`DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM`) from `github.com/cloudflare/circl/hpke` to Go 1.26 stdlib `crypto/hpke` (wire-identical; verified bidirectional interop with `circl` v1.6.5).
- Dropped `github.com/cloudflare/circl` v1.6.5 and indirect `golang.org/x/crypto` v0.54.0, leaving `golang.org/x/sys` v0.47.0 as the sole external module dependency.
- Bumped `go.mod` and GitHub Actions CI from Go 1.25 to Go 1.26, updated `DEPENDENCIES.json`, removed unused third-party notices, and regenerated `SOURCE_MANIFEST.json`.

## v2.4.1

### Runtime byte-bounded store caches & observability (`nex`)

- Replaced duplicated FIFO store caches with a generic generation-tagged `boundedCache[V]` (`nex/cache_limits.go`), plumbed `writeWithMeta` plaintext lengths across commit/load paths, exported nil-safe `SetCacheLimits` and `SetGateCacheLimits`, and populated `CacheEntries`, `CacheBytes`, and `CacheEvictions` in `StoreStats`.

## v2.4.0

### Verification fast paths & coordination extensions (`nex`, `internal/he`, `internal/message`)

- Added cached `Public.Validate`, `block_fast` witness dissent, upfront `PlannedDependencies`, `ExecutionAttestation`, Paillier sealed-Accord fast paths, and batch handoff verification.

## v2.3.1

### Storage cache & Outbox index bug fixes (`adapter`, `nex`)

- **Exact `adapter.Outbox` metadata index pruning (`adapter`):** Fixed
  `pruneIndexLocked` to verify exact key membership against the live directory
  listing instead of early-returning when `len(o.index) <= len(ids)`. Externally
  removed `.box` keys are now pruned even when new files keep the total count
  unchanged or growing, while keeping steady-state lookups allocation-free
  (`TestOutboxIndexPrunesDeletedKeysWhenCountNonDecreasing`).
- **Post-commit cache warming & SQL monotonic guard (`nex`):** Moved write-path
  cache warming in `GoalStore` (`Create`, `Apply`), `AccordStore` (`Create`,
  `Apply`, `Transact`), and `ProtocolStore` (`Create`, `Apply`, `Transact`) onto
  an internal `checkpointTx.onCommit` callback that runs under the local per-ID
  lock and strictly after `sqlTx.Commit()` succeeds (never on rollback or
  `ErrCommitUncertain`). Added a SQL version monotonicity guard across
  `GoalStore`, `AccordStore`, `ProtocolStore`, and `CoordinationStore` caches so
  concurrent writers cannot overwrite a newer cached SQL checkpoint version with
  an older one (`TestStorePostCommitCacheWarmingAndSQLMonotonicGuard`).

## v2.3.0

### Pre-scale storage, cache, and lock cleanup (`adapter`, `nex`)

- **`adapter.Outbox` 4 MiB sealed-Accord alignment & metadata index:** Raised
  the pre-decode `KindAccord` bound in `maxSignedObjectBytes` to `(4 << 20) + 4096`
  and added per-action enforcement (`maxAccordActionSignedObjectBytes`) inside
  `validateItem` so `Outbox.Enqueue` mirrors `nex.Accord`'s caps (`64 KiB + 4 KiB`
  plaintext, `512 KiB + 4 KiB` `attest`, `4 MiB + 4 KiB` sealed `vote`/`resolve`).
  Added a validated per-handle `os.FileInfo` metadata index on `Outbox` (with
  `Outbox.Stats()`) eliminating redundant $O(N)$ full-vault AEAD decrypts and
  JSON unmarshals across untouched `.box` files during warm `Enqueue`, `Due`,
  and `Unresolved` calls while preserving cross-handle/cross-process invalidation.
- **Reference-counted vault directory locks (`adapter`):** Replaced immortal
  entries in `directoryLocks` with reference-counted mutex entries so ephemeral
  and multi-tenant vault paths release memory cleanly when idle.
- **Write-path cache warming & 256-entry `GoalStore` cache (`nex`):** Upgraded
  `GoalStore` from a single-slot pointer to a bounded `256`-entry authenticated
  FIFO cache (`maxCachedGoals = 256`, with detached `GoalStore.View` clones) so
  multi-goal workloads do not thrash. Switched `GoalStore` (`Create`, `Apply`),
  `AccordStore` (`Create`, `Apply`, `Transact`), and `ProtocolStore` (`Create`,
  `Apply`, `Transact`) to warm their authenticated caches via `writeWithMeta`
  strictly after durable commit succeeds (turning $O(V^2)$ sequential
  sealed-ballot replay into $O(V)$ while leaving caches invalidated on uncertain
  SQL commits and retaining per-read AEAD authentication).

### Gate-aware scheduling, concurrency safety, and defensive APIs (`nex`, `internal/nexum`)

- **Gate-aware DAG scheduling (`nex`):** Added
  `GoalPlan.ReadyTasksWithGates(completed map[string]TaskOutcome, gates map[string]GateResolution) []TaskSpec`
  (enforcing declared non-forward `AccordGate` definitions, `AllowedOptions`,
  terminal `GateResolution` binding, commitments, and deadlock reasons) and
  store-backed `(*CoordinationStore).ReadyTasks(goalID string, height uint64) ([]TaskSpec, error)`
  returning detached unclaimed/reclaimable tasks whose task and gate dependencies
  are satisfied without mismatch.
- **Goroutine-safe `*nex.Contract` & fallible `nex.TryHash`:** Added an internal
  `sync.Mutex` to `nex.Contract` serializing concurrent in-process access while
  preserving head compare-and-swap semantics. Added `nex.TryHash(v any) (string, error)`
  alongside `nex.Hash`, and hardened `canonicalReceiptBytes` in `internal/nexum`
  to fail loudly rather than discarding `json.Marshal` errors.

### Codebase decomposition & scale benchmarks (`nex`, `adapter`)

- **Internal file decomposition (zero API changes):** Split `nex/accord.go`
  into `nex/accord.go`, `nex/accord_authorize.go`, `nex/accord_validate.go`, and
  `nex/accord_clone.go`, and split `adapter/coordinator_sql.go` into
  `adapter/coordinator_sql.go` and `adapter/coordinator_sql_row.go`.
- **Regression & scale benchmarks:** Added `TestAccordAuthorityMaxOptionSealedBallotAndTally`
  (32-option CDS94 ballots & GMR tallies through `Outbox`),
  `TestGoalPlanReadyTasksWithGates`, `adapter/scale_bench_test.go`, and
  `nex/scale_bench_test.go`.

## v2.2.0

### Fine-grained DAG scheduling (`nex`)

- **`GoalPlan.ReadyTasks`:** Added `GoalPlan.ReadyTasks(completed map[string]TaskOutcome) []TaskSpec`
  returning detached copies of uncompleted tasks whose declared task dependencies
  are satisfied by exact recorded `TaskOutcome` values, in deterministic revision
  and declaration order.

### Kernel, coordination, outbox, and crypto hardening (`nex`, `adapter`, `internal`)

- **`GoalStore` & `CoordinationStore` (`nex`):** `GoalStore.Apply` defensively
  deep-clones caller-owned `PlanRevision` slices (`Tasks`, `Gates`,
  `Dependencies`, `GateDependencies`, `AllowedOptions`, outputs, authority keys)
  and signatures before storage. `GoalStore` checkpoint loading validates
  `Plan.Spec` and verifies `Plan.Head` matches the final revision head (or goal
  ID), rejecting divergent heads with `ErrCorruptStore`.
  `CoordinationStore` authenticated cache hits verify `entry.state.Lease.GoalID == goalID`.
- **Contract consent & Unix store locks (`nex`):** `Contract.rebuildConsent`
  requires both `Seller` actor and `!agreed` before appending a `"signed-consent:"`
  consent event. Unix `lockStoreFile` retries `unix.Flock` on `unix.EINTR`.
- **Outbox concurrency & bounds (`adapter`):** `Outbox.SetNow` and clock reads
  synchronize under `o.mu`, and `Enqueue` checks pending quota and history limit
  in a single vault pass (`enforceBounds`).
- **Cryptography (`internal/he`):**
  `he.NewPaillier` fails closed (`ErrKeyGen`) on invalid, odd, or out-of-range
  bit lengths (raised to minimum `3072` bits, max `8192` in `v3.0.1+`), and
  `Paillier` methods guard against nil receivers (`Encrypt`, `EncryptWithR`,
  `KeySize`, `N`).
- **Site & CI:** Updated the static documentation site (`site/`) to the v2
  refresh (`site/v2-kit.css`, `site/v2-kit.js`) and extended `.github/workflows/ci.yml`
  to verify those built assets.

## v2.1.0

### Sealed-ballot Paillier Accords (`internal/he`, `nex`)

- **`BallotPrivacySealedPaillier`:** Adds encrypted collective ballots via
  `SealedTallyConfig`, `SealedTallyKey` (`NewSealedTallyKey`, `PublicKey`,
  `TallyAccord`), `EncryptSealedBallot`, `EncryptSealedBallotWithVetoes`,
  `EncryptSealedBallotWithOpenings`, and `SealedTallyProof`. Individual ballot
  choices remain hidden Paillier ciphertexts during voting and after resolution
  (no plaintext `Votes`, `WinningOptionDissents`, or voter lists in tallies),
  enforced with 8-round parallel CDS94 `{0,1}` OR-proofs (`he.ProveBit` /
  `he.VerifyBit`, `< 2^-128` soundness against small-factor moduli `> 65537`),
  `ExclusiveProof`, optional `SingleChoiceProof`, veto `DissentRandomness`
  openings against vote-plus-veto equivocation, and GMR-backed `he.VerifyEqual`
  aggregate proofs (`he.DecryptAndProve`). Trust boundary: hides individual
  ballots from public observers via additive Paillier, while the
  `TallyAuthority` key holder retains decryption capability (not general FHE or
  threshold DKG).

### Conditional DAG policy gates (`nex`)

- **`AccordGate` and `TaskGateDependency`:** Adds native policy-gate nodes in
  `PlanRevision.Gates` (`(*GoalStore).Gate`) and explicit terminal outcome
  dependencies in `TaskSpec.GateDependencies` (`decided`, `deadlocked`,
  `expired`, optional `AllowedOptions`, `ExpectedCommitment`, and
  `ExpectedDeadlockReason`). Preserves backward-compatible `TaskSpec.ID()`,
  `SignedPlanRevision.Head()`, and gate-free `goalRecord` JSON via
  `omitempty`.
- **`GateResolution` and enforcement:** Adds `(*CoordinationStore).RecordAccord`
  and `(*CoordinationStore).GateStatus` backed by offline `VerifyAccordBundle`
  verification and domain-separated `gateRecordKey` authenticated checkpoints
  (with idempotent retries and `ErrOperationConflict` on conflicting terminal
  heads). Extends `TaskDiscovery` with `GatesReady` and `GatesMismatch` in
  `DiscoverGoal` and enforces gate satisfaction on `CoordinationStore.Claim`.

### Encrypted SQL checkpoint stores & durable Accord outbox (`nex`, `adapter`)

- **Stateless SQL checkpoint stores (`nex`):** Adds `OpenSQLStore`,
  `OpenSQLProtocolStore`, `OpenSQLGoalStore`, `OpenSQLCoordinationStore`, and
  `OpenSQLAccordStore` over stdlib `database/sql` for `SQLDialectPostgres`
  (`pg_advisory_xact_lock`) and `SQLDialectSQLite` (immediate transaction lock
  via `nex_checkpoint_locks`), encrypting rows client-side with AES-256-GCM
  and `(namespace, id)`-bound AAD alongside authenticated warm-cache checks
  for stateless pod failover without local directory copies.
- **Outbox `AccordAuthority` (`adapter`):** Adds `KindAccord`,
  `EncodeAccord`, and `AccordAuthority` (`Apply`, `View`) for `adapter.Outbox`
  submission, lost-response reconciliation, and signed response verification
  against `nex.AccordStore`.

### Integrated demo, fuzzing, adversarial tests, and CI

- **New runnable example:** Added `examples/policy-graph`
  (`go run ./examples/policy-graph`) exercising shared SQL checkpoint failover,
  ProtocolV2 `TaskHandoff` attestations, `adapter.Outbox` + `AccordAuthority`,
  `BallotPrivacySealedPaillier`, and `AccordGate` conditional branch unlocking.
- **Security & CI:** Added `nex/v210_adversarial_test.go`, 7 native Go fuzz
  targets (`nex`, `internal/nexum`, `adapter`), and `.github/workflows/ci.yml`
  verifying formatting, `go vet`, `-race` tests, fuzz smoke, demos, docs site
  build, and `SOURCE_MANIFEST.json`.

## v2.0.2

### Evidence-gated collective decisions (`nex.Accord`)

- **`nex.Accord` and `nex.AccordStore`:** Adds an evidence-gated collective
  decision kernel (`Accord`, `AccordSpec`, `AccordStore`, `AccordBundle`,
  `VerifyAccordBundle`, and downstream authorizers
  `AuthorizeProtocolFromAccord`, `CreateProtocolFromAccord`,
  `AuthorizeTaskFromAccord`, and `AuthorizeDispositionFromAccord`). Supports
  authenticated multi-role deliberation over competing options, deterministic
  in-kernel replay of upstream `TaskHandoff` and `ProtocolBundle` proofs into
  `VerifiedEvidenceFact` records (with `ArtifactRefs` strictly filtered against
  returned artifacts), weighted/threshold/margin/mandatory-role voting, bounded
  evidence-cited vetoes, preserved signed dissent, deterministic tie-free
  resolution, and AES-256-GCM durable checkpointing with exact signed retries.
- **New runnable example:** Added `examples/accord` (`go run ./examples/accord`)
  demonstrating evidence-gated release governance over real upstream
  coordination handoffs, plus unit and adversarial suites (`nex/accord_test.go`,
  `nex/accord_adversarial_test.go`, `examples/accord/main_test.go`).

### Cryptography and Merkle hardening

- **Paillier modulus & equality proof soundness (`internal/he`, `internal/settle`):**
  `NewPaillier` enforces `gcd(N, lambda) == 1`. `FromPublic` rejects empty or
  leading-zero moduli, enforces valid modulus bounds (raised to `384..1024`
  bytes / `BitLen >= 3072` in `v3.0.1+`), oddness, trial division through
  `65537`, compositeness, and non-square checks.
  `ProveEqual` and `VerifyEqual` embed and verify a Gennaro-Micciancio-Rabin
  coprimality NIZK (`k = 8` deterministic `Z_N^*` roots over domain-separated
  canonical `N`) closing prime-power modulus equivocation end-to-end across
  `he`, `settle`, and `nexum`.
- **Transcript framing & canonical encoding (`internal/he`, `internal/settle`):**
  `zkChallenge` is domain-separated and length-framed with canonical `N.Bytes()`,
  `ct`, `m`, and `commit`; leading-zero non-canonical encodings on ciphertexts,
  aggregates, and proof fields are rejected; `zkProof` JSON decoding uses
  `DisallowUnknownFields` and rejects trailing bytes. `he.RestorePrivate`
  enforces full modulus checks, Carmichael `lambda` validity, and encrypt/decrypt
  self-verification.
- **Merkle root & aggregation (`internal/settle`):** `settle.Root` now applies
  domain separation across empty, 32-byte hex leaf, length-framed raw leaf,
  internal node, and leaf-count-committed final digests (closing odd-leaf
  duplication, leaf/internal, hex-split, and empty-slice collisions).
  `EncryptedLedger.Aggregate` validates ciphertext group membership and returns
  a defensive copy on single-lock inputs.

### Agreement kernel and encrypted message hardening

- **Sealed settlement & custody (`internal/nexum`):** `PublicSealedProof` and
  `VerifySealedSettlement` require `StatusAccepted`, valid receipt chains, and
  binding of `SealedEqualityProof` to the `"accept"` receipt commitment.
  `WithUnitAt` enforces private custody; Format-1 `StartSealed` snapshots detect
  `Scheme`/`PublicKey` so decoded snapshots cannot downgrade to plaintext `Lock`
  or overwrite `PublicKey`.
- **Receipt replay, keys, and metering (`internal/nexum`):**
  `Agreement.VerifyReceipts` validates binding terms (`ID`, `Kind`, distinct
  non-empty parties, `Amount > 0`, valid `Format`/`Mode`), mode-consistent
  lock/seal transitions (forbidding mixed `lock`+`seal`), and future deadlines;
  `OpenAgreement`, `OpenAgreementV2`, and `OpenEscrow` reject empty `id`.
  `SignReceipts` on `Agreement` verifies Ed25519 seed/public-key consistency
  and deep-clones caller key maps and slices. IEEE-754 `NaN`/`Inf` meter values
  are rejected everywhere.
- **Encrypted messages (`internal/message`):** `VerifyConversationOrder` enforces
  consistent `ConversationID`, non-dangling `ReplyTo`, `ReplyChain`-to-`ReplyTo`
  binding, and duplicate/cycle rejection. `ValidateTradeSuccessor` verifies
  parent/child signatures, `"agree"` decision, and `ReplyChain`. `Decide`
  validates `Offer.Verify()` before signing and returns a zero `Decision` on
  error. `Record.State(now)` reports `"expired"` at or after `ReleaseBy`.

### Protocol, coordination, and contract hardening

- **Protocol canonicalization & validation (`nex`):** `NewProtocol` and
  `Protocol.Apply` enforce valid UTF-8 on all v1/v2 spec and command strings
  before and after `cloneProtocol` so invalid UTF-8 cannot expand or coalesce
  and brick `ProtocolStore`. `Protocol.Apply` verifies signatures and
  `ProtocolID` (`ErrProtocolStale`) before `(Actor, RequestID)` conflict lookup.
  `validateReturn` compares `Resources` order-insensitively with `nil` equal to
  `[]ResourceUse{}`.
- **Coordination discovery & bilateral contracts (`nex`):**
  `CoordinationStore.DiscoverGoal` no longer swallows `ErrCorruptStore` or runs
  redundant Pass-2 `s.Result` lookups/locks on Pass-1 unclaimed tasks, preserving
  internally consistent snapshots. `nex.New` validates UTF-8/non-NUL `kind`,
  rejects shared Ed25519 signing keys (`ErrSameParty`), normalizes `now` and
  `deadline` to `.UTC()`, and validates RFC3339 year bounds `[0, 9999]` before
  hashing. `Contract.rebuildConsent` verifies `r.Actor == Seller`.

### Durable adapter, fencing, outbox, and effect safety

- **SQL & durable fence coordinators (`adapter`):** `SQLCoordinator.Authorize`
  on SQLite now acquires the immediate write lock via `AuthorizeTx` across `fn()`,
  closing multi-handle/multi-process split-brain races. `SQLCoordinator` seals a
  genesis token at `generation == 0` and unconditionally verifies AES-256-GCM
  tags on all read, write, and authorize paths, plus adds nil-receiver checks on
  `StopAndFenceContext`/`ConfirmFenceProofContext`. `DurableCoordinator` releases
  `coordinator.lock` before invoking `EpochSealer.SealFenceEpoch`.
  `HandoffCoordinatorDir` enforces exported `HandoffReady` (fence proof and
  non-empty checkpoint head) even across wrapped coordinators. `CopyPrivateDir`
  resolves symlinks (`os.SameFile` / subpath checks) and rejects non-empty
  destinations before modifying files.
- **Outbox, vault, and effect isolation (`adapter`):** `EffectAdapter` isolates
  records to `*.effect` with distinct AAD so shared vault directories never brick
  or overwrite `Outbox` `*.box` records. `validateID` rejects NUL bytes and
  length-frames `recordID` and `EffectRef.slot()`. `Outbox.SealAdmission`
  validates generation under lock before latching stopped state and syncs across
  handles on `ResumeAdmission`. `Outbox.Reconcile` rejects invalid/error
  candidates and clears stale candidates on `StatusUnknown`; `validateItem` and
  authorities enforce `payload.Kind == item.Kind`; duplicate `Enqueue` rejects
  metadata conflicts; `ReconcileDue` checks `NextTry` atomically under lock;
  `sameTerminal` includes `Phase`, `WorkOutcome`, and `Definitive`.
  `EffectAdapter` preserves `EffectPhaseUnknown` / `Reconcile = true` when a
  retry returns `OutcomeNotDispatched` after a prior uncertain attempt.
- **Regression suites:** Added 14 `-race` `*_v202_regression_test.go` suites
  covering all 44 verified fixes across all 9 affected packages.

## v2.0.1

### Concurrency & multi-planner scale fixes

- **`adapter.SQLCoordinator.AuthorizeTx` (SQLite WAL):** Upgrades the caller's
  SQLite transaction to an immediate write lock on `nex_fence_leases` before
  reading lease state (`UPDATE nex_fence_leases SET version = version WHERE
  scope = ?`), matching PostgreSQL `FOR SHARE` / `FOR UPDATE` linearizability
  against concurrent `StopAndFence` across multi-connection and multi-process
  SQLite WAL callers without mid-transaction `SQLITE_BUSY` lock-upgrade races.
- **`nex.GoalSpec` multi-planner scale:** Lifted the hardcoded 16-planner cap
  in `GoalSpec.validate()` to `maxPlanPlanners = 256`, enabling large
  multi-planner shared DAG goals while keeping serialized key payloads bounded.
- Added `-race` regression tests `TestSQLCoordinatorSQLiteMultiConnLinearizability`
  and `TestGoalSpecMultiPlannerScale`.

## v2.0.0

### Major module & protocol upgrades

- Go module major version path moves to `github.com/WillBeebe/nexum/v2`
  (client package `github.com/WillBeebe/nexum/v2/nex`, adapter
  `github.com/WillBeebe/nexum/v2/adapter`, CLI
  `github.com/WillBeebe/nexum/v2/cmd/nex`).
- `ProtocolVersionV2` adds content-addressed `EvidenceManifest` output review,
  explicit `IncompleteReturn` deadline closeout (`incomplete` action), and
  optional `TaskID` / `Generation` lease binding.
- Multi-agent coordination & portable proof handoffs: `GoalSpec`, `GoalStore`,
  `CoordinationStore` (`Claim`, `Finalize`, `StatusAt`, `DiscoverGoal`),
  `TaskHandoff` (`ExportHandoff`, `VerifyTaskHandoff`), and the runnable
  `examples/coordination` suite.
- Durable and distributed SQL fencing in `adapter`: `DurableCoordinator`
  (encrypted local lease vault), `SQLCoordinator` (PostgreSQL `FOR SHARE` /
  `FOR UPDATE` and SQLite immediate-lock leases using stdlib `database/sql`),
  and durable outbox admission gating (`SealAdmission`, `ResumeAdmission`,
  `AdmissionSealed`).
- Sealed-settlement proof verification (`SealedProofBundle` /
  `Agreement.VerifySealedSettlement`) plus Format 2 sealed/plaintext mode
  commitment.

### Scale & durability hardening

- Bounded `ProtocolStore` and `CoordinationStore` authenticated in-memory caches
  (`256`-entry cap with compacted FIFO eviction) so long-running coordinators
  maintain `O(1)` memory across thousands of agreements and tasks.
- `ProtocolStore.Export` confirms directory durability (`syncDir`) before
  returning a `ProtocolBundle` for handoff verification, matching `View`.
- `CoordinationStore.Claim` and `Finalize` invalidate cached entries before
  atomic checkpoint replacement so uncertain post-rename sync failures cannot
  retain stale pre-rename entries.

### Security hardening

- Paillier equality verification requires ciphertexts, proof commitments, and
  responses to belong to their required multiplicative groups. A public-data
  proof that collapsed both sides of the equation to zero is rejected.
- Agreement receipt verification derives status, recipient, and lock/close
  timestamps from the recorded transitions. Unit changes enforce the shared
  budget and step limits before mutation.
- Receipt chains now commit to the agreement's binding terms (ID, kind,
  parties, amount, unit, creation time). Rewriting `Amount`, a party or the
  unit off-ledger fails `VerifyReceipts`. The unit is set by a chained
  `unit` receipt (`WithUnit`/`WithUnitAt`) rather than a silent struct write.
- Receipts can carry an Ed25519 signature (`SignReceipts`). Shared consumers
  must independently bind the embedded key to the named actor and require the
  expected signatures. Unsigned legacy ledgers still verify.
- Receipt hashing is JSON-canonical: the old `"|"`-separated encoding
  allowed distinct receipts to share a hash.
- Optional `ReplyChain` on offers lets receiving agents verify a drained
  conversation has no gaps (`VerifyConversationOrder`).
- `Meter.MaxSteps` is clamped to 1..128 at open. Callers own accruing `CostUSD`.
- Format note: receipt hashes differ from earlier releases because the terms
  digest and canonical encoding are new. Existing stored records verify only
  against the ledger version that produced them; re-verify stored chains
  before cross-version comparison.

### Other

- Task handoffs can be exported with the original signed claim and verified
  independently against authenticated task and result pins. Verification binds
  the task, worker, generation, signed history, explicit outcome, and artifacts.
  The coordination example transfers and verifies three handoffs as JSON.
- Document that a lost protocol response is recovered by resending the stored
  signed bytes. A transport such as Comlink's `agree` packet must not Prepare
  again and must not replay speech. The circuit implementation stays out of
  this module.

## v0.3.0

- Protocol is an amount-free agreement and delegation API: admission, scoped
  roles, work and failure reports, independent witness review, resolution and
  a required return manifest. Completion means return obligations were met;
  a failed attempt can complete without being rewritten as success.
- ProtocolStore reuses the encrypted local checkpoint, exact signed retries
  and conflict rules already used by Store.
- The optional adapter package retains exact signed commands, reconciles lost
  responses, keeps external effects uncertain unless the destination can prove
  them, and proves stopped-writer fenced owner replacement in a synthetic
  harness. It is not a consensus or fleet coordinator.
- Examples: `return-handoff` and `reconcile-handoff`.

Existing bilateral Contract and Store APIs remain compatible. Distributed
ownership and production fencing remain application responsibilities.

## v0.2.0

- Optional encrypted local Store persists complete bilateral agreement state,
  custody, consent, step accounting, receipts and successful operation results.
- Signed operation IDs make exact successful retries stable across restarts and
  later commands; conflicting ID reuse and unauthenticated retries are refused.
- Crash-boundary and concurrent-process tests exercise recovery and serialization.
- The existing in-memory Command API retains its replay-refusal behavior.

The durable file format starts at version 1 and requires a separately protected
32-byte storage key. Local storage currently supports macOS/iOS and Linux;
iOS native bindings are not included. External effects and backup anti-rollback
remain application responsibilities.

## v0.1.1

- General contracts initialize their final kind through OpenAgreement. The
  OpenEscrow example API and its original opening receipt remain available.
- Direct Accept and dispatched acceptance enforce the same sealed equality proof.
- Failed bilateral settlement leaves evidence, receipt head, status and steps
  unchanged. Failed sealing also preserves encryption randomness and locks.
- Regression coverage verifies underfunded refusal, metering failures and retry
  of the same signed command after a failed settlement.
- All five collaboration examples use the updated module.

New general contracts record “agreement opened” instead of “escrow opened”;
their receipt hashes therefore differ from v0.1.0. Empty contract kinds are
rejected. Existing stored receipts are not rewritten. Atomicity is in memory,
not durable crash recovery; callers must serialize access.
