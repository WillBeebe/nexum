# Nexum v3 Architecture (`github.com/WillBeebe/nexum/v3`)

Nexum v3 upgrades the embedded cryptographic coordination kernel from single-authority local checkpoints (v2) to **Tier-2 Sovereign Consensus (R1)** and **Scale-Hardened Programmable Protocols (R2)** with a minimal, allowlisted footprint in `go.mod` under Go 1.27: Mater is the sole direct module requirement; pgwire is indirect (`github.com/WillBeebe/mater v1.0.2` and indirect `github.com/WillBeebe/pgwire v0.1.2` via `mater/contracttest`; `pactum` remains 100% Go stdlib-only and `pgwire/driver` is never imported).

Every v3 subsystem exposes a **pure public-key offline verifier** that replays cryptographic transcripts without private keys, host state, or network access.

---

## System Overview

```
┌────────────────────────────────────────────────────────────────────────────┐
│                   R1a: Tier-2 Multi-Authority Consensus                    │
│  AuthorityCluster (QuorumMajority | QuorumBFT) · SafeNode 2-Phase Voting   │
│  PrepareQC -> LockedQC -> CommitQC -> EpochCommit · EquivocationDetector   │
│  ReplicatedAuthorityLog (Cumulative SHA-256 StateRoot, AES-256-GCM Store)  │
└───────────────▲────────────────────▲────────────────────▲──────────────────┘
                │ AnchorStreaming    │ AnchorProtocolV3   │ AnchorTwoPhase
                │ WorkReport         │ Transcript         │ ThresholdAccord
┌───────────────┴──────────┐ ┌───────┴──────────────────┐ ┌┴─────────────────┐
│ R2a: 100k+ Scale Storage │ │ R2b + R2c: Protocol v3   │ │ R1b + R2b:       │
│ ShardedGoalStore (1..1024│ │ ProtocolSpecV3 DAG       │ │ TwoPhaseSealed   │
│ shards, NXBF/NXBS codec, │ │ M-of-N Graded Reviews    │ │ Accord           │
│ atomic multi-shard batch)│ │ SpeculativeAttemptSet    │ │ Phase 1 Propose  │
│ StreamingWorkReport      │ │   <-> CausalSoDValidator │ │ FreezeCommitment │
│ (monotonic chunks +      │ │ CausalSoDGraph (§7.5):   │ │ Phase 2 NXOR01   │
│  SealSigned Merkle root) │ │  ForkRootConvID taint +  │ │ (t,n)-Threshold  │
│                          │ │  Anti-Dissent-to-Seize   │ │ Paillier + ZK    │
└──────────────────────────┘ └──────────────────────────┘ └──────────────────┘
```

---

## R1: Tier-2 Sovereign Consensus & Threshold Cryptography

### R1a. Multi-Authority Consensus & `ReplicatedAuthorityLog`
- **Files:** `internal/consensus/cluster.go`, `internal/consensus/raft_bft.go`, `nex/authority_cluster.go`
- **Fault Models (`QuorumMode`):**
  - `QuorumMajority` (`raft_majority`): crash-fault majority quorum $\lfloor n/2 \rfloor + 1$ ($f = \lfloor (n-1)/2 \rfloor$).
  - `QuorumBFT` (`hotstuff_bft`): HotStuff-style Byzantine quorum $\lceil (2n+1)/3 \rceil = n - \lfloor (n-1)/3 \rfloor$ ($f = \lfloor (n-1)/3 \rfloor$).
- **Two-Phase Cross-View Safety:**
  - Every consensus height runs `PhasePrepare` $\rightarrow$ `PrepareQC` (`LockedQC`) $\rightarrow$ `PhaseCommit` $\rightarrow$ `CommitQC` $\rightarrow$ hash-chained `EpochCommit`.
  - `Proposal.ValueDigest()` and `EpochCommit.ComputeCommitHash()` are view-independent so locked cross-view re-proposals converge on identical commit hashes.
  - `ViewChangeVote.LockedQC` is cryptographically signed under `ConsensusViewChangeDomain` so relays cannot strip safety locks during leader rotation (`AdvanceViewWithQuorum` extracts `highQC`).
  - `Vote.JustifyQC` and `QuorumCertificate.JustifyQC` carry recursively verified quorum-certified `PrepareQC` links (bounded by `MaxJustifyChainDepth = 64`), verified fail-closed by `verifyJustifyQCLink` to eliminate self-attested justification spoofing.
  - `AuthoritySigner` enforces per-authority SafeNode locking, monotonic `highestView` tracking across view changes, and atomic lock-before-`VoteCommit`.
- **Equivocation Detection & Slashing:**
  - `EquivocationDetector` detects `EquivocationProposal`, `EquivocationVote`, and cross-view `EquivocationLockViolation` across arbitrary multi-hop `JustifyQC` chains in arrival-order-independent linear time (and `DetectConflictingCommits` extracts offline proofs from conflicting same-height commits).
- **Replicated State Anchoring:**
  - `ReplicatedAuthorityLog` wraps `AuthorityCluster` (in-memory via `NewReplicatedAuthorityLog` or private AES-256-GCM disk-backed via `OpenReplicatedAuthorityLog`), maintaining a deterministic cumulative SHA-256 `StateRoot` over `(CheckpointProtocol | CheckpointAccord | CheckpointGoal, ObjectID -> Head)` entries.
- **Offline Verifiers:** `VerifyQuorumCertificate`, `VerifyEpochCommit`, `VerifyEpochChain`, `VerifyEpochSubchain`, `VerifyEquivocation`, `VerifyReplicatedCheckpoints`.

### R1b. Trusted-Dealer $(t,n)$-Threshold Paillier Keygen & Verifiable Partial Decryption
- **Files:** `internal/he/threshold_paillier.go`, `nex/accord_threshold.go`
- **Trusted-Dealer Keygen & Post-Distribution Zero Single-Host Custody:**
  - `he.GenerateThresholdKey(ThresholdParams{Bits, Threshold, Total})` performs **trusted-dealer** threshold key generation (not interactive multi-party DKG): a setup-time dealer generates a safe-prime RSA modulus $N = pq$ ($p = 2p'+1, q = 2q'+1$; default 3072 bits via `DefaultThresholdPaillierBits`, allowed 3072–8192 bits via `MinThresholdPaillierBits`..`MaxThresholdPaillierBits`, $2 \le t \le n \le 64$), computes a degree-$(t-1)$ Shamir polynomial mod $Nm$ with $d \equiv 0 \pmod m$ and $d \equiv 1 \pmod N$, emits Feldman commitments $C_k = v^{\Delta a_k} \bmod N^2$ and per-authority verification keys $v_i = v^{\Delta s_i} \bmod N^2$, and performs **best-effort wiping** of master secret intermediates ($p, q, p', q', m, d, a_k$) via `wipeBigInt` (subject to Go `math/big` GC allocation and copying semantics, so the setup host is trusted during keygen).
  - **Post-distribution**, neither `he.ThresholdPublicKey` nor any single `he.ThresholdKeyShare` holds decryption authority alone ($t \ge 2$). `ThresholdKeyDistribution.TakeShare` + `WipeShares` supports single-owner handoff and best-effort wiping of remaining dealer share copies.
  - **Public-Key Validation Scope:** `ThresholdPublicKey.Validate` checks structural bounds, modulus size/odd/composite/non-square/small-factor checks, generator non-degeneracy, $\gcd(4\Delta^2, N) = 1$, unit membership, and Feldman commitments, while **relying on the keygen dealer for safe-prime and $\gcd(N, \varphi(N)) = 1$ validity** (no safe-prime or GMR coprimality NIZK is carried on `ThresholdPublicKey`).
- **Chaum-Pedersen ZK Partial Decryption & Lagrange Combination:**
  - Each authority computes $c_i = c^{2\Delta s_i} \bmod N^2$ alongside a non-interactive Fiat-Shamir Chaum-Pedersen proof of $\log_{c^4}(c_i^2) = \log_v(v_i) = \Delta s_i \pmod{N^2}$ pinned to `ThresholdShareProofDomain` (`"nexum/he/threshold-paillier-share/v3\x00"`) and the caller's context digest.
  - `he.CombinePartialDecryptions` verifies all shares, rejects $<t$ or duplicate authority indices, interpolates $c_{\text{comb}} = \prod (c_i^2)^{\lambda_{0,i}^S} \bmod N^2$, and recovers $M = L(c_{\text{comb}}) \cdot (4\Delta^2)^{-1} \bmod N$.
- **Threshold Sealed Accords:**
  - `ThresholdAccordSession` runs voting (binary `NXOR\x01` CDS94 voter proofs + Ed25519 signatures) $\rightarrow$ `CloseVoting` (`ThresholdTallySnapshot`) $\rightarrow$ $\ge t$ `SubmitThresholdPartialDecryption` $\rightarrow$ `FinalizeThresholdTally`.
- **Offline Verifiers:** `he.VerifyKeyShare`, `he.VerifyPartialDecryption`, `VerifyThresholdPartialDecryption`, `VerifyThresholdAccordTally`.

---

## R2: 100k-Task Sharded Storage, ProtocolSpec v3 & Hardened Causal SoD

### R2a. Sharded Append-Only `GoalStore` & `StreamingWorkReport`
- **Files:** `nex/sharded_goal_store.go`, `nex/streaming_report.go`
- **`ShardedGoalStore`:**
  - Hash-partitions 100k+ tasks across `1..1024` shards (`DefaultShardCount = 64`), bounding every shard payload strictly below the 16 MiB checkpoint cap (`DefaultMaxShardBytes = 8 MiB`, `MaxAllowedShardBytes = maxCheckpoint - 1024`).
  - Zero-reflection binary frame/snapshot codec (`NXBF` / `NXBS`), $O(1)$ in-memory ready queue and dependency in-degree tracking, and $O(\text{batch} + E_{\text{batch}})$ in-batch cycle rejection (`PutTasksBatch`).
  - Atomic all-or-nothing multi-shard `AppendBatch` in ascending shard order across all three backends:
    - `OpenMemoryShardedGoalStore`
    - `OpenLocalShardedGoalStore` (per-shard AES-256-GCM `shard_%04d.log` + atomic `shard_%04d.snap`, rollback on OS error, sticky `ErrCommitUncertain` on double fault)
    - `OpenSQLShardedGoalStore` / `OpenSQLShardedGoalStoreWithReadDB` (`SQLDialectSQLite` & `SQLDialectPostgres`, single SQL transaction, sorted `pg_advisory_xact_lock` / `nex_checkpoint_locks`, lock-free `readDB` pool via `SetReadDB`).
- **`StreamingWorkReport`:**
  - Incrementally streams Ed25519-signed, hash-chained `WorkCheckpoint` chunks (`AppendCheckpoint`, monotonic `Seq`, unbroken `PrevCheckpointHash`, `ChunkSHA256`, non-decreasing UTC timestamps under `StreamingReportSignatureDomain`).
  - `Seal` computes the domain-separated Merkle + chain-tip `SealedRootDigest`; `SealSigned` adds a worker Ed25519 `SealSignature` preventing relay truncation + unsigned re-seal.
- **Offline Verifiers:** `StreamingReportVerifier` (`VerifyNext`, `VerifySeal`, `VerifySealStrict`), `VerifyStreamingWorkReport`, `VerifyStreamingWorkReportStrict`.

### R2b. Programmable `ProtocolSpecV3` & `TwoPhaseSealedAccord`
- **Files:** `nex/protocol_v3.go`, `nex/accord_twophase_sealed.go`
- **`ProtocolSpecV3`:**
  - Declarative multi-stage DAG (`StageKindWork`, `StageKindReview`, `StageKindSpeculative`, `StageKindAccord`, `StageKindTerminal`) with Kahn acyclicity checks, entry-stage BFS reachability, and deterministic `TopologicalOrder()`.
  - `WitnessQuorum` (`RequiredM`, `TotalN`, `RequiredFamilies`, `RequireStrictCrossFamily`) + `GradedReviewPolicy` (`MaxAllowedMajor`, `BlockOnCritical`, `MinAverageScore`): early settlement once $M$ diverse approvals satisfy policy; early rejection once blocking dissents exceed $N - M$ or thresholds become unreachable.
  - Every `GradedReview` pins `ChallengeDigest == ComputeReviewChallengeDigest(spec, stageID, targetDigest)` (binding `spec.Digest()`, `Nonce`, `StageID`, and `TargetDigest`), and every `StageReport` / `StageTransitionRecord` binds `SpecDigest == spec.Digest()`.
  - `SpeculativeAttemptSet` (`NewSpeculativeAttemptSetForSpec`): races up to $K$ hedged attempts with Ed25519-signed registration, reporting, at-most-one `CommitSpeculativeWinner` (`ErrWinnerAlreadyCommitted` on double-commit or committing pruned attempts), and irreversible `PruneSpeculativeLoser` receipts. Every attempt, winner commitment, and prune receipt cryptographically binds `ProtocolSpecV3.Digest()` (stopping cross-`Nonce` speculative replay), and `PruneSpeculativeLoser`, `CommitSpeculativeWinner`, `VerifySpeculativeAttemptSnapshot`, and `VerifyProtocolV3Transcript` enforce `AllowedDeciders`, `!stageWorkers` (no rival worker pruning/committing), and `SoDValidator` (`Role: "decider"`).
  - Pluggable `SoDValidator` hook invoked during `Validate()`, runtime execution, and `VerifyProtocolV3Transcript()`.
- **`TwoPhaseSealedAccord`:**
  - Canonical `TwoPhaseSealedAccordSpec.SpecDigest()` under `TwoPhaseAccordSpecDomain` commits via length-prefixed SHA-256 to ALL spec fields (`AccordID`, `Nonce`, `Purpose`, `Scope`, sorted `Participants`, `AuthorizedProposers`, `AuthorizedAttesters`, `FreezeAuthority`, `TallyAuthority`, `PaillierPublicKey`, sorted `Voters`, `Evidence`, `GenesisOptions`, proposal bounds, ballot/tie-break/approval/role rules, and optional pinned `ThresholdPublicKey` + `ThresholdAuthorities`).
  - Single verifiable Accord spanning **Phase 1 (`PhaseOpenProposals`)** dynamic signed `ProposeOption` + `AttestEvidence` $\rightarrow$ atomic SHA-256 + Ed25519 `FreezeOptionsCommitment` (`FreezeProposals`, binding `SpecDigest`) $\rightarrow$ **Phase 2 (`PhaseSealedVoting`)** binary `NXOR\x01` CDS94 sealed ballots pinned via `TwoPhaseBallotContextDigest(accordID, specDigest, freeze.CommitmentDigest)` $\rightarrow$ **Tally (`PhaseTallied`)** (with `SpecDigest` signed in every Phase-1/2/freeze/ballot/tally payload).
  - Rejects post-freeze option additions, deletions, reorderings, spec field mutations, cross-`Nonce` replay, or metadata tampering fail-closed (`ErrTwoPhaseFreezeMismatch` / `ErrTwoPhaseSpec` / `ErrTwoPhaseSignature`).
- **Offline Verifiers:** `VerifyGradedReview`, `VerifySpeculativeAttemptSnapshot`, `VerifyProtocolV3Transcript`, `VerifyTwoPhaseSealedAccord`.

### R2c. Hardened Causal Stage-Scoped SoD (Blueprint §7.5)
- **File:** `nex/causal_sod.go`
- **Core Invariant:** For every stage event $e$,
  $$\text{CausalWriters}(e) \cap \bigl(\text{Reviewers}(e) \cup \text{Deciders}(e)\bigr) = \emptyset$$
  verified statically (`ValidateStaticPlan`, `ValidateStaticPlanWithEdges`), dynamically (`CausalSoDGraph.AdmitStageAction`), and purely offline in $O(|E|\cdot|P|)$ time (`VerifyCausalSoDProof`).
- **Transitive Closure Construction:**
  - Union-Find equivalence classes over `ConvID` / `ForkSourceConvID` / `ForkRootConvID` prevent KV-prefix fork-taint laundering (`ErrForkTaintViolation`).
  - Cycle-safe BFS over `SubLeaseEdge` + `DelegatorChain` closes multi-hop delegation lineage.
  - Topological propagation carries `CausalWriters` across `TaintPropagating` parent stages.
- **Anti-Dissent-to-Seize-Remediation (`ErrDissentSeizeViolation`):**
  - Blocking dissenters cannot unilaterally seize remediation on a downstream or sibling stage (including via SubLease, `DelegatorChain`, or fork taint).
  - Cross-generation remediation requires a signed `RemediationAuthorization` pinned to either a designated coordinator key (`Kind="coordinator"`) or an offline-verified independent-voter Accord (`Kind="accord"` via `AuthorizeTaskFromAccord`). Accord voter independence (`verifyAccordVoterIndependence`) fails closed if any tainted actor lacks a registered `PubKey`, checks both `taintedActorIDs` and `taintedPubs`, pins every Accord voter's `(Actor, SigningKey)` against registered non-tainted actors or `CausalSoDPolicy.TrustedAccordVoters` (blocking key rotation and ephemeral puppet voters), and requires independent approving votes (`BallotApprove` on the winning option or verified sealed tally).
  - `AuthorizeRemediationTransition` permanently strips the remediator from `Reviewers(e_2) \cup Deciders(e_2)`, enforces fresh unforked witnesses disjoint from both prior writers and prior reviewers (plus cross-family when enabled), and blocks `Deciders(e_2)` admission until at least one fresh witness has reviewed $e_2$.

---

## R1 + R2 Integration Bridges (`nex/v3_bridge.go`)

`nex/v3_bridge.go` connects the R1 and R2 layers without modifying core Layer-1 wire formats:

1. **`CausalSoDValidator` (`NewCausalSoDValidator`):**
   - Implements `ProtocolSpecV3`'s `SoDValidator` interface on top of `*CausalSoDGraph`.
   - `ValidateSoD` runs non-destructively on an immutable snapshot clone (safe for repeated/concurrent `ProtocolSpecV3.Validate()` and pure offline `VerifyProtocolV3Transcript()`), preserving typed `ErrProtocolV3SoD` + `ErrCausalSoDViolation` / `ErrForkTaintViolation` / `ErrDissentSeizeViolation` wrapping and enforcing `ModelFamily` consistency.
   - `AdmitAction` enforces live runtime admission directly through `CausalSoDGraph.AdmitStageAction`, while `AdmitStageReport`, `AdmitGradedReview` (automatically calling `CausalSoDGraph.RecordBlockingDissent` / `StageRoleBlockingDissenter` whenever `!rev.Approve || rev.Severity.IsBlocking(policy)` holds, matching `EvaluateQuorumWithContext`), and `AdmitStageTransition` verify signed `ProtocolSpecV3` artifacts before mutating live `CausalSoDGraph` state with zero private field access.
   - `VerifyTranscriptAndProof` runs `VerifyProtocolV3Transcript`, replays all stage workers, speculative hedgers, every speculative prune & winner decider (`StageRoleDecider`), graded reviews (recording blocking dissents whenever `!rev.Approve || rev.Severity.IsBlocking(policy)`), and transition deciders onto an isolated clone of `CausalSoDGraph`, and verifies the resulting `CausalSoDProofBundle` via `VerifyCausalSoDProof`.
2. **Threshold Paillier $\leftrightarrow$ `TwoPhaseSealedAccord`:**
   - Pinning `TwoPhaseSealedAccordSpec.PaillierPublicKey = dist.PublicKey.NBytes()`, `ThresholdPublicKey = dist.PublicKey`, and `ThresholdAuthorities = dist.Authorities` conducts Phase 1 dynamic proposals, `FreezeOptionsCommitment`, and Phase 2 binary `NXOR\x01` CDS94 voting with post-distribution zero single-host private key custody (after trusted-dealer threshold keygen and share handoff) while committing the threshold committee into `SpecDigest()`.
   - `PrepareTwoPhaseThresholdSnapshot` computes homomorphic option + `MandatoryRoles` aggregates bound to `SpecDigest`; $\ge t$ authorities generate Ed25519-signed Chaum-Pedersen partial decryptions via `ComputeTwoPhaseThresholdPartial(..., createdAt)` whose ZK context (`twoPhaseThresholdContextDigest`) length-frames `SpecDigest` and the canonical authority roster `(Index, Actor, Signing, Encryption)` (preventing proof transplantation to forged keys or cross-`Nonce` replay); `FinalizeTwoPhaseThresholdTally` verifies every proof against the pinned spec committee, deterministically sets unforgeable `TalliedAt = max(partial.CreatedAt)` (rejecting diverged timestamps), combines via Lagrange interpolation, evaluates `OptionGuards`/thresholds/tie-breaks, and atomically transitions the Accord to `TwoPhaseTallied`.
   - `VerifyTwoPhaseThresholdAccord` replays the full Phase 1 $\rightarrow$ Freeze $\rightarrow$ Phase 2 $\rightarrow$ Threshold Tally bundle purely offline, verifying pinned `ThresholdPublicKey` & `ThresholdAuthorities`, `SpecDigest`, every Chaum-Pedersen proof, `TalliedAt == max(partial.CreatedAt)`, and `TallyDigest`.
3. **`ReplicatedAuthorityLog` Epoch Anchoring:**
   - `AnchorStreamingWorkReport`, `AnchorProtocolV3Transcript`, and `AnchorTwoPhaseThresholdAccord` (plus symmetric offline verifiers `VerifyAnchoredStreamingWorkReport`, `VerifyAnchoredProtocolV3Transcript`, and `VerifyAnchoredTwoPhaseThresholdAccord`) verify each v3 artifact offline before committing its canonical digest into a quorum-certified `EpochCommit` chain (`CheckpointGoal`, `CheckpointProtocol`, `CheckpointAccord`).

---

## Migration Notes: Nexum v2 $\rightarrow$ v3 (`v3.0.1` / `v3.0.2`)

1. **Module Path & Go Version:**
   - Update imports from `github.com/WillBeebe/nexum/v2/...` to `github.com/WillBeebe/nexum/v3/...` (Go 1.27 required).
   - No third-party runtime dependencies beyond the allowlisted `go.mod` entries. Mater is the sole direct module requirement; pgwire is indirect (`github.com/WillBeebe/mater v1.0.2` and indirect `github.com/WillBeebe/pgwire v0.1.2` via `mater/contracttest`; `pactum` remains 100% Go stdlib-only and `pgwire/driver` is never imported).
   - For current downstream installation instructions and the release pin, see [Using Nexum from Go](INSTALL.md).
2. **Compatible Existing Surfaces:**
   - Unsealed v2.6.0/v3.0.0 primitives (`ProtocolSpec` v2, plaintext `Accord` / `AccordStore`, `GoalStore`, `CoordinationStore`, `SubLease`, `SteerDirective`, `circuit`, `identity`, and `adapter`) remain intact and wire-compatible.
   - Sealed Accords, `TwoPhaseSealedAccord`s, `Agreement`s, and `EncryptedLedger`s generated with **$\ge 3072$-bit (`>= 384`-byte)** Paillier moduli and `HPKESuite` envelopes remain compatible, including mixed compact binary `NXOR\x01` and legacy JSON CDS94 bit proofs over $\ge 3072$-bit keys.
3. **Breaking Changes & Compatibility Boundaries (`v3.0.1`+):**
   - **3072-Bit (`384`-Byte) Paillier & Threshold Paillier Floor (`internal/he`, `internal/settle`, `internal/nexum`, `nex`):**
     - `NewPaillier`, `FromPublic`, `he.RestorePrivate`, `settle.NewEncryptedLedger`, `settle.RestorePrivate`, `settle.VerifyPublic`, `GenerateThresholdKey`, `ThresholdPublicKey.Validate`, `RestoreThresholdKeyShare`, `nex.New`, `nex.NewSealedTallyKey`, `nex.RestoreSealedTallyKey`, `nex.NewThresholdKeyDistribution`, and `nexum.VerifySealedProofBundle` now enforce a strict minimum modulus of **3072 bits** (`384` canonical bytes) and default to **3072 bits** (rejecting `512`/`1024`/`2048`-bit keys fail-closed).
     - **Impact:** Persisted sealed `Accord`s, `TwoPhaseSealedAccord`s, `TwoPhaseThresholdAccord`s, `SealedProofBundle`s, `EncryptedLedger` checkpoints, `PrivateCheckpoint`s, and threshold keys/shares created with `1024`-bit or `2048`-bit moduli under `v2.x` or `v3.0.0` fail validation, checkpoint recovery, decryption, and offline replay under `v3.0.1+`. Drain in-flight `< 3072`-bit agreements and mint fresh `>= 3072`-bit keys before upgrading.
   - **`chargeledger.ChargeDigest` Digest Switch & Exported Surface Removal (`chargeledger`, `internal/nexum`):**
     - `chargeledger.ChargeDigest` (`internal/nexum.ChargeDigest`) switched from `v3.0.0`'s legacy non-NIST 256-bit hash (legacy Ethereum SHA3) to Go standard-library SHA-256 (`crypto/sha256`), while keeping the domain separation strings `"nexum/charge/scope-receipt/v1"` and `"nexum/charge/scope-state/v1"` unchanged (`chargeledger/transfer.go`, `internal/nexum/charge_codec.go`).
     - **Impact:** Every `v2.6.0`/`v3.0.0` `ScopeReceipt.Hash()`, `SignedScopeReceipt` signature, `ReceiptHead`, and `StateRoot` is cryptographically incompatible and fails `VerifySignedScopeReceipt` and `VerifyReceiptChain` under `v3.0.1+`. Re-issue/re-anchor serialized `ScopeReceipt` histories across the upgrade boundary.
     - **Removed `chargeledger` Symbols:** Removed the unused plaintext charge state/batch/SQL host API (`State`, `NewState`, `Genesis`, `Resource`, `BudgetAccount`, `Request`, `Receipt`, `Batch`, `History`, `Result`, `ChargeHeader`, `SealHeader`, `Host`, `OpenSQLHost`, `OpenMemoryHost`, `RunHeightClock`, `SQLDialect`, `DialectSQLite`, `DialectPostgres`, `HostOption`, `WithDialect`, `WithCloseDB`, `WithSkipPragmas`, `VerifyHistory`, re-exported `Charge*` / `ErrChargeTerms` / `ErrResource` / `ErrRequest` / `ErrCapacity` / etc.). The deterministic conservation ledger (`ScopeLedger`, `NewScopeLedger`, `BudgetGrant`, `ChargeDigest`, `ChargeParty`, `SignedScopeReceipt`, `ScopeReceipt`, `ScopeAccount`, `ScopeAction`, `ScopeSnapshot`, `SignScopeReceipt`, `VerifySignedScopeReceipt`, `VerifyBudgetGrantConservation`) remains intact.
   - **`internal/message` Fail-Closed HPKE & Trade Wrapper Removal:**
     - `supportedKeySuite` now accepts only `HPKESuite` (`"HPKE-X25519-HKDF-SHA256-AES256GCM"`). Persisted empty-`KeySuite` or non-HPKE offers and records fail `Offer.Verify`, `WrapKey`, and `Open` with `ErrInvalid`.
     - Removed exported `TradeLink`, `TradePayload`, `Obligation`, `ValidateTradeSuccessor`, `SendOptions.Trade`, `Terms.Trade`, `Decision.Rekey`, `Release.KEMCiphertext`, and deprecated rekey stub types/constants from `internal/message` (`nex` never re-exported those symbols).
   - **Removed Unused Prototype & Vendored Code (`internal/nexum`, deleted mining/batch packages):**
     - Deleted unused legacy prototype sibling ledgers (`internal/nexum`) along with deprecated external 256-bit hash, PoW, and L2 batch-seal packages and unused `internal/nexum` charge state-machine helpers.
4. **Opt-In v3 Upgrades:**
   - **Single-authority checkpoint log $\rightarrow$ Multi-authority consensus:** Wrap store heads with `NewAuthorityCluster` (`QuorumMajority` or `QuorumBFT`) and `OpenReplicatedAuthorityLog` to emit hash-chained `EpochCommit` QCs and slashing `EquivocationEvidence`.
   - **Single-host Paillier tally key $\rightarrow$ Trusted-dealer $(t,n)$-Threshold Paillier:** Replace `NewSealedTallyKey` with `NewThresholdKeyDistribution` + `ThresholdAccordSession` (or `TwoPhaseSealedAccord` + `FinalizeTwoPhaseThresholdTally`) for post-distribution zero single-host decryption custody (after setup-time dealer keygen, share handoff, and best-effort wiping under Go `math/big` GC); as of `v3.0.1+`, both single-host Paillier and $(t,n)$-Threshold Paillier enforce a 3072-bit (`384`-byte) minimum modulus and default.
   - **Monolithic `GoalStore` $\rightarrow$ `ShardedGoalStore`:** Adopt `OpenLocalShardedGoalStore` / `OpenSQLShardedGoalStoreWithReadDB` (adapting existing `TaskSpec` via `ShardedTaskFromSpec`) for 100k+ task DAGs, paired with `StreamingWorkReport` (`SealSigned` + `VerifyStreamingWorkReportStrict`).
   - **Static v2 protocols $\rightarrow$ `ProtocolSpecV3` + `CausalSoDGraph`:** Define multi-stage DAGs with `WitnessQuorum`, `GradedReviewPolicy`, and `SpeculativeAttemptSet`, and attach `NewCausalSoDValidator(graph)` to `ProtocolSpecV3.SoDValidator` for Blueprint §7.5 fork-taint and anti-dissent-to-seize enforcement.
