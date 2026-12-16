# Carry personal obligations across workers

Use `ReplayAccount` when a participant already has an authenticated journal and
can check a delivery locally. It projects one participant's duties, capacity and
experience with each peer. A replacement worker receives the same constraints
from the same journal. A new shared agreement with independently signed
verdicts or transfers can use the [obligation ledger](README.md).

## Admission

1. Pin the participant identity, journal head, domain and policy version.
   Verify the entire ordered prefix and each signed opening. For bilateral
   work use `delegation.VerifyMoves` with independently pinned agreements and
   heads. Verify the message digest, role bindings and openings separately.
2. Map only that domain's decisions to `AccountEvent` in **local admission
   order**. Bind every field, including round, terms and priority, to verified
   data. Use stable unique decision IDs and one fresh thread per invitation.
   Empty thread and roles denote a unilateral action.
3. Replay including the proposed decision before committing. Admit only on
   success and append against the same head atomically. On a competing write,
   reload and revalidate. An in-progress round is a valid prefix.
4. Rebuild on restart. Keep the journal, opened work, relationship counts and
   resulting view private. The view confers no authority and carries no
   signature. It cannot detect omitted events, forks or forged inputs itself.

`AccountPolicy.Terms` admits proposals and `Check(terms, work)` verifies actual
output. Both functions must be deterministic over the pinned policy version.
A false check is a definite failure. Defer admission when evidence is missing.
Adapters can restrict actions further for a narrower domain.

## One personal turn, one independent helper turn

Start each round with `offer` or `unavailable`. Both open the personal turn.
Only an offer enables bilateral work. Finish the personal turn and dispose of
all negotiations before opening the next round. Round IDs cannot repeat.

| Decision | Consequence |
| --- | --- |
| Invite | Spend the principal's personal turn. A decline or cancellation leaves it spent. |
| Accept or counter | Reserve the helper turn. A declined counter releases it. An accepted counter fixes the new terms and preserves the invitation's priority. |
| Deliver or withdraw | Spend the helper turn. A failed delivery or withdrawal after acceptance opens a duty owed to that principal. |
| Confirm | Credit checked work only. A false confirmation costs the principal's next personal turn. Only a signed `rest` pays that cost. Helping others remains possible. |
| Dispute and close | Preserve what happened. Neither disagreement nor closure can erase a failed delivery. Bilateral `solo` is a principal's disposition after decline, withdrawal or dispute. |
| Originate | Spend the personal turn to set a purpose without an assignment. The originating decision identifies the new duty and its terms. |
| Threadless solo | Spend the personal turn on the frozen target. A failed attempt retains it. A checked success retires just that duty and leaves the original breach and all costs on record. |
| Rest | Spend the personal turn, paying a pending forfeit if one exists. |

The eligible target freezes at round opening. Higher priority wins (1–100,
with zero for unranked work). Equal priority preserves creation order. A new
arrival cannot displace that target until a later round. The target constrains
a solo attempt and leaves the participant free to rest or choose other
permitted work.

For each peer, `AsPrincipal` describes work requested by this account and
`AsPartner` work requested from it. A private repair updates only the repairing
participant's view. Peer acknowledgement requires its own verified exchange.
Self-initiated work is counted separately in `Originated` and `Fulfilled`.
