# Honeycomb Protocol — Threat Model

> RESEARCH TOY. Honeycomb is a simulation that counts modelled costs and
> exposure. It encrypts nothing and protects nobody. This document
> describes the attackers the *model* assumes, so that its numbers can
> be read — and challenged — honestly. It is not a security analysis of
> any real system, and it is not MLS.

## 1. Assets

What a real group-messaging system would be trying to protect, and what
the simulation therefore tracks exposure of:

- **Message content**, past, present, and future, per epoch.
- **Membership**: who is in the group, who joined, who left or was
  removed, and when.
- **Key material** (modelled): per-member, per-cell, per-sender, and
  group/root material, per epoch.
- **Metadata**: who talks to whom, when, how often, and how much —
  including the rekey traffic itself, whose size and timing reveal
  membership changes.
- **Availability**: members' ability to send and receive; a group that
  cannot rekey cannot safely change membership.

## 2. Actors and trust boundaries

- **Honest members** follow the policy: they rekey when told, delete
  old-epoch material, and do not share keys. The model assumes deletion
  actually happens; real devices, backups, and screenshots are out of
  scope (Section 8).
- **Malicious member**: a legitimate member who deviates. They hold
  whatever material their membership entitles them to — the model cannot
  take that back — and may additionally try to read epochs they are not
  part of, retain material after removal, flood the group with
  membership changes, or leak plaintext they legitimately received.
- **Removed member**: formerly legitimate, now excluded. The question
  the model answers is whether exclusion actually cuts off *future*
  traffic (`removed_future_access`), and at what rekey cost.
- **Joiner**: newly legitimate. The question is whether admission
  exposes *past* traffic (`joiner_past_access`).
- **External attacker** who compromises a device or cell: obtains
  whatever modelled material that member/cell currently holds. Measured
  as `compromise_blast_radius`.
- **Delivery service / server** (modelled only as a cost and metadata
  observer): routes messages and rekey traffic. In this simulation it
  is assumed to deliver faithfully and in order; Section 7 discusses
  what breaks when it does not. It still observes metadata (Section 6).

Trust boundary in one line: everything inside an epoch's membership is
trusted with that epoch's content; the model's entire job is to price
moving that boundary and to measure what leaks across it.

## 3. Malicious member

A malicious insider is the hardest actor here, and the model is blunt
about it:

- **Reading current-epoch traffic is not an attack.** A member can read
  what the group sends while they are a member, and can copy, forward,
  or screenshot it. No group protocol — Honeycomb, MLS, or any other —
  prevents an authorised reader from leaking plaintext. Any metric
  implying otherwise would be dishonest, so none is reported.
- **Retaining material across epochs** is the modelled attack: keeping
  old cell/sender/pairwise material to read traffic after removal, or
  obtaining material for epochs before joining. This is what
  `removed_future_access` and `joiner_past_access` measure, per policy.
- **Churn as denial of service**: a member who repeatedly joins, leaves,
  or triggers rekeys forces the group to pay the policy's rekey cost
  over and over. `high_churn` prices this. Policies with O(n) cost per
  change (`pairwise`, and `sender_key` on leave) amplify a single
  malicious member's churn into group-wide work; O(log n) paths
  (`honeycomb`) damp it but do not eliminate it. Rate-limiting
  membership changes is a deployment control the model does not include.
- **Equivocation / forking** (showing different members different group
  states) is **not modelled**. Real systems need transcript binding and
  a delivery service that cannot silently fork state; see
  `WHY_NOT_YET.md`. Honeycomb numbers say nothing about this attack.
- **Sybil membership**: if one person can join as many members, cell
  containment means little — they can place a Sybil in every cell.
  Identity and admission control are out of scope; the model assumes
  membership itself is meaningful.

## 4. Removed member reading future traffic

Goal of the defence: after removal and the ensuing rekey, future epochs
are unreadable to the removed member (`removed_future_access` false/0).

- `honeycomb`: removal rekeys the member's cell and tree path; future
  epochs use material the removed member never held — *provided* the
  rekey completes before further messages are sent, and provided no
  remaining member leaks the new material. Messages sent in the window
  between removal and completed rekey are exposed in any real system;
  the model charges the rekey but does not simulate that race, so its
  `removed_future_access` is a best case.
- `pairwise`: pairs involving the removed member are destroyed; future
  traffic uses pairs they are not part of. Clean in the model, O(n) to
  execute.
- `sender_key`: the expensive case. Until every remaining sender
  redistributes a fresh sender key, the removed member holds sender
  keys that still decrypt future messages. A deployment that skips or
  delays redistribution to save bandwidth silently trades away exactly
  this property; the model reports the exposure rather than assuming
  the redistribution always happens promptly.

Residual risk in all policies: the removed member keeps everything they
read while a member, forever. Removal is prospective only.

## 5. Joiner reading past traffic

Goal of the defence: a joiner receives current-epoch material only, so
pre-join traffic stays unreadable (`joiner_past_access` false/0).

- This holds in the model only if old-epoch material was actually
  deleted by existing members and is not re-shared for "history sync"
  convenience. Real products often *want* joiners to see history; doing
  so is a product decision that deliberately gives up this property,
  and it should be labelled as such, not discovered later.
- `pairwise` gets this almost for free (new pairs, no old pairs).
  Tree/cell and sender-key designs get it by issuing only current
  material — cheap, but only as strong as members' deletion and
  non-sharing behaviour, which the model assumes rather than enforces.

## 6. Compromise containment

When a member or cell is compromised, what fraction of the group and
its messages is exposed — the blast radius
(`compromise_blast_radius`) — and does the group heal?

- `honeycomb` *assumes* containment: exposure is the compromised cell
  and the epochs its material covers, and a path rekey after detection
  restores future epochs (post-compromise security in the model). This
  is the central fiction to scrutinise. It holds only if cells truly
  hold independent material, if the tree path is rekeyed with fresh
  entropy the attacker does not have, and if compromise is *detected* —
  undetected compromise heals nothing, in the model or in reality.
- `pairwise` contains exposure to the compromised member's pairs, at
  O(n) rekey cost to heal.
- `sender_key` exposure is broad until redistribution: every sender key
  the compromised member held decrypts that sender's traffic, past
  (within the key's lifetime) and future (until rotation).

What containment never means: messages already read by the attacker are
not un-read; a compromised member's *own* past messages and identity
are exposed; and if the attacker remains a member (malicious insider,
Section 3), rekeying around them is theatre until they are removed.

## 7. Metadata

Even if content were perfectly protected, the following leaks to a
delivery service or network observer, and Honeycomb's own rekey counts
make the point concrete:

- **Membership events**: rekey traffic spikes announce joins, leaves,
  and removals, and its size hints at group size and policy. O(n)
  redistribution is a louder signal than an O(log n) path update.
- **Timing and volume**: who sends, when, and how much; group activity
  patterns; who is online to receive rekeys.
- **Social graph**: group membership itself is sensitive metadata,
  independent of any message.

The simulation does not model padding, cover traffic, sealed sender, or
mixing, and its byte counts are not padded sizes. A real design must
treat metadata as a first-class asset; this model only refuses to
pretend it away.

## 8. Out of scope

Explicitly not modelled, and therefore not evidenced by any Honeycomb
number:

- Real cryptography: algorithm choice, key generation, randomness
  quality, side channels, implementation bugs.
- Authentication: proving a member is who they claim, credential
  issuance/revocation, device identity, multi-device sync.
- Delivery-service misbehaviour: forking group state, withholding or
  reordering rekeys, selective delivery. (A server that can fork state
  can defeat join/leave secrecy while every counter here looks fine.)
- Endpoint security: malware, unlocked devices, backups, screenshots,
  coercion, lawful-access demands.
- Replay, downgrade, and version-negotiation attacks.
- Availability attacks beyond churn cost: network partitions, a member
  who never comes online to receive rekeys, state divergence after
  offline periods.
- Legal, safety, and abuse considerations (spam, harassment, reporting)
  that real encrypted groups must somehow reconcile with confidentiality.

## 9. Summary table

| Threat | Modelled? | Metric / scenario | Honest limit |
|---|---|---|---|
| Malicious member leaks current plaintext | No — impossible to prevent | — | Authorised readers can always leak |
| Malicious member retains material across epochs | Yes | `removed_future_access`, `joiner_past_access` | Assumes honest deletion by others |
| Churn denial of service | Yes, as cost | `high_churn`, `rekey_messages` | No rate limiting modelled |
| Removed member reads future | Yes | `removed_future_access`, `join_leave` | Best case: no removal/rekey race |
| Joiner reads past | Yes | `joiner_past_access`, `join_leave` | Assumes no history sync / re-sharing |
| Member/cell compromise | Yes | `compromise_blast_radius`, `compromise` | Containment is an assumption; needs detection to heal |
| Metadata exposure | Discussed, not counted | rekey sizes as a hint | No padding/cover modelled |
| Server forking, equivocation | No | — | Needs transcript binding + delivery guarantees |
| Sybil / identity attacks | No | — | Membership assumed meaningful |
| Endpoint compromise beyond key exposure | No | — | Devices, backups, screenshots out of scope |

The through-line: Honeycomb prices the *shape* of group key management
under stated assumptions. Where an assumption does the heavy lifting —
cell independence, prompt redistribution, honest deletion, faithful
delivery — this document says so, because that is exactly where a real
system would fail first.
