# Honeycomb Protocol — Simulation Specification

```
Independent research note                                        Honeycomb
Category: Informational (research toy)                    December 2026

        Honeycomb: A Toy Model of Tree- and Cell-Based
              Group Key Management Costs and Secrecy
```

## Status of This Memo

This document is **not** an IETF document. It is not a Request for
Comments, it has not been reviewed by the IETF, the IRTF, or any
standards body, and it must not be cited as one. The RFC-style layout is
used only because it is a convenient, familiar way to write a precise
specification.

This document is **not** the Messaging Layer Security (MLS) protocol
[RFC9420], is not wire-compatible with MLS, does not implement MLS, and
makes no claim of interoperability with any MLS implementation.

Honeycomb is a **RESEARCH TOY**: a deterministic simulation that counts
messages, bytes, and exposure under simplified group-key-management
policies. It performs no production cryptography, encrypts no real
messages, and **must not be used to protect real communications**. Where
this document says a policy "rekeys", "encrypts", or "contains a
compromise", it means the simulation *models* that event and charges the
policy a cost for it; no keys are generated and nothing is confidential.

Distribution of this memo is unlimited.

## Abstract

Group end-to-end encryption has to answer two questions at once: how
much work does a membership change cost, and who can read what before
and after that change? Honeycomb is a small, seeded simulation that
compares three stylised answers — a tree/cell policy (`honeycomb`), a
naive pairwise policy (`pairwise`), and a sender-key policy
(`sender_key`) — over identical membership and message traces. It
reports rekey traffic, encrypted-message counts, compromise blast
radius, and joiner/removed-member access, so that the trade-offs can be
inspected numerically instead of argued about in the abstract. The
simulation is deliberately much simpler than MLS; Section 9 and
`WHY_NOT_YET.md` describe what that simplification omits.

## Table of Contents

1. Introduction
2. Conventions and Terminology
3. Model Overview
4. Policies
5. Scenarios
6. Metrics
7. Determinism and Fair Comparison
8. Command-Line and Benchmark Interfaces
9. Security Considerations
10. IANA Considerations
11. References

## 1. Introduction

In a two-party encrypted conversation, a key change is cheap: the two
parties run a handshake and move on. In a group of *n* members, every
join, leave, or device compromise raises the same questions at scale:

- How many members must receive new key material, and how much of it?
- Can a member who just joined read messages sent before they joined?
- Can a member who just left (or was removed) read messages sent after
  they left?
- If one member's device is compromised, what fraction of the group's
  traffic is exposed?

Real protocols answer these questions with real cryptography and a great
deal of machinery (see `WHY_NOT_YET.md`). Honeycomb answers a narrower,
prior question: *under a simplified cost model, how do the shapes of
those answers differ between policies?* It is a measuring instrument
for intuition, not a protocol proposal.

The name comes from the `honeycomb` policy's structure: the group is
partitioned into cells arranged under a key tree, so that a compromise
or membership change is — in the model — contained to one cell and the
path from that cell to the root, rather than touching every member.

## 2. Conventions and Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in RFC 2119 / RFC 8174.
They constrain implementations *of this simulation* (for example, the
benchmark's refusal behaviour in Section 8). They impose no requirement
on any real messaging system.

- **Member**: a simulated participant in the group. Members join, leave,
  send messages, and may be compromised or act maliciously in attack
  scenarios. Members are identified only within a simulation run.
- **Epoch**: a period between membership changes. Each join, leave, or
  removal that triggers a rekey advances the epoch. Key material from
  one epoch is modelled as useless in another.
- **Cell**: a subset of members that share modelled key material in the
  `honeycomb` policy. Cells are the unit of compromise containment.
- **Tree path**: the sequence of modelled keys from a member's leaf (or
  cell) up to the group root. Rekeying a path costs O(log n) messages
  for a group of *n*.
- **Rekey message / rekey byte**: one modelled control message carrying
  new key material, and its modelled size. These are abstract cost
  units, not a wire format; there is no encoding to be compatible with.
- **Blast radius**: the fraction of the group (or of its messages)
  modelled as exposed when one member or cell is compromised.
- **Joiner past access**: whether, or what fraction of, pre-join traffic
  a new member can read in the model.
- **Removed future access**: whether, or what fraction of, post-removal
  traffic a removed member can read in the model.
- **Trace**: the seeded sequence of events (joins, leaves, messages,
  compromises) a scenario generates. Identical traces are replayed
  across policies (Section 7).

## 3. Model Overview

A simulation run is parameterised by a **policy**, a **scenario**, and
a **seed**. The scenario generates a trace of events; the policy decides
what each event costs and what it exposes. A run produces a
JSON-serialisable dictionary of metrics (Section 6).

Conceptually, the modelled group state is:

```
                    [ group root key ]
                     /              \
              [ cell A ]          [ cell B ]
              /    |    \          /    |    \
           members ...          members ...
```

This picture is illustrative. The simulation does not maintain real
keys for the root, cells, or members; it maintains counters and
exposure fractions derived from the policy's rules.

### 3.1 Membership events

- **Join**: a new member is added. Policies differ in whether the joiner
  receives only current-epoch material (no past access) and in how many
  existing members must be sent updated material.
- **Leave / removal**: a member departs or is removed. Policies differ
  in how much material must be rotated so the departed member cannot
  read future epochs, and in whether that rotation happens at all.
- **Compromise**: a member's (or cell's) modelled key material is
  exposed to an attacker. The metric of interest is the blast radius,
  and whether subsequent rekeys heal the exposure (post-compromise
  security in the model) or the exposure persists.

### 3.2 Messages

Application messages are counted (`messages_encrypted`) but not
modelled beyond that: there is no plaintext, ciphertext, padding,
ordering, or delivery semantics. Message counts exist so that exposure
fractions have a denominator and so policies can be compared on the
same workload.

## 4. Policies

The simulation defines exactly three policies. Their names are part of
the interface and MUST be accepted verbatim by the CLI and benchmark.

### 4.1 `honeycomb` (tree/cell)

Members are partitioned into cells under a key tree. A membership
change rekeys the affected cell and the tree path to the root:
O(log n) rekey messages per change for a group of *n*, plus cell-local
work. A compromise is modelled as exposing the compromised member's
cell and the epochs that cell's material covers, not the whole group —
that containment is an *assumption of the model*, stated here so it can
be challenged, not a proved property. Joiners receive current-epoch
material only; removed members are excluded from the next epoch.

### 4.2 `pairwise` (naive baseline)

Every pair of members shares modelled key material. Setup is O(n^2)
pairs, and a membership change costs O(n) rekey messages (every
remaining member's pair with the joiner/leaver is created or destroyed,
and group material, if any, is redistributed to all). This is the
"obviously correct, obviously expensive" baseline: joiner past access
and removed future access are nil in the model because pairs are
per-member, but the cost grows linearly per change and quadratically at
setup.

### 4.3 `sender_key` (redistribution baseline)

Each sender distributes a sender key to the group; messages are modelled
as encrypted under the sender's current key. Sending is cheap, but a
leave or removal requires every remaining sender to redistribute fresh
sender keys — O(n) redistribution on leave — if removed members are to
lose future access. A compromise exposes everything the compromised
sender keys cover until redistribution. This policy models the family of
designs where the expensive operation is concentrated on membership
removal rather than spread over every change.

### 4.4 What the policies are not

None of the three is MLS, Signal's group protocol, or any deployed
system. `honeycomb` borrows the *idea* of tree-based group keys (as in
TreeKEM, the key-schedule core of MLS) and adds cells as a containment
fiction; `pairwise` and `sender_key` are baselines chosen to make the
cost curves legible. Costs are asymptotic shapes with modelled
constants, so cross-policy comparisons are meaningful only within this
simulation.

## 5. Scenarios

The simulation defines five scenarios. Their names are part of the
interface and MUST be accepted verbatim.

- `small_group`: a handful of members, light churn. Sanity baseline;
  fixed overheads dominate and asymptotic differences should mostly
  disappear — if a policy "wins" big here, suspect the constants.
- `large_group`: many members, moderate churn. This is where O(log n)
  vs O(n) rekey paths separate.
- `high_churn`: frequent joins and leaves. Stresses rekey frequency;
  policies that concentrate cost on leave (`sender_key`) or on every
  change (`pairwise`) pay repeatedly.
- `compromise`: one or more members/cells are compromised mid-run.
  Reports blast radius and whether later epochs heal.
- `join_leave`: focused join-then-leave (and remove) sequences that
  measure joiner past access and removed future access directly.

Attack simulations — a malicious member, a removed member attempting to
read future traffic, and a joiner attempting to read past traffic — are
exercised within these scenarios (principally `compromise` and
`join_leave`) and reported through the access metrics in Section 6.
`THREAT_MODEL.md` describes what each attacker is assumed able to do.

## 6. Metrics

`run_simulation(policy, scenario, seed=...)` returns a JSON-serialisable
dictionary containing at least:

| Field | Meaning |
|---|---|
| `rekey_messages` | Modelled control messages spent on rekeying over the run. |
| `rekey_bytes` | Modelled bytes of that rekey traffic. |
| `messages_encrypted` | Application messages modelled as encrypted. |
| `compromise_blast_radius` | Fraction of the group/messages exposed by the modelled compromise(s); 0 when no compromise occurs. |
| `joiner_past_access` | Boolean or fraction: pre-join traffic readable by a joiner. |
| `removed_future_access` | Boolean or fraction: post-removal traffic readable by a removed member. |
| `epochs` | Number of epochs the run advanced through. |
| `members_final` | Group size at the end of the run. |

Implementations MAY include additional fields (for example, the policy,
scenario, and seed echoed back). Consumers — the benchmark and CLI in
Section 8 — MUST NOT assume fields beyond this table, and MUST pass
unknown fields through rather than discarding them.

Lower is better for `rekey_messages`, `rekey_bytes`, and
`compromise_blast_radius`. `joiner_past_access` and
`removed_future_access` SHOULD be false/0 for a policy that claims
join/leave secrecy; a non-zero value is a finding, not a rounding
error, and must be reported as-is.

## 7. Determinism and Fair Comparison

- A run MUST be deterministic for a given (policy, scenario, seed)
  triple: same inputs, same metrics, on any machine, using only the
  Python standard library.
- Traces MUST be identical across policies for a given scenario and
  seed. Policies are compared on the same joins, leaves, messages, and
  compromises; only the costing and exposure rules differ. A comparison
  in which each policy sees a different workload is invalid and MUST
  NOT be published as a benchmark result.
- Seeds exist to show variance, not to be cherry-picked. Benchmarks
  SHOULD report several seeds per (policy, scenario) pair and MUST
  record the seeds used alongside the results.

## 8. Command-Line and Benchmark Interfaces

### 8.1 Core dependency and refusal

The specification, threat model, and this document stand alone. The
benchmark (`bench/bench.py`) and CLI (`bin/honeycomb`) do not: they
drive the simulation core (`honeycomb` package, slice A). If the core
cannot be imported, both MUST refuse to run — printing an explanatory
message to stderr and exiting with status **2** — rather than
fabricating numbers, falling back to a built-in imitation, or writing a
results file. A benchmark that invents its inputs is worse than no
benchmark.

### 8.2 `bench/bench.py`

On success, the benchmark runs every policy against every scenario for
each requested seed, and writes `bench/results.json` (or a path given
by `--output`) containing the raw per-run metrics plus the policies,
scenarios, and seeds used. Exit status is 0 on success, 2 when the
core is absent, and 1 on usage errors or a core that errors.

### 8.3 `bin/honeycomb`

The CLI provides three subcommands:

- `demo`: run one small, legible simulation and print a human-readable
  summary.
- `bench`: run the benchmark of Section 8.2.
- `sim`: run a single (policy, scenario, seed) simulation and print its
  metrics as JSON.

Exit status is 0 on success, 2 when the core is absent (refusal, as in
Section 8.1), and 1 on usage errors (unknown subcommand, policy, or
scenario; malformed arguments) or runtime errors from the core.
`--help` exits 0 and does not require the core.

## 9. Security Considerations

This simulation provides no security. It has no keys, no ciphers, no
authentication, and no adversary model beyond the exposure fractions it
counts. Nothing in a Honeycomb result is evidence that a real system
built along similar lines would be secure, or insecure; the numbers
describe the model's assumptions, which are spelled out in
`THREAT_MODEL.md` precisely so they can be disagreed with.

Real group messaging security additionally requires, at minimum:
authenticated key exchange and member credentials, a delivery service
that cannot silently fork group state, protection against replay and
downgrade, metadata protection, secure storage and deletion on devices,
and post-compromise recovery — the subject of `WHY_NOT_YET.md`. MLS
[RFC9420] is the standardised attempt at that problem; anyone building
for real users should start there, not here.

## 10. IANA Considerations

This document has no IANA actions. It registers no protocol, port, media
type, or code point, and no registry should be created for it.

## 11. References

- [RFC9420] Barnes, R., Beurdouche, B., Robert, J., Millican, J.,
  Omara, E., and K. Cohn-Gordon, "The Messaging Layer Security (MLS)
  Protocol", RFC 9420, July 2023.
- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate
  Requirement Levels", BCP 14, RFC 2119, March 1997.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119
  Key Words", BCP 14, RFC 8174, May 2017.

Background reading (not normative, not implemented here): the TreeKEM
design underlying MLS group key agreement, and the MLS architecture
document describing the delivery and authentication services MLS
assumes.
