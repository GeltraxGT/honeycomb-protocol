# Why Not Yet — Honeycomb, MLS, and the Distance Between Them

> RESEARCH TOY. Honeycomb simulates the *cost shape* of group key
> management. This document explains why the real problem — the one MLS
> standardises — is years of work, and why nothing here is a shortcut
> around it.

## The short version

If you want group end-to-end encryption for real users, use MLS
(RFC 9420) via a maintained implementation. Honeycomb exists to build
intuition about rekey costs and exposure *before* that machinery, in a
simulation small enough to read in an afternoon. The gap between the
two is not a matter of adding encryption to the toy; it is most of the
problem.

## MLS standardisation took years, for good reasons

Messaging Layer Security was developed in the IETF MLS working group
over a period of years before RFC 9420 was published in July 2023, with
the architecture, extensions, and ongoing work continuing around it.
That timeline was not bureaucratic padding. Group key agreement had to
be designed, formally analysed, implemented by multiple independent
teams, and made interoperable — including the unglamorous parts:
encodings, error handling, version and ciphersuite negotiation,
extensions, and test vectors that let implementations prove they agree.

Each of those steps found problems the previous one missed. That is
what standardisation is *for*. A simulation written in a weekend — this
one included — has had none of that scrutiny, and its clean O(log n)
curves are clean partly because every hard case was defined away
(`THREAT_MODEL.md` lists where).

## Client complexity is the real cost

The asymptotic rekey cost is the easy part to state and, in production,
often not the hard part at all. A real MLS client must additionally
handle:

- **Group state synchronisation**: every member must agree on the same
  group state and epoch, despite messages arriving out of order,
  members being offline for weeks, and proposals racing each other.
  Diverged state means undecryptable messages or, worse, silently
  different membership views.
- **Forks and equivocation**: a malicious member or delivery service
  showing different states to different members must be detected, via
  transcript hashes and confirmation tags — machinery with no analogue
  in this simulation.
- **Multi-device membership**: a "member" is really several devices,
  each with its own keys, joining and leaving independently.
- **State storage and deletion**: group state is sensitive; it must be
  stored safely, updated atomically, and old epoch secrets actually
  deleted — on real phones, with backups, restores, and crashes.
- **Recovery**: lost devices, corrupted state, and members who return
  after long absence need a way back in that does not quietly break
  join/leave secrecy.
- **Scale pathologies**: very large groups, inactive members who never
  update their leaf keys, and the bandwidth/battery cost of rekey
  traffic on mobile networks.

None of this appears in Honeycomb's counters. A policy that wins the
benchmark can still lose the product.

## Key packages: joining is a protocol, not an event

In the simulation, a join is a trace event with a cost. In MLS, a
prospective member first publishes a **key package** — signed,
expiring, single-use key material fetched from a server — so they can
be added to a group while offline. That raises questions the toy never
asks: Who hosts key packages, and what metadata does fetching one leak?
How are they authenticated, expired, and replenished? What stops a
server from substituting its own key package and inserting itself into
the group? Welcome messages, external joins, and resumption all build
on this. Join/leave secrecy in practice stands or falls on this
plumbing, not on the tree shape.

## The delivery service is part of the security story

MLS deliberately separates the cryptographic protocol from the
**delivery service** that routes messages and the **authentication
service** that vouches for member credentials — but "separate" does not
mean "trusted" or "irrelevant". The delivery service sees metadata
(membership, timing, sizes), can withhold or reorder commits, and must
be prevented from forking group state undetectably. The authentication
service decides what a member identity even means; get credentials
wrong and every secrecy property is about the wrong people. Honeycomb
assumes faithful, ordered delivery and meaningful membership. Real
deployments have to earn both.

## What "yet" would actually require

For a Honeycomb-like idea to be taken seriously as a protocol — rather
than as the teaching simulation it is — it would need, at minimum:

1. A complete specification: wire formats, state machine, error cases,
   negotiation, and extensions, precise enough for independent
   implementation.
2. Real cryptography with analysed constructions, and formal security
   proofs (or at least machine-checked models) for join/leave secrecy
   and post-compromise security under a stated adversary — including
   the malicious-member and delivery-service cases.
3. At least two independent implementations passing shared test
   vectors and interoperating, plus fuzzing and side-channel review.
4. Key-package, credential, delivery, and multi-device designs, with
   metadata analysis.
5. Operational experience: large groups, churn, offline members,
   recovery, abuse handling — the places group protocols actually
   break.

That is, roughly, the MLS programme. Which is the point: the honest
answer to "why not just ship the toy?" is that the toy omits the parts
that take years *because they are where the security lives*.

## What Honeycomb is good for

- Building intuition for why tree-based rekeying beats O(n)
  redistribution as groups and churn grow — and where it does not
  (small groups, where constants dominate).
- Making join/leave secrecy and compromise blast radius concrete,
  measurable quantities instead of slogans.
- Teaching the shape of the problem before the machinery of RFC 9420.

Use it for that. For real messages, use MLS.
