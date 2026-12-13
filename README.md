# Honeycomb Protocol

> **RESEARCH TOY — MLS-inspired simulation. Not MLS, not production cryptography.
> Do not use for real messages.** No real encryption is performed; this models
> who holds which key, and what that costs.

Group end-to-end encryption at scale: members live in honeycomb **cells** (≤8),
a tree of keys sits above them, and a join/leave rekeys only the path to the
root — O(log n) instead of telling everyone. Compromise is contained to a cell
in the model. Compared honestly against naive pairwise keys and sender keys
(the Signal-style group approach) on identical seeded traces.

**Live demo:** https://geltraxgt.github.io/honeycomb-protocol/
**Spec:** [SPEC.md](SPEC.md) · **Threat model:** [THREAT_MODEL.md](THREAT_MODEL.md) ·
**Why not yet:** [WHY_NOT_YET.md](WHY_NOT_YET.md)

![Demo](docs/screenshots/demo.png)
![Cells rekeying](docs/screenshots/honeycomb.gif)

## Benchmark (real run, `bench/results.json`, 3 policies × 5 scenarios × seeds 1–3)

Mean rekey messages / compromise blast radius / joiner past access / message ciphertexts:

| scenario | honeycomb | pairwise | sender_key |
|---|---|---|---|
| small_group | **120** / 0.443 / 0 / 164 | 150 / 1.0 / 0 / 501 | 1,123 / 1.0 / **1.0** / **57** |
| large_group (256) | **2,296** / **0.043** / 0 / 8,529 | 36,219 / 1.0 / 0 / 33,735 | 935,023 / 1.0 / 0.36 / **133** |
| high_churn | **2,163** / 0.138 / 0 / 1,558 | 7,930 / 1.0 / 0 / 5,155 | 353,243 / 1.0 / 0.33 / **114** |
| compromise | **630** / **0.117** / 0 / 1,763 | 3,029 / 1.0 / 0 / 6,444 | 81,280 / 1.0 / 0.67 / **104** |
| join_leave | **454** / 0.259 / 0 / 271 | 977 / 1.0 / 0 / 957 | 16,693 / 1.0 / 0.33 / **47** |

Removed-member future access is 0.0 for every policy in every scenario —
prompt rekeying/redistribution is a model assumption, stated in the threat model.

## Honest reading

- **Rekey cost is where the tree wins, and it is not close at scale:**
  large group 2,296 vs pairwise 36,219 vs sender-key 935,023 rekey messages.
  Sender-key leave redistribution is O(n) per member, O(n²) total — that is
  the bill real sender-key groups pay, and why MLS exists.
- **Sender keys win message bandwidth everywhere** (133 ciphertexts vs
  honeycomb 8,529 in large_group): one ciphertext for the group beats relay
  copies. The tree buys cheap membership change, not cheap messages.
- **Joiner past access:** sender_key hands joiners current sender keys, so
  joiners can read past messages (1.0 small, 0.36 large). Honeycomb/pairwise: 0.
- **Blast radius:** honeycomb 0.043 in large groups (worst-case bridge member
  0.152) vs 1.0 for both baselines. But compromise message exposure is 1.0
  for every policy in the compromise scenario — containment limits key
  material and eviction cost, not plaintext a member legitimately received.
- **Small groups:** honeycomb's edge shrinks (120 vs 150 rekey) and can lose
  on churn rekey alone; pairwise leave is free and only pairwise prevents
  impersonation (shared symmetric cell/sender keys do not).
- Cell containment and prompt redistribution are **model assumptions**, not
  proven properties. Metadata, equivocation, Sybil and delivery-service
  trust are discussed in [THREAT_MODEL.md](THREAT_MODEL.md), not solved.

## Why we are not using this

Real MLS (RFC 9420) took years of IETF standardisation and is still hard to
deploy: key packages, delivery/authentication services, state sync, forks,
multi-device, recovery. See [WHY_NOT_YET.md](WHY_NOT_YET.md). This toy models
the shape of the trade-off; it is not a replacement.

## Run it

```bash
git clone https://github.com/GeltraxGT/honeycomb-protocol.git
cd honeycomb-protocol
./bin/honeycomb demo
./bin/honeycomb bench
./bin/honeycomb sim --policy honeycomb --scenario large_group --seed 7
python3 -m unittest discover -s tests -v
```

Python standard library only. MIT licence.
