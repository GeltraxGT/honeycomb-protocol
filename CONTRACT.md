# Honeycomb Protocol — CONTRACT (binding)

RESEARCH TOY — not MLS, not production cryptography, do not use for real messages.

Group E2E encryption at scale, MLS-inspired: tree-based group keys, sender keys,
membership churn, join/leave secrecy, honeycomb cells containing compromise.

## Slices
- A (core, clone -a): `honeycomb/` package. Deterministic seeded simulation.
  Policies: `honeycomb` (tree/cell rekey O(log n) path), `pairwise` (naive O(n) per
  membership change / O(n^2) setup), `sender_key` (O(n) redistribution on leave).
  API: `run_simulation(policy, scenario, seed=...) -> dict` JSON-serialisable with
  rekey_messages, rekey_bytes, messages_encrypted, compromise_blast_radius (fraction
  of group/messages exposed when one member/cell compromised), joiner_past_access
  (bool/fraction), removed_future_access, epochs, members_final.
  Scenarios: small_group, large_group, high_churn, compromise, join_leave.
  Attack sims: malicious member, removed member reading future, joiner reading past.
  Tests in tests/test_core.py.
- B (spec/bench/cli, clone -b): SPEC.md (RFC-style, explicitly not IETF/MLS),
  THREAT_MODEL.md, WHY_NOT_YET.md (MLS standardisation years, client complexity),
  bench/bench.py writing bench/results.json (refuse exit 2 without core),
  bin/honeycomb CLI demo|bench|sim exit 0/2/1. Tests tests/test_cli.py.
- C (demo, clone -c): web/index.html + web/honeycomb.js + web/style.css, zero
  external resources, honeycomb cells rekeying visualisation, policy/scenario
  toggles, counters in words, RESEARCH TOY label, keyboard + reduced-motion.
  Root index.html redirects to web/.

## Rules
Python stdlib only. Identical seeded traces across policies. Honest losses in
README (integration). No backdating, no credentials, GeltraxGT only.
