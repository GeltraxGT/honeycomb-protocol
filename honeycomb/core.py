"""Honeycomb Protocol core simulation.

RESEARCH TOY -- not MLS, not production cryptography, do not use for real
messages. No real encryption happens here: this module models *key
possession* (which member holds which key identifiers) and counts the
control messages / ciphertext copies each policy needs. Attack outcomes
(joiner reading the past, removed member reading the future, compromise
blast radius) are measured from that possession model, not asserted.

Policies
--------
pairwise
    Every pair of members shares a pairwise key. Setup is O(n^2) pair
    establishments, a join is O(n) new pairs, a leave needs no rekey at
    all (remaining pairs are untouched -- an honest win), but every group
    message is encrypted separately for each recipient: O(n) ciphertexts
    per message. A compromised member shares a key with everybody, so the
    key-material blast radius is the whole group. Pairwise keys are the
    only policy here where a malicious member cannot impersonate another
    sender to a third party (they do not hold that pair's key).

sender_key
    Signal/WhatsApp-style sender keys: each member has a sender key held
    by every other member. Setup is O(n^2) distributions. A join is O(n)
    (existing senders send their *current* keys to the joiner, who can
    therefore decrypt earlier messages from the current epoch -- past
    access leaks unless everyone rotates on join). A leave forces every
    remaining member to rotate and redistribute: O(n) messages per member,
    O(n^2) total. One ciphertext per message (the bandwidth win), but a
    compromised member holds everyone's sender keys: blast radius is the
    whole group and impersonation of any sender is possible.

honeycomb
    MLS/TreeKEM-inspired cells: members are partitioned into cells of at
    most ``CELL_SIZE``; each cell has a cell key, one bridge member per
    cell holds an inter-cell key. A group message is encrypted under the
    sender's cell key, relayed bridge-to-bridge under the inter-cell key,
    and re-encrypted under each destination cell's key, so it costs
    O(number of cells) ciphertexts -- more than sender_key, far fewer
    than pairwise. Membership changes rekey along a tree path:
    O(log n) control messages (path update plus a welcome for a joiner),
    and only the affected cell's key rotates. A compromised ordinary
    member exposes only its cell's key material; a compromised bridge
    additionally exposes the inter-cell key, which is reported separately
    as the worst case. Cell keys are symmetric and shared, so a malicious
    member can impersonate another member of its cell.

Honest limits of the model
--------------------------
* ``compromise_blast_radius`` is the fraction of the *group* whose current
  key material is exposed (shares a current key with the compromised
  member), averaged over all members as potential compromise targets.
  It is not plaintext secrecy: any current member legitimately receives
  every group message, so ``compromise_message_exposure`` (fraction of
  recorded ciphertexts decryptable with the captured keys) is high for
  every policy. Containment buys cheaper eviction and a smaller set of
  keys to rotate, not retroactive secrecy from a member.
* Tree path updates are counted, not simulated node-by-node; internal
  tree node keys are abstracted into the cell/inter-cell keys.
* Control-message sizes use flat constants (see below); real TreeKEM
  updates carry encrypted path secrets whose size grows with tree depth,
  which the welcome message here approximates.
* No network, ordering, concurrency, or asynchronous-delivery modelling.
  MLS exists precisely because those parts are hard.

Determinism: the event trace (messages, joins, leaves, compromise target)
is generated from ``seed`` *before* any policy runs, so all three policies
see identical traces for the same scenario and seed.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass, field

POLICIES = ("honeycomb", "pairwise", "sender_key")
SCENARIOS = ("small_group", "large_group", "high_churn", "compromise", "join_leave")

CELL_SIZE = 8
KEY_BYTES = 32
CONTROL_OVERHEAD_BYTES = 48
CONTROL_MESSAGE_BYTES = CONTROL_OVERHEAD_BYTES + KEY_BYTES  # one wrapped key
CIPHERTEXT_OVERHEAD_BYTES = 28  # nonce + authentication tag, per copy

_SCENARIO_PARAMS = {
    #          initial  steps  p_msg  p_join  (remainder is leave)  max_n
    "small_group": (8, 80, 0.70, 0.15, 24),
    "large_group": (256, 160, 0.85, 0.075, 320),
    "high_churn": (48, 400, 0.30, 0.35, 96),
    "compromise": (64, 140, 0.75, 0.125, 96),
    "join_leave": (16, 120, 0.40, 0.30, 40),
}
_MIN_MEMBERS = 4


# --------------------------------------------------------------------------
# Trace generation (policy-independent, seeded)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Event:
    kind: str  # "message" | "join" | "leave" | "compromise"
    actor: int  # sender / joiner / leaver / compromised member
    size: int = 0  # plaintext bytes for messages


@dataclass
class Trace:
    initial_members: list
    events: list
    snapshot_step: int  # step at which hypothetical compromise is measured
    snapshot_member: int


def generate_trace(scenario: str, seed: int) -> Trace:
    """Build the deterministic event trace for a scenario/seed pair."""
    if scenario not in _SCENARIO_PARAMS:
        raise ValueError(f"unknown scenario {scenario!r}; expected one of {SCENARIOS}")
    n0, steps, p_msg, p_join, max_n = _SCENARIO_PARAMS[scenario]
    rng = random.Random(f"honeycomb:{scenario}:{seed}")
    members = list(range(n0))
    next_id = n0
    events: list[Event] = []
    # Forced beats so every scenario exercises join, leave and a compromise
    # snapshot even if the RNG would not produce them.
    forced_join_step = steps // 4
    forced_leave_step = steps // 2
    compromise_step = (steps * 13) // 20
    snapshot_member = None
    seen_join = seen_leave = False
    for step in range(steps):
        if step == compromise_step:
            snapshot_member = rng.choice(members)
            if scenario == "compromise":
                events.append(Event("compromise", snapshot_member))
                members.remove(snapshot_member)
                continue
        roll = rng.random()
        if step == forced_join_step and not seen_join:
            kind = "join"
        elif step == forced_leave_step and not seen_leave:
            kind = "leave"
        elif roll < p_msg:
            kind = "message"
        elif roll < p_msg + p_join:
            kind = "join"
        else:
            kind = "leave"
        if kind == "join" and len(members) >= max_n:
            kind = "message"
        if kind == "leave" and len(members) <= _MIN_MEMBERS:
            kind = "join"
        if kind == "message":
            events.append(Event("message", rng.choice(members), rng.randint(20, 280)))
        elif kind == "join":
            events.append(Event("join", next_id))
            members.append(next_id)
            next_id += 1
            seen_join = True
        else:
            leaver = rng.choice(members)
            events.append(Event("leave", leaver))
            members.remove(leaver)
            seen_leave = True
    if snapshot_member is None:  # pragma: no cover - compromise_step < steps
        snapshot_member = members[0]
    return Trace(list(range(n0)), events, compromise_step, snapshot_member)


# --------------------------------------------------------------------------
# Group state per policy
# --------------------------------------------------------------------------

@dataclass
class MessageRecord:
    step: int
    sender: int
    key_ids: frozenset  # keys under which copies of this message exist


@dataclass
class Group:
    policy: str
    members: list = field(default_factory=list)
    held: dict = field(default_factory=dict)  # member -> set of key ids ever held
    current_keys: dict = field(default_factory=dict)  # member -> set of current key ids
    cells: dict = field(default_factory=dict)  # cell id -> list of members (honeycomb)
    member_cell: dict = field(default_factory=dict)
    cell_version: dict = field(default_factory=dict)
    intercell_version: int = 0
    sender_version: dict = field(default_factory=dict)
    next_cell_id: int = 0
    # counters
    rekey_messages: int = 0
    rekey_bytes: int = 0
    setup_messages: int = 0
    setup_bytes: int = 0
    messages_encrypted: int = 0
    message_ciphertexts: int = 0
    message_bytes: int = 0
    plaintext_bytes: int = 0
    records: list = field(default_factory=list)

    # -- accounting ------------------------------------------------------
    def _control(self, count: int, size: int = CONTROL_MESSAGE_BYTES, setup=False):
        self.rekey_messages += count
        self.rekey_bytes += count * size
        if setup:
            self.setup_messages += count
            self.setup_bytes += count * size

    def _give(self, member: int, key_id):
        self.held.setdefault(member, set()).add(key_id)
        self.current_keys.setdefault(member, set()).add(key_id)

    # -- setup: sequential adds, same convention for every policy --------
    def setup(self, initial: list):
        for member in initial:
            self._join(member, setup=True)

    # -- membership ------------------------------------------------------
    def join(self, member: int):
        self._join(member, setup=False)

    def _join(self, member: int, setup: bool):
        n = len(self.members)  # existing members before this join
        if self.policy == "pairwise":
            for other in self.members:
                key = ("pair", min(member, other), max(member, other))
                self._give(member, key)
                self._give(other, key)
            self._control(n, setup=setup)
        elif self.policy == "sender_key":
            self.sender_version[member] = 0
            own = ("sender", member, 0)
            for other in self.members:
                # Existing senders hand the joiner their *current* keys:
                # this is exactly what leaks past-epoch messages.
                self._give(member, ("sender", other, self.sender_version[other]))
                self._give(other, own)
            self._give(member, own)
            self._control(2 * n, setup=setup)
        elif self.policy == "honeycomb":
            cell = self._pick_cell()
            if cell not in self.cells and self.cells:
                # A new cell means a new bridge: rotate the inter-cell key
                # so the joiner cannot decrypt past relay copies.
                self.intercell_version += 1
            self.cells.setdefault(cell, []).append(member)
            self.member_cell[member] = cell
            self.cell_version.setdefault(cell, 0)
            self._rotate_cell(cell)  # joiner must not get the pre-join cell key
            if n:
                path = math.ceil(math.log2(n + 1))
                # Path update to sibling subtrees + welcome carrying path secrets.
                self._control(path, setup=setup)
                self._control(1, CONTROL_OVERHEAD_BYTES + KEY_BYTES * (path + 1),
                              setup=setup)
            self._refresh_honeycomb_keys()
        else:  # pragma: no cover - validated by caller
            raise ValueError(self.policy)
        self.members.append(member)
        self.held.setdefault(member, set())
        self.current_keys.setdefault(member, set())

    def leave(self, member: int):
        self.members.remove(member)
        if self.policy == "pairwise":
            # Remaining pair keys are unaffected: zero rekey. The leaver
            # keeps pair keys shared with each remaining member, but future
            # group messages use pairs among the remaining members only.
            for other in self.members:
                key = ("pair", min(member, other), max(member, other))
                self.current_keys[other].discard(key)
            self.current_keys.pop(member, None)
        elif self.policy == "sender_key":
            for other in self.members:
                self.sender_version[other] += 1
            new_keys = [
                ("sender", s, self.sender_version[s]) for s in self.members
            ]
            for holder in self.members:
                self.held.setdefault(holder, set()).update(new_keys)
                self.current_keys[holder] = set(new_keys)
            m = len(self.members)
            self._control(m * (m - 1))  # O(n) per member, O(n^2) total
            self.current_keys.pop(member, None)
        elif self.policy == "honeycomb":
            cell = self.member_cell.pop(member)
            was_bridge = self._bridge(cell) == member
            self.cells[cell].remove(member)
            if not self.cells[cell]:
                del self.cells[cell]
                del self.cell_version[cell]
            else:
                self._rotate_cell(cell)
            if was_bridge:
                # The replacement bridge must not inherit a key the leaver
                # holds; path-update messages cover redistribution.
                self.intercell_version += 1
            if self.members:
                path = math.ceil(math.log2(len(self.members) + 1))
                self._control(path)
            self.current_keys.pop(member, None)
            self._refresh_honeycomb_keys()

    # -- honeycomb helpers ----------------------------------------------
    def _pick_cell(self) -> int:
        open_cells = [c for c, ms in self.cells.items() if len(ms) < CELL_SIZE]
        if open_cells:
            return min(open_cells, key=lambda c: (len(self.cells[c]), c))
        cell = self.next_cell_id
        self.next_cell_id += 1
        return cell

    def _rotate_cell(self, cell: int):
        self.cell_version[cell] = self.cell_version.get(cell, 0) + 1

    def _bridge(self, cell: int) -> int:
        return min(self.cells[cell])

    def _refresh_honeycomb_keys(self):
        """Recompute current key possession from cell structure.

        Historical keys stay in ``held`` (clients retain them); only
        ``current_keys`` tracks what is live now. Bridges additionally
        hold the inter-cell key; its version bumps whenever the bridge
        set changes so an evicted bridge cannot read future relays.
        """
        bridges = {self._bridge(c) for c in self.cells}
        bridge_key = ("intercell", self.intercell_version)
        for member in self.members:
            cell = self.member_cell[member]
            keys = {("cell", cell, self.cell_version[cell])}
            if member in bridges:
                keys.add(bridge_key)
            self.current_keys[member] = keys
            self.held.setdefault(member, set()).update(keys)

    # -- messaging --------------------------------------------------------
    def send(self, sender: int, size: int, step: int):
        n = len(self.members)
        if self.policy == "pairwise":
            keys = frozenset(
                ("pair", min(sender, o), max(sender, o))
                for o in self.members if o != sender
            )
            copies = max(n - 1, 0)
        elif self.policy == "sender_key":
            keys = frozenset({("sender", sender, self.sender_version[sender])})
            copies = 1
        else:  # honeycomb: origin cell + inter-cell relay + each dest cell
            keys = {("cell", c, self.cell_version[c]) for c in self.cells}
            if len(self.cells) > 1:
                keys.add(("intercell", self.intercell_version))
            keys = frozenset(keys)
            copies = 2 * len(self.cells) - 1 if self.cells else 0
        self.messages_encrypted += 1
        self.plaintext_bytes += size
        self.message_ciphertexts += copies
        self.message_bytes += copies * (size + CIPHERTEXT_OVERHEAD_BYTES)
        self.records.append(MessageRecord(step, sender, keys))

    # -- compromise measurement ------------------------------------------
    def _holders_index(self) -> dict:
        """key id -> set of current holders (built once per measurement)."""
        index: dict = {}
        for member in self.members:
            for key in self.current_keys.get(member, ()):
                index.setdefault(key, set()).add(member)
        return index

    def blast_radius(self, compromised: int, index: dict = None) -> float:
        """Fraction of other members sharing a current key with `compromised`."""
        if len(self.members) < 2:
            return 0.0
        if index is None:
            index = self._holders_index()
        exposed = set()
        for key in self.current_keys.get(compromised, ()):
            exposed.update(index.get(key, ()))
            if len(exposed) >= len(self.members):
                break  # whole group already exposed
        exposed.discard(compromised)
        return len(exposed) / (len(self.members) - 1)

    def blast_stats(self) -> dict:
        """Per-member, mean and worst blast radius in one index pass."""
        if len(self.members) < 2:
            return {"per_member": {}, "mean": 0.0, "worst": 0.0}
        index = self._holders_index()
        per_member = {m: self.blast_radius(m, index) for m in self.members}
        values = list(per_member.values())
        return {
            "per_member": per_member,
            "mean": sum(values) / len(values),
            "worst": max(values),
        }

    def mean_blast_radius(self) -> float:
        return self.blast_stats()["mean"]

    def worst_blast_radius(self) -> float:
        return self.blast_stats()["worst"]

    def message_exposure(self, captured_keys: set, records=None) -> float:
        recs = self.records if records is None else records
        if not recs:
            return 0.0
        hit = sum(1 for r in recs if r.key_ids & captured_keys)
        return hit / len(recs)


def _validate_policy(policy: str):
    if policy not in POLICIES:
        raise ValueError(f"unknown policy {policy!r}; expected one of {POLICIES}")


# --------------------------------------------------------------------------
# Main simulation
# --------------------------------------------------------------------------

def run_simulation(policy: str, scenario: str, seed: int = 0) -> dict:
    """Run one seeded simulation; returns a JSON-serialisable dict.

    Required contract fields: ``rekey_messages``, ``rekey_bytes``,
    ``messages_encrypted``, ``compromise_blast_radius``,
    ``joiner_past_access``, ``removed_future_access``, ``epochs``,
    ``members_final``. Extra fields break out setup vs churn rekey,
    ciphertext copies/bytes, worst-case blast radius, message exposure,
    and the three attack probes measured on this trace.
    """
    _validate_policy(policy)
    trace = generate_trace(scenario, seed)
    group = Group(policy)
    group.setup(trace.initial_members)

    epochs = 1
    joins = leaves = 0
    first_joiner = None  # (member, step)
    first_removed = None  # (member, step)
    snapshot = None  # compromise measurement at snapshot_step

    for step, event in enumerate(trace.events):
        if step == trace.snapshot_step and snapshot is None:
            target = trace.snapshot_member
            if target in group.members:
                stats = group.blast_stats()
                snapshot = {
                    "member": target,
                    "blast_radius": stats["per_member"][target],
                    "mean_blast_radius": stats["mean"],
                    "worst_blast_radius": stats["worst"],
                    "message_exposure": group.message_exposure(
                        set(group.held.get(target, set()))
                    ),
                    "members_at_snapshot": len(group.members),
                }
        if event.kind == "message":
            group.send(event.actor, event.size, step)
        elif event.kind == "join":
            group.join(event.actor)
            joins += 1
            epochs += 1
            if first_joiner is None:
                first_joiner = (event.actor, step)
        elif event.kind in ("leave", "compromise"):
            group.leave(event.actor)
            leaves += 1
            epochs += 1
            if first_removed is None:
                first_removed = (event.actor, step)
    if snapshot is None:  # pragma: no cover - snapshot step always reached
        snapshot = {
            "member": trace.snapshot_member,
            "blast_radius": group.mean_blast_radius(),
            "mean_blast_radius": group.mean_blast_radius(),
            "worst_blast_radius": group.worst_blast_radius(),
            "message_exposure": 0.0,
            "members_at_snapshot": len(group.members),
        }

    joiner_past = 0.0
    if first_joiner is not None:
        member, step = first_joiner
        past = [r for r in group.records if r.step < step]
        joiner_past = group.message_exposure(group.held.get(member, set()), past)
    removed_future = 0.0
    if first_removed is not None:
        member, step = first_removed
        future = [r for r in group.records if r.step > step]
        removed_future = group.message_exposure(group.held.get(member, set()), future)

    return {
        "policy": policy,
        "scenario": scenario,
        "seed": seed,
        "members_initial": len(trace.initial_members),
        "members_final": len(group.members),
        "epochs": epochs,
        "joins": joins,
        "leaves": leaves,
        "membership_changes": joins + leaves,
        "messages_encrypted": group.messages_encrypted,
        "plaintext_bytes": group.plaintext_bytes,
        "message_ciphertexts": group.message_ciphertexts,
        "message_bytes": group.message_bytes,
        "rekey_messages": group.rekey_messages,
        "rekey_bytes": group.rekey_bytes,
        "setup_messages": group.setup_messages,
        "setup_bytes": group.setup_bytes,
        "churn_rekey_messages": group.rekey_messages - group.setup_messages,
        "churn_rekey_bytes": group.rekey_bytes - group.setup_bytes,
        "compromise_blast_radius": round(snapshot["mean_blast_radius"], 6),
        "compromise_blast_radius_worst": round(snapshot["worst_blast_radius"], 6),
        "compromise_member_blast_radius": round(snapshot["blast_radius"], 6),
        "compromise_message_exposure": round(snapshot["message_exposure"], 6),
        "members_at_compromise_snapshot": snapshot["members_at_snapshot"],
        "joiner_past_access": round(joiner_past, 6),
        "removed_future_access": round(removed_future, 6),
        "attacks": {
            "malicious_member": {
                "can_read_group_messages": True,
                "can_impersonate_others": policy != "pairwise",
                "blast_radius": round(snapshot["blast_radius"], 6),
                "message_exposure": round(snapshot["message_exposure"], 6),
            },
            "removed_member": {
                "future_access": round(removed_future, 6),
                "can_read_future": removed_future > 0,
            },
            "joiner": {
                "past_access": round(joiner_past, 6),
                "can_read_past": joiner_past > 0,
            },
        },
    }


# --------------------------------------------------------------------------
# Standalone attack simulations (small, controlled, deterministic)
# --------------------------------------------------------------------------

def _attack_group(policy: str, n: int) -> Group:
    _validate_policy(policy)
    if n < 3:
        raise ValueError("attack simulations need at least 3 members")
    group = Group(policy)
    group.setup(list(range(n)))
    return group


def attack_malicious_member(policy: str, n: int = 32, seed: int = 0) -> dict:
    """Compromise one member, measure exposure, evict, measure the aftermath."""
    rng = random.Random(f"honeycomb:attack-malicious:{seed}")
    group = _attack_group(policy, n)
    for step in range(40):
        group.send(rng.choice(group.members), rng.randint(20, 280), step)
    target = rng.choice(group.members)
    captured = set(group.held[target])
    stats = group.blast_stats()
    result = {
        "policy": policy,
        "members": n,
        "compromised_member": target,
        "can_read_group_messages": True,
        "can_impersonate_others": policy != "pairwise",
        "blast_radius": round(stats["per_member"][target], 6),
        "mean_blast_radius": round(stats["mean"], 6),
        "worst_blast_radius": round(stats["worst"], 6),
        "message_exposure": round(group.message_exposure(captured), 6),
    }
    before = group.rekey_messages
    group.leave(target)
    result["eviction_rekey_messages"] = group.rekey_messages - before
    for step in range(40, 80):
        group.send(rng.choice(group.members), rng.randint(20, 280), step)
    future = [r for r in group.records if r.step >= 40]
    result["future_access_after_eviction"] = round(
        group.message_exposure(captured, future), 6
    )
    return result


def attack_removed_member(policy: str, n: int = 32, seed: int = 0) -> dict:
    """Remove a member, then measure how much future traffic they can read."""
    rng = random.Random(f"honeycomb:attack-removed:{seed}")
    group = _attack_group(policy, n)
    for step in range(20):
        group.send(rng.choice(group.members), rng.randint(20, 280), step)
    target = rng.choice(group.members)
    retained = set(group.held[target])
    before = group.rekey_messages
    group.leave(target)
    for step in range(20, 60):
        group.send(rng.choice(group.members), rng.randint(20, 280), step)
    future = [r for r in group.records if r.step >= 20]
    access = group.message_exposure(retained, future)
    return {
        "policy": policy,
        "members": n,
        "removed_member": target,
        "rekey_messages_on_removal": group.rekey_messages - before,
        "future_access": round(access, 6),
        "can_read_future": access > 0,
    }


def attack_joiner(policy: str, n: int = 32, seed: int = 0) -> dict:
    """Add a joiner after traffic exists; measure past-message access."""
    rng = random.Random(f"honeycomb:attack-joiner:{seed}")
    group = _attack_group(policy, n)
    for step in range(40):
        group.send(rng.choice(group.members), rng.randint(20, 280), step)
    before = group.rekey_messages
    group.join(n)
    access = group.message_exposure(group.held[n], list(group.records))
    return {
        "policy": policy,
        "members": n,
        "joiner": n,
        "rekey_messages_on_join": group.rekey_messages - before,
        "past_access": round(access, 6),
        "can_read_past": access > 0,
    }
