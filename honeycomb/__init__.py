"""Honeycomb Protocol -- RESEARCH TOY.

MLS-inspired group-key simulation. Not MLS, not production cryptography,
do not use for real messages. See :mod:`honeycomb.core` for the model,
its honest limits, and where each policy loses.
"""

from .core import (
    CELL_SIZE,
    POLICIES,
    SCENARIOS,
    attack_joiner,
    attack_malicious_member,
    attack_removed_member,
    generate_trace,
    run_simulation,
)

__all__ = [
    "CELL_SIZE",
    "POLICIES",
    "SCENARIOS",
    "attack_joiner",
    "attack_malicious_member",
    "attack_removed_member",
    "generate_trace",
    "run_simulation",
]
