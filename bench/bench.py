#!/usr/bin/env python3
"""Benchmark the Honeycomb simulation core across policies/scenarios/seeds.

RESEARCH TOY -- not MLS, not production cryptography.

This script drives the simulation core from slice A (the ``honeycomb``
package). If that core cannot be imported it REFUSES to run (exit 2)
rather than fabricating numbers or writing a results file; see SPEC.md
section 8.1. On success it writes ``bench/results.json`` (or ``--output``)
with the raw per-run metrics plus the policies, scenarios, and seeds used.

Exit codes: 0 success, 2 core absent (refusal), 1 usage/runtime error.
Python standard library only.
"""

import argparse
import importlib
import json
import os
import sys

POLICIES = ("honeycomb", "pairwise", "sender_key")
SCENARIOS = (
    "small_group",
    "large_group",
    "high_churn",
    "compromise",
    "join_leave",
)
DEFAULT_SEEDS = (1, 2, 3)

# Submodules that might expose run_simulation if the package __init__
# does not re-export it.
_CORE_SUBMODULES = ("core", "simulation", "sim", "engine")

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CoreAbsent(Exception):
    """The honeycomb simulation core cannot be imported."""


class CoreBroken(Exception):
    """The core imported but does not provide the contracted API."""


def load_core():
    """Return the core's ``run_simulation`` callable.

    Raises CoreAbsent if the ``honeycomb`` package cannot be imported,
    CoreBroken if it imports but exposes no ``run_simulation``.
    """
    if _REPO_ROOT not in sys.path:
        sys.path.insert(0, _REPO_ROOT)
    try:
        package = importlib.import_module("honeycomb")
    except ImportError as exc:
        raise CoreAbsent(str(exc)) from exc
    run_simulation = getattr(package, "run_simulation", None)
    if callable(run_simulation):
        return run_simulation
    for name in _CORE_SUBMODULES:
        try:
            module = importlib.import_module("honeycomb." + name)
        except ImportError:
            continue
        run_simulation = getattr(module, "run_simulation", None)
        if callable(run_simulation):
            return run_simulation
    raise CoreBroken(
        "honeycomb package found but no run_simulation(policy, scenario, "
        "seed=...) in honeycomb or honeycomb.{%s}"
        % ",".join(_CORE_SUBMODULES)
    )


def _mean(values):
    return sum(values) / len(values)


def summarise(results):
    """Per (policy, scenario) means over seeds, for numeric metrics."""
    summary = []
    keys = []
    for row in results:
        pair = (row["policy"], row["scenario"])
        if pair not in keys:
            keys.append(pair)
    for policy, scenario in keys:
        rows = [r for r in results
                if r["policy"] == policy and r["scenario"] == scenario]
        entry = {"policy": policy, "scenario": scenario, "runs": len(rows)}
        metric_names = []
        for row in rows:
            for name in row["metrics"]:
                if name not in metric_names:
                    metric_names.append(name)
        for name in metric_names:
            values = [row["metrics"][name] for row in rows
                      if name in row["metrics"]]
            if len(values) == len(rows) and all(
                    isinstance(v, (int, float, bool)) for v in values):
                entry["mean_" + name] = _mean([float(v) for v in values])
        summary.append(entry)
    return summary


def run_benchmark(run_simulation, policies, scenarios, seeds):
    """Run every policy x scenario x seed; return the results payload.

    Identical seeded traces across policies are the core's contract
    (SPEC.md section 7); this function only varies the policy argument.
    """
    results = []
    for scenario in scenarios:
        for policy in policies:
            for seed in seeds:
                metrics = run_simulation(policy, scenario, seed=seed)
                if not isinstance(metrics, dict):
                    raise CoreBroken(
                        "run_simulation(%r, %r, seed=%r) returned %s, "
                        "expected dict"
                        % (policy, scenario, seed, type(metrics).__name__))
                # Fail here, before writing anything, if the core broke
                # its JSON-serialisable contract.
                json.dumps(metrics)
                results.append({
                    "policy": policy,
                    "scenario": scenario,
                    "seed": seed,
                    "metrics": metrics,
                })
    return {
        "tool": "honeycomb bench",
        "research_toy": True,
        "note": ("RESEARCH TOY -- MLS-inspired simulation. Not MLS, not "
                 "production cryptography. Metrics are modelled costs "
                 "and exposure; see SPEC.md and THREAT_MODEL.md."),
        "policies": list(policies),
        "scenarios": list(scenarios),
        "seeds": list(seeds),
        "results": results,
        "summary": summarise(results),
    }


def _split_csv(value, valid, label, parser):
    items = [item.strip() for item in value.split(",") if item.strip()]
    if not items:
        parser.error("no %s given" % label)
    unknown = [item for item in items if item not in valid]
    if unknown:
        parser.error("unknown %s: %s (choose from %s)"
                     % (label, ", ".join(unknown), ", ".join(valid)))
    return items


def _parse_seeds(value, parser):
    seeds = []
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            seeds.append(int(item))
        except ValueError:
            parser.error("seed is not an integer: %r" % item)
    if not seeds:
        parser.error("no seeds given")
    return seeds


class _Parser(argparse.ArgumentParser):
    """Argparse, but usage errors exit 1 (2 is reserved for refusal)."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(1, "%s: error: %s\n" % (self.prog, message))


def build_parser():
    parser = _Parser(
        prog="bench.py",
        description="Benchmark honeycomb policies x scenarios x seeds. "
                    "Refuses (exit 2) if the honeycomb core is absent.")
    parser.add_argument(
        "--policies", default=",".join(POLICIES),
        help="comma-separated policies (default: %(default)s)")
    parser.add_argument(
        "--scenarios", default=",".join(SCENARIOS),
        help="comma-separated scenarios (default: %(default)s)")
    parser.add_argument(
        "--seeds", default=",".join(str(s) for s in DEFAULT_SEEDS),
        help="comma-separated integer seeds (default: %(default)s)")
    parser.add_argument(
        "--output",
        default=os.path.join(_REPO_ROOT, "bench", "results.json"),
        help="where to write results JSON (default: bench/results.json)")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    policies = _split_csv(args.policies, POLICIES, "policies", parser)
    scenarios = _split_csv(args.scenarios, SCENARIOS, "scenarios", parser)
    seeds = _parse_seeds(args.seeds, parser)

    try:
        run_simulation = load_core()
    except CoreAbsent as exc:
        print("error: honeycomb core not available (%s); refusing to "
              "fabricate benchmark results. Merge slice A (the honeycomb/ "
              "package) first." % exc, file=sys.stderr)
        return 2
    except CoreBroken as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

    try:
        payload = run_benchmark(run_simulation, policies, scenarios, seeds)
    except Exception as exc:  # core raised / broke its contract
        print("error: simulation core failed: %s" % exc, file=sys.stderr)
        return 1

    output_dir = os.path.dirname(os.path.abspath(args.output))
    os.makedirs(output_dir, exist_ok=True)
    tmp_path = args.output + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(tmp_path, args.output)

    print("RESEARCH TOY -- modelled costs, not real cryptography.")
    for row in payload["results"]:
        metrics = row["metrics"]
        print("%-12s %-12s seed=%-4s rekey_messages=%s rekey_bytes=%s "
              "blast_radius=%s"
              % (row["policy"], row["scenario"], row["seed"],
                 metrics.get("rekey_messages", "?"),
                 metrics.get("rekey_bytes", "?"),
                 metrics.get("compromise_blast_radius", "?")))
    print("wrote %s (%d runs: %d policies x %d scenarios x %d seeds)"
          % (args.output, len(payload["results"]), len(policies),
             len(scenarios), len(seeds)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
