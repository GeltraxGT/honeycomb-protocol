"""Slice B tests: SPEC/THREAT_MODEL/WHY_NOT_YET docs, bench, bin/honeycomb.

The simulation core (slice A) may or may not be merged yet:
- refusal tests (exit 2 without core) skip when the core is present;
- success-path tests always run, against a tiny stub core placed on
  PYTHONPATH -- they test CLI/bench plumbing, not simulation quality.
  When the real core is present it shadows the stub (repo root is first
  on sys.path in both entry points), so the same tests then exercise
  the real core.

Exit-code contract (SPEC.md section 8): 0 success, 2 core absent
(refusal), 1 usage/runtime error.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(REPO_ROOT, "bin", "honeycomb")
BENCH = os.path.join(REPO_ROOT, "bench", "bench.py")

POLICIES = ("honeycomb", "pairwise", "sender_key")
SCENARIOS = (
    "small_group",
    "large_group",
    "high_churn",
    "compromise",
    "join_leave",
)

STUB_CORE = '''
"""Stub honeycomb core for CLI/bench plumbing tests only."""

def run_simulation(policy, scenario, seed=1):
    base = {"honeycomb": 10, "pairwise": 100, "sender_key": 50}[policy]
    return {
        "policy": policy,
        "scenario": scenario,
        "seed": seed,
        "rekey_messages": base + seed,
        "rekey_bytes": (base + seed) * 32,
        "messages_encrypted": 1000,
        "compromise_blast_radius": 0.1,
        "joiner_past_access": False,
        "removed_future_access": False,
        "epochs": 5,
        "members_final": 8,
    }
'''


def core_present():
    """True if a real honeycomb core with run_simulation is importable."""
    if REPO_ROOT not in sys.path:
        sys.path.insert(0, REPO_ROOT)
    try:
        import honeycomb
    except ImportError:
        return False
    if callable(getattr(honeycomb, "run_simulation", None)):
        return True
    for name in ("core", "simulation", "sim", "engine"):
        try:
            module = __import__("honeycomb." + name, fromlist=["x"])
        except ImportError:
            continue
        if callable(getattr(module, "run_simulation", None)):
            return True
    return False


CORE_PRESENT = core_present()


def run(argv, stub_dir=None):
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    if stub_dir is not None:
        env["PYTHONPATH"] = stub_dir
    return subprocess.run(
        [sys.executable] + argv,
        capture_output=True, text=True, cwd=REPO_ROOT, env=env,
        timeout=120)


class StubCoreMixin:
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        with open(os.path.join(cls._tmp.name, "honeycomb.py"), "w") as fh:
            fh.write(STUB_CORE)
        cls.stub_dir = cls._tmp.name

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()


class TestDocs(unittest.TestCase):
    def read(self, name):
        path = os.path.join(REPO_ROOT, name)
        self.assertTrue(os.path.isfile(path), name + " missing")
        with open(path, encoding="utf-8") as fh:
            return fh.read()

    def test_spec_disclaims_ietf_and_mls(self):
        spec = self.read("SPEC.md")
        self.assertIn("not", spec.lower())
        self.assertIn("IETF", spec)
        self.assertIn("RFC9420", spec)
        self.assertIn("RESEARCH TOY", spec)
        for policy in POLICIES:
            self.assertIn(policy, spec)
        for scenario in SCENARIOS:
            self.assertIn(scenario, spec)
        for field in ("rekey_messages", "rekey_bytes",
                      "messages_encrypted", "compromise_blast_radius",
                      "joiner_past_access", "removed_future_access",
                      "epochs", "members_final"):
            self.assertIn(field, spec)

    def test_threat_model_covers_required_threats(self):
        doc = self.read("THREAT_MODEL.md").lower()
        for phrase in ("malicious member", "removed", "future",
                       "joiner", "past", "compromise", "containment",
                       "metadata", "blast radius"):
            self.assertIn(phrase, doc)

    def test_why_not_yet_covers_required_topics(self):
        doc = self.read("WHY_NOT_YET.md").lower()
        for phrase in ("mls", "rfc 9420", "standardis",
                       "client complexity", "key package",
                       "delivery service"):
            self.assertIn(phrase, doc)


class TestCliFiles(unittest.TestCase):
    def test_cli_exists_with_shebang(self):
        self.assertTrue(os.path.isfile(CLI))
        with open(CLI, encoding="utf-8") as fh:
            self.assertTrue(fh.readline().startswith("#!/usr/bin/env python3"))

    @unittest.skipUnless(os.access(CLI, os.X_OK),
                         "exec bit missing (API push can drop it; "
                         "coordinator restores before merge)")
    def test_cli_is_executable(self):
        self.assertTrue(os.access(CLI, os.X_OK))

    def test_bench_exists(self):
        self.assertTrue(os.path.isfile(BENCH))


class TestUsageErrors(unittest.TestCase):
    """Usage errors exit 1, with or without the core."""

    def test_no_subcommand_exits_1(self):
        self.assertEqual(run([CLI]).returncode, 1)

    def test_unknown_subcommand_exits_1(self):
        self.assertEqual(run([CLI, "frobnicate"]).returncode, 1)

    def test_unknown_policy_exits_1(self):
        result = run([CLI, "sim", "--policy", "nope"])
        self.assertEqual(result.returncode, 1)

    def test_unknown_scenario_exits_1(self):
        result = run([CLI, "sim", "--scenario", "nope"])
        self.assertEqual(result.returncode, 1)

    def test_non_integer_seed_exits_1(self):
        result = run([CLI, "sim", "--seed", "abc"])
        self.assertEqual(result.returncode, 1)

    def test_bench_unknown_policy_exits_1(self):
        result = run([BENCH, "--policies", "nope"])
        self.assertEqual(result.returncode, 1)

    def test_help_exits_0_without_core(self):
        result = run([CLI, "--help"])
        self.assertEqual(result.returncode, 0)
        for word in ("demo", "bench", "sim"):
            self.assertIn(word, result.stdout)


@unittest.skipIf(CORE_PRESENT, "core present; refusal paths not applicable")
class TestRefusalWithoutCore(unittest.TestCase):
    """Without slice A, bench and CLI refuse with exit 2, writing nothing."""

    def test_demo_refuses(self):
        result = run([CLI, "demo"])
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing", result.stderr)

    def test_sim_refuses(self):
        result = run([CLI, "sim", "--policy", "pairwise",
                      "--scenario", "large_group", "--seed", "7"])
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing", result.stderr)

    def test_bench_refuses_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "results.json")
            result = run([BENCH, "--output", output])
            self.assertEqual(result.returncode, 2)
            self.assertIn("refusing", result.stderr)
            self.assertFalse(os.path.exists(output))

    def test_cli_bench_refuses_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "results.json")
            result = run([CLI, "bench", "--output", output])
            self.assertEqual(result.returncode, 2)
            self.assertFalse(os.path.exists(output))


class TestSuccessPaths(StubCoreMixin, unittest.TestCase):
    """With a core importable (stub or real), everything exits 0."""

    def test_demo(self):
        result = run([CLI, "demo"], stub_dir=self.stub_dir)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RESEARCH TOY", result.stdout)

    def test_sim_json(self):
        result = run([CLI, "sim", "--policy", "sender_key",
                      "--scenario", "join_leave", "--seed", "3"],
                     stub_dir=self.stub_dir)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["policy"], "sender_key")
        self.assertEqual(payload["scenario"], "join_leave")
        self.assertEqual(payload["seed"], 3)
        self.assertIn("rekey_messages", payload["metrics"])

    def test_bench_writes_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "results.json")
            result = run([BENCH, "--output", output,
                          "--seeds", "1,2"],
                         stub_dir=self.stub_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(output, encoding="utf-8") as fh:
                payload = json.load(fh)
        self.assertEqual(payload["policies"], list(POLICIES))
        self.assertEqual(payload["scenarios"], list(SCENARIOS))
        self.assertEqual(payload["seeds"], [1, 2])
        self.assertEqual(len(payload["results"]),
                         len(POLICIES) * len(SCENARIOS) * 2)
        self.assertEqual(len(payload["summary"]),
                         len(POLICIES) * len(SCENARIOS))
        combos = {(r["policy"], r["scenario"], r["seed"])
                  for r in payload["results"]}
        self.assertEqual(len(combos), len(payload["results"]))
        for row in payload["results"]:
            self.assertIn("rekey_messages", row["metrics"])

    def test_bench_subset(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "results.json")
            result = run([BENCH, "--output", output,
                          "--policies", "honeycomb",
                          "--scenarios", "compromise",
                          "--seeds", "9"],
                         stub_dir=self.stub_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(output, encoding="utf-8") as fh:
                payload = json.load(fh)
        self.assertEqual(len(payload["results"]), 1)
        self.assertEqual(payload["results"][0]["seed"], 9)

    def test_cli_bench(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "results.json")
            result = run([CLI, "bench", "--output", output,
                          "--policies", "honeycomb,pairwise",
                          "--scenarios", "small_group",
                          "--seeds", "1"],
                         stub_dir=self.stub_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(output, encoding="utf-8") as fh:
                payload = json.load(fh)
        self.assertEqual(len(payload["results"]), 2)


if __name__ == "__main__":
    unittest.main()
