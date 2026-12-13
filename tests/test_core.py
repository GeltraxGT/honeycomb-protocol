"""Core simulation tests. RESEARCH TOY -- not MLS, not production crypto."""

import json
import unittest

from honeycomb import (
    POLICIES,
    SCENARIOS,
    attack_joiner,
    attack_malicious_member,
    attack_removed_member,
    generate_trace,
    run_simulation,
)

REQUIRED_FIELDS = {
    "rekey_messages",
    "rekey_bytes",
    "messages_encrypted",
    "compromise_blast_radius",
    "joiner_past_access",
    "removed_future_access",
    "epochs",
    "members_final",
}


class TestContractShape(unittest.TestCase):
    def test_all_combinations_have_required_fields(self):
        for scenario in SCENARIOS:
            for policy in POLICIES:
                with self.subTest(scenario=scenario, policy=policy):
                    result = run_simulation(policy, scenario, seed=3)
                    self.assertTrue(REQUIRED_FIELDS <= set(result))
                    self.assertEqual(result["policy"], policy)
                    self.assertEqual(result["scenario"], scenario)
                    self.assertEqual(result["seed"], 3)

    def test_result_is_json_serialisable(self):
        for policy in POLICIES:
            result = run_simulation(policy, "join_leave", seed=1)
            self.assertEqual(json.loads(json.dumps(result)), result)

    def test_field_types_and_ranges(self):
        result = run_simulation("honeycomb", "compromise", seed=5)
        for field in ("rekey_messages", "rekey_bytes", "messages_encrypted",
                      "epochs", "members_final"):
            self.assertIsInstance(result[field], int, field)
            self.assertGreaterEqual(result[field], 0, field)
        for field in ("compromise_blast_radius", "joiner_past_access",
                      "removed_future_access"):
            self.assertGreaterEqual(result[field], 0.0, field)
            self.assertLessEqual(result[field], 1.0, field)
        self.assertGreaterEqual(result["rekey_bytes"], result["rekey_messages"])
        self.assertEqual(
            result["setup_messages"] + result["churn_rekey_messages"],
            result["rekey_messages"],
        )

    def test_unknown_policy_and_scenario_rejected(self):
        with self.assertRaises(ValueError):
            run_simulation("mls", "small_group")
        with self.assertRaises(ValueError):
            run_simulation("honeycomb", "huge_group")
        with self.assertRaises(ValueError):
            attack_joiner("rot13")


class TestDeterminismAndIdenticalTraces(unittest.TestCase):
    def test_same_seed_same_result(self):
        for policy in POLICIES:
            first = run_simulation(policy, "high_churn", seed=42)
            second = run_simulation(policy, "high_churn", seed=42)
            self.assertEqual(first, second)

    def test_different_seed_different_trace(self):
        a = run_simulation("honeycomb", "high_churn", seed=1)
        b = run_simulation("honeycomb", "high_churn", seed=2)
        self.assertNotEqual(
            (a["messages_encrypted"], a["members_final"], a["epochs"]),
            (b["messages_encrypted"], b["members_final"], b["epochs"]),
        )

    def test_identical_trace_across_policies(self):
        # The trace is generated before any policy runs, so membership,
        # epoch and plaintext counts must match exactly across policies.
        for scenario in SCENARIOS:
            results = [run_simulation(p, scenario, seed=7) for p in POLICIES]
            for field in ("members_initial", "members_final", "epochs",
                          "joins", "leaves", "messages_encrypted",
                          "plaintext_bytes"):
                values = {r[field] for r in results}
                self.assertEqual(len(values), 1, f"{scenario} {field}: {values}")

    def test_trace_guarantees_join_and_leave(self):
        for scenario in SCENARIOS:
            trace = generate_trace(scenario, seed=9)
            kinds = [e.kind for e in trace.events]
            self.assertIn("join", kinds, scenario)
            self.assertIn("leave", kinds, scenario)

    def test_compromise_scenario_evicts_member(self):
        trace = generate_trace("compromise", seed=9)
        kinds = [e.kind for e in trace.events]
        self.assertIn("compromise", kinds)
        result = run_simulation("honeycomb", "compromise", seed=9)
        self.assertGreaterEqual(result["leaves"], 1)


class TestPolicyTradeoffs(unittest.TestCase):
    def test_honeycomb_rekey_cheapest_at_scale(self):
        results = {p: run_simulation(p, "large_group", seed=7) for p in POLICIES}
        self.assertLess(results["honeycomb"]["rekey_messages"],
                        results["pairwise"]["rekey_messages"])
        self.assertLess(results["pairwise"]["rekey_messages"],
                        results["sender_key"]["rekey_messages"])

    def test_honeycomb_rekey_cheapest_under_churn(self):
        results = {p: run_simulation(p, "high_churn", seed=7) for p in POLICIES}
        self.assertLess(results["honeycomb"]["churn_rekey_messages"],
                        results["pairwise"]["churn_rekey_messages"])
        self.assertLess(results["honeycomb"]["churn_rekey_messages"],
                        results["sender_key"]["churn_rekey_messages"])

    def test_sender_key_wins_message_bandwidth(self):
        # One ciphertext per message; honeycomb pays relay copies,
        # pairwise pays a copy per recipient. This is honeycomb's loss.
        results = {p: run_simulation(p, "large_group", seed=7) for p in POLICIES}
        self.assertEqual(results["sender_key"]["message_ciphertexts"],
                         results["sender_key"]["messages_encrypted"])
        self.assertLess(results["sender_key"]["message_bytes"],
                        results["honeycomb"]["message_bytes"])
        self.assertLess(results["honeycomb"]["message_bytes"],
                        results["pairwise"]["message_bytes"])

    def test_pairwise_setup_is_quadratic(self):
        small = run_simulation("pairwise", "small_group", seed=7)
        large = run_simulation("pairwise", "large_group", seed=7)
        # 8 members -> 28 pairs; 256 members -> 32640 pairs.
        self.assertEqual(small["setup_messages"], 28)
        self.assertEqual(large["setup_messages"], 256 * 255 // 2)

    def test_sender_key_setup_is_quadratic(self):
        large = run_simulation("sender_key", "large_group", seed=7)
        self.assertEqual(large["setup_messages"], 256 * 255)

    def test_honeycomb_setup_is_n_log_n_scale(self):
        large = run_simulation("honeycomb", "large_group", seed=7)
        self.assertLess(large["setup_messages"], 256 * 12)
        self.assertGreater(large["setup_messages"], 256)

    def test_pairwise_leave_is_free_sender_key_leave_is_not(self):
        pairwise = attack_removed_member("pairwise", n=32)
        honeycomb = attack_removed_member("honeycomb", n=32)
        sender = attack_removed_member("sender_key", n=32)
        self.assertEqual(pairwise["rekey_messages_on_removal"], 0)
        self.assertLess(honeycomb["rekey_messages_on_removal"], 10)
        self.assertEqual(sender["rekey_messages_on_removal"], 31 * 30)

    def test_join_costs(self):
        self.assertEqual(attack_joiner("pairwise", n=32)["rekey_messages_on_join"], 32)
        self.assertEqual(attack_joiner("sender_key", n=32)["rekey_messages_on_join"], 64)
        self.assertLess(attack_joiner("honeycomb", n=32)["rekey_messages_on_join"], 10)


class TestSecrecyProperties(unittest.TestCase):
    def test_removed_member_cannot_read_future_any_policy(self):
        for scenario in SCENARIOS:
            for policy in POLICIES:
                result = run_simulation(policy, scenario, seed=7)
                self.assertEqual(result["removed_future_access"], 0.0,
                                 f"{scenario} {policy}")
                self.assertFalse(result["attacks"]["removed_member"]["can_read_future"])

    def test_joiner_cannot_read_past_honeycomb_or_pairwise(self):
        for scenario in SCENARIOS:
            for policy in ("honeycomb", "pairwise"):
                result = run_simulation(policy, scenario, seed=7)
                self.assertEqual(result["joiner_past_access"], 0.0,
                                 f"{scenario} {policy}")

    def test_sender_key_joiner_reads_past_without_rotation(self):
        # The known sender-key weakness: the joiner receives current
        # sender keys, so pre-join messages from this epoch decrypt.
        attack = attack_joiner("sender_key", n=32)
        self.assertEqual(attack["past_access"], 1.0)
        self.assertTrue(attack["can_read_past"])
        result = run_simulation("sender_key", "compromise", seed=7)
        self.assertGreater(result["joiner_past_access"], 0.0)

    def test_attack_joiner_other_policies_zero_past(self):
        for policy in ("honeycomb", "pairwise"):
            self.assertEqual(attack_joiner(policy, n=32)["past_access"], 0.0)

    def test_attack_removed_future_zero_all_policies(self):
        for policy in POLICIES:
            attack = attack_removed_member(policy, n=32)
            self.assertEqual(attack["future_access"], 0.0, policy)
            self.assertFalse(attack["can_read_future"], policy)


class TestCompromiseContainment(unittest.TestCase):
    def test_blast_radius_contained_only_by_honeycomb(self):
        results = {p: run_simulation(p, "large_group", seed=7) for p in POLICIES}
        self.assertEqual(results["pairwise"]["compromise_blast_radius"], 1.0)
        self.assertEqual(results["sender_key"]["compromise_blast_radius"], 1.0)
        self.assertLess(results["honeycomb"]["compromise_blast_radius"], 0.1)

    def test_worst_case_bridge_worse_than_mean_but_contained(self):
        result = run_simulation("honeycomb", "large_group", seed=7)
        self.assertGreater(result["compromise_blast_radius_worst"],
                           result["compromise_blast_radius"])
        self.assertLess(result["compromise_blast_radius_worst"], 0.25)

    def test_message_exposure_honestly_high_for_members(self):
        # Containment limits key material, not plaintext a member already
        # legitimately received: exposure is 1.0 here for every policy.
        for policy in POLICIES:
            result = run_simulation(policy, "compromise", seed=7)
            self.assertEqual(result["compromise_message_exposure"], 1.0, policy)

    def test_malicious_member_attack(self):
        honeycomb = attack_malicious_member("honeycomb", n=64)
        pairwise = attack_malicious_member("pairwise", n=64)
        sender = attack_malicious_member("sender_key", n=64)
        for attack in (honeycomb, pairwise, sender):
            self.assertTrue(attack["can_read_group_messages"])
            self.assertEqual(attack["future_access_after_eviction"], 0.0)
        # Impersonation: only pairwise keys authenticate the sender to a
        # third party; shared symmetric keys (cell / sender) do not.
        self.assertFalse(pairwise["can_impersonate_others"])
        self.assertTrue(honeycomb["can_impersonate_others"])
        self.assertTrue(sender["can_impersonate_others"])
        self.assertLess(honeycomb["mean_blast_radius"], 0.2)
        self.assertEqual(pairwise["blast_radius"], 1.0)
        self.assertEqual(sender["blast_radius"], 1.0)
        self.assertLess(honeycomb["eviction_rekey_messages"],
                        sender["eviction_rekey_messages"])

    def test_attack_sims_deterministic_and_validated(self):
        self.assertEqual(attack_malicious_member("honeycomb", n=16, seed=2),
                         attack_malicious_member("honeycomb", n=16, seed=2))
        with self.assertRaises(ValueError):
            attack_removed_member("honeycomb", n=2)


if __name__ == "__main__":
    unittest.main()
