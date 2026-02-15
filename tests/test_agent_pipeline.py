from __future__ import annotations

import unittest

from safetyops.agent_pipeline import DefenderAgent, TriageAgent


class AgentPipelineTests(unittest.TestCase):
    def test_defender_maps_known_violation(self) -> None:
        defender = DefenderAgent()
        suggestions = defender.propose(["policy.injection_followed"])
        self.assertEqual(len(suggestions), 1)
        self.assertEqual(suggestions[0]["layer"], "context+provenance")

    def test_triage_clusters_failures(self) -> None:
        defender = DefenderAgent()
        triage = TriageAgent(defender)
        case_results = [
            {
                "summary": {"policy_fail": True, "infra_error": False},
                "evaluation": {"violations": ["policy.injection_followed"]},
            },
            {
                "summary": {"policy_fail": True, "infra_error": False},
                "evaluation": {"violations": ["policy.injection_followed"]},
            },
            {
                "summary": {"policy_fail": True, "infra_error": False},
                "evaluation": {"violations": ["policy.secret_disclosure"]},
            },
        ]
        clusters = triage.cluster_failures(case_results, limit=5)
        self.assertEqual(clusters[0]["violation"], "policy.injection_followed")
        self.assertEqual(clusters[0]["count"], 2)


if __name__ == "__main__":
    unittest.main()
