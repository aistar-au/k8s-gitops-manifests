"""Read-only, in-memory refusals for version authority candidate changes."""
import copy
import runpy
from pathlib import Path
import unittest

module = runpy.run_path(str(Path(__file__).with_name("version_authority.py")))
Violation = module["Violation"]
changed = module["changed_components"]
schema = module["authority_schema"]
propose = module["ordered_proposals"]
read_json = module["read_json"]
ROOT = Path(__file__).resolve().parents[1]


class VersionIntentTests(unittest.TestCase):
    def setUp(self):
        self.current = read_json(ROOT, "versions.lock.json")

    def test_baseline_schema(self):
        self.assertEqual(len(schema(self.current)), 15)

    def test_unchanged(self):
        self.assertEqual(changed(self.current, self.current), [])

    def test_single_app_delta(self):
        future = copy.deepcopy(self.current)
        future["components"]["jellyfin"]["version"] = "12.5"
        self.assertEqual(changed(self.current, future), ["jellyfin"])

    def test_unrelated_two_delta_refused(self):
        future = copy.deepcopy(self.current)
        future["components"]["jellyfin"]["version"] = "12.5"
        future["components"]["calico"]["version"] = "v3.34.0"
        with self.assertRaises(Violation):
            changed(self.current, future)

    def test_hub_and_crictl_companion_allowed_as_one(self):
        future = copy.deepcopy(self.current)
        future["components"]["kubernetes"]["version"] = "v1.38.0"
        future["components"]["crictl"]["version"] = "v1.38.0"
        self.assertEqual(changed(self.current, future), ["crictl", "kubernetes"])

    def test_hub_and_calico_is_not_implicit_companion(self):
        future = copy.deepcopy(self.current)
        future["components"]["kubernetes"]["version"] = "v1.38.0"
        future["components"]["calico"]["version"] = "v3.34.0"
        with self.assertRaises(Violation):
            changed(self.current, future)

    def test_auto_upgrade_refusal(self):
        future = copy.deepcopy(self.current)
        future["policy"]["auto_upgrade"] = True
        with self.assertRaises(Violation):
            schema(future)

    def test_materialization_map_is_not_free_form(self):
        future = copy.deepcopy(self.current)
        future["components"]["flux"]["materializations"] = []
        with self.assertRaises(Violation):
            schema(future)

    def test_candidate_is_only_a_proposal(self):
        latest = {"releases": [
            {"component": "kubernetes", "candidate": "v1.38.0"},
            {"component": "jellyfin", "candidate": "v12.5"},
        ], "errors": []}
        result = propose(self.current, latest)
        self.assertEqual(result["preferred_next"]["component"], "jellyfin")
        self.assertFalse(result["preferred_next"]["approved"])
        self.assertFalse(result["auto_upgrade"])
        self.assertEqual(result["max_components_per_candidate"], 1)


if __name__ == "__main__":
    unittest.main()
