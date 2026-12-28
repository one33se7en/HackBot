import tempfile
import unittest

from hackbot.coverage import CoverageMatrix
from hackbot.target_state import TargetState
from hackbot.tools.registry import _get_coverage_tools
from hackbot.wildcard_scope import WildcardScopeRunner


PHASES = (
    "initialization", "recon", "recon_creative", "recon_overseer",
    "security_assessment", "assessment_creative", "assessment_overseer",
    "validator", "impact_review", "reporter",
)


class HostCoverageTests(unittest.TestCase):
    def test_stats_untested_and_mark_na_are_host_local(self):
        with tempfile.TemporaryDirectory() as d:
            cm = CoverageMatrix(d)
            cm.add_endpoint("/only-a", hostname="a.test")
            cm.add_endpoint("/only-b", hostname="b.test")
            cm.record_test("/only-a", "sqli", "PASSED", hostname="a.test")
            a = cm.get_coverage_stats("a.test")
            b = cm.get_coverage_stats("b.test")
            both = cm.get_coverage_stats()
            self.assertEqual(a["total_cells"], 29)
            self.assertEqual(b["total_cells"], 29)
            self.assertEqual(a["tested"], 1)
            self.assertEqual(b["tested"], 0)
            self.assertEqual(both["total_cells"], 58)

            self.assertEqual(cm.mark_na("a.test", "xss", "no reflection"), 1)
            self.assertEqual(cm.get_coverage_stats("a.test")["by_status"]["NOT_APPLICABLE"], 1)
            self.assertEqual(cm.get_coverage_stats("b.test")["by_status"]["NOT_APPLICABLE"], 0)

            gaps_a = cm.get_untested(hostname="a.test")["untested"]
            gaps_b = cm.get_untested(hostname="b.test")["untested"]
            self.assertTrue(all("a.test" in x["endpoint"] for x in gaps_a))
            self.assertTrue(all("b.test" in x["endpoint"] for x in gaps_b))

    def test_tool_factory_binds_host_to_keys(self):
        with tempfile.TemporaryDirectory() as d:
            tools = _get_coverage_tools(d, scope_type="small_scope", hostname="a.test")
            add = next(t for t in tools if t.name == "add_coverage_endpoint").handler
            record = next(t for t in tools if t.name == "record_coverage_test").handler
            stats = next(t for t in tools if t.name == "get_coverage_stats").handler
            add(endpoint="/for-a", method="POST")
            added = record(endpoint="/for-a", vuln_class="xss", verdict="PASSED")
            self.assertNotIn("error", added)
            self.assertIn("https://a.test/for-a", added.get("endpoint", ""))
            self.assertEqual(stats()["total_cells"], 34)
            self.assertEqual(stats()["tested"], 1)
            # The add operation is bound to a.test even though endpoint was a path.
            self.assertTrue(any("a.test" in k for k in CoverageMatrix(d).get_endpoints()))

    def test_hostname_filter_uses_a_real_label_boundary(self):
        with tempfile.TemporaryDirectory() as d:
            cm = CoverageMatrix(d)
            cm.add_endpoint("/x", hostname="nota.test")
            cm.record_test("/x", "sqli", "PASSED", hostname="nota.test")
            self.assertEqual(cm.get_coverage_stats("a.test")["total_cells"], 0)
            self.assertEqual(cm.get_coverage_stats("nota.test")["tested"], 1)

    def test_ensure_endpoint_qualifies_host(self):
        with tempfile.TemporaryDirectory() as d:
            cm = CoverageMatrix(d)
            cm.ensure_endpoint("GET /x", hostname="a.test")
            self.assertIn("GET https://a.test/x", cm._matrix)


class CompletionGateTests(unittest.TestCase):
    @staticmethod
    def _complete_phases(d, host="h.test"):
        ts = TargetState(d, host)
        ts.initialize()
        for phase in PHASES:
            ts.finish_phase(phase, "PASSED")
        return ts

    @staticmethod
    def _runner_with(d):
        runner = object.__new__(WildcardScopeRunner)
        runner.coverage = CoverageMatrix(d)
        return runner

    def _resolved_coverage(self, runner, host="h.test"):
        runner.coverage.add_endpoint("/x", hostname=host)
        for vuln_class in runner.coverage.vuln_classes:
            runner.coverage.record_test("/x", vuln_class, "PASSED", hostname=host)

    def test_empty_coverage_blocks_completion(self):
        with tempfile.TemporaryDirectory() as d:
            runner = self._runner_with(d)
            ts = self._complete_phases(d)
            self.assertFalse(runner._finish_completion_review(ts, "h.test"))
            self.assertEqual(ts.get_phase_status("completion_review"), "INCOMPLETE")

    def test_pending_coverage_blocks_completion(self):
        with tempfile.TemporaryDirectory() as d:
            runner = self._runner_with(d)
            ts = self._complete_phases(d)
            runner.coverage.add_endpoint("/x", hostname="h.test")
            runner.coverage.record_test("/x", "sqli", "PASSED", hostname="h.test")
            self.assertFalse(runner._finish_completion_review(ts, "h.test"))
            self.assertEqual(ts.get_phase_status("completion_review"), "INCOMPLETE")

    def test_resolved_host_coverage_allows_completion(self):
        with tempfile.TemporaryDirectory() as d:
            runner = self._runner_with(d)
            ts = self._complete_phases(d)
            self._resolved_coverage(runner)
            self.assertTrue(runner._finish_completion_review(ts, "h.test"))
            self.assertEqual(ts.get_phase_status("completion_review"), "PASSED")

    def test_other_host_coverage_does_not_allow_completion(self):
        with tempfile.TemporaryDirectory() as d:
            runner = self._runner_with(d)
            ts = self._complete_phases(d)
            self._resolved_coverage(runner, host="other.test")
            self.assertFalse(runner._finish_completion_review(ts, "h.test"))

    def test_pending_human_review_blocks_completion(self):
        with tempfile.TemporaryDirectory() as d:
            runner = self._runner_with(d)
            ts = self._complete_phases(d)
            self._resolved_coverage(runner)
            ts.request_human_review({
                "feature": "login", "reason": "needs human review",
                "blocked_tasks": ["authentication"],
            })
            self.assertFalse(runner._finish_completion_review(ts, "h.test"))

    def test_static_path_can_explicitly_skip_coverage_requirement(self):
        with tempfile.TemporaryDirectory() as d:
            runner = self._runner_with(d)
            ts = TargetState(d, "h.test")
            ts.initialize()
            for phase in ("initialization", "recon", "recon_creative", "recon_overseer",
                          "validator", "impact_review", "reporter"):
                ts.finish_phase(phase, "PASSED")
            for phase in ("security_assessment", "assessment_creative", "assessment_overseer"):
                ts.finish_phase(phase, "NOT_APPLICABLE")
            self.assertTrue(runner._finish_completion_review(
                ts, "h.test", label="static fast-path", require_coverage=False
            ))
            self.assertEqual(ts.get_phase_status("completion_review"), "PASSED")


if __name__ == "__main__":
    unittest.main()
