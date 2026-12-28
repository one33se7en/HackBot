import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hackbot.agents.engine import AgentResult
from hackbot.config import HackBotConfig
from hackbot.coverage import CoverageMatrix
from hackbot.evidence import EvidenceManager
from hackbot.metrics import RunMetrics
from hackbot.skills.loader import SkillLoader
from hackbot.small_scope import CHECKLIST, _build_step_task
from hackbot.target_state import TargetState
from hackbot.tools.registry import _get_coverage_tools
from hackbot.wildcard_scope import WildcardScopeRunner
import hackbot.wildcard_scope as wildcard_scope


class CoverageScopeTests(unittest.TestCase):
    def test_small_scope_tool_accepts_client_classes(self):
        with tempfile.TemporaryDirectory() as d:
            tools = _get_coverage_tools(d, scope_type="small_scope")
            record = next(t for t in tools if t.name == "record_coverage_test").handler
            add = next(t for t in tools if t.name == "add_coverage_endpoint").handler
            result = record(endpoint="/a", vuln_class="xss", verdict="PASSED")
            self.assertNotIn("error", result, result)
            add(endpoint="/new")
            matrix = CoverageMatrix(d, scope_type="small_scope")._matrix
            self.assertIn("xss", matrix["GET /new"])
            self.assertEqual(len(matrix["GET /new"]), 34)

    def test_vuln_tested_is_host_qualified(self):
        with tempfile.TemporaryDirectory() as d:
            cover = CoverageMatrix(d)
            runner = object.__new__(WildcardScopeRunner)
            runner.coverage = cover
            for i in range(3):
                u = "https://a.test/%d" % i
                cover.add_endpoint(u)
                cover.record_test(u, "sqli", "PASSED")
            self.assertTrue(runner._is_vuln_tested("a.test:sqli"))
            self.assertFalse(runner._is_vuln_tested("b.test:sqli"))

    def test_path_only_coverage_rows_do_not_count_for_a_host(self):
        with tempfile.TemporaryDirectory() as d:
            cover = CoverageMatrix(d)
            runner = object.__new__(WildcardScopeRunner)
            runner.coverage = cover
            for i in range(3):
                cover.add_endpoint("/%d" % i)
                cover.record_test("/%d" % i, "xss", "PASSED")
            self.assertFalse(runner._is_vuln_tested("any.test:xss"))


class SmallScopeTests(unittest.TestCase):
    def test_every_checklist_skill_name_resolves(self):
        loader = SkillLoader()
        missing = [
            (s["id"], s["skill"]) for s in CHECKLIST
            if s.get("skill") and not loader.load_single(s["skill"])
        ]
        self.assertEqual(missing, [])

    def test_tail_steps_receive_their_special_prompt(self):
        self.assertIn("Extract and analyze JavaScript", _build_step_task(CHECKLIST[-3], "x.test", ""))
        self.assertIn("Validate every finding", _build_step_task(CHECKLIST[-2], "x.test", ""))
        self.assertIn("Generate submission-ready reports", _build_step_task(CHECKLIST[-1], "x.test", ""))


class FindingAndStateTests(unittest.TestCase):
    def test_finding_host_can_be_derived_from_endpoint(self):
        f = {"endpoint": "https://anvil.mtn.com/assets/x.js", "title": "t"}
        self.assertTrue(WildcardScopeRunner._finding_matches_host(f, "anvil.mtn.com"))
        self.assertFalse(WildcardScopeRunner._finding_matches_host(f, "ads.mtn.com"))

    def test_evidence_promotion_is_one_step_only(self):
        with tempfile.TemporaryDirectory() as d:
            em = EvidenceManager(d)
            created = em.create_candidate(
                "Probe skip", "desc", endpoint="/x", category="sqli", severity="high"
            )
            res = em.promote(created["slug"], "submittable")
            self.assertIn("error", res)

    def test_completion_requires_every_phase(self):
        all_phases = (
            "initialization", "recon", "recon_creative", "recon_overseer",
            "security_assessment", "assessment_creative", "assessment_overseer",
            "validator", "impact_review", "reporter",
        )
        with tempfile.TemporaryDirectory() as d:
            ts = TargetState(d, "h.test")
            ts.initialize()
            ts.finish_phase("recon", "PASSED")
            ts.finish_phase("recon_creative", "SKIPPED")
            self.assertFalse(WildcardScopeRunner._finish_completion_review(
                None, ts, "h.test", require_coverage=False
            ))
            self.assertEqual(ts.get_phase_status("completion_review"), "INCOMPLETE")
        with tempfile.TemporaryDirectory() as d:
            ts = TargetState(d, "h.test")
            ts.initialize()
            for p in all_phases:
                ts.finish_phase(p, "PASSED")
            self.assertTrue(WildcardScopeRunner._finish_completion_review(
                None, ts, "h.test", require_coverage=False
            ))
            self.assertEqual(ts.get_phase_status("completion_review"), "PASSED")

    def test_metrics_use_phase_token_totals(self):
        with tempfile.TemporaryDirectory() as d:
            m = RunMetrics(d)
            pm = m.start_phase("x")
            pm.record_iteration(100, 50)
            m.finish_phase("x")
            summary = m.get_summary()
            self.assertEqual(summary["tokens_in"], 100)
            self.assertEqual(summary["tokens_out"], 50)
            self.assertEqual(summary["total_tokens"], 150)


class FakeEngine:
    instances = []

    def __init__(self, **kw):
        self.kw = kw
        FakeEngine.instances.append(self)

    def register_tools(self, tools):
        pass

    def run(self, system_prompt, task, context="", vuln_class=""):
        return AgentResult(success=True, output="APPROVED", iterations=1, steps=[])


class WildcardPipelineSmokeTest(unittest.TestCase):
    def test_full_stub_pipeline_reaches_completion(self):
        FakeEngine.instances = []
        with tempfile.TemporaryDirectory(prefix="hackbot-smoke-") as d:
            c = HackBotConfig()
            c.defaults.findings_dir = os.path.join(d, "engagements")
            runner = WildcardScopeRunner(config=c, target="example.test", duration_hours=1.0)
            eng = Path(runner.engagement_dir)
            (eng / "work" / "phase_outputs").mkdir(parents=True)
            (eng / "work" / "phase_outputs" / "enum.txt").write_text("enumeration skipped in test")
            host = "app.example.test"
            (eng / "work" / "subdomains.json").write_text(json.dumps([{
                "host": host, "url": "https://" + host, "status_code": 200,
                "title": "Smoke App", "tech": ["python"], "content_length": 100,
                "webserver": "nginx", "cname": "", "failed": False,
            }]))
            runner._detect_dead_host = lambda h: False
            runner._has_dynamic_surface = lambda h: True
            runner._check_recon_completeness = lambda h: []
            runner._auto_fetch_burp_history = lambda h: None
            runner._check_waymore_result = lambda h: None
            # Completion now requires resolved host-local coverage. Seed a full
            # host-qualified matrix so this smoke test still covers the full path.
            runner.coverage.add_endpoint("/seed", hostname=host)
            for vuln_class in runner.coverage.vuln_classes:
                runner.coverage.record_test(
                    "/seed", vuln_class, "PASSED", hostname=host
                )
            with patch.object(wildcard_scope, "AgentEngine", FakeEngine), \
                 patch("hackbot.tools.browser.launch_browser", lambda cfg: None):
                runner.run()
            ts = json.loads((eng / "work" / "targets" / host / "state.json").read_text())
            self.assertEqual(ts["phases"]["completion_review"]["status"], "PASSED")
            self.assertGreaterEqual(len(FakeEngine.instances), 10)
            self.assertFalse(any(b <= 0 for b in (e.kw.get("max_duration_seconds", 0) for e in FakeEngine.instances)))


if __name__ == "__main__":
    unittest.main()
