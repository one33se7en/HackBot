import json
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from hackbot.agents.engine import AgentEngine, ToolDef
from hackbot.evidence import EvidenceManager
from hackbot.wildcard_scope import WildcardScopeRunner


def _engine(**overrides):
    kwargs = {
        "api_key": "unit-test-key",
        "max_iterations": 0,
        "iteration_delay": 0,
        "max_duration_seconds": 30,
        "single_host_mode": True,
    }
    kwargs.update(overrides)
    return AgentEngine(**kwargs)


def _runner(engagement_dir, remaining=3600):
    runner = WildcardScopeRunner.__new__(WildcardScopeRunner)
    runner.engagement_dir = str(engagement_dir)
    runner.target = "example.test"
    runner._deadline = time.time() + remaining
    runner._POST_PROCESS_RESERVE = 300
    runner._active_host_deadline = None
    runner._active_phase_budgets = {}
    runner._active_phase_remaining = {}
    runner.evidence = EvidenceManager(str(engagement_dir))
    return runner


class PhaseBudgetTests(unittest.TestCase):
    def test_host_plan_has_every_phase_and_no_phase_gets_all_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _runner(tmp, remaining=3900)
            plan = runner._build_host_phase_budgets(remaining_hosts=1)

            self.assertEqual(set(plan), set(runner._HOST_PHASE_WEIGHTS))
            self.assertTrue(all(0 < seconds <= runner._HOST_PHASE_CAPS[name]
                                for name, seconds in plan.items()))
            self.assertLess(max(plan.values()), runner._time_remaining())
            self.assertLessEqual(sum(plan.values()), runner._MAX_HOST_BUDGET)

    def test_global_phases_share_the_remaining_reserve(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _runner(tmp, remaining=300)
            budgets = {
                name: runner._global_phase_budget(name)
                for name in runner._GLOBAL_PHASE_ORDER
            }

            self.assertTrue(all(value > 0 for value in budgets.values()))
            self.assertLess(budgets["validation"], runner._time_remaining())
            self.assertLessEqual(
                budgets["reporting"], runner._GLOBAL_PHASE_CAPS["reporting"]
            )

    def test_per_vulnerability_budget_never_exceeds_phase(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _runner(tmp, remaining=3600)
            self.assertEqual(runner._per_vuln_budget(100, 5), 20)
            self.assertEqual(runner._per_vuln_budget(2, 10), 1)

    def test_rework_allocations_cannot_exceed_the_phase_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _runner(tmp, remaining=3900)
            plan = runner._activate_host_budget(remaining_hosts=1)
            allocations = [
                runner._current_phase_budget("recon", 0.65),
                runner._current_phase_budget("recon", 0.15),
                runner._current_phase_budget("recon", 0.35),
                runner._current_phase_budget("recon", 0.35),
            ]

            self.assertLessEqual(sum(allocations), plan["recon"])
            self.assertEqual(runner._active_phase_remaining["recon"], 0)


class HostStateTests(unittest.TestCase):
    def test_notes_are_bound_to_the_current_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _runner(tmp)
            tools_a = {tool.name: tool for tool in runner._get_notes_tools("a.example.test")}
            tools_b = {tool.name: tool for tool in runner._get_notes_tools("b.example.test")}

            saved_a = tools_a["write_notes"].handler(
                content="notes for a", host="a.example.test"
            )
            saved_b = tools_b["write_notes"].handler(
                content="notes for b", host="b.example.test"
            )
            rejected = tools_a["write_notes"].handler(
                content="wrong host", host="b.example.test"
            )

            self.assertEqual(saved_a["host"], "a.example.test")
            self.assertEqual(saved_b["host"], "b.example.test")
            self.assertIn("error", rejected)
            self.assertIn("notes for a", Path(saved_a["path"]).read_text())
            self.assertNotIn("notes for b", Path(saved_a["path"]).read_text())

    def test_inventory_merge_preserves_existing_hosts_and_adds_new_ones(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _runner(tmp)
            runner._merge_subdomain_inventory([
                {"host": "a.example.test", "status_code": 200, "title": "First"},
            ])
            runner._merge_subdomain_inventory([
                {"host": "b.example.test", "status_code": 401},
                {"host": "a.example.test", "tech": ["nginx"]},
            ])

            rows = {row["host"]: row for row in runner._load_subdomain_inventory()}
            self.assertEqual(set(rows), {"a.example.test", "b.example.test"})
            self.assertEqual(rows["a.example.test"]["title"], "First")
            self.assertEqual(rows["a.example.test"]["tech"], ["nginx"])
            self.assertEqual(rows["b.example.test"]["category"], "B")


class ObservationTests(unittest.TestCase):
    def test_observations_are_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = EvidenceManager(tmp)
            first = evidence.save_observation(
                "Public dashboard", "Visible", endpoint="https://status.example.test"
            )
            second = evidence.save_observation(
                "Public dashboard", "Still visible", endpoint="https://status.example.test"
            )

            self.assertEqual(first["slug"], second["slug"])
            listed = evidence.list_observations()
            self.assertEqual(listed["count"], 1)
            self.assertEqual(listed["observations"][0]["description"], "Still visible")

    def test_service_and_tls_observations_are_saved(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _runner(tmp)
            runner._merge_subdomain_inventory([
                {
                    "host": "id.example.test",
                    "url": "https://id.example.test",
                    "status_code": 200,
                    "tech": ["Keycloak"],
                },
                {
                    "host": "status.example.test",
                    "url": "https://status.example.test",
                    "status_code": 200,
                    "title": "Uptime Kuma",
                },
                {
                    "host": "old.example.test",
                    "failed": True,
                    "error": "TLS certificate handshake failed",
                },
            ])

            titles = {
                item["title"] for item in runner.evidence.list_observations()["observations"]
            }
            self.assertEqual(titles, {
                "Exposed Keycloak console",
                "Public Uptime Kuma dashboard",
                "TLS failure for takeover review",
            })


class EngineGuardTests(unittest.TestCase):
    def test_quality_signal_requires_evidence_after_candidate_creation(self):
        candidate_call = SimpleNamespace(
            id="candidate",
            function=SimpleNamespace(
                name="create_candidate",
                arguments=json.dumps({
                    "title": "Open registration",
                    "description": "Registration succeeded without approval",
                    "severity": "high",
                }),
            ),
        )
        remote_call = SimpleNamespace(
            id="remote",
            function=SimpleNamespace(
                name="browser_navigate",
                arguments=json.dumps({"url": "https://app.example.test/private"}),
            ),
        )
        responses = iter([
            SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(
                    content="Open user registration works.",
                    tool_calls=[candidate_call],
                ))],
                usage=None,
            ),
            SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(
                    content="Continuing remote testing.",
                    tool_calls=[remote_call],
                ))],
                usage=None,
            ),
        ])
        remote_calls = []
        engine = _engine(max_iterations=3)
        engine.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(create=lambda **kwargs: next(responses))
            )
        )
        engine.register_tool(ToolDef(
            "create_candidate", "save", {"type": "object", "properties": {}},
            lambda **kwargs: {"slug": "open-registration", "status": "candidate"},
        ))
        engine.register_tool(ToolDef(
            "browser_navigate", "remote", {"type": "object", "properties": {}},
            lambda **kwargs: remote_calls.append(kwargs) or {"status": 200},
        ))

        engine.run("system", "task")

        self.assertEqual(remote_calls, [])
        self.assertIn("registration", engine._quality_save_required.lower())

    def test_complete_evidence_bundle_releases_quality_block(self):
        def tool_call(call_id, name, arguments):
            return SimpleNamespace(
                id=call_id,
                function=SimpleNamespace(name=name, arguments=json.dumps(arguments)),
            )

        responses = iter([
            SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(
                    content="OAuth bypass confirmed.",
                    tool_calls=[tool_call("candidate", "create_candidate", {
                        "title": "OAuth bypass",
                        "description": "Callback accepted without validation",
                        "severity": "high",
                    })],
                ))],
                usage=None,
            ),
            SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(
                    content="Saving the evidence bundle.",
                    tool_calls=[
                        tool_call("request", "save_evidence", {
                            "slug": "oauth-bypass", "filename": "request.txt", "content": "req",
                        }),
                        tool_call("response", "save_evidence", {
                            "slug": "oauth-bypass", "filename": "response.txt", "content": "resp",
                        }),
                        tool_call("impact", "save_evidence", {
                            "slug": "oauth-bypass", "filename": "impact.md", "content": "impact",
                        }),
                    ],
                ))],
                usage=None,
            ),
            SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(
                    content="Pivoting after persistence.",
                    tool_calls=[tool_call("remote", "browser_navigate", {
                        "url": "https://app.example.test/next",
                    })],
                ))],
                usage=None,
            ),
        ])
        remote_calls = []
        engine = _engine(max_iterations=4)
        engine.client = SimpleNamespace(
            chat=SimpleNamespace(
                completions=SimpleNamespace(create=lambda **kwargs: next(responses))
            )
        )
        engine.register_tool(ToolDef(
            "create_candidate", "save", {"type": "object", "properties": {}},
            lambda **kwargs: {"slug": "oauth-bypass", "status": "candidate"},
        ))
        engine.register_tool(ToolDef(
            "save_evidence", "evidence", {"type": "object", "properties": {}},
            lambda **kwargs: {"saved": kwargs["filename"]},
        ))
        engine.register_tool(ToolDef(
            "browser_navigate", "remote", {"type": "object", "properties": {}},
            lambda **kwargs: remote_calls.append(kwargs) or {"status": 200},
        ))

        engine.run("system", "task")

        self.assertEqual(len(remote_calls), 1)
        self.assertEqual(engine._quality_save_required, "")

    def test_auth_gate_and_quality_guards_block_remote_tools(self):
        engine = _engine()
        args = json.dumps({"url": "https://app.example.test/private"})

        engine._blocked_auth_endpoints.add("/private")
        self.assertIn("authentication gate", engine._should_block_tool(
            "browser_navigate", args
        ))

        engine._blocked_auth_endpoints.clear()
        engine.recon_mode = True
        engine._quality_save_required = "oauth bypass"
        self.assertIn("waiting to be persisted", engine._should_block_tool(
            "browser_navigate", args
        ))
        self.assertFalse(engine._record_quality_evidence_file("request.txt"))
        self.assertFalse(engine._record_quality_evidence_file("response.txt"))
        self.assertTrue(engine._record_quality_evidence_file("impact.md"))

    def test_tool_timeout_is_clamped_to_phase_deadline(self):
        captured = {}
        engine = _engine(max_duration_seconds=2)
        engine.register_tool(ToolDef(
            "browser_navigate", "navigate", {"type": "object", "properties": {}},
            lambda **kwargs: captured.update(kwargs) or {"status": 200},
        ))
        engine._start_time = time.monotonic() - 1.0

        engine._execute_tool(
            "browser_navigate", {"url": "https://app.example.test"}
        )

        self.assertGreater(captured["timeout_ms"], 0)
        self.assertLessEqual(captured["timeout_ms"], 1100)


class ManagedProcessTests(unittest.TestCase):
    def test_managed_process_terminates_on_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = WildcardScopeRunner._run_managed_process(
                ["/bin/sh", "-c", "sleep 2"], timeout=1, cwd=Path(tmp)
            )
            self.assertTrue(result["timed_out"])
            self.assertEqual(result["returncode"], -1)
            self.assertLess(result["elapsed_seconds"], 2.0)

    def test_enumeration_is_runner_managed_and_syncs_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = _runner(tmp)
            runner.phase_outputs = {}
            runner.state = SimpleNamespace(save=lambda data: None)
            phase_metrics = SimpleNamespace(error_count=0)
            runner.metrics = SimpleNamespace(
                start_phase=lambda phase_id: phase_metrics,
                finish_phase=lambda phase_id: None,
            )
            runner._save_phase_output = (
                lambda name, output: runner.phase_outputs.__setitem__(name, output)
            )
            runner._resolve_recon_binary = lambda name: "/fake/" + name
            calls = []

            def fake_process(args, timeout, cwd):
                calls.append((args, timeout))
                output_path = Path(args[args.index("-o") + 1])
                if "subfinder" in args[0]:
                    output_path.write_text("app.example.test\n")
                else:
                    output_path.write_text(json.dumps({
                        "input": "app.example.test",
                        "url": "https://app.example.test",
                        "status_code": 200,
                        "title": "Keycloak",
                        "tech": ["Keycloak"],
                        "failed": False,
                    }) + "\n")
                return {
                    "returncode": 0,
                    "stdout": "",
                    "stderr": "",
                    "elapsed_seconds": 0.01,
                    "timed_out": False,
                }

            runner._run_managed_process = fake_process
            runner._run_enumeration()

            self.assertEqual(len(calls), 2)
            self.assertIn("-probe", calls[1][0])
            inventory = runner._load_subdomain_inventory()
            self.assertEqual([row["host"] for row in inventory], ["app.example.test"])
            self.assertEqual(runner.evidence.list_observations()["count"], 1)


if __name__ == "__main__":
    unittest.main()
