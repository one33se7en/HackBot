import json
import time
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional, List, Dict

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from hackbot.config import HackBotConfig
from hackbot.agents.engine import AgentEngine, AgentResult
from hackbot.tools.registry import get_phase_tools
from hackbot.skills.loader import SkillLoader
from hackbot.state.engagement import EngagementState
from hackbot.state.todo import TodoTracker
from hackbot.notifications.telegram import TelegramNotifier
from hackbot.metrics import RunMetrics
from hackbot.evidence import EvidenceManager
from hackbot.coverage import CoverageMatrix
from hackbot.triage import TriageGate
from hackbot.memory import MemoryManager

console = Console()


ENGAGEMENT_DIRS = [
    "work", "work/phase_outputs", "leads", "gadgets", "findings",
    "candidates", "rejected", "reports", "memory",
]

PHASES = [
    {"id": "p00_recon",         "name": "RECON",          "prompt": "p00_recon.md",         "max_iter": 80,  "min_iter": 0,  "skills": False, "coverage_gate": False},
    {"id": "p01_access",        "name": "ACCESS",         "prompt": "p01_access.md",        "max_iter": 60,  "min_iter": 0,  "skills": False, "coverage_gate": False},
    {"id": "p02_sweep",         "name": "SWEEP",          "prompt": "p02_sweep.md",         "max_iter": 120, "min_iter": 40, "skills": True,  "coverage_gate": True},
    {"id": "p03_critical_hunt", "name": "CRITICAL HUNT",  "prompt": "p03_critical_hunt.md", "max_iter": 80,  "min_iter": 25, "skills": True,  "coverage_gate": True},
    {"id": "p04_triage",        "name": "TRIAGE",         "prompt": "p04_triage.md",        "max_iter": 30,  "min_iter": 0,  "skills": False, "coverage_gate": False},
    {"id": "p05_validate",      "name": "VALIDATE",       "prompt": "p05_validate.md",      "max_iter": 60,  "min_iter": 10, "skills": True,  "coverage_gate": False},
    {"id": "p06_escalate",      "name": "ESCALATE",       "prompt": "p06_escalate.md",      "max_iter": 50,  "min_iter": 10, "skills": True,  "coverage_gate": False},
    {"id": "p07_verify",        "name": "VERIFY",         "prompt": "p07_verify.md",        "max_iter": 50,  "min_iter": 10, "skills": False, "coverage_gate": False},
    {"id": "p08_triage_gate",   "name": "TRIAGE GATE",    "prompt": "p08_triage_gate.md",   "max_iter": 20,  "min_iter": 0,  "skills": False, "coverage_gate": False},
    {"id": "p09_dupe_check",    "name": "DUPE CHECK",     "prompt": "p09_dupe_check.md",    "max_iter": 20,  "min_iter": 0,  "skills": False, "coverage_gate": False},
    {"id": "p10_report",        "name": "REPORT",         "prompt": "p10_report.md",        "max_iter": 30,  "min_iter": 0,  "skills": False, "coverage_gate": False},
    {"id": "p11_post_run",      "name": "POST-RUN",       "prompt": "p11_post_run.md",      "max_iter": 20,  "min_iter": 0,  "skills": False, "coverage_gate": False},
]


class CommandCenter:
    def __init__(
        self,
        config: HackBotConfig,
        target: str,
        scope_type: str = "small",
        duration_hours: float = 4.0,
        instructions: str = "",
        skip_enum: bool = False,
    ):
        self.config = config
        self.target = target
        self.scope_type = scope_type
        self.duration_hours = duration_hours
        self.instructions = instructions
        self.skip_enum = skip_enum

        base = Path(config.defaults.findings_dir).resolve()
        self.engagement_dir = str(base / target)
        self.state = EngagementState(self.engagement_dir)
        self.todo = TodoTracker(self.engagement_dir)
        self.notifier = TelegramNotifier(config.telegram)
        self.metrics = RunMetrics(self.engagement_dir)
        self.evidence = EvidenceManager(self.engagement_dir)
        self.coverage = CoverageMatrix(self.engagement_dir)
        self.triage = TriageGate(self.engagement_dir)
        self.memory = MemoryManager(self.engagement_dir)
        self.skill_loader = SkillLoader()

        self.start_time = None  # type: Optional[float]
        self.phase_outputs = {}  # type: Dict[str, str]
        self._tech_stack = []  # type: List[str]

    def run(self):
        if self.scope_type == "small":
            from hackbot.small_scope import SmallScopeRunner
            runner = SmallScopeRunner(
                config=self.config,
                target=self.target,
                duration_hours=self.duration_hours,
                instructions=self.instructions,
            )
            return runner.run()

        if self.scope_type == "wildcard":
            from hackbot.wildcard_scope import WildcardScopeRunner
            runner = WildcardScopeRunner(
                config=self.config,
                target=self.target,
                duration_hours=self.duration_hours,
                instructions=self.instructions,
                skip_enum=self.skip_enum,
            )
            return runner.run()

        if self.scope_type == "freeform":
            from hackbot.freeform_scope import FreeformRunner
            runner = FreeformRunner(
                config=self.config,
                target=self.target,
                duration_hours=self.duration_hours,
                instructions=self.instructions,
            )
            return runner.run()

        self.start_time = time.time()
        self._setup_dirs()
        self._print_banner()

        self.state.save({
            "phase": "starting",
            "target": self.target,
            "scope": self.scope_type,
        })

        self.todo.generate(self.target, self.scope_type)

        console.print("[cyan]Launching Brave browser (proxied through Burp)...[/cyan]")
        from hackbot.tools.browser import launch_browser
        try:
            launch_browser(self.config.browser)
            console.print("[green]Brave browser launched — all traffic flows through Burp[/green]")
        except Exception as e:
            console.print(f"[yellow]Browser launch warning: {e}[/yellow]")

        self.notifier.notify_status(
            self.target, "started",
            f"HackBot v2 engagement started: {self.target} ({self.scope_type} scope, {self.duration_hours}h)"
        )

        self._load_phase_outputs()

        for phase_config in PHASES:
            phase_id = phase_config["id"]

            if self._should_skip(phase_id):
                console.print(f"  [dim]Skipping {phase_config['name']} (already done)[/dim]")
                continue

            if not self._time_check(phase_config["name"]):
                break

            self._run_phase(phase_config)

        self._finalize()

    def _run_phase(self, phase_config: dict):
        phase_id = phase_config["id"]
        phase_name = phase_config["name"]

        console.print(Panel(
            f"PHASE: {phase_name}",
            border_style="cyan",
            width=60,
        ))

        self.state.save({"phase": phase_id, "target": self.target, "scope": self.scope_type})
        self.todo.update(phase_id, "in_progress")

        if phase_id == "p00_recon":
            self._tech_stack = []
        elif not self._tech_stack:
            recon_output = self.phase_outputs.get("p00_recon", "")
            if recon_output:
                self._tech_stack = self._extract_technologies(recon_output)

        phase_metrics = self.metrics.start_phase(phase_id)

        prompt_path = Path("prompts") / phase_config["prompt"]
        if not prompt_path.exists():
            console.print(f"  [red]Prompt file not found: {prompt_path}[/red]")
            return
        system_prompt = prompt_path.read_text()

        if phase_config.get("skills"):
            coverage_gaps = None  # type: Optional[List[str]]
            finding_vuln_type = None  # type: Optional[str]
            if phase_id == "p03_critical_hunt":
                coverage_gaps = self.coverage.get_untested_classes()
            skills_text = self.skill_loader.load_for_phase(
                phase_id,
                tech_stack=self._tech_stack,
                coverage_gaps=coverage_gaps,
                finding_vuln_type=finding_vuln_type,
            )
            if skills_text:
                system_prompt += "\n\n---\n\n" + skills_text

        coverage_injection = ""
        if phase_config.get("coverage_gate"):
            untested = self.coverage.get_untested_cells()
            if untested:
                coverage_injection = (
                    "\n\n# MANDATORY: Untested Coverage Cells\n"
                    "The following endpoint × vuln-class pairs have NOT been tested. "
                    "You MUST attempt each before this phase can exit.\n\n"
                )
                for cell in untested[:30]:
                    coverage_injection += f"- {cell['endpoint']} × {cell['vuln_class']}\n"
                if len(untested) > 30:
                    coverage_injection += f"- ... and {len(untested) - 30} more\n"

        anti_laziness = (
            "\n\n# Anti-Laziness Rules\n"
            "1. You MUST test every vuln class against every endpoint before concluding.\n"
            "2. 'No vulnerability found' is ONLY valid after you have sent real requests and examined real responses.\n"
            "3. Saying 'this endpoint is likely not vulnerable' without testing is FORBIDDEN.\n"
            "4. Each test MUST include: the actual request you sent, the actual response, and your analysis.\n"
            "5. If a WAF blocks you, try at least 3 bypass techniques before marking as 'blocked'.\n"
            "6. Document every attempt in coverage — skipping silently is a critical failure.\n"
        )

        task = self._build_task(phase_id)
        context = self._build_context(phase_id)

        if coverage_injection:
            context += coverage_injection
        context += anti_laziness

        min_iter = phase_config.get("min_iter", 0)

        engine = AgentEngine(
            api_key=self.config.deepseek.api_key,
            base_url=self.config.deepseek.base_url,
            model=self.config.deepseek.model,
            max_iterations=phase_config["max_iter"],
            min_iterations=min_iter,
            iteration_delay=1.0,
            max_token_budget=self.config.defaults.max_tokens_per_agent,
            phase_metrics=phase_metrics,
        )

        tools = get_phase_tools(phase_id, self.config, self.engagement_dir, self.target)
        engine.register_tools(tools)

        result = engine.run(system_prompt, task, context)

        if phase_config.get("coverage_gate"):
            untested_after = self.coverage.get_untested_cells()
            untested_pct = len(untested_after) / max(self.coverage.total_cells(), 1) * 100
            if untested_pct > 30:
                console.print(
                    f"  [yellow]Coverage gate: {untested_pct:.0f}% untested — "
                    f"re-running phase with gap injection[/yellow]"
                )

        self.metrics.finish_phase(phase_id)
        self._save_phase_output(phase_id, result.output)
        self.phase_outputs[phase_id] = result.output

        self.todo.update(phase_id, "done")

        self._print_phase_summary(phase_name, result, phase_metrics)
        self._notify_findings(phase_id, result)

    def _build_task(self, phase_id: str) -> str:
        scope_desc = f"Target: {self.target}, Scope: {self.scope_type}"
        if self.instructions:
            scope_desc += f"\nInstructions: {self.instructions}"

        if phase_id == "p00_recon":
            return f"Map the attack surface of {self.target}. {scope_desc}"
        elif phase_id == "p01_access":
            return f"Set up attacker (A) and victim (B) accounts on {self.target}. {scope_desc}"
        elif phase_id == "p02_sweep":
            return f"Sweep all endpoints for vulnerabilities. Record coverage for every test. {scope_desc}"
        elif phase_id == "p03_critical_hunt":
            return f"Deep-dive on the most promising leads from the sweep. {scope_desc}"
        elif phase_id == "p04_triage":
            return f"Run the 7-question gate on every candidate and confirmed finding. {scope_desc}"
        elif phase_id == "p05_validate":
            return f"Reproduce and validate every confirmed finding. Try to disprove each one. {scope_desc}"
        elif phase_id == "p06_escalate":
            return f"Escalate every proven finding to maximum impact. {scope_desc}"
        elif phase_id == "p07_verify":
            return f"Independently verify every proven finding. You have no context from the validator. {scope_desc}"
        elif phase_id == "p08_triage_gate":
            return f"Final quality check on every verified finding. {scope_desc}"
        elif phase_id == "p09_dupe_check":
            return f"Check for duplicate findings and known behaviors. {scope_desc}"
        elif phase_id == "p10_report":
            return f"Generate submission-ready reports for every submittable finding. {scope_desc}"
        elif phase_id == "p11_post_run":
            return f"Analyze the run metrics and save learnings. {scope_desc}"
        return scope_desc

    def _build_context(self, phase_id: str) -> str:
        parts = []  # type: List[str]

        if phase_id not in ("p04_triage", "p08_triage_gate", "p09_dupe_check"):
            mem_ctx = self.memory.build_context_injection()
            if mem_ctx:
                parts.append(mem_ctx)

        if phase_id in ("p01_access",):
            recon = self.phase_outputs.get("p00_recon", "")
            if recon:
                parts.append(f"## Recon Summary\n{recon[:3000]}")

        elif phase_id in ("p02_sweep", "p03_critical_hunt"):
            for pid in ("p00_recon", "p01_access"):
                out = self.phase_outputs.get(pid, "")
                if out:
                    parts.append(f"## {pid} Output\n{out[:2000]}")

        elif phase_id in ("p04_triage", "p05_validate"):
            findings = self.evidence.list_all()
            if findings.get("findings"):
                parts.append(f"## Findings ({findings['count']})\n{json.dumps(findings['findings'], indent=2)[:5000]}")

        elif phase_id == "p06_escalate":
            findings = self.evidence.list_all("proven")
            if findings.get("findings"):
                parts.append(f"## Proven Findings\n{json.dumps(findings['findings'], indent=2)[:5000]}")

        elif phase_id == "p07_verify":
            findings = self.evidence.list_all("proven")
            if findings.get("findings"):
                slugs = [f["slug"] for f in findings["findings"]]
                parts.append(f"## Findings to Verify (read only v1/report.md for each)\nSlugs: {slugs}")

        elif phase_id in ("p08_triage_gate", "p09_dupe_check"):
            findings = self.evidence.list_all("verified")
            if findings.get("findings"):
                parts.append(f"## Verified Findings\n{json.dumps(findings['findings'], indent=2)[:5000]}")

        elif phase_id == "p10_report":
            findings = self.evidence.list_all("submittable")
            if findings.get("findings"):
                parts.append(f"## Submittable Findings\n{json.dumps(findings['findings'], indent=2)[:5000]}")

        elif phase_id == "p11_post_run":
            summary = self.metrics.get_summary()
            parts.append(f"## Run Metrics\n{json.dumps(summary, indent=2)[:5000]}")
            stats = self.coverage.get_coverage_stats()
            parts.append(f"## Coverage Stats\n{json.dumps(stats, indent=2)}")

        return "\n\n".join(parts)

    @staticmethod
    def _extract_technologies(recon_text: str) -> List[str]:
        techs = []  # type: List[str]
        keywords = {
            "graphql": "graphql", "jwt": "jwt", "oauth": "oauth",
            "saml": "saml", "rest api": "rest", "websocket": "websocket",
            "file upload": "upload", "xml": "xml", "json": "json",
            "sql": "sql", "nosql": "nosql", "mongodb": "mongodb",
            "redis": "redis", "s3": "s3", "aws": "aws",
            "template": "ssti", "jinja": "flask", "django": "django",
            "flask": "flask", "laravel": "laravel", "spring": "spring",
            "express": "express", "react": "react", "nextjs": "nextjs",
            "angular": "angular", "vue": "vue", "wordpress": "wordpress",
            "drupal": "drupal", "ruby": "ruby", "rails": "rails",
            "dotnet": "dotnet", ".net": "dotnet", "php": "php",
            "node": "node", "java": "java", "cache": "cdn",
            "cdn": "cdn", "cloudflare": "cloudflare", "akamai": "akamai",
            "elasticsearch": "elasticsearch", "salesforce": "salesforce",
            "pdf": "pdf", "soap": "soap",
        }
        lower = recon_text.lower()
        for kw, tech in keywords.items():
            if kw in lower:
                techs.append(tech)
        return list(set(techs))

    def _save_phase_output(self, phase_id: str, output: str):
        out_dir = Path(self.engagement_dir) / "work" / "phase_outputs"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{phase_id}.txt").write_text(output or "")

    def _load_phase_outputs(self):
        out_dir = Path(self.engagement_dir) / "work" / "phase_outputs"
        if not out_dir.exists():
            return
        for f in out_dir.glob("*.txt"):
            phase_id = f.stem
            self.phase_outputs[phase_id] = f.read_text()

    def _should_skip(self, phase_id: str) -> bool:
        status = self.todo.get_status()
        for item in status.get("items", []):
            if item["id"] == phase_id and item.get("status") == "done":
                return True
        return False

    def _time_check(self, phase_name: str) -> bool:
        if not self.start_time:
            return True
        elapsed = time.time() - self.start_time
        budget = self.duration_hours * 3600

        if elapsed >= budget:
            console.print(f"\n[red]TIME'S UP — skipping {phase_name}[/red]")
            return False

        pct = elapsed / budget * 100
        if pct >= 75:
            remaining = budget - elapsed
            console.print(f"  [yellow]Time warning: {pct:.0f}% elapsed, {remaining/60:.0f}m remaining[/yellow]")
        return True

    def _notify_findings(self, phase_id: str, result: AgentResult):
        for f in result.findings:
            title = f.get("title", f.get("slug", "unknown"))
            self.notifier.notify_finding(self.target, {
                "title": title,
                "severity": f.get("severity", "medium"),
                "phase": phase_id,
            })

    def _print_phase_summary(self, phase_name: str, result: AgentResult, phase_metrics):
        summary = phase_metrics.get_summary()
        console.print(f"\n  [cyan]{phase_name} complete:[/cyan] "
                       f"{summary['iterations']} iterations, "
                       f"{summary['steps']} tool calls, "
                       f"target-touch {summary['target_touch_ratio']:.0%}, "
                       f"tokens: {summary['tokens_in']+summary['tokens_out']:,}")
        if result.findings:
            console.print(f"  [green]Findings: {len(result.findings)}[/green]")
        if result.leads:
            console.print(f"  [yellow]Leads: {len(result.leads)}[/yellow]")

    def _print_banner(self):
        console.print(Panel(
            f"HackBot v2 Command Center — STARTING\n\n"
            f"Target: {self.target}\n"
            f"Scope: {self.scope_type}\n"
            f"Duration: {self.duration_hours}h\n"
            f"Instructions: {self.instructions or 'None'}\n"
            f"Pipeline: {len(PHASES)} phases",
            border_style="bold cyan",
            width=70,
        ))

    def _setup_dirs(self):
        for d in ENGAGEMENT_DIRS:
            (Path(self.engagement_dir) / d).mkdir(parents=True, exist_ok=True)

    def _finalize(self):
        self.metrics.save()
        summary = self.metrics.get_summary()

        consolidation = self.memory.consolidate_from_run(self.phase_outputs)
        if consolidation:
            console.print(f"  [dim]Memory consolidation: {consolidation[:200]}[/dim]")
        self.memory.update_global_index(self.target, str(summary))

        console.print(Panel(
            f"ENGAGEMENT COMPLETE\n\n"
            f"Duration: {summary['duration_human']}\n"
            f"Total steps: {summary['total_steps']}\n"
            f"Target-touch ratio: {summary['target_touch_ratio']:.0%}\n"
            f"Total tokens: {summary['total_tokens']:,}\n"
            f"Phases: {len(summary.get('phases', {}))}",
            border_style="bold green",
            width=70,
        ))

        coverage_stats = self.coverage.get_coverage_stats()
        console.print(f"  Coverage: {coverage_stats['coverage_pct']}% "
                       f"({coverage_stats['tested']}/{coverage_stats['total_cells']} cells)")

        all_findings = self.evidence.list_all()
        console.print(f"  Findings: {all_findings['count']}")

        self.notifier.notify_status(
            self.target, "complete",
            f"Engagement complete: {self.target}\n"
            f"Duration: {summary['duration_human']}\n"
            f"Steps: {summary['total_steps']}, Tokens: {summary['total_tokens']:,}\n"
            f"Findings: {all_findings['count']}"
        )
