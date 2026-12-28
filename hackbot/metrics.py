import json
import time
from pathlib import Path
from datetime import datetime
from typing import Dict, Optional

TARGET_TOOLS = {
    "browser_navigate", "browser_click", "browser_fill", "browser_execute_js",
    "browser_get_text", "browser_screenshot", "browser_get_cookies",
    "http_request", "burp_scan", "burp_repeater",
}
ANALYSIS_TOOLS = {
    "read_file", "list_directory", "list_findings", "list_leads",
    "list_email_sessions", "check_inbox", "read_email",
    "browser_new_tab", "browser_switch_tab",
}
PAPERWORK_TOOLS = {
    "save_finding", "save_lead", "save_note", "save_gadget", "write_file",
    "save_evidence", "save_counterevidence", "set_prereq_ledger",
    "create_candidate", "promote_finding", "reject_finding",
    "record_coverage_test", "add_coverage_endpoint",
}


class StepTracker:
    def __init__(self):
        self.steps = []  # type: list

    def record(self, tool_name: str, target_domain: str = "",
               tokens_in: int = 0, tokens_out: int = 0):
        category = self._classify(tool_name, target_domain)
        self.steps.append({
            "tool": tool_name,
            "category": category,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "timestamp": time.time(),
        })

    def _classify(self, tool_name: str, target_domain: str) -> str:
        if tool_name in TARGET_TOOLS:
            return "target"
        if tool_name in ANALYSIS_TOOLS:
            return "analysis"
        if tool_name in PAPERWORK_TOOLS:
            return "paperwork"
        if tool_name == "run_command":
            return "target"
        return "analysis"

    def get_counts(self) -> Dict[str, int]:
        counts = {"target": 0, "analysis": 0, "paperwork": 0}
        for s in self.steps:
            cat = s.get("category", "analysis")
            counts[cat] = counts.get(cat, 0) + 1
        return counts


class RunMetrics:
    def __init__(self, engagement_dir: str):
        self.base = Path(engagement_dir)
        self.metrics_path = self.base / "work" / "metrics.json"
        self.start_time = time.time()
        self.phase_metrics = {}  # type: Dict[str, dict]
        self.global_tracker = StepTracker()

    def start_phase(self, phase: str) -> "PhaseMetrics":
        pm = PhaseMetrics(phase)
        self.phase_metrics[phase] = pm
        return pm

    def finish_phase(self, phase: str):
        pm = self.phase_metrics.get(phase)
        if pm:
            pm.finish()
            self.global_tracker.steps.extend(pm.tracker.steps)

    def get_summary(self) -> dict:
        total_steps = len(self.global_tracker.steps)
        counts = self.global_tracker.get_counts()
        # Token usage is recorded on PhaseMetrics per completion; step records
        # are created from tool names only and do not carry token counts.
        total_tokens_in = sum(
            pm.tokens_in for pm in self.phase_metrics.values()
            if isinstance(pm, PhaseMetrics)
        )
        total_tokens_out = sum(
            pm.tokens_out for pm in self.phase_metrics.values()
            if isinstance(pm, PhaseMetrics)
        )
        duration = time.time() - self.start_time

        phases_summary = {}
        for name, pm in self.phase_metrics.items():
            if isinstance(pm, PhaseMetrics):
                phases_summary[name] = pm.get_summary()

        return {
            "total_steps": total_steps,
            "target_touch_steps": counts.get("target", 0),
            "analysis_steps": counts.get("analysis", 0),
            "paperwork_steps": counts.get("paperwork", 0),
            "target_touch_ratio": round(counts.get("target", 0) / total_steps, 3) if total_steps > 0 else 0,
            "tokens_in": total_tokens_in,
            "tokens_out": total_tokens_out,
            "total_tokens": total_tokens_in + total_tokens_out,
            "duration_seconds": round(duration, 1),
            "duration_human": self._format_duration(duration),
            "phases": phases_summary,
            "recorded_at": datetime.now().isoformat(),
        }

    def save(self):
        self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
        summary = self.get_summary()
        self.metrics_path.write_text(json.dumps(summary, indent=2))
        return summary

    @staticmethod
    def _format_duration(seconds: float) -> str:
        h = int(seconds // 3600)
        m = int((seconds % 3600) // 60)
        s = int(seconds % 60)
        if h > 0:
            return f"{h}h {m}m {s}s"
        if m > 0:
            return f"{m}m {s}s"
        return f"{s}s"


class PhaseMetrics:
    def __init__(self, phase: str):
        self.phase = phase
        self.tracker = StepTracker()
        self.start_time = time.time()
        self.end_time = None  # type: Optional[float]
        self.iterations = 0
        self.tokens_in = 0
        self.tokens_out = 0
        self.findings_count = 0
        self.leads_count = 0
        self.error_count = 0

    def record_step(self, tool_name: str, tokens_in: int = 0, tokens_out: int = 0):
        self.tracker.record(tool_name, tokens_in=tokens_in, tokens_out=tokens_out)
        self.tokens_in += tokens_in
        self.tokens_out += tokens_out

    def record_iteration(self, tokens_in: int = 0, tokens_out: int = 0):
        self.iterations += 1
        self.tokens_in += tokens_in
        self.tokens_out += tokens_out

    def finish(self):
        self.end_time = time.time()

    def get_summary(self) -> dict:
        counts = self.tracker.get_counts()
        duration = (self.end_time or time.time()) - self.start_time
        total = len(self.tracker.steps)
        return {
            "phase": self.phase,
            "steps": total,
            "iterations": self.iterations,
            "target_steps": counts.get("target", 0),
            "analysis_steps": counts.get("analysis", 0),
            "paperwork_steps": counts.get("paperwork", 0),
            "target_touch_ratio": round(counts.get("target", 0) / total, 3) if total > 0 else 0,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "findings": self.findings_count,
            "leads": self.leads_count,
            "errors": self.error_count,
            "duration_seconds": round(duration, 1),
        }
