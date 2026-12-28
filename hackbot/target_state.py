"""Per-target persistent state and file structure manager.

Creates and maintains the per-target directory structure required by the
assessment methodology:

  targets/<hostname>/
    notes.md           — persistent knowledge base
    state.json         — assessment state + phase progress
    technology.md      — tech stack documentation
    features.md        — mapped application features
    roles.md           — identified user roles
    permissions-matrix.md — role x feature permission model
    accounts.md        — researcher-controlled test accounts (no plaintext passwords)
    endpoints.jsonl    — canonical endpoint inventory
    javascript.jsonl   — JS file inventory
    test-cases.jsonl   — generated security test cases
    coverage.json      — per-target endpoint x vuln coverage matrix
    leads.md           — research leads and open questions
    evidence/          — per-finding evidence artifacts
    logs/              — phase execution logs
"""

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict, Any

ASSESSMENT_STATUSES = [
    "PENDING",
    "IN_PROGRESS",
    "PASSED",
    "POTENTIAL_FINDING",
    "VALIDATED",
    "REJECTED",
    "NOT_APPLICABLE",
    "BLOCKED",
    "HUMAN_REVIEW_REQUIRED",
]

PHASE_NAMES = [
    "initialization",
    "recon",
    "recon_creative",
    "recon_overseer",
    "security_assessment",
    "assessment_creative",
    "assessment_overseer",
    "validator",
    "impact_review",
    "reporter",
    "completion_review",
]

OVERSEER_VERDICTS = ["APPROVED", "REWORK_REQUIRED", "BLOCKED", "HUMAN_REVIEW_REQUIRED"]


class TargetState:

    def __init__(self, engagement_dir: str, hostname: str):
        self.engagement_dir = Path(engagement_dir)
        self.hostname = hostname
        self.target_dir = self.engagement_dir / "work" / "targets" / hostname
        self._state = {}  # type: Dict[str, Any]

    def initialize(self):
        dirs = [
            self.target_dir,
            self.target_dir / "evidence",
            self.target_dir / "logs",
        ]
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)

        for fname in [
            "notes.md", "technology.md", "features.md", "roles.md",
            "permissions-matrix.md", "accounts.md", "leads.md",
        ]:
            fp = self.target_dir / fname
            if not fp.exists():
                fp.write_text("")

        for fname in ["endpoints.jsonl", "javascript.jsonl", "test-cases.jsonl"]:
            fp = self.target_dir / fname
            if not fp.exists():
                fp.write_text("")

        state_file = self.target_dir / "state.json"
        if not state_file.exists():
            self._state = {
                "hostname": self.hostname,
                "category": "",
                "current_phase": "initialization",
                "phases": {p: {"status": "PENDING", "started_at": "", "finished_at": "", "verdict": ""} for p in PHASE_NAMES},
                "created_at": datetime.now().isoformat(),
                "updated_at": datetime.now().isoformat(),
                "human_reviews_pending": [],
                "human_reviews_resolved": [],
                "discovery_loops": 0,
            }
            self._save_state()
        else:
            self._load_state()

        cov_file = self.target_dir / "coverage.json"
        if not cov_file.exists():
            cov_file.write_text(json.dumps({"_created_at": datetime.now().isoformat()}, indent=2))

    def _load_state(self):
        fp = self.target_dir / "state.json"
        if fp.exists():
            try:
                self._state = json.loads(fp.read_text())
            except (json.JSONDecodeError, OSError):
                self._state = {}

    def _save_state(self):
        self._state["updated_at"] = datetime.now().isoformat()
        fp = self.target_dir / "state.json"
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(json.dumps(self._state, indent=2, default=str))

    # -- Phase tracking --

    def start_phase(self, phase: str):
        if phase not in PHASE_NAMES:
            return
        self._load_state()
        phases = self._state.setdefault("phases", {})
        phases.setdefault(phase, {})
        phases[phase]["status"] = "IN_PROGRESS"
        phases[phase]["started_at"] = datetime.now().isoformat()
        self._state["current_phase"] = phase
        self._save_state()

    def finish_phase(self, phase: str, verdict: str = "APPROVED"):
        if phase not in PHASE_NAMES:
            return
        self._load_state()
        phases = self._state.setdefault("phases", {})
        phases.setdefault(phase, {})
        phases[phase]["status"] = "PASSED" if verdict == "APPROVED" else verdict
        phases[phase]["finished_at"] = datetime.now().isoformat()
        phases[phase]["verdict"] = verdict
        self._save_state()

    def get_phase_status(self, phase: str) -> str:
        self._load_state()
        return self._state.get("phases", {}).get(phase, {}).get("status", "PENDING")

    def get_phase_verdict(self, phase: str) -> str:
        self._load_state()
        return self._state.get("phases", {}).get(phase, {}).get("verdict", "")

    def set_category(self, category: str):
        self._load_state()
        self._state["category"] = category
        self._save_state()

    @property
    def extra(self):
        # type: () -> Dict[str, Any]
        """Structured flags bag for mechanical checks (dead_host_confirmed, etc.)."""
        self._load_state()
        return self._state.setdefault("extra", {})

    def set_extra(self, key, value):
        # type: (str, Any) -> None
        self._load_state()
        self._state.setdefault("extra", {})[key] = value
        self._save_state()

    # -- Notes --

    def append_notes(self, section: str, content: str):
        fp = self.target_dir / "notes.md"
        existing = fp.read_text() if fp.exists() else ""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        entry = f"\n## {section} ({timestamp})\n\n{content}\n"
        fp.write_text(existing + entry)

    def read_notes(self) -> str:
        fp = self.target_dir / "notes.md"
        return fp.read_text() if fp.exists() else ""

    # -- Technology --

    def update_technology(self, tech_data: str):
        fp = self.target_dir / "technology.md"
        fp.write_text(tech_data)

    def read_technology(self) -> str:
        fp = self.target_dir / "technology.md"
        return fp.read_text() if fp.exists() else ""

    # -- Features --

    def update_features(self, features_data: str):
        fp = self.target_dir / "features.md"
        fp.write_text(features_data)

    # -- Roles --

    def update_roles(self, roles_data: str):
        fp = self.target_dir / "roles.md"
        fp.write_text(roles_data)

    # -- Permissions matrix --

    def update_permissions_matrix(self, matrix_data: str):
        fp = self.target_dir / "permissions-matrix.md"
        fp.write_text(matrix_data)

    # -- Endpoints (JSONL) --

    def add_endpoint(self, endpoint_data: dict):
        fp = self.target_dir / "endpoints.jsonl"
        url_method = f"{endpoint_data.get('method', 'GET')} {endpoint_data.get('url', '')}"
        existing = set()
        if fp.exists():
            for line in fp.read_text().splitlines():
                if line.strip():
                    try:
                        entry = json.loads(line)
                        existing.add(f"{entry.get('method', 'GET')} {entry.get('url', '')}")
                    except json.JSONDecodeError:
                        pass
        if url_method in existing:
            return
        endpoint_data.setdefault("discovery_source", "unknown")
        endpoint_data.setdefault("feature", "")
        endpoint_data.setdefault("auth_required", False)
        endpoint_data.setdefault("roles", [])
        endpoint_data.setdefault("params", [])
        endpoint_data.setdefault("content_type", "")
        endpoint_data.setdefault("ownership_required", False)
        endpoint_data.setdefault("behavior", "")
        endpoint_data.setdefault("applicable_vulns", [])
        endpoint_data.setdefault("status", "PENDING")
        endpoint_data.setdefault("evidence_refs", [])
        endpoint_data.setdefault("discovered_at", datetime.now().isoformat())
        with open(fp, "a") as f:
            f.write(json.dumps(endpoint_data, default=str) + "\n")

    def list_endpoints(self) -> List[Dict]:
        fp = self.target_dir / "endpoints.jsonl"
        if not fp.exists():
            return []
        result = []
        for line in fp.read_text().splitlines():
            if line.strip():
                try:
                    result.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return result

    def count_endpoints(self) -> int:
        return len(self.list_endpoints())

    # -- JavaScript inventory (JSONL) --

    def add_javascript(self, js_data: dict):
        fp = self.target_dir / "javascript.jsonl"
        js_data.setdefault("url", "")
        js_data.setdefault("source", "")
        js_data.setdefault("size_bytes", 0)
        js_data.setdefault("analyzed", False)
        js_data.setdefault("endpoints_found", [])
        js_data.setdefault("secrets_found", [])
        js_data.setdefault("discovered_at", datetime.now().isoformat())
        with open(fp, "a") as f:
            f.write(json.dumps(js_data, default=str) + "\n")

    def list_javascript(self) -> List[Dict]:
        fp = self.target_dir / "javascript.jsonl"
        if not fp.exists():
            return []
        result = []
        for line in fp.read_text().splitlines():
            if line.strip():
                try:
                    result.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return result

    # -- Test cases (JSONL) --

    def add_test_case(self, test_case: dict):
        fp = self.target_dir / "test-cases.jsonl"
        test_case.setdefault("id", f"tc_{int(time.time())}_{len(self.list_test_cases())}")
        test_case.setdefault("feature", "")
        test_case.setdefault("endpoint", "")
        test_case.setdefault("vuln_category", "")
        test_case.setdefault("hypothesis", "")
        test_case.setdefault("expected_secure_behavior", "")
        test_case.setdefault("required_accounts", [])
        test_case.setdefault("required_state", "")
        test_case.setdefault("skill", "")
        test_case.setdefault("safety_constraints", "")
        test_case.setdefault("expected_evidence", "")
        test_case.setdefault("status", "PENDING")
        test_case.setdefault("created_at", datetime.now().isoformat())
        with open(fp, "a") as f:
            f.write(json.dumps(test_case, default=str) + "\n")

    def list_test_cases(self) -> List[Dict]:
        fp = self.target_dir / "test-cases.jsonl"
        if not fp.exists():
            return []
        result = []
        for line in fp.read_text().splitlines():
            if line.strip():
                try:
                    result.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return result

    def update_test_case_status(self, test_id: str, status: str, notes: str = ""):
        fp = self.target_dir / "test-cases.jsonl"
        if not fp.exists():
            return
        lines = fp.read_text().splitlines()
        updated = []
        for line in lines:
            if not line.strip():
                continue
            try:
                tc = json.loads(line)
                if tc.get("id") == test_id:
                    tc["status"] = status
                    tc["updated_at"] = datetime.now().isoformat()
                    if notes:
                        tc["notes"] = notes
                updated.append(json.dumps(tc, default=str))
            except json.JSONDecodeError:
                updated.append(line)
        fp.write_text("\n".join(updated) + "\n" if updated else "")

    # -- Leads --

    def add_lead(self, lead: str, priority: str = "normal"):
        fp = self.target_dir / "leads.md"
        existing = fp.read_text() if fp.exists() else ""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
        entry = f"- [{priority.upper()}] {lead} ({timestamp})\n"
        fp.write_text(existing + entry)

    def read_leads(self) -> str:
        fp = self.target_dir / "leads.md"
        return fp.read_text() if fp.exists() else ""

    # -- Per-target coverage --

    def load_coverage(self) -> Dict:
        fp = self.target_dir / "coverage.json"
        if fp.exists():
            try:
                return json.loads(fp.read_text())
            except (json.JSONDecodeError, OSError):
                pass
        return {}

    def save_coverage(self, data: Dict):
        fp = self.target_dir / "coverage.json"
        fp.parent.mkdir(parents=True, exist_ok=True)
        data["_updated_at"] = datetime.now().isoformat()
        fp.write_text(json.dumps(data, indent=2, default=str))

    def record_coverage(self, endpoint: str, vuln_class: str, status: str,
                        notes: str = "", justification: str = ""):
        cov = self.load_coverage()
        cov.setdefault(endpoint, {})
        entry = {
            "status": status,
            "notes": notes,
            "updated_at": datetime.now().isoformat(),
        }
        if status == "NOT_APPLICABLE" and justification:
            entry["justification"] = justification
        cov[endpoint][vuln_class] = entry
        self.save_coverage(cov)

    def get_coverage_summary(self) -> Dict[str, int]:
        cov = self.load_coverage()
        summary = {s: 0 for s in ASSESSMENT_STATUSES}
        for endpoint, vulns in cov.items():
            if endpoint.startswith("_"):
                continue
            if not isinstance(vulns, dict):
                continue
            for vc, data in vulns.items():
                if vc.startswith("_"):
                    continue
                if isinstance(data, dict):
                    status = data.get("status", "PENDING")
                    if status in summary:
                        summary[status] += 1
        return summary

    # -- Human review --

    def request_human_review(self, request: dict) -> str:
        self._load_state()
        pending = self._state.setdefault("human_reviews_pending", [])
        for existing in pending:
            if (existing.get("feature") == request.get("feature") and
                    existing.get("reason") == request.get("reason")):
                return "DUPLICATE"
        request.setdefault("target", self.hostname)
        request.setdefault("current_phase", self._state.get("current_phase", ""))
        request.setdefault("feature", "")
        request.setdefault("reason", "")
        request.setdefault("completed_work", "")
        request.setdefault("action_required", "")
        request.setdefault("expected_result", "")
        request.setdefault("evidence", "")
        request.setdefault("blocked_tasks", [])
        request.setdefault("requested_at", datetime.now().isoformat())
        request["id"] = f"hr_{int(time.time())}_{len(pending)}"
        pending.append(request)
        self._save_state()

        hr_file = self.engagement_dir / "human-review.md"
        entry = (
            f"\n---\n"
            f"### [{request['id']}] {request['reason']}\n"
            f"- **Target:** {request['target']}\n"
            f"- **Phase:** {request['current_phase']}\n"
            f"- **Feature:** {request['feature']}\n"
            f"- **Reason:** {request['reason']}\n"
            f"- **Completed:** {request['completed_work']}\n"
            f"- **Action required:** {request['action_required']}\n"
            f"- **Expected result:** {request['expected_result']}\n"
            f"- **Blocked tasks:** {', '.join(request['blocked_tasks']) if request['blocked_tasks'] else 'none'}\n"
            f"- **Requested:** {request['requested_at']}\n"
            f"- **Status:** PENDING\n"
        )
        existing = hr_file.read_text() if hr_file.exists() else "# Human Review Requests\n"
        hr_file.write_text(existing + entry)
        return request["id"]

    def resolve_human_review(self, review_id: str, resolution: str):
        self._load_state()
        pending = self._state.get("human_reviews_pending", [])
        resolved = self._state.setdefault("human_reviews_resolved", [])
        for i, req in enumerate(pending):
            if req.get("id") == review_id:
                req["resolved_at"] = datetime.now().isoformat()
                req["resolution"] = resolution
                resolved.append(req)
                pending.pop(i)
                break
        self._save_state()

    def has_pending_human_reviews(self) -> bool:
        self._load_state()
        return len(self._state.get("human_reviews_pending", [])) > 0

    # -- Discovery loop tracking --

    def increment_discovery_loop(self) -> int:
        self._load_state()
        loops = self._state.get("discovery_loops", 0) + 1
        self._state["discovery_loops"] = loops
        self._save_state()
        return loops

    def get_discovery_loops(self) -> int:
        self._load_state()
        return self._state.get("discovery_loops", 0)

    # -- Log phase execution --

    def log_phase(self, phase: str, content: str):
        fp = self.target_dir / "logs" / f"{phase}.log"
        fp.parent.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(fp, "a") as f:
            f.write(f"[{timestamp}] {content}\n")

    # -- Full state read --

    def get_full_state(self) -> Dict:
        self._load_state()
        return dict(self._state)

    def get_context_for_handoff(self) -> str:
        self._load_state()
        notes = self.read_notes()
        tech = self.read_technology()
        leads = self.read_leads()
        endpoints = self.list_endpoints()
        js_files = self.list_javascript()
        cov_summary = self.get_coverage_summary()

        parts = [
            f"## Target: {self.hostname}",
            f"Category: {self._state.get('category', 'unknown')}",
            f"Current phase: {self._state.get('current_phase', 'unknown')}",
        ]

        phase_statuses = []
        for p in PHASE_NAMES:
            ps = self._state.get("phases", {}).get(p, {})
            status = ps.get("status", "PENDING")
            verdict = ps.get("verdict", "")
            phase_statuses.append(f"  {p}: {status}" + (f" ({verdict})" if verdict else ""))
        parts.append("Phase progress:\n" + "\n".join(phase_statuses))

        if tech:
            parts.append(f"\n## Technology\n{tech[:2000]}")
        if notes:
            tail = notes[-3000:] if len(notes) > 3000 else notes
            parts.append(f"\n## Notes (latest)\n{tail}")
        if leads:
            parts.append(f"\n## Open Leads\n{leads[-1000:]}")
        if endpoints:
            parts.append(f"\n## Endpoints: {len(endpoints)} discovered")
        if js_files:
            parts.append(f"\n## JavaScript files: {len(js_files)} collected")

        cov_lines = [f"  {status}: {count}" for status, count in cov_summary.items() if count > 0]
        if cov_lines:
            parts.append("\n## Coverage summary\n" + "\n".join(cov_lines))

        pending_reviews = self._state.get("human_reviews_pending", [])
        if pending_reviews:
            parts.append(f"\n## BLOCKED: {len(pending_reviews)} human reviews pending")
            for hr in pending_reviews:
                parts.append(f"  - [{hr.get('id')}] {hr.get('reason')}")

        return "\n".join(parts)
