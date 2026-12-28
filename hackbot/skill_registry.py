"""Persistent skill registry for assessment tracking.

Tracks which vulnerability skills are available, which have been invoked,
and records coverage gaps when required skills are missing.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Optional, List, Dict

SKILLS_DIR = Path(__file__).parent.parent / "skills" / "vulns"

REQUIRED_SKILLS_WILDCARD = [
    {"id": "broken-access-control",         "purpose": "Broken access control testing"},
    {"id": "idor",                          "purpose": "IDOR/BOLA testing"},
    {"id": "broken-function-level-auth",    "purpose": "Broken function-level authorization"},
    {"id": "403-bypass",                    "purpose": "401/403 forbidden bypass techniques"},
    {"id": "privilege-escalation",          "purpose": "Horizontal and vertical privilege escalation"},
    {"id": "tenant-isolation",              "purpose": "Multi-tenant isolation testing"},
    {"id": "authentication-bypass",         "purpose": "Authentication security and bypass"},
    {"id": "account-takeovers",             "purpose": "Account takeover techniques"},
    {"id": "2fa-bypass",                    "purpose": "MFA/2FA security testing"},
    {"id": "session-attacks",               "purpose": "Session management security"},
    {"id": "jwt",                           "purpose": "JWT security testing"},
    {"id": "oauth-authentication",          "purpose": "OAuth security testing"},
    {"id": "business-logic",               "purpose": "Business logic vulnerability testing"},
    {"id": "api-security",                 "purpose": "API security testing"},
    {"id": "websocket",                    "purpose": "WebSocket security testing"},
    {"id": "file-upload-vulnerabilities",  "purpose": "File upload security testing"},
    {"id": "sql-injection",                "purpose": "SQL injection testing"},
    {"id": "nosql-injection",              "purpose": "NoSQL injection testing"},
    {"id": "xxe-injection",                "purpose": "XXE injection testing"},
    {"id": "ssrf",                         "purpose": "Server-side request forgery"},
    {"id": "path-traversal",              "purpose": "Path traversal / LFI testing"},
    {"id": "server-side-template-injection", "purpose": "SSTI testing"},
    {"id": "insecure-deserialization",     "purpose": "Insecure deserialization testing"},
    {"id": "os-command-injection",         "purpose": "OS command injection testing"},
    {"id": "http-request-smuggling",       "purpose": "HTTP request smuggling"},
    {"id": "web-cache-poisoning",          "purpose": "Web cache poisoning"},
    {"id": "web-cache-deception",          "purpose": "Web cache deception"},
    {"id": "crlf-injection",              "purpose": "CRLF injection testing"},
    {"id": "information-disclosure",       "purpose": "Information disclosure testing"},
    {"id": "denial-of-service",           "purpose": "Availability/DoS testing (requires policy auth)"},
]

REQUIRED_SKILLS_SMALL_SCOPE = REQUIRED_SKILLS_WILDCARD + [
    {"id": "xss",                          "purpose": "Cross-site scripting"},
    {"id": "csrf",                         "purpose": "Cross-site request forgery"},
    {"id": "cors",                         "purpose": "CORS misconfiguration"},
    {"id": "csp-bypass",                   "purpose": "Content Security Policy bypass"},
    {"id": "open-redirect",                "purpose": "Open redirect testing"},
]


class SkillRegistry:

    def __init__(self, engagement_dir: str):
        self.base = Path(engagement_dir)
        self.registry_file = self.base / "skill-registry.json"
        self._registry = {}  # type: Dict[str, Dict]
        self._load()

    def _load(self):
        if self.registry_file.exists():
            try:
                self._registry = json.loads(self.registry_file.read_text())
            except (json.JSONDecodeError, OSError):
                self._registry = {}

    def _save(self):
        self.registry_file.parent.mkdir(parents=True, exist_ok=True)
        self._registry["_updated_at"] = datetime.now().isoformat()
        self.registry_file.write_text(json.dumps(self._registry, indent=2, default=str))

    def initialize(self, scope_type: str = "wildcard"):
        required = REQUIRED_SKILLS_WILDCARD if scope_type == "wildcard" else REQUIRED_SKILLS_SMALL_SCOPE
        for skill in required:
            sid = skill["id"]
            if sid in self._registry and sid != "_updated_at":
                continue
            skill_path = SKILLS_DIR / f"{sid}.md"
            self._registry[sid] = {
                "id": sid,
                "purpose": skill["purpose"],
                "file_path": str(skill_path) if skill_path.exists() else "",
                "available": skill_path.exists(),
                "invocations": [],
                "total_invocations": 0,
                "last_invoked": "",
                "coverage_gap": not skill_path.exists(),
            }
        self._save()

        md_path = self.base / "skill-registry.md"
        lines = ["# Skill Registry\n"]
        for sid, entry in sorted(self._registry.items()):
            if sid.startswith("_"):
                continue
            status = "AVAILABLE" if entry.get("available") else "MISSING"
            invoked = entry.get("total_invocations", 0)
            lines.append(f"- **{sid}** [{status}] — {entry.get('purpose', '')} (invoked {invoked}x)")
        md_path.write_text("\n".join(lines))

    def record_invocation(self, skill_id: str, target: str, phase: str,
                          result_summary: str = ""):
        self._load()
        entry = self._registry.get(skill_id, {})
        if not entry:
            entry = {
                "id": skill_id,
                "purpose": "",
                "file_path": "",
                "available": False,
                "invocations": [],
                "total_invocations": 0,
                "last_invoked": "",
                "coverage_gap": True,
            }
        invocation = {
            "target": target,
            "phase": phase,
            "timestamp": datetime.now().isoformat(),
            "result": result_summary,
        }
        entry.setdefault("invocations", []).append(invocation)
        entry["total_invocations"] = len(entry["invocations"])
        entry["last_invoked"] = invocation["timestamp"]
        self._registry[skill_id] = entry
        self._save()

    def record_gap(self, skill_id: str, reason: str):
        self._load()
        entry = self._registry.get(skill_id, {})
        entry["coverage_gap"] = True
        entry["gap_reason"] = reason
        entry["gap_recorded_at"] = datetime.now().isoformat()
        self._registry[skill_id] = entry
        self._save()

    def get_gaps(self) -> List[Dict]:
        self._load()
        gaps = []
        for sid, entry in self._registry.items():
            if sid.startswith("_"):
                continue
            if entry.get("coverage_gap"):
                gaps.append({
                    "id": sid,
                    "reason": entry.get("gap_reason", "skill file not found"),
                    "purpose": entry.get("purpose", ""),
                })
        return gaps

    def get_uninvoked(self) -> List[str]:
        self._load()
        return [
            sid for sid, entry in self._registry.items()
            if not sid.startswith("_")
            and entry.get("available")
            and entry.get("total_invocations", 0) == 0
        ]

    def is_available(self, skill_id: str) -> bool:
        self._load()
        return self._registry.get(skill_id, {}).get("available", False)

    def get_invocation_count(self, skill_id: str) -> int:
        self._load()
        return self._registry.get(skill_id, {}).get("total_invocations", 0)

    def get_summary(self) -> Dict:
        self._load()
        total = 0
        available = 0
        invoked = 0
        gaps = 0
        for sid, entry in self._registry.items():
            if sid.startswith("_"):
                continue
            total += 1
            if entry.get("available"):
                available += 1
            if entry.get("total_invocations", 0) > 0:
                invoked += 1
            if entry.get("coverage_gap"):
                gaps += 1
        return {
            "total_skills": total,
            "available": available,
            "invoked": invoked,
            "coverage_gaps": gaps,
            "uninvoked": self.get_uninvoked(),
        }
