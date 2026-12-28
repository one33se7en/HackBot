"""Phase-aware skill loader for HackBot v2.

Dynamically selects and injects vulnerability skill files based on:
- Current pipeline phase
- Detected tech stack (from recon)
- Coverage matrix gaps (untested vuln classes)
- Finding type (for validate/verify phases)

Budget: never inject more than MAX_SKILL_BYTES into a single prompt.
"""

import re
from pathlib import Path
from typing import Dict, List, Optional, Set

SKILLS_DIR = Path(__file__).parent.parent.parent / "skills" / "vulns"
MAX_SKILL_BYTES = 25_000

VULN_CLASS_TO_SKILL = {
    "xss": "xss",
    "cross-site scripting": "xss",
    "sqli": "sql-injection",
    "sql injection": "sql-injection",
    "sql_injection": "sql-injection",
    "nosqli": "nosql-injection",
    "nosql": "nosql-injection",
    "nosql_injection": "nosql-injection",
    "ssrf": "ssrf",
    "csrf": "csrf",
    "idor": "idor",
    "broken_access_control": "broken-access-control",
    "bac": "broken-access-control",
    "bola": "idor",
    "bfla": "broken-access-control",
    "rce": "rce",
    "command_injection": "os-command-injection",
    "os_command": "os-command-injection",
    "ssti": "server-side-template-injection",
    "template_injection": "server-side-template-injection",
    "xxe": "xxe-injection",
    "path_traversal": "path-traversal",
    "lfi": "path-traversal",
    "file_upload": "file-upload-vulnerabilities",
    "deserialization": "insecure-deserialization",
    "race_condition": "race-conditions",
    "open_redirect": "open-redirect",
    "clickjacking": "clickjacking",
    "cors": "cors",
    "jwt": "jwt",
    "oauth": "oauth-authentication",
    "session": "session-attacks",
    "auth_bypass": "authentication-bypass",
    "authentication_bypass": "authentication-bypass",
    "account_takeover": "account-takeovers",
    "ato": "account-takeovers",
    "privilege_escalation": "privilege-escalation",
    "privesc": "privilege-escalation",
    "info_disclosure": "information-disclosure",
    "information_disclosure": "information-disclosure",
    "cache_poisoning": "web-cache-poisoning",
    "cache_deception": "web-cache-deception",
    "http_smuggling": "http-request-smuggling",
    "request_smuggling": "http-request-smuggling",
    "prototype_pollution": "prototype-pollution",
    "graphql": "graphql-api",
    "websocket": "websocket",
    "csp_bypass": "csp-bypass",
    "header_injection": "header-injection",
    "crlf": "crlf-injection",
    "dos": "denial-of-service",
    "business_logic": "business-logic",
    "2fa_bypass": "2fa-bypass",
    "mfa_bypass": "2fa-bypass",
    "waf_bypass": "waf-bypass",
    "dependency_confusion": "dependency-confusion",
    "403_bypass": "403-bypass",
    "forbidden_bypass": "403-bypass",
    "401_bypass": "403-bypass",
    "access_denied_bypass": "403-bypass",
}

TECH_TO_SKILLS = {
    "wordpress": ["xss", "sql-injection", "xxe-injection",
                   "file-upload-vulnerabilities", "authentication-bypass",
                   "broken-access-control"],
    "drupal": ["sql-injection", "authentication-bypass",
               "broken-access-control", "file-upload-vulnerabilities"],
    "react": ["xss", "prototype-pollution", "ssrf"],
    "nextjs": ["xss", "ssrf", "prototype-pollution", "path-traversal"],
    "angular": ["xss", "csp-bypass", "server-side-template-injection"],
    "vue": ["xss", "csp-bypass", "prototype-pollution"],
    "django": ["server-side-template-injection", "sql-injection",
               "insecure-deserialization", "path-traversal"],
    "flask": ["server-side-template-injection", "sql-injection", "ssrf",
              "insecure-deserialization"],
    "laravel": ["insecure-deserialization", "sql-injection",
                "file-upload-vulnerabilities", "path-traversal"],
    "php": ["path-traversal", "os-command-injection",
            "server-side-template-injection", "file-upload-vulnerabilities",
            "insecure-deserialization"],
    "spring": ["insecure-deserialization", "server-side-template-injection",
               "ssrf", "information-disclosure", "path-traversal"],
    "java": ["insecure-deserialization", "server-side-template-injection",
             "xxe-injection", "path-traversal"],
    "express": ["nosql-injection", "prototype-pollution", "ssrf",
                "path-traversal"],
    "node": ["nosql-injection", "prototype-pollution", "ssrf",
             "server-side-template-injection", "insecure-deserialization"],
    "ruby": ["insecure-deserialization", "server-side-template-injection",
             "sql-injection"],
    "rails": ["sql-injection", "insecure-deserialization",
              "broken-access-control", "csrf"],
    "dotnet": ["insecure-deserialization", "xxe-injection", "path-traversal",
               "sql-injection"],
    "graphql": ["graphql-api", "idor", "denial-of-service",
                "broken-access-control"],
    "jwt": ["jwt", "authentication-bypass"],
    "oauth": ["oauth-authentication", "account-takeovers", "open-redirect"],
    "saml": ["oauth-authentication", "authentication-bypass",
             "xxe-injection"],
    "websocket": ["websocket", "csrf"],
    "aws": ["ssrf", "privilege-escalation", "information-disclosure"],
    "gcp": ["ssrf", "privilege-escalation", "information-disclosure"],
    "azure": ["ssrf", "privilege-escalation", "information-disclosure"],
    "s3": ["ssrf", "information-disclosure"],
    "cloudflare": ["web-cache-poisoning", "web-cache-deception",
                   "waf-bypass"],
    "akamai": ["web-cache-poisoning", "web-cache-deception", "waf-bypass"],
    "cdn": ["web-cache-poisoning", "web-cache-deception"],
    "redis": ["ssrf"],
    "mongo": ["nosql-injection"],
    "mongodb": ["nosql-injection"],
    "mysql": ["sql-injection"],
    "postgres": ["sql-injection"],
    "elasticsearch": ["nosql-injection", "information-disclosure"],
    "xml": ["xxe-injection"],
    "soap": ["xxe-injection", "sql-injection"],
    "upload": ["file-upload-vulnerabilities"],
    "pdf": ["ssrf", "xss"],
    "salesforce": ["api-security", "ssrf", "broken-access-control"],
}

ALWAYS_INCLUDE = [
    "broken-access-control",
    "authentication-bypass",
    "xss",
    "javascript-analysis",
]

SWEEP_BROAD = [
    "xss", "sql-injection", "ssrf", "csrf", "idor",
    "broken-access-control", "authentication-bypass",
    "race-conditions", "path-traversal", "open-redirect",
    "information-disclosure", "business-logic",
]


def _discover_skills() -> Dict[str, Path]:
    if not SKILLS_DIR.exists():
        return {}
    return {
        f.stem: f
        for f in SKILLS_DIR.glob("*.md")
        if f.stem != "index"
    }


def _load_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except Exception:
        return ""


def _truncate_skill(content: str, max_bytes: int) -> str:
    if len(content.encode("utf-8")) <= max_bytes:
        return content

    sections = re.split(r'\n(?=## )', content)
    priority_keywords = ["Detection Pattern", "Testing Methodology", "Step "]
    low_priority = ["Reference", "Sub-Skill", "Writeup"]

    high = []  # type: List[str]
    medium = []  # type: List[str]
    low = []  # type: List[str]

    for section in sections:
        header = section.split('\n', 1)[0] if section else ""
        if any(kw.lower() in header.lower() for kw in priority_keywords):
            high.append(section)
        elif any(kw.lower() in header.lower() for kw in low_priority):
            low.append(section)
        else:
            medium.append(section)

    result = ""
    for group in [high, medium, low]:
        for section in group:
            candidate = result + "\n" + section if result else section
            if len(candidate.encode("utf-8")) <= max_bytes:
                result = candidate
            else:
                remaining = max_bytes - len(result.encode("utf-8")) - 20
                if remaining > 200:
                    result += "\n" + section[:remaining] + "\n[...truncated]"
                break
    return result


def _select_for_phase(
    phase_id: str,
    tech_stack: List[str],
    coverage_gaps: Optional[List[str]] = None,
    finding_vuln_type: Optional[str] = None,
) -> List[str]:
    if phase_id in ("p05_validate", "p07_verify"):
        if finding_vuln_type:
            vuln_lower = finding_vuln_type.lower().replace(
                " ", "_").replace("-", "_")
            skill = VULN_CLASS_TO_SKILL.get(vuln_lower)
            if skill:
                result = [skill]
                if skill != "waf-bypass":
                    result.append("waf-bypass")
                return result
        return ["broken-access-control", "waf-bypass"]

    if phase_id == "p06_escalate":
        skills = set()  # type: Set[str]
        if finding_vuln_type:
            vuln_lower = finding_vuln_type.lower().replace(
                " ", "_").replace("-", "_")
            skill = VULN_CLASS_TO_SKILL.get(vuln_lower)
            if skill:
                skills.add(skill)
        skills.update(["privilege-escalation", "account-takeovers", "rce"])
        return list(skills)

    if phase_id == "p03_critical_hunt":
        skills = set()  # type: Set[str]
        if coverage_gaps:
            for gap in coverage_gaps:
                gap_lower = gap.lower().replace(" ", "_").replace("-", "_")
                skill = VULN_CLASS_TO_SKILL.get(gap_lower)
                if skill:
                    skills.add(skill)
        for tech in tech_stack:
            tech_lower = tech.lower()
            for key, tech_skills in TECH_TO_SKILLS.items():
                if key in tech_lower or tech_lower in key:
                    skills.update(tech_skills)
        skills.update(ALWAYS_INCLUDE)
        return list(skills)

    if phase_id == "p02_sweep":
        skills = set(SWEEP_BROAD)
        for tech in tech_stack:
            tech_lower = tech.lower()
            for key, tech_skills in TECH_TO_SKILLS.items():
                if key in tech_lower or tech_lower in key:
                    skills.update(tech_skills)
        skills.update(ALWAYS_INCLUDE)
        return list(skills)

    return list(ALWAYS_INCLUDE)


class SkillLoader:

    def __init__(self, skills_dir: Optional[str] = None):
        self._dir = Path(skills_dir) if skills_dir else SKILLS_DIR
        self._cache = {}  # type: Dict[str, str]

    def load_for_phase(
        self,
        phase_id: str,
        tech_stack: Optional[List[str]] = None,
        coverage_gaps: Optional[List[str]] = None,
        finding_vuln_type: Optional[str] = None,
        budget: int = MAX_SKILL_BYTES,
    ) -> str:
        tech_stack = tech_stack or []
        names = _select_for_phase(
            phase_id, tech_stack, coverage_gaps, finding_vuln_type
        )

        available = _discover_skills()
        loaded = {}  # type: Dict[str, str]
        total_bytes = 0

        for name in names:
            if name not in available:
                continue

            content = self._get_cached(name, available[name])
            content_bytes = len(content.encode("utf-8"))

            if total_bytes + content_bytes > budget:
                remaining = budget - total_bytes
                if remaining > 500:
                    content = _truncate_skill(content, remaining - 100)
                    loaded[name] = content
                break

            loaded[name] = content
            total_bytes += content_bytes

        if not loaded:
            return ""

        parts = []
        for name, content in loaded.items():
            parts.append(f"### Skill: {name}\n\n{content}")

        header = (
            f"# Vulnerability Skills ({len(loaded)} loaded, "
            f"{total_bytes:,} bytes)\n"
            f"Phase: {phase_id} | Tech: {', '.join(tech_stack) or 'unknown'}\n"
        )
        return header + "\n\n---\n\n".join(parts)

    def get_skill_names(
        self,
        phase_id: str,
        tech_stack: Optional[List[str]] = None,
        coverage_gaps: Optional[List[str]] = None,
        finding_vuln_type: Optional[str] = None,
    ) -> List[str]:
        return _select_for_phase(
            phase_id, tech_stack or [], coverage_gaps, finding_vuln_type,
        )

    def load_single(self, name: str) -> str:
        available = _discover_skills()
        if name not in available:
            return ""
        return self._get_cached(name, available[name])

    def list_available(self) -> List[str]:
        return sorted(_discover_skills().keys())

    def _get_cached(self, name: str, path: Path) -> str:
        if name not in self._cache:
            self._cache[name] = _load_file(path)
        return self._cache[name]


def get_skills_for_tech(technologies: List[str]) -> Dict[str, str]:
    """Legacy API used by command_center._load_skills()."""
    names = _select_for_phase("p02_sweep", technologies)
    available = _discover_skills()

    result = {}  # type: Dict[str, str]
    total = 0
    for name in names:
        if name not in available:
            continue
        content = _load_file(available[name])
        content_bytes = len(content.encode("utf-8"))
        if total + content_bytes > MAX_SKILL_BYTES:
            remaining = MAX_SKILL_BYTES - total
            if remaining > 500:
                result[name] = _truncate_skill(content, remaining)
            break
        result[name] = content
        total += content_bytes

    return result
