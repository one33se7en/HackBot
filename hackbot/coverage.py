import json
import re
from pathlib import Path
from datetime import datetime
from urllib.parse import urlsplit
from typing import Optional, List, Dict

VULN_CLASSES_WILDCARD = [
    "auth_bypass", "sqli", "xxe", "path_traversal", "ssrf",
    "info_disclosure", "deserialization", "idor", "ssti", "nosqli",
    "cache_poison", "cache_deception", "cmdi", "forbidden_bypass",
    "bac", "privesc", "file_upload", "smuggling", "business_logic",
    "broken_function_auth", "tenant_isolation", "account_takeover",
    "mfa_bypass", "jwt", "oauth", "api_security",
    "websocket", "crlf", "denial_of_service",
]

VULN_CLASSES_SMALL_SCOPE = VULN_CLASSES_WILDCARD + [
    "xss", "csrf", "cors", "csp_bypass", "open_redirect",
]

VULN_CLASSES = VULN_CLASSES_WILDCARD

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

_LEGACY_VERDICT_MAP = {
    "confirmed": "VALIDATED",
    "dead": "NOT_APPLICABLE",
    "partial": "IN_PROGRESS",
    "skipped": "NOT_APPLICABLE",
    "untested": "PENDING",
}

VERDICTS = ASSESSMENT_STATUSES


class CoverageMatrix:
    def __init__(self, engagement_dir: str, scope_type: str = "wildcard"):
        self.base = Path(engagement_dir)
        self.json_path = self.base / "work" / "coverage.json"
        self.md_path = self.base / "work" / "coverage.md"
        self.scope_type = scope_type
        self.vuln_classes = (VULN_CLASSES_SMALL_SCOPE if scope_type == "small_scope"
                            else VULN_CLASSES_WILDCARD)
        self._matrix = {}  # type: Dict[str, Dict[str, dict]]
        self._load()

    def _load(self):
        if self.json_path.exists():
            try:
                self._matrix = json.loads(self.json_path.read_text())
            except json.JSONDecodeError:
                self._matrix = {}

    def reset_for_new_run(self):
        """Clear stale data from prior runs. Called at the start of a fresh scan."""
        self._matrix = {}
        self._save()

    def _save(self):
        self.json_path.parent.mkdir(parents=True, exist_ok=True)
        self._matrix["_updated_at"] = datetime.now().isoformat()
        self.json_path.write_text(json.dumps(self._matrix, indent=2))
        self._render_markdown()

    _HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}

    @staticmethod
    def _normalize_hostname(hostname: Optional[str]) -> str:
        return (hostname or "").strip().lower().rstrip(".")

    def _qualify_endpoint(self, endpoint: str, hostname: Optional[str]) -> str:
        """Attach the host to an endpoint key so coverage cannot mix hosts."""
        host = self._normalize_hostname(hostname)
        if not host:
            return endpoint
        text = endpoint.strip()
        method = ""
        parts = text.split(None, 1)
        if parts and parts[0].upper() in self._HTTP_METHODS:
            method = parts[0].upper()
            text = parts[1].strip() if len(parts) > 1 else ""
        if text.lower().startswith(("http://", "https://")):
            parsed = urlsplit(text)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
        else:
            path = text if text.startswith("/") else "/" + text
        qualified = "https://%s%s" % (host, path)
        return ("%s %s" % (method, qualified)).strip()

    def _belongs_to_host(self, endpoint: str, hostname: Optional[str]) -> bool:
        host = self._normalize_hostname(hostname)
        if not host:
            return True
        pattern = r"(?<![a-z0-9.-])%s(?![a-z0-9.-])" % re.escape(host)
        return re.search(pattern, str(endpoint).lower()) is not None

    def add_endpoint(self, endpoint: str, method: str = "GET", params: Optional[List[str]] = None,
                     hostname: Optional[str] = None) -> dict:
        endpoint = self._qualify_endpoint(endpoint, hostname)
        words = endpoint.split(None, 2)
        if len(words) >= 2 and words[0].upper() in self._HTTP_METHODS and words[1].upper() in self._HTTP_METHODS:
            endpoint = endpoint[len(words[0]):].lstrip()
        first_word = endpoint.split()[0].upper() if endpoint.strip() else ""
        if first_word in self._HTTP_METHODS:
            key = endpoint
        else:
            key = f"{method} {endpoint}"
        if key not in self._matrix or not isinstance(self._matrix[key], dict):
            self._matrix[key] = {}
            for vc in self.vuln_classes:
                self._matrix[key][vc] = {"status": "PENDING", "notes": "", "updated_at": ""}
        if params:
            self._matrix[key]["_params"] = params
        self._save()
        return {"endpoint": key, "status": "added"}

    _VULN_ALIASES = {
        "403_bypass": "forbidden_bypass",
        "bypass_403": "forbidden_bypass",
        "redirect": "open_redirect",
        "race_condition": "business_logic",
        "csrf": "csrf",
        "prototype_pollution": "xss",
        "command_injection": "cmdi",
        "sql_injection": "sqli",
        "nosql_injection": "nosqli",
        "template_injection": "ssti",
        "xml_injection": "xxe",
        "2fa_bypass": "mfa_bypass",
        "totp_bypass": "mfa_bypass",
        "jwt_bypass": "jwt",
        "oauth_bypass": "oauth",
        "bola": "idor",
        "bfla": "broken_function_auth",
        "dos": "denial_of_service",
        "rate_limit": "denial_of_service",
        "header_injection": "crlf",
    }

    def _normalize_status(self, status: str) -> str:
        if status in _LEGACY_VERDICT_MAP:
            return _LEGACY_VERDICT_MAP[status]
        return status

    def record_test(self, endpoint: str, vuln_class: str, status: str,
                    notes: str = "", evidence_ref: str = "",
                    justification: str = "", hostname: Optional[str] = None) -> dict:
        vuln_class = self._VULN_ALIASES.get(vuln_class, vuln_class)
        if vuln_class not in self.vuln_classes:
            return {"error": f"Unknown vuln class '{vuln_class}'. Valid: {self.vuln_classes}"}

        status = self._normalize_status(status)
        if status not in ASSESSMENT_STATUSES:
            return {"error": f"Invalid status '{status}'. Valid: {ASSESSMENT_STATUSES}"}
        endpoint = self._qualify_endpoint(endpoint, hostname)

        words = endpoint.split(None, 2)
        if len(words) >= 2 and words[0].upper() in self._HTTP_METHODS and words[1].upper() in self._HTTP_METHODS:
            endpoint = endpoint[len(words[0]):].lstrip()

        matched = self._match_endpoint(endpoint)
        if not matched:
            self.add_endpoint(endpoint, hostname=hostname)
            matched = self._match_endpoint(endpoint)
        if not matched:
            return {"error": f"Endpoint '{endpoint}' not in matrix"}

        entry = self._matrix[matched].get(vuln_class, {})
        if not isinstance(entry, dict):
            entry = {}
        entry["status"] = status
        entry["notes"] = notes
        entry["evidence_ref"] = evidence_ref
        entry["updated_at"] = datetime.now().isoformat()
        if status == "NOT_APPLICABLE" and justification:
            entry["justification"] = justification
        self._matrix[matched][vuln_class] = entry
        self._save()
        return {"endpoint": matched, "vuln_class": vuln_class, "status": status}

    def mark_na(self, hostname: str, vuln_class: str, reason: str = ""):
        """Mark ALL endpoints for a vuln class on a hostname as NOT_APPLICABLE."""
        vuln_class = self._VULN_ALIASES.get(vuln_class, vuln_class)
        self._load()
        count = 0
        for ep, classes in self._matrix.items():
            if ep.startswith("_") or not isinstance(classes, dict):
                continue
            if not self._belongs_to_host(ep, hostname):
                continue
            entry = classes.get(vuln_class)
            if isinstance(entry, dict) and entry.get("status", "PENDING") == "PENDING":
                entry["status"] = "NOT_APPLICABLE"
                entry["justification"] = reason
                entry["updated_at"] = datetime.now().isoformat()
                count += 1
            elif entry is None or not isinstance(entry, dict):
                classes[vuln_class] = {
                    "status": "NOT_APPLICABLE",
                    "justification": reason,
                    "updated_at": datetime.now().isoformat(),
                }
                count += 1
        if count > 0:
            self._save()
        return count

    def get_untested(self, vuln_class: Optional[str] = None,
                     hostname: Optional[str] = None) -> dict:
        self._load()
        gaps = []  # type: List[dict]
        for ep, classes in self._matrix.items():
            if ep.startswith("_"):
                continue
            if not isinstance(classes, dict):
                continue
            if not self._belongs_to_host(ep, hostname):
                continue
            for vc, data in classes.items():
                if vc.startswith("_"):
                    continue
                if not isinstance(data, dict):
                    continue
                status = data.get("status", data.get("verdict", "PENDING"))
                status = self._normalize_status(status)
                if status == "PENDING":
                    if vuln_class is None or vc == vuln_class:
                        gaps.append({"endpoint": ep, "vuln_class": vc})
        return {"untested": gaps, "count": len(gaps)}

    def get_coverage_stats(self, hostname: Optional[str] = None) -> dict:
        self._load()
        total = 0
        by_status = {s: 0 for s in ASSESSMENT_STATUSES}
        by_class = {}  # type: Dict[str, Dict[str, int]]

        for ep, classes in self._matrix.items():
            if ep.startswith("_"):
                continue
            if not isinstance(classes, dict):
                continue
            if not self._belongs_to_host(ep, hostname):
                continue
            for vc, data in classes.items():
                if vc.startswith("_"):
                    continue
                if not isinstance(data, dict):
                    continue
                total += 1
                status = data.get("status", data.get("verdict", "PENDING"))
                status = self._normalize_status(status)
                if status in by_status:
                    by_status[status] += 1

                if vc not in by_class:
                    by_class[vc] = {s: 0 for s in ASSESSMENT_STATUSES}
                if status in by_class[vc]:
                    by_class[vc][status] += 1

        tested = total - by_status.get("PENDING", 0)
        return {
            "total_cells": total,
            "tested": tested,
            "untested": by_status.get("PENDING", 0),
            "by_status": by_status,
            "coverage_pct": round(tested / total * 100, 1) if total > 0 else 0,
            "by_class": by_class,
        }

    def ensure_endpoint(self, endpoint: str, hostname: Optional[str] = None):
        """Register an endpoint if not already in the matrix (no-op if exists)."""
        endpoint = self._qualify_endpoint(endpoint, hostname)
        first_word = endpoint.split()[0].upper() if endpoint.strip() else ""
        if first_word in self._HTTP_METHODS:
            key = endpoint
        else:
            key = f"GET {endpoint}"
        if key in self._matrix and isinstance(self._matrix[key], dict):
            return
        self._matrix[key] = {}
        for vc in self.vuln_classes:
            self._matrix[key][vc] = {"status": "PENDING", "notes": "", "updated_at": ""}

    def get_untested_cells(self, hostname: Optional[str] = None) -> List[dict]:
        return self.get_untested(hostname=hostname)["untested"]

    def get_untested_classes(self, hostname: Optional[str] = None) -> List[str]:
        seen = set()  # type: set
        for cell in self.get_untested_cells(hostname=hostname):
            seen.add(cell["vuln_class"])
        return sorted(seen)

    def get_blocked_cells(self, hostname: Optional[str] = None) -> List[dict]:
        self._load()
        blocked = []  # type: List[dict]
        for ep, classes in self._matrix.items():
            if ep.startswith("_"):
                continue
            if not isinstance(classes, dict):
                continue
            if not self._belongs_to_host(ep, hostname):
                continue
            for vc, data in classes.items():
                if vc.startswith("_"):
                    continue
                if not isinstance(data, dict):
                    continue
                status = data.get("status", data.get("verdict", "PENDING"))
                status = self._normalize_status(status)
                if status == "BLOCKED":
                    blocked.append({"endpoint": ep, "vuln_class": vc, "notes": data.get("notes", "")})
        return blocked

    def total_cells(self, hostname: Optional[str] = None) -> int:
        return self.get_coverage_stats(hostname=hostname)["total_cells"]

    def get_endpoints(self, hostname: Optional[str] = None) -> List[str]:
        return [
            k for k in self._matrix
            if not k.startswith("_") and isinstance(self._matrix[k], dict)
            and self._belongs_to_host(k, hostname)
        ]

    def _match_endpoint(self, endpoint: str) -> Optional[str]:
        if endpoint in self._matrix:
            return endpoint
        ep_stripped = endpoint
        first_word = endpoint.split()[0].upper() if endpoint.strip() else ""
        if first_word in self._HTTP_METHODS:
            ep_stripped = endpoint[len(first_word):].lstrip()
        for key in self._matrix:
            if key.startswith("_"):
                continue
            key_stripped = key
            kw = key.split()[0].upper() if key.strip() else ""
            if kw in self._HTTP_METHODS:
                key_stripped = key[len(kw):].lstrip()
            if ep_stripped and key_stripped and ep_stripped == key_stripped:
                return key
            if len(ep_stripped) >= 10 and key.endswith(ep_stripped):
                return key
        return None

    _STATUS_SYMBOLS = {
        "PENDING": " ",
        "IN_PROGRESS": "~",
        "PASSED": "P",
        "POTENTIAL_FINDING": "?",
        "VALIDATED": "V",
        "REJECTED": "R",
        "NOT_APPLICABLE": "-",
        "BLOCKED": "B",
        "HUMAN_REVIEW_REQUIRED": "H",
    }

    def _render_markdown(self):
        lines = ["# Coverage Matrix\n"]
        stats = self.get_coverage_stats()
        lines.append(f"**Coverage:** {stats['coverage_pct']}% ({stats['tested']}/{stats['total_cells']} cells tested)")

        by_status = stats.get("by_status", {})
        status_parts = []
        for s in ASSESSMENT_STATUSES:
            count = by_status.get(s, 0)
            if count > 0:
                status_parts.append(f"**{s}:** {count}")
        if status_parts:
            lines.append(" | ".join(status_parts))
        lines.append("")

        endpoints = self.get_endpoints()
        if not endpoints:
            lines.append("*No endpoints mapped yet.*\n")
            self.md_path.write_text("\n".join(lines))
            return

        display_classes = [vc for vc in self.vuln_classes if any(
            isinstance(self._matrix.get(ep, {}).get(vc), dict)
            for ep in endpoints
        )]
        if not display_classes:
            display_classes = self.vuln_classes[:8]

        header = "| Endpoint | " + " | ".join(vc[:8] for vc in display_classes) + " |"
        sep = "|" + "---|" * (len(display_classes) + 1)
        lines.append(header)
        lines.append(sep)

        for ep in endpoints:
            row = f"| `{ep}` |"
            classes = self._matrix.get(ep, {})
            for vc in display_classes:
                data = classes.get(vc, {})
                status = data.get("status", data.get("verdict", "PENDING")) if isinstance(data, dict) else "PENDING"
                status = self._normalize_status(status)
                row += f" {self._STATUS_SYMBOLS.get(status, '?')} |"
            lines.append(row)

        lines.append("")
        self.md_path.write_text("\n".join(lines))
