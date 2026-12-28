import json
from pathlib import Path
from typing import Dict, List, Optional


SUBMISSION_FLOORS = {
    "dos": {"min_severity": None, "note": "Pure DOS rejected at all severities"},
    "ssrf": {"min_severity": "high", "note": "SSRF needs internal reach, file read, or oracle"},
    "login_csrf": {"min_severity": "medium", "note": "Login-CSRF needs Medium+ consequence after swap"},
    "info_disclosure": {"min_severity": "medium", "note": "Low-sensitivity read-only rejected unless material"},
    "exposed_credentials": {"min_severity": "medium", "note": "Needs live liveness check (CONFIRMED/INVALID/BLOCKED)"},
}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

SEVEN_QUESTIONS = [
    "Can an attacker use this RIGHT NOW with a real HTTP request?",
    "Is the impact on the program's accepted impact list?",
    "Is the asset in scope?",
    "Does it work without privileged access an attacker can't get?",
    "Is it not already known or documented as intended behavior?",
    "Can impact be PROVED beyond 'technically possible'?",
    "Is it not on the never-submit list?",
]


class TriageGate:
    def __init__(self, engagement_dir: str):
        self.base = Path(engagement_dir)

    def check_submission_floor(self, category: str, severity: str) -> dict:
        category_key = category.lower().replace("-", "_").replace(" ", "_")
        floor = SUBMISSION_FLOORS.get(category_key)
        if not floor:
            return {"pass": True, "note": "No submission floor for this category"}

        min_sev = floor["min_severity"]
        if min_sev is None:
            return {"pass": False, "reason": floor["note"], "action": "REJECT"}

        if SEVERITY_RANK.get(severity.lower(), 0) < SEVERITY_RANK.get(min_sev, 0):
            return {
                "pass": False,
                "reason": f"{category} below submission floor ({severity} < {min_sev})",
                "note": floor["note"],
                "action": "REJECT",
            }
        return {"pass": True, "note": f"Meets floor: {severity} >= {min_sev}"}

    def run_seven_questions(self, finding_data: dict, answers: Dict[str, bool]) -> dict:
        results = []  # type: List[dict]
        all_pass = True
        for i, question in enumerate(SEVEN_QUESTIONS):
            key = f"q{i+1}"
            answer = answers.get(key, answers.get(question, None))
            passed = bool(answer)
            results.append({
                "question": question,
                "answer": passed,
                "key": key,
            })
            if not passed:
                all_pass = False

        return {
            "pass": all_pass,
            "results": results,
            "action": "PASS" if all_pass else "KILL",
            "failed_questions": [r for r in results if not r["answer"]],
        }

    def check_evidence_completeness(self, finding_dir: str) -> dict:
        fd = Path(finding_dir)
        issues = []  # type: List[str]

        evidence_dir = fd / "evidence"
        if not evidence_dir.exists():
            issues.append("No evidence/ directory")
        else:
            if not (evidence_dir / "request.txt").exists():
                issues.append("Missing evidence/request.txt")
            if not (evidence_dir / "response.txt").exists():
                issues.append("Missing evidence/response.txt")
            if not (evidence_dir / "impact.md").exists():
                issues.append("Missing evidence/impact.md")

        if not (fd / "prereq-ledger.json").exists():
            issues.append("Missing prereq-ledger.json")
        else:
            try:
                ledger = json.loads((fd / "prereq-ledger.json").read_text())
                for val, status in ledger.items():
                    if status == "NOT_REACHABLE":
                        issues.append(f"Prerequisite '{val}' is NOT_REACHABLE")
                    elif status == "BLOCKED":
                        issues.append(f"Prerequisite '{val}' is BLOCKED (needs investigation)")
            except (json.JSONDecodeError, AttributeError):
                issues.append("prereq-ledger.json is malformed")

        if not (fd / "counterevidence.md").exists():
            issues.append("Missing counterevidence.md")
        else:
            ce = (fd / "counterevidence.md").read_text()
            if len(ce.strip()) < 50:
                issues.append("counterevidence.md too short — needs real disproval attempt")

        return {
            "complete": len(issues) == 0,
            "issues": issues,
            "action": "PASS" if len(issues) == 0 else "NEEDS_EVIDENCE",
        }

    def full_triage(self, finding_path: str, answers: Optional[Dict[str, bool]] = None) -> dict:
        fd = Path(finding_path)
        meta_path = fd / "finding.json"
        if not meta_path.exists():
            return {"action": "ERROR", "reason": "No finding.json found"}

        meta = json.loads(meta_path.read_text())
        slug = meta.get("slug", fd.name)
        severity = meta.get("severity", "medium")
        category = meta.get("category", "")

        results = {"slug": slug, "severity": severity, "category": category, "gates": []}

        floor_check = self.check_submission_floor(category, severity)
        results["gates"].append({"gate": "submission_floor", **floor_check})
        if not floor_check["pass"]:
            results["action"] = "REJECT"
            results["reason"] = floor_check.get("reason", "Below submission floor")
            return results

        evidence_check = self.check_evidence_completeness(finding_path)
        results["gates"].append({"gate": "evidence", **evidence_check})
        if not evidence_check["complete"]:
            results["action"] = "NEEDS_EVIDENCE"
            results["issues"] = evidence_check["issues"]
            return results

        if answers:
            q_check = self.run_seven_questions(meta, answers)
            results["gates"].append({"gate": "seven_questions", **q_check})
            if not q_check["pass"]:
                results["action"] = "KILL"
                results["failed_questions"] = q_check["failed_questions"]
                return results

        results["action"] = "PASS"
        return results
