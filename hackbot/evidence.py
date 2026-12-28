import json
import os
import shutil
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict

STATUSES = ["candidate", "confirmed", "proven", "verified", "submittable"]
COLOURS = ["orange", "red", "blue", "green"]
SEVERITIES = ["critical", "high", "medium", "low", "info"]

REQUIRED_EVIDENCE = {
    "confirmed": ["request.txt", "response.txt"],
    "proven": ["request.txt", "response.txt", "impact.md"],
}


class Finding:
    def __init__(self, slug: str, data: dict):
        self.slug = slug
        self.status = data.get("status", "candidate")
        self.colour = data.get("colour", "orange")
        self.severity = data.get("severity", "medium")
        self.title = data.get("title", "")
        self.description = data.get("description", "")
        self.endpoint = data.get("endpoint", "")
        self.category = data.get("category", "")
        self.created_at = data.get("created_at", datetime.now().isoformat())
        self.updated_at = data.get("updated_at", datetime.now().isoformat())
        self.prereq_ledger = data.get("prereq_ledger", {})

    def to_dict(self) -> dict:
        return {
            "slug": self.slug,
            "status": self.status,
            "colour": self.colour,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "endpoint": self.endpoint,
            "category": self.category,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "prereq_ledger": self.prereq_ledger,
        }


class EvidenceManager:
    def __init__(self, engagement_dir: str):
        self.base = Path(engagement_dir)
        self.candidates_dir = self.base / "candidates"
        self.findings_dir = self.base / "findings"
        self.rejected_dir = self.base / "rejected"
        self.observations_dir = self.base / "observations"

    def _ensure_dirs(self):
        for d in [
            self.candidates_dir,
            self.findings_dir,
            self.rejected_dir,
            self.observations_dir,
        ]:
            d.mkdir(parents=True, exist_ok=True)

    def save_observation(
        self,
        title: str,
        description: str,
        endpoint: str = "",
        category: str = "informational",
        severity: str = "info",
        metadata: Optional[Dict[str, str]] = None,
    ) -> dict:
        """Persist a useful non-finding without weakening finding gates.

        Informational exposures and takeover leads should remain visible to the
        operator, but they must not enter the Critical/High validation pipeline.
        The title and endpoint form a stable key so repeated phases update the
        same record instead of creating duplicates.
        """
        self._ensure_dirs()
        slug = self._slugify(f"{title}-{endpoint}")
        path = self.observations_dir / f"{slug}.json"
        now = datetime.now().isoformat()
        existing = {}
        if path.exists():
            try:
                existing = json.loads(path.read_text())
            except (json.JSONDecodeError, OSError):
                existing = {}
        record = {
            "slug": slug,
            "title": title,
            "description": description,
            "endpoint": endpoint,
            "category": category,
            "severity": severity.lower().strip() or "info",
            "first_seen": existing.get("first_seen", now),
            "last_seen": now,
            "metadata": metadata or existing.get("metadata", {}),
        }
        path.write_text(json.dumps(record, indent=2, default=str))
        return {"saved": str(path), "slug": slug, "kind": "observation"}

    def list_observations(self) -> dict:
        self._ensure_dirs()
        observations = []
        for path in sorted(self.observations_dir.glob("*.json")):
            try:
                observations.append(json.loads(path.read_text()))
            except (json.JSONDecodeError, OSError):
                continue
        return {"observations": observations, "count": len(observations)}

    def create_candidate(self, title: str, description: str, endpoint: str = "",
                         category: str = "", severity: str = "medium") -> dict:
        sev_lower = severity.lower().strip() if severity else "medium"
        if sev_lower in ("info", "informational", "low"):
            return {
                "error": (
                    "REJECTED: severity '%s' is below threshold. Only save Critical "
                    "or High findings. Info disclosures, config leaks, and version "
                    "exposures are NOT findings unless they directly enable a "
                    "Critical/High exploit. Move on to the next test." % severity
                )
            }
        self._ensure_dirs()
        slug = self._slugify(title)
        finding_dir = self.candidates_dir / slug
        finding_dir.mkdir(parents=True, exist_ok=True)

        finding = Finding(slug, {
            "status": "candidate",
            "colour": "orange",
            "severity": severity,
            "title": title,
            "description": description,
            "endpoint": endpoint,
            "category": category,
        })
        (finding_dir / "candidate.json").write_text(json.dumps(finding.to_dict(), indent=2))
        (finding_dir / "notes.md").write_text(
            f"# {title}\n\n**Endpoint:** {endpoint}\n**Category:** {category}\n\n{description}\n"
        )
        return {"slug": slug, "status": "candidate", "path": str(finding_dir)}

    def promote(self, slug: str, to_status: str, evidence: Optional[Dict[str, str]] = None) -> dict:
        self._ensure_dirs()
        if to_status not in STATUSES:
            return {"error": f"Invalid status: {to_status}. Must be one of {STATUSES}"}

        finding, current_dir = self._find(slug)
        if not finding:
            return {"error": f"Finding '{slug}' not found"}

        current_idx = STATUSES.index(finding.status)
        target_idx = STATUSES.index(to_status)
        if target_idx <= current_idx:
            return {"error": f"Cannot go from {finding.status} to {to_status}"}
        if target_idx != current_idx + 1:
            return {
                "error": (
                    f"Must promote one step at a time: "
                    f"{finding.status} -> {STATUSES[current_idx + 1]} (not {to_status})"
                )
            }

        if to_status == "confirmed":
            if finding.status != "candidate":
                return {"error": "Can only confirm candidates"}
            dest_dir = self.findings_dir / f"{finding.severity.upper()}-{slug}"
            dest_dir.mkdir(parents=True, exist_ok=True)
            # 1) Snapshot the candidate's existing files (candidate.json, notes.md,
            #    its evidence/ subdir, etc.) into dest_dir FIRST so nothing is lost.
            for f in current_dir.iterdir():
                if f.is_dir():
                    dest_sub = dest_dir / f.name
                    if dest_sub.exists():
                        shutil.rmtree(str(dest_sub))
                    shutil.copytree(str(f), str(dest_sub))
                else:
                    shutil.copy2(str(f), str(dest_dir / f.name))
            # 2) Overlay the `evidence=` arg on top of dest_dir/evidence (new/updated
            #    keys take precedence; the candidate's older evidence is preserved).
            evidence_dir = dest_dir / "evidence"
            evidence_dir.mkdir(exist_ok=True)
            if evidence:
                for name, content in evidence.items():
                    (evidence_dir / name).write_text(content)
            # 3) Verify required evidence is present AFTER the merge.
            missing = self._check_evidence(evidence_dir, "confirmed")
            if missing:
                return {"error": f"Missing required evidence for confirmed: {missing}"}
            shutil.rmtree(str(current_dir))
            finding.status = "confirmed"
            finding.colour = "orange"

        elif to_status == "proven":
            evidence_dir = current_dir / "evidence"
            missing = self._check_evidence(evidence_dir, "proven")
            if missing:
                return {"error": f"Missing required evidence for proven: {missing}"}
            ce_path = current_dir / "counterevidence.md"
            if not ce_path.exists() or ce_path.stat().st_size < 50:
                return {"error": "counterevidence.md required and must have real content (>50 chars)"}
            pl_path = current_dir / "prereq-ledger.json"
            if not pl_path.exists():
                return {"error": "prereq-ledger.json required for proven status"}
            ledger = json.loads(pl_path.read_text())
            for val, reachability in ledger.items():
                if reachability == "NOT_REACHABLE":
                    return {"error": f"Prerequisite '{val}' is NOT_REACHABLE — cannot prove"}
            v1_dir = current_dir / "v1"
            v1_dir.mkdir(exist_ok=True)
            if evidence:
                report = evidence.get("report", "")
                if report:
                    (v1_dir / "report.md").write_text(report)
            finding.status = "proven"
            finding.colour = "blue"
            dest_dir = current_dir

        elif to_status == "verified":
            v2_dir = current_dir / "v2"
            v2_dir.mkdir(exist_ok=True)
            if evidence:
                for name, content in evidence.items():
                    (v2_dir / name).write_text(content)
            if not (v2_dir / "report.md").exists():
                return {"error": "v2/report.md required for verified status"}
            finding.status = "verified"
            finding.colour = "green"
            dest_dir = current_dir

        elif to_status == "submittable":
            finding.status = "submittable"
            finding.colour = "green"
            dest_dir = current_dir

        else:
            dest_dir = current_dir

        finding.updated_at = datetime.now().isoformat()
        (dest_dir / "finding.json").write_text(json.dumps(finding.to_dict(), indent=2))
        (dest_dir / ".status").write_text(finding.colour)
        return {"slug": slug, "status": finding.status, "colour": finding.colour}

    def reject(self, slug: str, reason: str) -> dict:
        self._ensure_dirs()
        finding, current_dir = self._find(slug)
        if not finding:
            return {"error": f"Finding '{slug}' not found"}

        finding.status = "rejected"
        finding.colour = "red"
        finding.updated_at = datetime.now().isoformat()

        dest = self.rejected_dir / slug
        if current_dir != dest:
            if dest.exists():
                shutil.rmtree(str(dest))
            shutil.move(str(current_dir), str(dest))

        (dest / "finding.json").write_text(json.dumps(finding.to_dict(), indent=2))
        (dest / "DISPROVED.md").write_text(f"# Rejected: {finding.title}\n\n{reason}\n")
        return {"slug": slug, "status": "rejected", "reason": reason}

    def save_evidence(self, slug: str, filename: str, content: str) -> dict:
        finding, finding_dir = self._find(slug)
        if not finding:
            result = self.create_candidate(
                title=slug.replace("-", " ").title(),
                description=f"Auto-created from save_evidence call for {filename}",
                endpoint="",
                category="",
                severity="medium",
            )
            if "error" in result:
                return {"error": f"Finding '{slug}' not found and auto-create failed: {result['error']}"}
            finding, finding_dir = self._find(result["slug"])
            if not finding:
                return {"error": f"Finding '{slug}' not found"}
        evidence_dir = finding_dir / "evidence"
        evidence_dir.mkdir(exist_ok=True)
        (evidence_dir / filename).write_text(content)
        return {"saved": f"{slug}/evidence/{filename}"}

    def save_screenshot(self, slug: str, name: str, data: bytes) -> dict:
        finding, finding_dir = self._find(slug)
        if not finding:
            return {"error": f"Finding '{slug}' not found"}
        ss_dir = finding_dir / "evidence" / "screenshots"
        ss_dir.mkdir(parents=True, exist_ok=True)
        (ss_dir / name).write_bytes(data)
        return {"saved": f"{slug}/evidence/screenshots/{name}"}

    def set_prereq_ledger(self, slug: str, ledger: Dict[str, str]) -> dict:
        finding, finding_dir = self._find(slug)
        if not finding:
            return {"error": f"Finding '{slug}' not found"}
        valid_values = {"REACHABLE", "NOT_REACHABLE", "BLOCKED"}
        for val, status in ledger.items():
            if status not in valid_values:
                return {"error": f"Invalid prereq status '{status}' for '{val}'. Must be one of {valid_values}"}
        (finding_dir / "prereq-ledger.json").write_text(json.dumps(ledger, indent=2))
        finding.prereq_ledger = ledger
        finding.updated_at = datetime.now().isoformat()
        (finding_dir / "finding.json").write_text(json.dumps(finding.to_dict(), indent=2))
        return {"slug": slug, "ledger": ledger}

    def save_counterevidence(self, slug: str, content: str) -> dict:
        finding, finding_dir = self._find(slug)
        if not finding:
            return {"error": f"Finding '{slug}' not found"}
        (finding_dir / "counterevidence.md").write_text(content)
        return {"slug": slug, "saved": "counterevidence.md"}

    def list_all(self, status_filter: Optional[str] = None) -> dict:
        results = []  # type: List[dict]
        for search_dir in [self.candidates_dir, self.findings_dir, self.rejected_dir]:
            if not search_dir.exists():
                continue
            for d in sorted(search_dir.iterdir()):
                if not d.is_dir():
                    continue
                meta = self._load_meta(d)
                if meta and (not status_filter or meta.get("status") == status_filter):
                    results.append(meta)
        return {"findings": results, "count": len(results)}

    def get(self, slug: str) -> dict:
        finding, finding_dir = self._find(slug)
        if not finding:
            return {"error": f"Finding '{slug}' not found"}
        result = finding.to_dict()
        evidence_dir = finding_dir / "evidence"
        if evidence_dir.exists():
            result["evidence_files"] = [f.name for f in evidence_dir.rglob("*") if f.is_file()]
        ce_path = finding_dir / "counterevidence.md"
        if ce_path.exists():
            result["has_counterevidence"] = True
        pl_path = finding_dir / "prereq-ledger.json"
        if pl_path.exists():
            result["prereq_ledger"] = json.loads(pl_path.read_text())
        return result

    def _find(self, slug: str):
        for search_dir in [self.candidates_dir, self.findings_dir, self.rejected_dir]:
            if not search_dir.exists():
                continue
            for d in search_dir.iterdir():
                if not d.is_dir():
                    continue
                name = d.name
                bare = name.split("-", 1)[1] if "-" in name and name.split("-")[0] in [s.upper() for s in SEVERITIES] else name
                if bare == slug or name == slug:
                    meta = self._load_meta(d)
                    if meta:
                        return Finding(slug, meta), d
        return None, None

    def _load_meta(self, d: Path) -> Optional[dict]:
        for name in ["finding.json", "candidate.json"]:
            p = d / name
            if p.exists():
                try:
                    return json.loads(p.read_text())
                except json.JSONDecodeError:
                    pass
        return None

    def _check_evidence(self, evidence_dir: Path, status: str) -> List[str]:
        required = REQUIRED_EVIDENCE.get(status, [])
        missing = []
        for f in required:
            if not (evidence_dir / f).exists():
                missing.append(f)
        return missing

    @staticmethod
    def _slugify(text: str) -> str:
        import re
        slug = text.lower().strip()
        slug = re.sub(r'[^a-z0-9\s-]', '', slug)
        slug = re.sub(r'[\s]+', '-', slug)
        return slug[:60]
