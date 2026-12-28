import json
import os
from pathlib import Path
from datetime import datetime

from hackbot.agents.engine import ToolDef


class EngagementFiles:
    def __init__(self, base_dir: str):
        self.base_dir = Path(base_dir)

    def _ensure_dir(self, subdir: str):
        d = self.base_dir / subdir
        d.mkdir(parents=True, exist_ok=True)
        return d

    @staticmethod
    def _slugify(text: str) -> str:
        import re
        slug = text.lower().strip()
        slug = re.sub(r'[^a-z0-9\s-]', '', slug)
        slug = re.sub(r'[\s]+', '-', slug)
        return slug[:50]

    def save_finding(self, title: str, severity: str, description: str, evidence: str, endpoint: str = "", category: str = "") -> dict:
        d = self._ensure_dir("findings")
        slug = self._slugify(title)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{ts}_{slug}.json"
        data = {
            "title": title,
            "severity": severity,
            "description": description,
            "evidence": evidence,
            "endpoint": endpoint,
            "category": category,
            "timestamp": ts,
            "status": "unvalidated",
        }
        path = d / filename
        path.write_text(json.dumps(data, indent=2))
        return {"saved": str(path), "finding": data}

    def save_lead(self, title: str, description: str, endpoint: str = "", priority: str = "medium") -> dict:
        d = self._ensure_dir("leads")
        slug = self._slugify(title)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{ts}_{slug}.json"
        data = {
            "title": title,
            "description": description,
            "endpoint": endpoint,
            "priority": priority,
            "timestamp": ts,
        }
        path = d / filename
        path.write_text(json.dumps(data, indent=2))
        return {"saved": str(path), "lead": data}

    def save_note(self, title: str, content: str, category: str = "general") -> dict:
        d = self._ensure_dir("work")
        slug = self._slugify(title)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{ts}_{slug}.md"
        path = d / filename
        path.write_text(f"# {title}\n\n**Category:** {category}\n**Time:** {ts}\n\n{content}\n")
        return {"saved": str(path)}

    def save_gadget(self, name: str, description: str, payload: str = "") -> dict:
        d = self._ensure_dir("gadgets")
        slug = self._slugify(name)
        filename = f"{slug}.json"
        data = {"name": name, "description": description, "payload": payload}
        path = d / filename
        path.write_text(json.dumps(data, indent=2))
        return {"saved": str(path)}

    def read_file(self, path: str) -> dict:
        try:
            full_path = self.base_dir / path if not os.path.isabs(path) else Path(path)
            return {"content": full_path.read_text()[:20000]}
        except Exception as e:
            return {"error": str(e)}

    def write_file(self, path: str, content: str) -> dict:
        try:
            full_path = self.base_dir / path if not os.path.isabs(path) else Path(path)
            full_path.parent.mkdir(parents=True, exist_ok=True)
            full_path.write_text(content)
            return {"saved": str(full_path)}
        except Exception as e:
            return {"error": str(e)}

    def list_dir(self, subdir: str = "") -> dict:
        try:
            d = self.base_dir / subdir if subdir else self.base_dir
            if not d.exists():
                return {"files": []}
            files = []
            for f in sorted(d.iterdir()):
                files.append({
                    "name": f.name,
                    "type": "dir" if f.is_dir() else "file",
                    "size": f.stat().st_size if f.is_file() else 0,
                })
            return {"files": files}
        except Exception as e:
            return {"error": str(e)}

    def list_findings(self) -> dict:
        d = self.base_dir / "findings"
        if not d.exists():
            return {"findings": []}
        findings = []
        for f in sorted(d.glob("*.json")):
            findings.append(json.loads(f.read_text()))
        return {"findings": findings}

    def list_leads(self) -> dict:
        d = self.base_dir / "leads"
        if not d.exists():
            return {"leads": []}
        leads = []
        for f in sorted(d.glob("*.json")):
            leads.append(json.loads(f.read_text()))
        return {"leads": leads}


def get_file_tools(engagement_dir: str) -> list[ToolDef]:
    ef = EngagementFiles(engagement_dir) if engagement_dir else EngagementFiles(".")

    return [
        ToolDef(
            name="save_finding",
            description="Save a confirmed vulnerability finding.",
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Finding title"},
                    "severity": {"type": "string", "description": "Severity: critical, high, medium, low, info"},
                    "description": {"type": "string", "description": "Detailed description"},
                    "evidence": {"type": "string", "description": "Proof of exploitation"},
                    "endpoint": {"type": "string", "description": "Affected endpoint"},
                    "category": {"type": "string", "description": "Vulnerability category"},
                },
                "required": ["title", "severity", "description", "evidence"],
            },
            handler=lambda **kw: ef.save_finding(**kw),
        ),
        ToolDef(
            name="save_lead",
            description="Save a potential vulnerability lead for further investigation.",
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Lead title"},
                    "description": {"type": "string", "description": "What was found"},
                    "endpoint": {"type": "string", "description": "Endpoint involved"},
                    "priority": {"type": "string", "description": "Priority: high, medium, low"},
                },
                "required": ["title", "description"],
            },
            handler=lambda **kw: ef.save_lead(**kw),
        ),
        ToolDef(
            name="save_note",
            description="Save an engagement note — observations, attack surface mapping, feature notes.",
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Note title"},
                    "content": {"type": "string", "description": "Note content (markdown)"},
                    "category": {"type": "string", "description": "Category: recon, exploit, general"},
                },
                "required": ["title", "content"],
            },
            handler=lambda **kw: ef.save_note(**kw),
        ),
        ToolDef(
            name="save_gadget",
            description="Save a useful gadget (payload, bypass technique, etc).",
            parameters={
                "type": "object",
                "properties": {
                    "name": {"type": "string", "description": "Gadget name"},
                    "description": {"type": "string", "description": "What it does"},
                    "payload": {"type": "string", "description": "The payload or technique"},
                },
                "required": ["name", "description"],
            },
            handler=lambda **kw: ef.save_gadget(**kw),
        ),
        ToolDef(
            name="read_file",
            description="Read a file from the engagement directory.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File path (relative to engagement dir or absolute)"},
                },
                "required": ["path"],
            },
            handler=lambda path: ef.read_file(path),
        ),
        ToolDef(
            name="write_file",
            description="Write content to a file in the engagement directory.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File path"},
                    "content": {"type": "string", "description": "File content"},
                },
                "required": ["path", "content"],
            },
            handler=lambda **kw: ef.write_file(**kw),
        ),
        ToolDef(
            name="list_directory",
            description="List files in an engagement subdirectory.",
            parameters={
                "type": "object",
                "properties": {
                    "subdir": {"type": "string", "description": "Subdirectory: work, leads, gadgets, findings, validation, escalation, rejected, reports, subdomains"},
                },
            },
            handler=lambda subdir="": ef.list_dir(subdir),
        ),
        ToolDef(
            name="list_findings",
            description="List all saved findings.",
            parameters={"type": "object", "properties": {}},
            handler=lambda: ef.list_findings(),
        ),
        ToolDef(
            name="list_leads",
            description="List all saved leads.",
            parameters={"type": "object", "properties": {}},
            handler=lambda: ef.list_leads(),
        ),
    ]
