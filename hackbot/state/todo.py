import json
from pathlib import Path
from datetime import datetime


WILDCARD_TODO = [
    {"id": "p00_recon",         "task": "Subdomain enum + tech fingerprint + JS crawl + endpoint catalog",    "status": "pending"},
    {"id": "p01_access",        "task": "Create A/B temp-email accounts, dump auth to auth-a/b.json",         "status": "pending"},
    {"id": "p02_sweep",         "task": "Broad vuln-class sweep across all endpoints, populate coverage.json", "status": "pending"},
    {"id": "p03_critical_hunt", "task": "Deep hunting on promising leads from sweep",                         "status": "pending"},
    {"id": "p04_triage",        "task": "7-question gate + submission floors on all candidates",              "status": "pending"},
    {"id": "p05_validate",      "task": "Adversarial reproduction of each confirmed finding",                 "status": "pending"},
    {"id": "p06_escalate",      "task": "Push every validated finding to max impact",                         "status": "pending"},
    {"id": "p07_verify",        "task": "Independent cold reader reproduction (no shared context with P05)",  "status": "pending"},
    {"id": "p08_triage_gate",   "task": "Final quality gate before submission",                               "status": "pending"},
    {"id": "p09_dupe_check",    "task": "Cross-program duplicate detection",                                  "status": "pending"},
    {"id": "p10_report",        "task": "Structured submission-ready report package",                         "status": "pending"},
    {"id": "p11_post_run",      "task": "Self-debugging metrics + memory consolidation",                      "status": "pending"},
]

SMALL_TODO = [
    {"id": "p00_recon",         "task": "Crawl app, log endpoints, JS analysis, tech fingerprint",            "status": "pending"},
    {"id": "p01_access",        "task": "Register A/B accounts via temp email, dump auth sessions",           "status": "pending"},
    {"id": "p02_sweep",         "task": "Vuln-class sweep on all endpoints, populate coverage matrix",        "status": "pending"},
    {"id": "p03_critical_hunt", "task": "Deep testing on highest-potential leads",                            "status": "pending"},
    {"id": "p04_triage",        "task": "7-question gate + submission floors on candidates",                  "status": "pending"},
    {"id": "p05_validate",      "task": "Skeptical adversarial reproduction of each finding",                 "status": "pending"},
    {"id": "p06_escalate",      "task": "Push confirmed findings to max severity/impact",                     "status": "pending"},
    {"id": "p07_verify",        "task": "Independent cold reader verification (shares nothing with P05)",     "status": "pending"},
    {"id": "p08_triage_gate",   "task": "Final quality check before submission decision",                     "status": "pending"},
    {"id": "p09_dupe_check",    "task": "Check for duplicates across known disclosures",                      "status": "pending"},
    {"id": "p10_report",        "task": "Build structured submission report",                                 "status": "pending"},
    {"id": "p11_post_run",      "task": "Post-run metrics analysis + memory consolidation",                   "status": "pending"},
]


class TodoTracker:
    def __init__(self, engagement_dir: str):
        self.dir = Path(engagement_dir)
        self.todo_file = self.dir / "work" / "todo.json"

    def generate(self, target: str, scope_type: str):
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "work").mkdir(parents=True, exist_ok=True)

        template = SMALL_TODO if scope_type == "small" else WILDCARD_TODO
        todo = {
            "target": target,
            "scope": scope_type,
            "created_at": datetime.now().isoformat(),
            "items": [item.copy() for item in template],
        }
        self.todo_file.write_text(json.dumps(todo, indent=2))

    def update(self, item_id: str, status: str):
        if not self.todo_file.exists():
            return
        todo = json.loads(self.todo_file.read_text())
        for item in todo["items"]:
            if item["id"] == item_id:
                item["status"] = status
                item["updated_at"] = datetime.now().isoformat()
                break
        self.todo_file.write_text(json.dumps(todo, indent=2))

    def get_status(self) -> dict:
        if not self.todo_file.exists():
            return {"items": []}
        return json.loads(self.todo_file.read_text())

    def all_done(self) -> bool:
        status = self.get_status()
        return all(item["status"] == "done" for item in status.get("items", []))
