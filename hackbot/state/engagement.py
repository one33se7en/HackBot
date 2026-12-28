import json
from pathlib import Path
from datetime import datetime


class EngagementState:
    def __init__(self, engagement_dir: str):
        self.dir = Path(engagement_dir)
        self.state_file = self.dir / "work" / "state.json"

    def save(self, data: dict):
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "work").mkdir(parents=True, exist_ok=True)
        data["updated_at"] = datetime.now().isoformat()
        self.state_file.write_text(json.dumps(data, indent=2))

    def load(self) -> dict:
        if self.state_file.exists():
            return json.loads(self.state_file.read_text())
        return {}

    def get_phase(self) -> str:
        state = self.load()
        return state.get("phase", "not_started")
