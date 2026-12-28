import json
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict


class MemoryManager:
    """Cross-run memory system.

    Per-target memory lives in engagements/<target>/memory/.
    Global memory lives in global_memory/ at the project root.

    Hierarchy (from Anthropic research):
      transcripts -> notes -> representations -> injected context

    Rules:
      - Only evidence-backed learnings are admitted
      - Each learning is one line pointing to a saved artifact
      - Injected context kept under 25KB to avoid adherence degradation
    """

    MAX_CONTEXT_BYTES = 25 * 1024

    def __init__(self, engagement_dir: str, global_dir: Optional[str] = None):
        self.engagement_dir = Path(engagement_dir)
        self.memory_dir = self.engagement_dir / "memory"
        self.memory_dir.mkdir(parents=True, exist_ok=True)

        if global_dir:
            self.global_dir = Path(global_dir)
        else:
            candidate = self.engagement_dir.parent.parent / "global_memory"
            if str(candidate).startswith("/") and len(candidate.parts) <= 2:
                self.global_dir = self.engagement_dir / "global_memory"
            else:
                self.global_dir = candidate
        self.global_dir.mkdir(parents=True, exist_ok=True)

    def add_learning(self, fact: str, evidence_path: str, scope: str = "target") -> None:
        entry = {
            "fact": fact,
            "evidence": evidence_path,
            "timestamp": datetime.now().isoformat(),
        }
        dest = self._learnings_path(scope)
        with open(dest, "a") as f:
            f.write(json.dumps(entry) + "\n")

    def get_learnings(self, scope: str = "target") -> List[Dict]:
        path = self._learnings_path(scope)
        if not path.exists():
            return []
        results = []
        for line in path.read_text().splitlines():
            line = line.strip()
            if line:
                try:
                    results.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return results

    def save_target_profile(self, profile: str) -> None:
        (self.memory_dir / "target-profile.md").write_text(profile)

    def get_target_profile(self) -> str:
        path = self.memory_dir / "target-profile.md"
        if path.exists():
            return path.read_text()
        return ""

    def save_patterns(self, patterns: str) -> None:
        (self.memory_dir / "patterns.md").write_text(patterns)

    def get_patterns(self) -> str:
        path = self.memory_dir / "patterns.md"
        if path.exists():
            return path.read_text()
        return ""

    def save_blocked(self, blocked: str) -> None:
        (self.memory_dir / "blocked.md").write_text(blocked)

    def get_blocked(self) -> str:
        path = self.memory_dir / "blocked.md"
        if path.exists():
            return path.read_text()
        return ""

    def build_context_injection(self) -> str:
        """Build the memory context to inject into agent prompts.

        Keeps total size under MAX_CONTEXT_BYTES to avoid adherence issues.
        Priority: target profile > patterns > blocked > learnings > global learnings.
        """
        sections = []  # type: List[str]
        budget = self.MAX_CONTEXT_BYTES

        profile = self.get_target_profile()
        if profile:
            header = "## Target Profile\n" + profile
            if len(header.encode()) <= budget:
                sections.append(header)
                budget -= len(header.encode())

        patterns = self.get_patterns()
        if patterns:
            header = "## Known Attack Patterns\n" + patterns
            if len(header.encode()) <= budget:
                sections.append(header)
                budget -= len(header.encode())

        blocked = self.get_blocked()
        if blocked:
            header = "## Blocked / Failed Approaches\n" + blocked
            if len(header.encode()) <= budget:
                sections.append(header)
                budget -= len(header.encode())

        target_learnings = self.get_learnings("target")
        if target_learnings:
            lines = []
            for entry in target_learnings[-50:]:
                line = "- " + entry["fact"]
                if len(("\n".join(lines + [line])).encode()) > budget:
                    break
                lines.append(line)
            if lines:
                header = "## Target Learnings\n" + "\n".join(lines)
                sections.append(header)
                budget -= len(header.encode())

        global_learnings = self.get_learnings("global")
        if global_learnings:
            lines = []
            for entry in global_learnings[-30:]:
                line = "- " + entry["fact"]
                if len(("\n".join(lines + [line])).encode()) > budget:
                    break
                lines.append(line)
            if lines:
                header = "## Global Learnings\n" + "\n".join(lines)
                sections.append(header)
                budget -= len(header.encode())

        if not sections:
            return ""

        return "# CROSS-RUN MEMORY\n\n" + "\n\n".join(sections)

    def consolidate_from_run(self, phase_outputs: Dict[str, str]) -> str:
        """Post-run consolidation: extract learnings from phase outputs.

        Returns a summary of what was consolidated.
        """
        consolidated = []  # type: List[str]

        recon_output = phase_outputs.get("p00_recon", "")
        if recon_output and not self.get_target_profile():
            profile_lines = []
            for line in recon_output.split("\n"):
                stripped = line.strip().lower()
                if any(kw in stripped for kw in ["tech stack", "framework", "server:", "powered by", "built with"]):
                    profile_lines.append(line.strip())
            if profile_lines:
                self.save_target_profile("\n".join(profile_lines))
                consolidated.append("Extracted target profile from recon")

        for phase_id, output in phase_outputs.items():
            if not output:
                continue
            for line in output.split("\n"):
                stripped = line.strip()
                if stripped.startswith("LEARNING:"):
                    fact = stripped[len("LEARNING:"):].strip()
                    if fact:
                        self.add_learning(fact, "phase_output/" + phase_id)
                        consolidated.append("Learning: " + fact[:80])

        return "\n".join(consolidated) if consolidated else "No new learnings consolidated"

    def update_global_index(self, target: str, result_summary: str) -> None:
        index_path = self.global_dir / "target-index.json"
        index = {}  # type: Dict
        if index_path.exists():
            try:
                index = json.loads(index_path.read_text())
            except json.JSONDecodeError:
                index = {}

        index[target] = {
            "last_run": datetime.now().isoformat(),
            "summary": result_summary[:500],
        }
        index_path.write_text(json.dumps(index, indent=2))

    def _learnings_path(self, scope: str) -> Path:
        if scope == "global":
            return self.global_dir / "learnings.jsonl"
        return self.memory_dir / "learnings.jsonl"


def get_memory_tools(memory_manager: "MemoryManager") -> List:
    """Return ToolDef instances the agent can call to interact with memory."""
    from hackbot.agents.engine import ToolDef

    return [
        ToolDef(
            name="memory_add_learning",
            description="Record a single evidence-backed learning. Must point to an actual evidence file.",
            parameters={
                "type": "object",
                "properties": {
                    "fact": {"type": "string", "description": "One-line factual learning, evidence-backed"},
                    "evidence_path": {"type": "string", "description": "Path to the evidence file backing this learning"},
                    "scope": {"type": "string", "enum": ["target", "global"], "description": "target=this engagement, global=cross-target"},
                },
                "required": ["fact", "evidence_path"],
            },
            handler=lambda **kw: _handle_add_learning(memory_manager, kw["fact"], kw["evidence_path"], kw.get("scope", "target")),
        ),
        ToolDef(
            name="memory_save_target_profile",
            description="Save or update the target profile (tech stack, auth model, architecture notes)",
            parameters={
                "type": "object",
                "properties": {
                    "profile": {"type": "string", "description": "Target profile content in markdown"},
                },
                "required": ["profile"],
            },
            handler=lambda **kw: _handle_save_profile(memory_manager, kw["profile"]),
        ),
        ToolDef(
            name="memory_save_patterns",
            description="Save attack patterns that work on this target",
            parameters={
                "type": "object",
                "properties": {
                    "patterns": {"type": "string", "description": "Attack patterns in markdown"},
                },
                "required": ["patterns"],
            },
            handler=lambda **kw: _handle_save_patterns(memory_manager, kw["patterns"]),
        ),
        ToolDef(
            name="memory_save_blocked",
            description="Record approaches that were tried and failed, so they are not repeated",
            parameters={
                "type": "object",
                "properties": {
                    "blocked": {"type": "string", "description": "Blocked/failed approaches in markdown"},
                },
                "required": ["blocked"],
            },
            handler=lambda **kw: _handle_save_blocked(memory_manager, kw["blocked"]),
        ),
    ]


def _handle_add_learning(mm: MemoryManager, fact: str, evidence_path: str, scope: str) -> str:
    mm.add_learning(fact, evidence_path, scope)
    return "Learning recorded: " + fact[:100]


def _handle_save_profile(mm: MemoryManager, profile: str) -> str:
    mm.save_target_profile(profile)
    return "Target profile saved (%d chars)" % len(profile)


def _handle_save_patterns(mm: MemoryManager, patterns: str) -> str:
    mm.save_patterns(patterns)
    return "Attack patterns saved (%d chars)" % len(patterns)


def _handle_save_blocked(mm: MemoryManager, blocked: str) -> str:
    mm.save_blocked(blocked)
    return "Blocked approaches saved (%d chars)" % len(blocked)
