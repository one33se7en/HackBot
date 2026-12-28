import httpx
import json

from hackbot.config import TelegramConfig


class TelegramNotifier:
    def __init__(self, config: TelegramConfig):
        self.token = config.bot_token
        self.chat_id = config.chat_id
        self._client = httpx.Client(timeout=10)

    def _send(self, text: str):
        if not self.token or not self.chat_id:
            return
        try:
            self._client.post(
                f"https://api.telegram.org/bot{self.token}/sendMessage",
                json={
                    "chat_id": self.chat_id,
                    "text": text,
                    "parse_mode": "Markdown",
                },
            )
        except Exception:
            pass

    def notify_finding(self, target: str, finding: dict):
        severity = finding.get("severity", "unknown").upper()
        title = finding.get("title", "Untitled")
        endpoint = finding.get("endpoint", "N/A")

        emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}.get(severity, "⚪")

        self._send(
            f"{emoji} *NEW FINDING*\n\n"
            f"*Target:* `{target}`\n"
            f"*Severity:* {severity}\n"
            f"*Title:* {title}\n"
            f"*Endpoint:* `{endpoint}`"
        )

    def notify_handover(self, target: str, reason: str, context: str = ""):
        self._send(
            f"🤖➡️🧑 *HUMAN HANDOVER REQUESTED*\n\n"
            f"*Target:* `{target}`\n"
            f"*Reason:* {reason}\n"
            f"*Context:* {context[:500]}"
        )

    def notify_status(self, target: str, phase: str, message: str):
        self._send(
            f"📊 *STATUS UPDATE*\n\n"
            f"*Target:* `{target}`\n"
            f"*Phase:* {phase}\n"
            f"*Status:* {message}"
        )
