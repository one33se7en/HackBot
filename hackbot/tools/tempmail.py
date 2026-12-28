import httpx
import time
import random
import string
from typing import List, Dict

from hackbot.agents.engine import ToolDef


class TempMailClient:
    def __init__(self):
        self._client = httpx.Client(timeout=15)
        self._sessions: Dict[str, dict] = {}
        self._domain = None

    def _get_domain(self):
        if self._domain:
            return self._domain
        resp = self._client.get("https://api.mail.tm/domains")
        if resp.status_code == 200:
            domains = resp.json().get("hydra:member", [])
            for d in domains:
                if d.get("isActive"):
                    self._domain = d["domain"]
                    return self._domain
        return None

    def create_email(self, label: str = "default") -> dict:
        try:
            domain = self._get_domain()
            if not domain:
                return {"error": "No active mail.tm domain available"}

            username = "hackbot_" + "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
            address = username + "@" + domain
            password = "HackBot_" + "".join(random.choices(string.ascii_letters + string.digits, k=12)) + "!"

            resp = self._client.post(
                "https://api.mail.tm/accounts",
                json={"address": address, "password": password},
            )
            if resp.status_code not in (200, 201):
                return {"error": "Failed to create: %d %s" % (resp.status_code, resp.text[:200])}

            token_resp = self._client.post(
                "https://api.mail.tm/token",
                json={"address": address, "password": password},
            )
            token = ""
            if token_resp.status_code == 200:
                token = token_resp.json().get("token", "")

            self._sessions[label] = {"email": address, "token": token, "password": password}
            return {"email": address, "label": label, "status": "created"}
        except Exception as e:
            return {"error": str(e)}

    def check_inbox(self, label: str = "default", wait_seconds: int = 60) -> dict:
        session = self._sessions.get(label)
        if not session or not session["token"]:
            return {"error": "No email session for label '%s'. Call create_temp_email first." % label}
        try:
            deadline = time.time() + wait_seconds
            while time.time() < deadline:
                resp = self._client.get(
                    "https://api.mail.tm/messages",
                    headers={"Authorization": "Bearer " + session["token"]},
                )
                if resp.status_code == 200:
                    messages = resp.json().get("hydra:member", [])
                    if messages:
                        return {"messages": [
                            {
                                "id": m["id"],
                                "from": m.get("from", {}).get("address", ""),
                                "subject": m.get("subject", ""),
                                "intro": m.get("intro", ""),
                            }
                            for m in messages
                        ]}
                time.sleep(5)
            return {"messages": [], "note": "No messages received within %ds" % wait_seconds}
        except Exception as e:
            return {"error": str(e)}

    def read_message(self, message_id: str, label: str = "default") -> dict:
        session = self._sessions.get(label)
        if not session or not session["token"]:
            return {"error": "No email session for label '%s'." % label}
        try:
            resp = self._client.get(
                "https://api.mail.tm/messages/" + message_id,
                headers={"Authorization": "Bearer " + session["token"]},
            )
            if resp.status_code == 200:
                data = resp.json()
                return {
                    "from": data.get("from", {}).get("address", ""),
                    "subject": data.get("subject", ""),
                    "text": data.get("text", ""),
                    "html": data.get("html", [""])[0][:5000] if data.get("html") else "",
                }
            return {"error": "Failed: %d" % resp.status_code}
        except Exception as e:
            return {"error": str(e)}

    def list_sessions(self) -> dict:
        return {"sessions": {k: v["email"] for k, v in self._sessions.items()}}


_client = TempMailClient()


def get_tempmail_tools() -> List[ToolDef]:
    return [
        ToolDef(
            name="create_temp_email",
            description="Create a temporary email address with a real inbox. Use label to manage multiple sessions (e.g., 'attacker', 'victim'). Returns a working email that can receive verification emails.",
            parameters={
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Session label: 'attacker', 'victim', etc. Default: 'default'"},
                },
            },
            handler=lambda **kw: _client.create_email(kw.get("label", "default")),
        ),
        ToolDef(
            name="check_inbox",
            description="Check the temp email inbox for new messages. Waits up to wait_seconds for messages to arrive.",
            parameters={
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Which email session to check (default: 'default')"},
                    "wait_seconds": {"type": "integer", "description": "Max seconds to wait for messages (default 60)"},
                },
            },
            handler=lambda **kw: _client.check_inbox(kw.get("label", "default"), kw.get("wait_seconds", 60)),
        ),
        ToolDef(
            name="read_email",
            description="Read a specific email message by ID. Returns full text and HTML body.",
            parameters={
                "type": "object",
                "properties": {
                    "message_id": {"type": "string", "description": "Message ID from check_inbox"},
                    "label": {"type": "string", "description": "Which email session (default: 'default')"},
                },
                "required": ["message_id"],
            },
            handler=lambda **kw: _client.read_message(kw["message_id"], kw.get("label", "default")),
        ),
        ToolDef(
            name="list_email_sessions",
            description="List all active temp email sessions and their addresses.",
            parameters={"type": "object", "properties": {}},
            handler=lambda **kw: _client.list_sessions(),
        ),
    ]
