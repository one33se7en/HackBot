import json
import time
import random
import string
import httpx
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, List

from hackbot.agents.engine import ToolDef


class AccountState:
    def __init__(self, label: str, data: dict):
        self.label = label
        self.email = data.get("email", "")
        self.password = data.get("password", "")
        self.mail_token = data.get("mail_token", "")
        self.target_username = data.get("target_username", "")
        self.target_email = data.get("target_email", "")
        self.target_password = data.get("target_password", "")
        self.target_url = data.get("target_url", "")
        self.browser_tab = data.get("browser_tab", 0)
        self.auth_cookies = data.get("auth_cookies", {})
        self.auth_headers = data.get("auth_headers", {})
        self.status = data.get("status", "pending")
        self.created_at = data.get("created_at", datetime.now().isoformat())
        self.last_session_check = data.get("last_session_check", "")

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "email": self.email,
            "password": self.password,
            "mail_token": self.mail_token,
            "target_username": self.target_username,
            "target_email": self.target_email,
            "target_password": self.target_password,
            "target_url": self.target_url,
            "browser_tab": self.browser_tab,
            "auth_cookies": self.auth_cookies,
            "auth_headers": self.auth_headers,
            "status": self.status,
            "created_at": self.created_at,
            "last_session_check": self.last_session_check,
        }


class AccountManager:
    def __init__(self, engagement_dir: str):
        self.base = Path(engagement_dir)
        self.accounts_path = self.base / "work" / "accounts.json"
        self.email_sessions_path = self.base / "work" / "email_sessions.json"
        self._accounts = {}  # type: Dict[str, AccountState]
        self._mail_client = httpx.Client(timeout=15)
        self._mail_domain = None  # type: Optional[str]
        self._mail_sessions = {}  # type: Dict[str, dict]
        self._load()

    def _load(self):
        if self.accounts_path.exists():
            try:
                data = json.loads(self.accounts_path.read_text())
                for label, acct in data.items():
                    self._accounts[label] = AccountState(label, acct)
            except (json.JSONDecodeError, AttributeError):
                pass
        if self.email_sessions_path.exists():
            try:
                self._mail_sessions = json.loads(self.email_sessions_path.read_text())
            except (json.JSONDecodeError, AttributeError):
                pass

    def _save(self):
        self.accounts_path.parent.mkdir(parents=True, exist_ok=True)
        data = {label: acct.to_dict() for label, acct in self._accounts.items()}
        self.accounts_path.write_text(json.dumps(data, indent=2))
        self.email_sessions_path.write_text(json.dumps(self._mail_sessions, indent=2))

    def _get_mail_domain(self) -> Optional[str]:
        if self._mail_domain:
            return self._mail_domain
        try:
            resp = self._mail_client.get("https://api.mail.tm/domains")
            if resp.status_code == 200:
                domains = resp.json().get("hydra:member", [])
                for d in domains:
                    if d.get("isActive"):
                        self._mail_domain = d["domain"]
                        return self._mail_domain
        except Exception:
            pass
        return None

    def create_temp_email(self, label: str = "default") -> dict:
        if label in self._mail_sessions and self._mail_sessions[label].get("token"):
            return {
                "email": self._mail_sessions[label]["email"],
                "label": label,
                "status": "already_exists",
            }
        try:
            domain = self._get_mail_domain()
            if not domain:
                return {"error": "No active mail.tm domain available"}

            username = "hackbot_" + "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
            address = username + "@" + domain
            password = "HackBot_" + "".join(random.choices(string.ascii_letters + string.digits, k=12)) + "!"

            resp = self._mail_client.post(
                "https://api.mail.tm/accounts",
                json={"address": address, "password": password},
            )
            if resp.status_code not in (200, 201):
                return {"error": "Failed to create: %d %s" % (resp.status_code, resp.text[:200])}

            token_resp = self._mail_client.post(
                "https://api.mail.tm/token",
                json={"address": address, "password": password},
            )
            token = ""
            if token_resp.status_code == 200:
                token = token_resp.json().get("token", "")

            self._mail_sessions[label] = {
                "email": address,
                "password": password,
                "token": token,
            }

            if label not in self._accounts:
                self._accounts[label] = AccountState(label, {
                    "email": address,
                    "password": password,
                    "mail_token": token,
                    "status": "email_created",
                })
            else:
                self._accounts[label].email = address
                self._accounts[label].password = password
                self._accounts[label].mail_token = token

            self._save()
            return {"email": address, "label": label, "status": "created"}
        except Exception as e:
            return {"error": str(e)}

    def check_inbox(self, label: str = "default", wait_seconds: int = 60) -> dict:
        session = self._mail_sessions.get(label)
        if not session or not session.get("token"):
            return {"error": "No email session for label '%s'. Call create_temp_email first." % label}
        try:
            deadline = time.time() + wait_seconds
            while time.time() < deadline:
                resp = self._mail_client.get(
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

    def read_email(self, message_id: str, label: str = "default") -> dict:
        session = self._mail_sessions.get(label)
        if not session or not session.get("token"):
            return {"error": "No email session for label '%s'." % label}
        try:
            resp = self._mail_client.get(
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

    def save_account(self, label: str, target_url: str = "",
                     target_email: str = "", target_username: str = "",
                     target_password: str = "", status: str = "registered",
                     browser_tab: int = -1,
                     auth_cookies: Optional[dict] = None,
                     auth_headers: Optional[dict] = None) -> dict:
        if label not in self._accounts:
            self._accounts[label] = AccountState(label, {"status": status})
        acct = self._accounts[label]
        acct.status = status
        if target_url:
            acct.target_url = target_url
        if target_email:
            acct.target_email = target_email
        if target_username:
            acct.target_username = target_username
        if target_password:
            acct.target_password = target_password
        if browser_tab >= 0:
            acct.browser_tab = browser_tab
        if auth_cookies:
            acct.auth_cookies = auth_cookies
            auth_path = self.base / "work" / f"auth-{label}.json"
            auth_path.parent.mkdir(parents=True, exist_ok=True)
            auth_path.write_text(json.dumps(auth_cookies, indent=2))
        if auth_headers:
            acct.auth_headers = auth_headers
        acct.last_session_check = datetime.now().isoformat()
        self._save()
        return {
            "label": label, "status": status,
            "target_email": acct.target_email,
            "target_username": acct.target_username,
            "target_url": acct.target_url,
            "has_cookies": bool(acct.auth_cookies),
        }

    def update_account_status(self, label: str, status: str, browser_tab: int = -1,
                              auth_cookies: Optional[dict] = None,
                              auth_headers: Optional[dict] = None) -> dict:
        return self.save_account(
            label=label, status=status, browser_tab=browser_tab,
            auth_cookies=auth_cookies, auth_headers=auth_headers,
        )

    def get_account(self, label: str) -> dict:
        acct = self._accounts.get(label)
        if not acct:
            return {"error": f"No account with label '{label}'"}
        return acct.to_dict()

    def list_accounts(self) -> dict:
        return {
            "accounts": {k: {
                "target_email": v.target_email or v.email,
                "target_username": v.target_username,
                "target_password": v.target_password,
                "target_url": v.target_url,
                "status": v.status,
                "tab": v.browser_tab,
                "has_cookies": bool(v.auth_cookies),
            } for k, v in self._accounts.items()},
        }

    def list_email_sessions(self) -> dict:
        return {"sessions": {k: v.get("email", "") for k, v in self._mail_sessions.items()}}

    def get_auth_for_curl(self, label: str) -> dict:
        acct = self._accounts.get(label)
        if not acct:
            return {"error": f"No account '{label}'"}
        cookies = acct.auth_cookies
        headers = acct.auth_headers
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items()) if cookies else ""
        return {
            "cookie_header": cookie_str,
            "headers": headers,
            "curl_flags": f'-H "Cookie: {cookie_str}"' if cookie_str else "",
        }


def get_account_tools(engagement_dir: str) -> List[ToolDef]:
    mgr = AccountManager(engagement_dir) if engagement_dir else AccountManager(".")

    return [
        ToolDef(
            name="create_temp_email",
            description="Create a temporary email address with a real inbox. Use label 'attacker' or 'victim'. Returns a working email that can receive verification emails. Persisted across restarts.",
            parameters={
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Session label: 'attacker', 'victim', etc."},
                },
                "required": ["label"],
            },
            handler=lambda **kw: mgr.create_temp_email(kw.get("label", "default")),
        ),
        ToolDef(
            name="check_inbox",
            description="Check the temp email inbox for new messages. Waits up to wait_seconds for messages to arrive.",
            parameters={
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Which email session to check"},
                    "wait_seconds": {"type": "integer", "description": "Max seconds to wait (default 60)"},
                },
                "required": ["label"],
            },
            handler=lambda **kw: mgr.check_inbox(kw.get("label", "default"), kw.get("wait_seconds", 60)),
        ),
        ToolDef(
            name="read_email",
            description="Read a specific email message by ID. Returns full text and HTML body.",
            parameters={
                "type": "object",
                "properties": {
                    "message_id": {"type": "string", "description": "Message ID from check_inbox"},
                    "label": {"type": "string", "description": "Which email session"},
                },
                "required": ["message_id", "label"],
            },
            handler=lambda **kw: mgr.read_email(kw["message_id"], kw.get("label", "default")),
        ),
        ToolDef(
            name="list_email_sessions",
            description="List all active temp email sessions and their addresses.",
            parameters={"type": "object", "properties": {}},
            handler=lambda **kw: mgr.list_email_sessions(),
        ),
        ToolDef(
            name="save_account",
            description="MANDATORY after every signup/login. Save the target site credentials and auth state. Call this IMMEDIATELY after creating an account on the target so credentials are never lost.",
            parameters={
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Account label: 'attacker', 'victim', role name, etc."},
                    "target_url": {"type": "string", "description": "The target site URL (e.g. https://example.com)"},
                    "target_email": {"type": "string", "description": "Email used to register on the target"},
                    "target_username": {"type": "string", "description": "Username chosen on the target (if different from email)"},
                    "target_password": {"type": "string", "description": "Password used to register on the target"},
                    "status": {"type": "string", "description": "Account status: registered, verified, authenticated, expired"},
                    "browser_tab": {"type": "integer", "description": "Browser tab index for this account"},
                    "auth_cookies": {"type": "object", "description": "Auth cookies dict from browser_get_cookies"},
                    "auth_headers": {"type": "object", "description": "Auth headers for API requests"},
                },
                "required": ["label", "target_email", "target_password", "status"],
            },
            handler=lambda **kw: mgr.save_account(
                label=kw["label"],
                target_url=kw.get("target_url", ""),
                target_email=kw.get("target_email", ""),
                target_username=kw.get("target_username", ""),
                target_password=kw.get("target_password", ""),
                status=kw.get("status", "registered"),
                browser_tab=kw.get("browser_tab", -1),
                auth_cookies=kw.get("auth_cookies"),
                auth_headers=kw.get("auth_headers"),
            ),
        ),
        ToolDef(
            name="get_account",
            description="Get account details: target email, username, password, auth cookies, status.",
            parameters={
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Account label"},
                },
                "required": ["label"],
            },
            handler=lambda **kw: mgr.get_account(kw["label"]),
        ),
        ToolDef(
            name="list_accounts",
            description="List all saved accounts with target credentials, status, and auth state.",
            parameters={"type": "object", "properties": {}},
            handler=lambda **kw: mgr.list_accounts(),
        ),
        ToolDef(
            name="get_auth_for_curl",
            description="Get auth cookies/headers formatted for curl commands. Use when you need to test endpoints outside the browser.",
            parameters={
                "type": "object",
                "properties": {
                    "label": {"type": "string", "description": "Account label"},
                },
                "required": ["label"],
            },
            handler=lambda **kw: mgr.get_auth_for_curl(kw["label"]),
        ),
    ]
