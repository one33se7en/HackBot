"""Burp Suite integration via the official PortSwigger MCP Server.

Talks to the PortSwigger MCP Server extension (BApp Store) running inside
Burp Suite on http://127.0.0.1:9876/mcp (Streamable HTTP transport).

Setup:
  1. Install the MCP Server extension from the BApp Store in Burp
  2. Enable the server in the MCP tab
  3. Set auto-approve for your target domain so requests aren't blocked
  4. Default URL: http://127.0.0.1:9876/mcp

The MCP server exposes ~27 tools. We wrap the ones HackBot needs as agent
ToolDefs so DeepSeek can call them.
"""

import json
import httpx
from typing import Any, Dict, List, Optional

from hackbot.agents.engine import ToolDef

MCP_DEFAULT_URL = "http://127.0.0.1:9876/mcp"


class BurpMCPClient:

    def __init__(self, config):
        raw_url = getattr(config, "api_url", "") or MCP_DEFAULT_URL
        self.mcp_url = raw_url.rstrip("/")
        if not self.mcp_url.endswith("/mcp"):
            self.mcp_url += "/mcp"
        self._client = httpx.Client(timeout=60)
        self._request_id = 0
        self._initialized = False
        self._session_id = None  # type: Optional[str]

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    def _get_headers(self):
        # type: () -> Dict[str, str]
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if self._session_id:
            h["Mcp-Session-Id"] = self._session_id
        return h

    def _ensure_initialized(self):
        if self._initialized:
            return
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "hackbot", "version": "2.0"},
            },
        }
        try:
            resp = self._client.post(
                self.mcp_url,
                json=payload,
                headers=self._get_headers(),
            )
            if resp.status_code < 400:
                self._session_id = resp.headers.get("mcp-session-id")
                # Send initialized notification
                notif = {
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                }
                self._client.post(
                    self.mcp_url,
                    json=notif,
                    headers=self._get_headers(),
                )
                self._initialized = True
        except Exception:
            pass

    def _call_tool(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> dict:
        self._ensure_initialized()
        result = self._call_tool_once(tool_name, arguments)
        if isinstance(result, dict) and "Server not initialized" in str(result.get("error", "")):
            self._initialized = False
            self._session_id = None
            self._ensure_initialized()
            result = self._call_tool_once(tool_name, arguments)
        return result

    def _call_tool_once(self, tool_name: str, arguments: Optional[Dict[str, Any]] = None) -> dict:
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments or {},
            },
        }
        try:
            resp = self._client.post(
                self.mcp_url,
                json=payload,
                headers=self._get_headers(),
            )
            if resp.status_code >= 400:
                return {"error": f"HTTP {resp.status_code}: {resp.text[:500]}"}
            data = resp.json()
            if "error" in data:
                return {"error": data["error"]}
            result = data.get("result", {})
            content = result.get("content", [])
            if content and isinstance(content, list):
                texts = [c.get("text", "") for c in content if c.get("type") == "text"]
                return {"result": "\n".join(texts)}
            return {"result": result}
        except httpx.ConnectError:
            return {"error": "Cannot connect to Burp MCP server at " + self.mcp_url +
                    ". Is Burp running with the MCP Server extension enabled?"}
        except Exception as e:
            return {"error": str(e)}

    def _list_tools(self) -> dict:
        self._ensure_initialized()
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "tools/list",
            "params": {},
        }
        try:
            resp = self._client.post(
                self.mcp_url,
                json=payload,
                headers=self._get_headers(),
            )
            return resp.json() if resp.status_code < 400 else {"error": resp.text[:500]}
        except Exception as e:
            return {"error": str(e)}

    def send_http1(self, target_hostname: str, target_port: int,
                   uses_https: bool, content: str) -> dict:
        return self._call_tool("send_http1_request", {
            "targetHostname": target_hostname,
            "targetPort": target_port,
            "usesHttps": uses_https,
            "content": content,
        })

    def send_http2(self, target_hostname: str, target_port: int,
                   uses_https: bool, pseudo_headers: Dict[str, str],
                   headers: Dict[str, str], request_body: str = "") -> dict:
        return self._call_tool("send_http2_request", {
            "targetHostname": target_hostname,
            "targetPort": target_port,
            "usesHttps": uses_https,
            "pseudoHeaders": pseudo_headers,
            "headers": headers,
            "requestBody": request_body,
        })

    def create_repeater_tab(self, content: str, tab_name: str = "") -> dict:
        args = {"content": content}  # type: Dict[str, Any]
        if tab_name:
            args["tabName"] = tab_name
        return self._call_tool("create_repeater_tab", args)

    def send_to_intruder(self, content: str, tab_name: str = "") -> dict:
        args = {"content": content}  # type: Dict[str, Any]
        if tab_name:
            args["tabName"] = tab_name
        return self._call_tool("send_to_intruder", args)

    def get_proxy_history(self, count: int = 50, offset: int = 0) -> dict:
        return self._call_tool("get_proxy_http_history", {
            "count": count,
            "offset": offset,
        })

    def get_proxy_history_regex(self, regex: str, count: int = 50,
                                offset: int = 0) -> dict:
        return self._call_tool("get_proxy_http_history_regex", {
            "regex": regex,
            "count": count,
            "offset": offset,
        })

    def get_websocket_history(self, count: int = 50, offset: int = 0) -> dict:
        return self._call_tool("get_proxy_websocket_history", {
            "count": count,
            "offset": offset,
        })

    def get_organizer_items(self, count: int = 50, offset: int = 0) -> dict:
        return self._call_tool("get_organizer_items", {
            "count": count,
            "offset": offset,
        })

    def get_scanner_issues(self, count: int = 50, offset: int = 0) -> dict:
        return self._call_tool("get_scanner_issues", {
            "count": count,
            "offset": offset,
        })

    def generate_collaborator_payload(self, custom_data: str = "") -> dict:
        args = {}  # type: Dict[str, Any]
        if custom_data:
            args["customData"] = custom_data
        return self._call_tool("generate_collaborator_payload", args)

    def get_collaborator_interactions(self, payload_id: str = "") -> dict:
        args = {}  # type: Dict[str, Any]
        if payload_id:
            args["payloadId"] = payload_id
        return self._call_tool("get_collaborator_interactions", args)

    def set_intercept(self, intercepting: bool) -> dict:
        return self._call_tool("set_proxy_intercept_state", {
            "intercepting": intercepting,
        })

    def url_encode(self, content: str) -> dict:
        return self._call_tool("url_encode", {"content": content})

    def url_decode(self, content: str) -> dict:
        return self._call_tool("url_decode", {"content": content})

    def base64_encode(self, content: str) -> dict:
        return self._call_tool("base64_encode", {"content": content})

    def base64_decode(self, content: str) -> dict:
        return self._call_tool("base64_decode", {"content": content})

    def get_active_editor(self) -> dict:
        return self._call_tool("get_active_editor_contents", {})

    def set_active_editor(self, text: str) -> dict:
        return self._call_tool("set_active_editor_contents", {"text": text})


def _get_burp_history_tools(client) -> List[ToolDef]:
    """Return only Burp proxy history tools (no HTTP sending)."""
    return [
        ToolDef(
            name="burp_proxy_history",
            description=(
                "Get HTTP requests/responses from Burp's proxy history. "
                "Returns paginated results. Use to review all traffic, find endpoints, "
                "extract JS files, and analyze request/response patterns."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "description": "Number of items to return (default 50, max 100)"},
                    "offset": {"type": "integer", "description": "Offset for pagination (default 0)"},
                },
            },
            handler=lambda **kw: client.get_proxy_history(
                kw.get("count", 50), kw.get("offset", 0),
            ),
        ),
        ToolDef(
            name="burp_proxy_history_search",
            description=(
                "Search Burp proxy history by regex. Use to find specific requests: "
                "JS files (regex: '\\.js'), API endpoints (regex: '/api/'), "
                "specific parameters, auth tokens, etc."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "regex": {"type": "string", "description": "Regex to search for in proxy history"},
                    "count": {"type": "integer", "description": "Number of items to return (default 50)"},
                    "offset": {"type": "integer", "description": "Offset for pagination (default 0)"},
                },
                "required": ["regex"],
            },
            handler=lambda **kw: client.get_proxy_history_regex(
                kw["regex"], kw.get("count", 50), kw.get("offset", 0),
            ),
        ),
    ]


def get_burp_tools(config, history_only: bool = False) -> List[ToolDef]:
    client = BurpMCPClient(config)

    if history_only:
        return _get_burp_history_tools(client)

    return [
        # --- HTTP Sending ---
        ToolDef(
            name="burp_send_http",
            description=(
                "Send a raw HTTP/1.1 request through Burp Suite and get the response. "
                "The request flows through Burp's proxy so it appears in proxy history. "
                "Use this for testing endpoints, replaying requests, and manual testing."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "hostname": {"type": "string", "description": "Target hostname (e.g. example.com)"},
                    "port": {"type": "integer", "description": "Target port (default 443)"},
                    "https": {"type": "boolean", "description": "Use HTTPS (default true)"},
                    "request": {"type": "string", "description": "Raw HTTP/1.1 request including headers and body"},
                },
                "required": ["hostname", "request"],
            },
            handler=lambda **kw: client.send_http1(
                kw["hostname"], kw.get("port", 443), kw.get("https", True), kw["request"]
            ),
        ),
        ToolDef(
            name="burp_send_http2",
            description=(
                "Send an HTTP/2 request through Burp Suite. Use for HTTP/2-only endpoints "
                "or when testing HTTP/2-specific vulnerabilities like request smuggling."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "hostname": {"type": "string", "description": "Target hostname"},
                    "port": {"type": "integer", "description": "Target port (default 443)"},
                    "https": {"type": "boolean", "description": "Use HTTPS (default true)"},
                    "pseudo_headers": {"type": "object", "description": "HTTP/2 pseudo-headers, e.g. {':method': 'GET', ':path': '/api/users'}"},
                    "headers": {"type": "object", "description": "HTTP/2 headers, e.g. {'cookie': '...', 'content-type': '...'}"},
                    "body": {"type": "string", "description": "Request body (optional)"},
                },
                "required": ["hostname", "pseudo_headers", "headers"],
            },
            handler=lambda **kw: client.send_http2(
                kw["hostname"], kw.get("port", 443), kw.get("https", True),
                kw["pseudo_headers"], kw["headers"], kw.get("body", ""),
            ),
        ),

        # --- Repeater / Intruder ---
        ToolDef(
            name="burp_repeater",
            description=(
                "Open a request in Burp Suite Repeater tab for manual testing. "
                "Use when you want to modify and resend a request interactively."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "request": {"type": "string", "description": "Raw HTTP request to load in Repeater"},
                    "tab_name": {"type": "string", "description": "Name for the Repeater tab (optional)"},
                },
                "required": ["request"],
            },
            handler=lambda **kw: client.create_repeater_tab(
                kw["request"], kw.get("tab_name", ""),
            ),
        ),
        ToolDef(
            name="burp_intruder",
            description=(
                "Send a request to Burp Suite Intruder for fuzzing. "
                "Mark injection points with section-sign characters in the request."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "request": {"type": "string", "description": "Raw HTTP request with injection point markers"},
                    "tab_name": {"type": "string", "description": "Name for the Intruder tab (optional)"},
                },
                "required": ["request"],
            },
            handler=lambda **kw: client.send_to_intruder(
                kw["request"], kw.get("tab_name", ""),
            ),
        ),

        # --- Proxy History ---
        ToolDef(
            name="burp_proxy_history",
            description=(
                "Get HTTP requests/responses from Burp's proxy history. "
                "Returns paginated results. Use to review all traffic, find endpoints, "
                "extract JS files, and analyze request/response patterns."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "description": "Number of items to return (default 50, max 100)"},
                    "offset": {"type": "integer", "description": "Offset for pagination (default 0)"},
                },
            },
            handler=lambda **kw: client.get_proxy_history(
                kw.get("count", 50), kw.get("offset", 0),
            ),
        ),
        ToolDef(
            name="burp_proxy_history_search",
            description=(
                "Search Burp proxy history by regex. Use to find specific requests: "
                "JS files (regex: '\\.js'), API endpoints (regex: '/api/'), "
                "specific parameters, auth tokens, etc."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "regex": {"type": "string", "description": "Regex to search for in proxy history"},
                    "count": {"type": "integer", "description": "Number of items to return (default 50)"},
                    "offset": {"type": "integer", "description": "Offset for pagination (default 0)"},
                },
                "required": ["regex"],
            },
            handler=lambda **kw: client.get_proxy_history_regex(
                kw["regex"], kw.get("count", 50), kw.get("offset", 0),
            ),
        ),
        ToolDef(
            name="burp_websocket_history",
            description="Get WebSocket messages from Burp's proxy history.",
            parameters={
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "description": "Number of items (default 50)"},
                    "offset": {"type": "integer", "description": "Offset (default 0)"},
                },
            },
            handler=lambda **kw: client.get_websocket_history(
                kw.get("count", 50), kw.get("offset", 0),
            ),
        ),

        # --- Scanner (Pro only) ---
        ToolDef(
            name="burp_scanner_issues",
            description=(
                "Get issues found by Burp Scanner (Professional only). "
                "Returns vulnerability findings from active/passive scanning."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "count": {"type": "integer", "description": "Number of issues (default 50)"},
                    "offset": {"type": "integer", "description": "Offset (default 0)"},
                },
            },
            handler=lambda **kw: client.get_scanner_issues(
                kw.get("count", 50), kw.get("offset", 0),
            ),
        ),

        # --- Collaborator (Pro only) ---
        ToolDef(
            name="burp_collaborator_generate",
            description=(
                "Generate a Burp Collaborator payload URL for out-of-band testing. "
                "Use for SSRF, blind XXE, blind SQLi, DNS rebinding, etc. "
                "Returns a unique URL that logs any interaction (HTTP, DNS, SMTP)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "custom_data": {"type": "string", "description": "Custom data to tag the payload (optional, max 16 alphanumeric chars)"},
                },
            },
            handler=lambda **kw: client.generate_collaborator_payload(
                kw.get("custom_data", ""),
            ),
        ),
        ToolDef(
            name="burp_collaborator_poll",
            description=(
                "Poll for Burp Collaborator interactions. Check if any of your "
                "payloads received callbacks (HTTP, DNS, SMTP). Use after injecting "
                "Collaborator URLs to confirm SSRF, blind XXE, etc."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "payload_id": {"type": "string", "description": "Filter by specific payload ID (optional)"},
                },
            },
            handler=lambda **kw: client.get_collaborator_interactions(
                kw.get("payload_id", ""),
            ),
        ),

        # --- Utilities ---
        ToolDef(
            name="burp_url_encode",
            description="URL-encode a string using Burp Suite's encoder.",
            parameters={
                "type": "object",
                "properties": {
                    "content": {"type": "string", "description": "String to URL-encode"},
                },
                "required": ["content"],
            },
            handler=lambda **kw: client.url_encode(kw["content"]),
        ),
        ToolDef(
            name="burp_url_decode",
            description="URL-decode a string using Burp Suite's decoder.",
            parameters={
                "type": "object",
                "properties": {
                    "content": {"type": "string", "description": "String to URL-decode"},
                },
                "required": ["content"],
            },
            handler=lambda **kw: client.url_decode(kw["content"]),
        ),
        ToolDef(
            name="burp_base64_encode",
            description="Base64-encode a string using Burp Suite's encoder.",
            parameters={
                "type": "object",
                "properties": {
                    "content": {"type": "string", "description": "String to base64-encode"},
                },
                "required": ["content"],
            },
            handler=lambda **kw: client.base64_encode(kw["content"]),
        ),
        ToolDef(
            name="burp_base64_decode",
            description="Base64-decode a string using Burp Suite's decoder.",
            parameters={
                "type": "object",
                "properties": {
                    "content": {"type": "string", "description": "String to base64-decode"},
                },
                "required": ["content"],
            },
            handler=lambda **kw: client.base64_decode(kw["content"]),
        ),

        # --- Proxy Control ---
        ToolDef(
            name="burp_set_intercept",
            description="Enable or disable Burp Suite proxy intercept.",
            parameters={
                "type": "object",
                "properties": {
                    "intercepting": {"type": "boolean", "description": "true to enable intercept, false to disable"},
                },
                "required": ["intercepting"],
            },
            handler=lambda **kw: client.set_intercept(kw["intercepting"]),
        ),

        # --- Connection Test ---
        ToolDef(
            name="burp_list_tools",
            description="List all available tools on the Burp MCP server. Use to verify connection is working.",
            parameters={"type": "object", "properties": {}},
            handler=lambda **kw: client._list_tools(),
        ),
    ]
