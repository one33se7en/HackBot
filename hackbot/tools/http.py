import urllib.request
import httpx
from typing import List

from hackbot.agents.engine import ToolDef

BURP_PROXY = "http://127.0.0.1:8080"


def _is_burp_alive(proxy_addr="127.0.0.1:8080"):
    import socket
    try:
        host, port = proxy_addr.split(":")
        s = socket.create_connection((host, int(port)), timeout=2)
        s.close()
        return True
    except (OSError, ValueError):
        return False


class HTTPTool:
    def __init__(self, proxy_config, burp_proxy=BURP_PROXY):
        self.proxy_config = proxy_config
        self.burp_proxy = burp_proxy
        self._proxy_manager = None
        self._burp_checked = False
        self._burp_available = False

    def _get_proxy_manager(self):
        if self._proxy_manager is None:
            from hackbot.tools.proxy import ProxyManager
            self._proxy_manager = ProxyManager(self.proxy_config)
        return self._proxy_manager

    _BURP_SIGNATURES = [
        "<title>Burp Suite",
        "Burp Suite Community",
        "Burp Suite Professional",
        "burp-error",
        "PortSwigger",
        "This is a Burp Suite",
        "could not connect to the server",
    ]

    def _is_burp_error_page(self, body: str) -> bool:
        if not body or len(body) < 50:
            return False
        body_lower = body[:3000].lower()
        matches = sum(1 for sig in self._BURP_SIGNATURES if sig.lower() in body_lower)
        return matches >= 2

    def _effective_burp(self):
        if not self._burp_checked:
            addr = self.burp_proxy.replace("http://", "").replace("https://", "")
            self._burp_available = _is_burp_alive(addr)
            self._burp_checked = True
        return self.burp_proxy if self._burp_available else None

    def request(self, method, url, headers=None, body="", use_proxy=False,
                follow_redirects=True, timeout=30):
        try:
            proxy = self._effective_burp()
            if use_proxy and self.proxy_config.api_key:
                proxy = self._get_proxy_manager().get_proxy()

            client_kwargs = {
                "timeout": timeout,
                "follow_redirects": follow_redirects,
                "verify": False,
                "http2": False,
                "http1": True,
            }
            if proxy:
                client_kwargs["proxy"] = proxy

            with httpx.Client(**client_kwargs) as client:
                resp = client.request(
                    method=method.upper(),
                    url=url,
                    headers=headers or {},
                    content=body if body else None,
                )
                body = resp.text[:15000]
                result = {
                    "status_code": resp.status_code,
                    "headers": dict(resp.headers),
                    "body": body,
                    "url": str(resp.url),
                    "elapsed_ms": int(resp.elapsed.total_seconds() * 1000),
                }
                if self._is_burp_error_page(body):
                    result["warning"] = (
                        "BURP PROXY ERROR PAGE detected — the target host is "
                        "unreachable through Burp. This is NOT a real server response. "
                        "Try a different host or use use_proxy=true to bypass Burp."
                    )
                    result["burp_error"] = True
                return result
        except Exception as e:
            return {"error": str(e)}


def get_http_tools(proxy_config, burp_proxy=BURP_PROXY) -> List[ToolDef]:
    tool = HTTPTool(proxy_config, burp_proxy)

    return [
        ToolDef(
            name="http_request",
            description="Send a raw HTTP request. All traffic routes through Burp proxy for interception. Supports all methods, custom headers, body. Set use_proxy=true to route through Webshare rotating proxy instead.",
            parameters={
                "type": "object",
                "properties": {
                    "method": {"type": "string", "description": "HTTP method: GET, POST, PUT, DELETE, PATCH, OPTIONS, HEAD"},
                    "url": {"type": "string", "description": "Full URL"},
                    "headers": {"type": "object", "description": "HTTP headers as key-value pairs"},
                    "body": {"type": "string", "description": "Request body"},
                    "use_proxy": {"type": "boolean", "description": "Route through Webshare rotating proxy instead of Burp"},
                    "follow_redirects": {"type": "boolean", "description": "Follow redirects"},
                    "timeout": {"type": "integer", "description": "Timeout in seconds"},
                },
                "required": ["method", "url"],
            },
            handler=lambda **kw: tool.request(
                method=kw["method"],
                url=kw["url"],
                headers=kw.get("headers"),
                body=kw.get("body", ""),
                use_proxy=kw.get("use_proxy", False),
                follow_redirects=kw.get("follow_redirects", True),
                timeout=kw.get("timeout", 30),
            ),
        ),
    ]
