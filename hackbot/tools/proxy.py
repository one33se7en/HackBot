import httpx
import random
from typing import List

from hackbot.agents.engine import ToolDef


class ProxyManager:
    def __init__(self, config):
        self.api_key = config.api_key
        self.rotate = config.rotate
        self._proxies = []
        self._current_index = 0

    def _fetch_proxies(self):
        if not self.api_key:
            return []
        try:
            resp = httpx.get(
                "https://proxy.webshare.io/api/v2/proxy/list/?mode=backbone&page=1&page_size=100",
                headers={"Authorization": "Token " + self.api_key},
                timeout=15,
            )
            if resp.status_code >= 400:
                resp = httpx.get(
                    "https://proxy.webshare.io/api/v2/proxy/list/?mode=direct&page=1&page_size=100",
                    headers={"Authorization": "Token " + self.api_key},
                    timeout=15,
                )
            data = resp.json()
            proxies = []
            for p in data.get("results", []):
                host = p.get("proxy_address") or "p.webshare.io"
                proxy_url = "http://%s:%s@%s:%s" % (p["username"], p["password"], host, p["port"])
                proxies.append(proxy_url)
            return proxies
        except Exception:
            return []

    def get_proxy(self):
        if not self._proxies:
            self._proxies = self._fetch_proxies()
        if not self._proxies:
            return ""
        if self.rotate:
            return random.choice(self._proxies)
        proxy = self._proxies[self._current_index % len(self._proxies)]
        self._current_index += 1
        return proxy

    def get_all_proxies(self):
        if not self._proxies:
            self._proxies = self._fetch_proxies()
        return self._proxies


def get_proxy_tools(config) -> List[ToolDef]:
    manager = ProxyManager(config)

    return [
        ToolDef(
            name="get_proxy",
            description="Get a proxy URL from Webshare.io for bypassing WAF. Returns a proxy URL to use with HTTP requests.",
            parameters={"type": "object", "properties": {}},
            handler=lambda **kw: {"proxy": manager.get_proxy()},
        ),
        ToolDef(
            name="list_proxies",
            description="List all available proxies.",
            parameters={"type": "object", "properties": {}},
            handler=lambda **kw: {"proxies": manager.get_all_proxies(), "count": len(manager.get_all_proxies())},
        ),
    ]
