import os
import time
import signal
import subprocess
import tempfile
import urllib.request
from typing import List
from pathlib import Path

from rich.console import Console
from hackbot.agents.engine import ToolDef

console = Console()

BRAVE_PATH = "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
CDP_PORT = 9222
BURP_PROXY = "127.0.0.1:8080"


def _is_burp_alive(proxy_addr="127.0.0.1:8080"):
    import socket
    try:
        host, port = proxy_addr.split(":")
        s = socket.create_connection((host, int(port)), timeout=2)
        s.close()
        return True
    except (OSError, ValueError):
        return False


class BrowserSession:
    def __init__(self, config):
        self.executable = getattr(config, "executable", BRAVE_PATH)
        self.headless = getattr(config, "headless", False)
        self.burp_proxy = getattr(config, "burp_proxy", BURP_PROXY)
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None
        self._brave_proc = None
        self._user_data_dir = os.path.join(
            tempfile.gettempdir(), "hackbot-brave-profile"
        )

    def _launch_brave(self):
        if self._brave_proc is not None:
            return
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=2)
            console.print(f"[cyan]Brave already running on CDP port {CDP_PORT}[/cyan]")
            return
        except Exception:
            pass

        os.makedirs(self._user_data_dir, exist_ok=True)

        burp_running = _is_burp_alive(self.burp_proxy)

        args = [
            self.executable,
            f"--remote-debugging-port={CDP_PORT}",
            "--ignore-certificate-errors",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            f"--user-data-dir={self._user_data_dir}",
            "about:blank",
        ]

        if burp_running:
            args.insert(2, f"--proxy-server={self.burp_proxy}")
            console.print(f"[green]Burp proxy detected at {self.burp_proxy} — routing browser traffic through it[/green]")
        else:
            console.print(f"[yellow]Burp proxy not running at {self.burp_proxy} — browser will connect directly[/yellow]")

        self._brave_proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        for _ in range(30):
            time.sleep(1)
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version")
                return
            except Exception:
                continue

        raise RuntimeError(
            f"Brave didn't expose CDP on port {CDP_PORT} within 30s. "
            "Is another Brave instance running? Kill it or use a different port."
        )

    def _ensure_browser(self):
        if self._browser is not None:
            try:
                self._browser.contexts
                if self._page:
                    self._page.url
                return
            except Exception:
                console.print("[yellow]Browser connection dead — reconnecting[/yellow]")
                self._cleanup_playwright()

        self._connect_browser()

    def _cleanup_playwright(self):
        try:
            if self._playwright:
                self._playwright.stop()
        except Exception:
            pass
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None

    def _connect_browser(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            raise RuntimeError(
                "Playwright is not installed. Run: pip install playwright && python -m playwright install chromium"
            )

        try:
            urllib.request.urlopen(f"http://127.0.0.1:{CDP_PORT}/json/version", timeout=2)
        except Exception:
            self._launch_brave()
        console.print(f"[cyan]Connecting playwright to Brave on CDP port {CDP_PORT}[/cyan]")

        self._playwright = sync_playwright().start()
        self._browser = self._playwright.chromium.connect_over_cdp(
            f"http://127.0.0.1:{CDP_PORT}"
        )

        contexts = self._browser.contexts
        if contexts and contexts[0].pages:
            self._context = contexts[0]
            self._page = contexts[0].pages[0]
        else:
            self._context = self._browser.new_context(ignore_https_errors=True)
            self._page = self._context.new_page()

    def navigate(self, url, wait_until="domcontentloaded", timeout_ms=30000):
        self._ensure_browser()
        timeout_ms = max(1, min(int(timeout_ms), 30000))
        deadline = time.monotonic() + timeout_ms / 1000.0
        try:
            resp = self._page.goto(url, wait_until=wait_until, timeout=timeout_ms)
            return {
                "url": self._page.url,
                "status": resp.status if resp else None,
                "title": self._page.title(),
            }
        except Exception as e:
            if "closed" in str(e).lower() or "Target" in str(e):
                console.print("[yellow]Page/context closed — reconnecting browser[/yellow]")
                self._cleanup_playwright()
                self._connect_browser()
                try:
                    retry_ms = max(1, int((deadline - time.monotonic()) * 1000))
                    resp = self._page.goto(url, wait_until=wait_until, timeout=retry_ms)
                    return {
                        "url": self._page.url,
                        "status": resp.status if resp else None,
                        "title": self._page.title(),
                    }
                except Exception as e2:
                    return {"error": str(e2)}
            return {"error": str(e)}

    def get_page_text(self, timeout_ms=15000):
        self._ensure_browser()
        try:
            text = self._page.inner_text(
                "body", timeout=max(1, min(int(timeout_ms), 15000))
            )
            result = {"text": text[:20000]}
            if "Burp Suite" in text[:200] and ("handshake_failure" in text or "error" in text.lower()[:300]):
                result["warning"] = (
                    "PAGE IS A BURP PROXY ERROR — not the real site. "
                    "The host likely has a TLS/connectivity issue. "
                    "fetch() results from this page will return Burp error HTML, not real responses. "
                    "Use burp_send_http for accurate status codes."
                )
            return result
        except Exception as e:
            return {"error": str(e)}

    def screenshot(self, path="", timeout_ms=15000):
        self._ensure_browser()
        if not path:
            path = tempfile.mktemp(suffix=".png")
        try:
            self._page.screenshot(
                path=path,
                full_page=True,
                timeout=max(1, min(int(timeout_ms), 15000)),
            )
            return {"path": path}
        except Exception as e:
            return {"error": str(e)}

    def click(self, selector, timeout_ms=10000):
        self._ensure_browser()
        try:
            self._page.click(
                selector, timeout=max(1, min(int(timeout_ms), 10000))
            )
            return {"status": "clicked", "selector": selector}
        except Exception as e:
            return {"error": str(e)}

    def fill(self, selector, value, timeout_ms=10000):
        self._ensure_browser()
        try:
            self._page.fill(
                selector, value, timeout=max(1, min(int(timeout_ms), 10000))
            )
            return {"status": "filled", "selector": selector}
        except Exception as e:
            return {"error": str(e)}

    def execute_js(self, code, timeout_ms=30000):
        self._ensure_browser()
        try:
            self._page.set_default_timeout(timeout_ms)
            result = self._page.evaluate(code)
            resp = {"result": result}
            try:
                page_title = self._page.title() or ""
                if "Burp Suite" in page_title or (
                    isinstance(result, str) and "Burp Suite" in result[:200]
                ):
                    resp["warning"] = (
                        "Browser is on a Burp proxy error page. "
                        "fetch() calls return Burp error HTML (status 200), not real responses. "
                        "Use burp_send_http for accurate testing."
                    )
            except Exception:
                pass
            finally:
                self._page.set_default_timeout(30000)
            return resp
        except Exception as e:
            err_str = str(e).lower()
            if "timeout" in err_str:
                return {"error": f"JavaScript execution timed out after {timeout_ms}ms. The script took too long — simplify it or break it into smaller steps."}
            return {"error": str(e)}

    def get_cookies(self):
        self._ensure_browser()
        url = self._page.url
        cookies = self._page.context.cookies([url]) if url else self._page.context.cookies()
        return {"cookies": cookies}

    def new_tab(self, url="about:blank", timeout_ms=30000):
        self._ensure_browser()
        page = self._context.new_page()
        if url != "about:blank":
            page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=max(1, min(int(timeout_ms), 30000)),
            )
        self._page = page
        return {"url": page.url, "title": page.title()}

    def switch_tab(self, index=0):
        self._ensure_browser()
        pages = self._context.pages
        if index < len(pages):
            self._page = pages[index]
            return {"url": self._page.url, "tab_count": len(pages)}
        return {"error": f"Tab {index} doesn't exist. {len(pages)} tabs open."}

    def close(self):
        try:
            if self._browser:
                self._browser.close()
            if self._playwright:
                self._playwright.stop()
            if self._brave_proc:
                self._brave_proc.send_signal(signal.SIGTERM)
                self._brave_proc.wait(timeout=5)
        except Exception:
            if self._brave_proc:
                self._brave_proc.kill()


_session = None


def _get_session(config):
    global _session
    if _session is None:
        _session = BrowserSession(config)
    return _session


def launch_browser(config):
    session = _get_session(config)
    # Only launch the Brave subprocess — do NOT create playwright here.
    # Playwright greenlets are thread-bound. launch_browser() runs in the
    # main thread, but browser tools run in the agent engine thread.
    # _ensure_browser() will lazily create playwright on first tool call
    # from the correct thread.
    session._launch_brave()
    return session


def get_browser_tools(config) -> List[ToolDef]:
    session = _get_session(config)

    return [
        ToolDef(
            name="browser_navigate",
            description="Navigate Brave browser to a URL. All traffic flows through Burp proxy for interception.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL to navigate to"},
                    "timeout_ms": {"type": "integer", "description": "Navigation timeout in milliseconds"},
                },
                "required": ["url"],
            },
            handler=lambda **kw: session.navigate(
                kw["url"], timeout_ms=kw.get("timeout_ms", 30000)
            ),
        ),
        ToolDef(
            name="browser_get_text",
            description="Get the visible text content of the current page.",
            parameters={
                "type": "object",
                "properties": {
                    "timeout_ms": {"type": "integer", "description": "Timeout in milliseconds"},
                },
            },
            handler=lambda **kw: session.get_page_text(
                timeout_ms=kw.get("timeout_ms", 15000)
            ),
        ),
        ToolDef(
            name="browser_screenshot",
            description="Take a screenshot of the current page.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Path to save screenshot (optional)"},
                    "timeout_ms": {"type": "integer", "description": "Timeout in milliseconds"},
                },
            },
            handler=lambda **kw: session.screenshot(
                kw.get("path", ""), timeout_ms=kw.get("timeout_ms", 15000)
            ),
        ),
        ToolDef(
            name="browser_click",
            description="Click an element on the page by CSS selector.",
            parameters={
                "type": "object",
                "properties": {
                    "selector": {"type": "string", "description": "CSS selector of element to click"},
                    "timeout_ms": {"type": "integer", "description": "Timeout in milliseconds"},
                },
                "required": ["selector"],
            },
            handler=lambda **kw: session.click(
                kw["selector"], timeout_ms=kw.get("timeout_ms", 10000)
            ),
        ),
        ToolDef(
            name="browser_fill",
            description="Fill a form field with a value.",
            parameters={
                "type": "object",
                "properties": {
                    "selector": {"type": "string", "description": "CSS selector of input field"},
                    "value": {"type": "string", "description": "Value to fill"},
                    "timeout_ms": {"type": "integer", "description": "Timeout in milliseconds"},
                },
                "required": ["selector", "value"],
            },
            handler=lambda **kw: session.fill(
                kw["selector"], kw["value"],
                timeout_ms=kw.get("timeout_ms", 10000),
            ),
        ),
        ToolDef(
            name="browser_execute_js",
            description="Execute JavaScript on the current page. Use for DOM inspection, extracting data, or interacting with the page. Times out after 30s by default — keep scripts fast.",
            parameters={
                "type": "object",
                "properties": {
                    "code": {"type": "string", "description": "JavaScript code to execute"},
                    "timeout_ms": {"type": "integer", "description": "Timeout in milliseconds (default 30000, max 60000)"},
                },
                "required": ["code"],
            },
            handler=lambda **kw: session.execute_js(
                kw["code"],
                timeout_ms=min(int(kw.get("timeout_ms", 30000)), 60000),
            ),
        ),
        ToolDef(
            name="browser_get_cookies",
            description="Get all cookies from the current browser context.",
            parameters={"type": "object", "properties": {}},
            handler=lambda **kw: session.get_cookies(),
        ),
        ToolDef(
            name="browser_new_tab",
            description="Open a new browser tab, optionally navigating to a URL.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "URL to open (default: about:blank)"},
                    "timeout_ms": {"type": "integer", "description": "Navigation timeout in milliseconds"},
                },
            },
            handler=lambda **kw: session.new_tab(
                kw.get("url", "about:blank"),
                timeout_ms=kw.get("timeout_ms", 30000),
            ),
        ),
        ToolDef(
            name="browser_switch_tab",
            description="Switch to a different browser tab by index.",
            parameters={
                "type": "object",
                "properties": {
                    "index": {"type": "integer", "description": "Tab index (0-based)"},
                },
                "required": ["index"],
            },
            handler=lambda **kw: session.switch_tab(kw["index"]),
        ),
    ]
