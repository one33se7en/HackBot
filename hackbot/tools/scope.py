import os
import re
from urllib.parse import unquote, urlsplit
from typing import Iterable, List, Set

RECON_ALLOWLIST = {
    "web.archive.org",
    "index.commoncrawl.org",
    "commoncrawl.org",
    "otx.alienvault.com",
    "urlscan.io",
    "www.virustotal.com",
    "ghostarchive.org",
    "api.github.com",
    "raw.githubusercontent.com",
    "crt.sh",
    "dns.bufferover.run",
    "rapiddns.io",
    "riddler.io",
    "api.certspotter.com",
    "api.hackertarget.com",
    "api.threatminer.org",
    "api.securitytrails.com",
    "api.shodan.io",
    "censys.io",
    "search.censys.io",
    "api.binaryedge.io",
    "fullhunt.io",
    "api.hunter.io",
    "chaos-data.projectdiscovery.io",
    "jldc.me",
    "sonar.omnisint.io",
    "tls.bufferover.run",
    "p.webshare.io",
    "proxy.webshare.io",
    "oastify.com",
    "burpcollaborator.net",
    "html.duckduckgo.com",
    "duckduckgo.com",
    "www.duckduckgo.com",
    "www.google.com",
    "google.com",
    "www.bing.com",
    "bing.com",
    "search.yahoo.com",
}


_INFRA_HOSTS = frozenset({
    "127.0.0.1", "localhost", "0.0.0.0", "[::1]", "::1",
})

# URL schemes that cannot reach a remote host (or carry no host at all).
_LOCAL_URL_SCHEMES = frozenset({
    "file", "data", "javascript", "mailto", "about", "blob",
})

# Shell text can contain URLs in any context: bare, quoted, inside loops,
# heredocs, `$(...)` substitutions, variable assignments, generated scripts
# or background jobs.  These patterns deliberately ignore shell syntax and
# just find URL-shaped substrings; the host is parsed from the authority.
_URL_RE = re.compile(
    r"""(?i)[a-z][a-z0-9+.-]*://[^\s"'<>\\|;&()]+"""
)
_SCHEME_RELATIVE_RE = re.compile(
    r"""(?i)(?<![\w./:-])//"""
    r"""(?P<host>(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}"""
    r"""|localhost|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\]))"""
    r"""(?::\d+)?(?=[/?#\s"'<>`)|;&]|$)"""
)

# Hostnames are only accepted after normalisation.  Anything with shell
# expansion characters ($, {, }, *, ...) or other junk is treated as
# unverifiable and therefore blocked.
_HOSTNAME_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?$")
_IPV6_RE = re.compile(r"^[0-9a-f:]+$")

# A shell script *executed* by a command (`bash /tmp/probe.sh`,
# `./x.sh`, `source x.sh`) is scanned as well.  Reading it prevents an
# out-of-scope URL from being hidden in a script file that is executed after
# a heredoc wrote it.  Merely mentioning a script (ls/cat/rm) does not scan
# it - that would block cleanup of a leftover probe script.
_SCRIPT_SUFFIX_PATTERN = r"\.(?:sh|bash|zsh|ksh)\b"
_SCRIPT_TOKEN_PATTERN = (
    r"(?:~|\.{1,2}|/)?[A-Za-z0-9_./~-]*" + _SCRIPT_SUFFIX_PATTERN
)
_INTERPRETER_SCRIPT_RE = re.compile(
    r"""(?i)(?:\b(?:sh|bash|zsh|dash|ksh|ash)|\bsource|(?:^|[;&|(\n])\s*\.)"""
    r"""\s+(?:-\S+\s+)*(?:<\s*)?(""" + _SCRIPT_TOKEN_PATTERN + r""")"""
)
_DIRECT_SCRIPT_RE = re.compile(
    r"""(?:^|[;&|(\n])\s*(?:(?:sudo|env|nohup|exec|time|timeout|nice|ionice"""
    r"""|stdbuf|watch|command|builtin)\s+(?:-\S+\s+|\S+\s+)*)?"""
    r"""((?:\./|/|~)[^\s;&|()]+""" + _SCRIPT_SUFFIX_PATTERN + r")"
)
_MAX_SCRIPT_BYTES = 20000


class ScopeEnforcer:
    _INFRA_HOSTS = _INFRA_HOSTS

    def __init__(self, target: str):
        self.target = target.lower().strip()
        self._domains = set()  # type: Set[str]
        self._wildcard = False
        self._parse_target()

    def _parse_target(self):
        t = self.target
        if t.startswith("*."):
            self._wildcard = True
            t = t[2:]
        t = t.replace("https://", "").replace("http://", "").rstrip("/")
        host = _normalize_host(t)
        self._domains.add(host or t)

    def add_domains(self, domains):
        # type: (Iterable[str]) -> None
        for d in domains:
            raw = d.lower().strip().replace("https://", "").replace("http://", "").rstrip("/")
            host = _normalize_host(raw)
            if host:
                self._domains.add(host)
            elif raw:
                self._domains.add(raw)

    def _is_recon_source(self, host: str) -> bool:
        h = host.lower()
        if h in RECON_ALLOWLIST:
            return True
        for domain in RECON_ALLOWLIST:
            if h.endswith("." + domain):
                return True
        return False

    def is_in_scope(self, url_or_host: str) -> bool:
        host = _normalize_host(url_or_host)
        if not host or not _is_valid_host(host):
            return False

        if host in _INFRA_HOSTS:
            return True

        if self._is_recon_source(host):
            return True

        for domain in self._domains:
            if host == domain:
                return True
            if self._wildcard and host.endswith("." + domain):
                return True

        return False

    def check_command(self, command: str, cwd: str = "") -> str:
        """Return empty string if OK, or a BLOCKED warning if the command targets out-of-scope hosts.

        The *entire* command text is scanned for URLs.  There is no
        "local command" fast path and no per-segment bypass: loops,
        conditionals, heredocs, command substitutions, variable assignments,
        generated shell scripts and background jobs are all inspected.
        Every URL hostname found anywhere in the command must normalise into
        the immutable target scope (or the recon-source allowlist / local
        infrastructure).  Quoted and payload positions are checked too, so a
        URL cannot be smuggled through a header, data flag or script body.
        This is deliberately stricter than the old payload-stripping
        behaviour: out-of-scope payload URLs (CORS Origin values, SSRF
        metadata hosts, XML namespaces...) are blocked in shell commands and
        must go through the HTTP/Burp tools instead.
        """
        if not command:
            return ""

        warning = self._check_command_text(command)
        if warning:
            return warning

        # Shell script files referenced by the command are scanned as well
        # (`bash /tmp/probe.sh`).  Only the first level is followed.
        for script_text in iter_referenced_script_texts(command, cwd):
            warning = self._check_command_text(script_text)
            if warning:
                return warning

        return ""

    def _check_command_text(self, command: str) -> str:
        for variant in _scan_variants(command):
            for match in _URL_RE.finditer(variant):
                warning = self._check_url_target(match.group(0))
                if warning:
                    return warning
            for match in _SCHEME_RELATIVE_RE.finditer(variant):
                host = match.group("host").strip().lower().rstrip(".")
                if not self.is_in_scope(host):
                    return (
                        "BLOCKED: Command targets out-of-scope host '%s'. Target scope: %s"
                        % (host, self.target)
                    )
        return ""

    def _check_url_target(self, url: str) -> str:
        try:
            hosts = _hosts_from_url(url)
        except ValueError:
            return (
                "BLOCKED: Command contains a URL that cannot be parsed safely (%s). "
                "Target scope: %s" % (_shorten(url), self.target)
            )
        for host in hosts:
            if not _is_valid_host(host):
                return (
                    "BLOCKED: Command contains a URL with an unverifiable hostname '%s' (%s). "
                    "Target scope: %s" % (host or "?", _shorten(url), self.target)
                )
            if not self.is_in_scope(host):
                return (
                    "BLOCKED: Command targets out-of-scope host '%s'. Target scope: %s"
                    % (host, self.target)
                )
        return ""


def _shorten(text: str, limit: int = 160) -> str:
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit - 3] + "..."


def _normalize_host(value: str) -> str:
    """Normalise a URL or host[:port] into a bare lowercase hostname.

    Returns "" when the value cannot be parsed.  Trailing DNS-root dots are
    removed and percent-escapes decoded so that equivalent spellings of an
    out-of-scope hostname compare equal to the plain form.
    """
    if not value:
        return ""
    s = value.strip()
    if not s:
        return ""
    lowered = s.lower()
    if lowered in _INFRA_HOSTS:
        return lowered.strip("[]")

    if "://" in s:
        probe = s
    elif s.startswith("//"):
        probe = "http:" + s
    else:
        probe = "//" + s
    try:
        parsed = urlsplit(probe)
        host = parsed.hostname or ""
    except ValueError:
        return ""
    host = unquote(host).strip().lower().rstrip(".")
    return host


def _is_valid_host(host: str) -> bool:
    if not host:
        return False
    if host in _INFRA_HOSTS:
        return True
    if ":" in host:
        return bool(_IPV6_RE.match(host))
    return bool(_HOSTNAME_RE.match(host))


def _deobfuscate_command(command: str) -> str:
    """Return a shell-dequoted/unescaped view used for URL scanning.

    Handles backslash-newline continuations, JSON-style ``\\/`` escapes,
    shell quotes/backslashes (``https://'epg.example'``) and
    percent-encoded URLs.  This is only a scan view; the original command is
    scanned as well.
    """
    text = command.replace("\\\r\n", "").replace("\\\n", "")
    # `http:/host`, `http:\\host` and friends are normalised to `http://host`.
    text = re.sub(r"(?i)\b(https?)\s*:\s*[\\/]+", r"\1://", text)
    text = text.replace("\\/", "/")
    text = text.replace("\\", "")
    text = text.replace("'", "").replace('"', "")
    text = unquote(text)
    text = re.sub(r"(?i)\b(https?)\s*:\s*[\\/]+", r"\1://", text)
    return text


def _scan_variants(command: str):
    deobfuscated = _deobfuscate_command(command)
    if deobfuscated == command:
        return [command]
    return [deobfuscated, command]


def _hosts_from_url(url: str) -> List[str]:
    """Return every hostname a URL can target, normalised.

    Raises ValueError when the URL cannot be parsed reliably; callers treat
    that as blocked.
    """
    raw = url.strip().rstrip(",;`")
    if raw.startswith("//"):
        raw = "http:" + raw
    try:
        parsed = urlsplit(raw)
    except ValueError:
        raise ValueError("invalid URL")

    scheme = (parsed.scheme or "").lower()
    if not parsed.netloc:
        if scheme in _LOCAL_URL_SCHEMES:
            return []
        raise ValueError("URL has no host")

    if "\\" in parsed.netloc:
        # Browsers treat backslashes as slashes while other clients do not;
        # the authority is ambiguous and must not be trusted.
        raise ValueError("ambiguous URL authority")

    try:
        host = parsed.hostname
        _ = parsed.port
    except ValueError:
        raise ValueError("invalid host or port")
    if not host:
        raise ValueError("URL has no host")

    hosts = [unquote(host).strip().lower().rstrip(".")]

    # Defend against authority-parser differentials: a hostname-looking
    # value hidden in the userinfo must also be in scope.
    netloc = parsed.netloc
    if "@" in netloc:
        userinfo = unquote(netloc.rsplit("@", 1)[0]).lower()
        for match in re.findall(
            r"(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}", userinfo
        ):
            if match not in hosts:
                hosts.append(match)

    return hosts


_CD_PATH_RE = re.compile(
    r"""(?:\bcd|\bpushd)\s+(?:"([^"]+)"|'([^']+)'|([^\s;&|()]+))"""
)


def _executed_script_paths(command: str):
    # type: (str) -> List[str]
    """Return script path arguments that the command appears to execute."""
    paths = []  # type: List[str]
    for variant in _scan_variants(command or ""):
        for regex in (_INTERPRETER_SCRIPT_RE, _DIRECT_SCRIPT_RE):
            for match in regex.finditer(variant):
                token = match.group(1).strip().strip("'\"")
                if token and token not in paths:
                    paths.append(token)
    return paths


def iter_referenced_script_texts(command: str, cwd: str = ""):
    """Yield the text of local shell scripts executed by a command.

    Relative paths are resolved against the caller-supplied cwd, any
    ``cd <dir>`` prefix inside the command, and finally the process cwd.
    """
    command = command or ""
    tokens = _executed_script_paths(command)
    if not tokens:
        return

    anchors = []  # type: List[str]
    for base in (cwd, os.getcwd()):
        if base and base not in anchors:
            anchors.append(base)
    bases = list(anchors)  # type: List[str]
    for match in _CD_PATH_RE.finditer(command):
        target = next((g for g in match.groups() if g), "")
        if not target or target in ("-", "~"):
            continue
        target = os.path.expanduser(target)
        if os.path.isabs(target):
            if target not in bases:
                bases.append(target)
            continue
        for anchor in anchors:
            candidate = os.path.normpath(os.path.join(anchor, target))
            if candidate not in bases:
                bases.append(candidate)

    seen = set()  # type: Set[str]
    for token in tokens:
        expanded = os.path.expanduser(token)
        for base in ([""] if os.path.isabs(expanded) else bases):
            path = expanded if not base else os.path.join(base, expanded)
            try:
                real = os.path.realpath(path)
            except OSError:
                continue
            if real in seen:
                continue
            seen.add(real)
            try:
                if not os.path.isfile(real):
                    continue
                with open(real, "r", errors="replace") as handle:
                    yield handle.read(_MAX_SCRIPT_BYTES)
                break
            except OSError:
                continue
