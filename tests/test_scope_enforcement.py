import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from hackbot.tools.registry import _wrap_shell_with_scope
from hackbot.tools.scope import ScopeEnforcer
from hackbot.tools.shell import (
    _check_banned_http_cmd,
    _check_blocked_commands,
    _run_command,
    _run_command_bg,
    get_shell_tools,
)


OUT_OF_SCOPE_URL = "https://epg.newworldtv.com/services/program/json"
IN_SCOPE_URL = "https://app.mtn.com/api/v1"


class ScopeEnforcerBaselineTests(unittest.TestCase):
    """Existing ScopeEnforcer unit behaviour that must be preserved."""

    def test_wildcard_scope_matches_target_and_subdomains_only(self):
        wildcard = ScopeEnforcer("*.mtn.com")
        self.assertTrue(wildcard.is_in_scope("mtn.com"))
        self.assertTrue(wildcard.is_in_scope("app.mtn.com"))
        self.assertTrue(wildcard.is_in_scope("https://a.b.mtn.com/path"))
        self.assertFalse(wildcard.is_in_scope("evil.example"))
        self.assertFalse(wildcard.is_in_scope("mtn.com.evil.example"))
        self.assertFalse(wildcard.is_in_scope("notmtn.com"))

    def test_exact_scope_does_not_match_subdomains(self):
        exact = ScopeEnforcer("app.mtn.com")
        self.assertTrue(exact.is_in_scope("app.mtn.com"))
        self.assertTrue(exact.is_in_scope("https://app.mtn.com/api"))
        self.assertFalse(exact.is_in_scope("other.app.mtn.com"))
        self.assertFalse(exact.is_in_scope("mtn.com"))

    def test_recon_allowlist_and_loopback_remain_in_scope(self):
        enforcer = ScopeEnforcer("*.mtn.com")
        for host in ("crt.sh", "sub.crt.sh", "api.github.com", "urlscan.io"):
            self.assertTrue(enforcer.is_in_scope(host), host)
        self.assertTrue(enforcer.is_in_scope("http://127.0.0.1:8080/"))
        self.assertTrue(enforcer.is_in_scope("http://localhost:3000/"))
        self.assertEqual(
            enforcer.check_command("curl -s https://crt.sh/?q=%25.mtn.com"), ""
        )
        self.assertEqual(
            enforcer.check_command("curl -s http://127.0.0.1:8080/health"), ""
        )

    def test_add_domains_extends_scope(self):
        enforcer = ScopeEnforcer("*.mtn.com")
        self.assertFalse(enforcer.is_in_scope("extra.example"))
        enforcer.add_domains({"extra.example"})
        self.assertTrue(enforcer.is_in_scope("extra.example"))
        self.assertTrue(enforcer.is_in_scope("sub.extra.example"))

    def test_hostnames_are_normalised(self):
        enforcer = ScopeEnforcer("*.mtn.com")
        self.assertTrue(enforcer.is_in_scope("https://APP.MTN.COM./path"))
        self.assertTrue(enforcer.is_in_scope("app.mtn.com:8443"))
        self.assertTrue(enforcer.is_in_scope("https://user:pass@app.mtn.com/"))

    def test_in_scope_commands_are_allowed(self):
        enforcer = ScopeEnforcer("*.mtn.com")
        allowed = [
            "curl -s %s" % IN_SCOPE_URL,
            "for u in https://a.mtn.com/ https://b.mtn.com/; do echo $u; done",
            "ffuf -u https://app.mtn.com/FUZZ -w wordlist.txt",
            "echo hello world",
            "grep -rn endpoint work/notes.md",
            "python3 -c 'print(1)'",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "scan.sh")
            allowed.append(
                "cat > %s <<'EOF'\nffuf -u https://app.mtn.com/FUZZ -w words.txt\nEOF\nbash %s"
                % (script, script)
            )
            for command in allowed:
                self.assertEqual(enforcer.check_command(command), "", command)


class OutOfScopeCommandTests(unittest.TestCase):
    def setUp(self):
        self.enforcer = ScopeEnforcer("*.mtn.com")

    def test_direct_out_of_scope_curl_is_blocked(self):
        warning = self.enforcer.check_command("curl -s %s" % OUT_OF_SCOPE_URL)
        self.assertIn("BLOCKED", warning)
        self.assertIn("epg.newworldtv.com", warning)

    def test_out_of_scope_url_in_quoted_payload_is_blocked(self):
        warning = self.enforcer.check_command(
            "curl -s -H 'Origin: https://evil.example' https://app.mtn.com/api"
        )
        self.assertIn("BLOCKED", warning)
        self.assertIn("evil.example", warning)

    def test_normalised_out_of_scope_spellings_are_blocked(self):
        variants = [
            "curl -s https://EPG.NEWWORLDTV.COM./services/program/json",
            "curl -s https://epg.newworldtv.com:8443/services/program/json",
            "curl -s https://user:pass@epg.newworldtv.com/services/program/json",
            "curl -s 'https://epg.newworldtv.com/services/program/json'",
            "curl -s https://'epg.newworldtv.com'/services/program/json",
            "curl -s https:\\/\\/epg.newworldtv.com/services/program/json",
            "curl -s https://epg.newworldtv.com%2F@mtn.com/services/program/json",
            "curl -s https://mtn.com@epg.newworldtv.com/services/program/json",
        ]
        for command in variants:
            self.assertIn("BLOCKED", self.enforcer.check_command(command), command)

    def test_dynamic_hostname_expansion_is_blocked(self):
        for command in (
            "curl -s https://$HOST/services/program/json",
            "curl -s https://${HOST}/services/program/json",
            "curl -s https://epg.$(echo newworldtv).com/services/program/json",
        ):
            self.assertIn("BLOCKED", self.enforcer.check_command(command), command)

    def test_scheme_relative_url_is_blocked(self):
        self.assertIn("BLOCKED", self.enforcer.check_command("curl //epg.newworldtv.com/x"))


class ShellControlFlowBypassTests(unittest.TestCase):
    """The live bypass: control flow/heredocs/substitutions hid URLs from the scope check."""

    def setUp(self):
        self.enforcer = ScopeEnforcer("*.mtn.com")

    def _blocked(self, command):
        warning = self.enforcer.check_command(command)
        self.assertTrue(warning, "expected BLOCKED, got: %r" % (command,))
        self.assertIn("BLOCKED", warning)
        return warning

    def test_for_loop_bypass_is_blocked(self):
        # Exact reproduction from CODE_ASSESSMENT.md §3.1 / SCAN_MONITOR_NOTES.
        command = (
            "for u in %s; do curl -s $u; done" % OUT_OF_SCOPE_URL
        )
        self._blocked(command)

    def test_while_loop_bypass_is_blocked(self):
        self._blocked(
            'while read u; do curl -s "$u"; done <<< "%s"' % OUT_OF_SCOPE_URL
        )

    def test_variable_assignment_then_loop_is_blocked(self):
        commands = [
            "u=%s; for x in $u; do curl -s \"$x\"; done" % OUT_OF_SCOPE_URL,
            "URL=%s; for u in $URL; do wget -qO- $u; done" % OUT_OF_SCOPE_URL,
            "TARGET='%s'\nfor i in 1 2; do echo $TARGET; done" % OUT_OF_SCOPE_URL,
        ]
        for command in commands:
            self._blocked(command)

    def test_variable_assignment_then_direct_use_is_blocked(self):
        self._blocked('URL=%s; curl -s "$URL"' % OUT_OF_SCOPE_URL)

    def test_heredoc_generated_script_is_blocked(self):
        command = (
            "cat > /tmp/probe1.sh <<'EOF'\n"
            "for u in %s; do\n"
            "  curl -s \"$u\"\n"
            "done\n"
            "EOF\n"
            "bash /tmp/probe1.sh" % OUT_OF_SCOPE_URL
        )
        self._blocked(command)

    def test_heredoc_piped_to_shell_is_blocked(self):
        command = "bash <<'EOF'\ncurl -s %s\nEOF" % OUT_OF_SCOPE_URL
        self._blocked(command)

    def test_command_substitution_is_blocked(self):
        self._blocked("echo $(curl -s %s)" % OUT_OF_SCOPE_URL)
        self._blocked('echo "$(curl -s %s)"' % OUT_OF_SCOPE_URL)

    def test_backtick_substitution_is_blocked(self):
        self._blocked("echo `curl -s %s`" % OUT_OF_SCOPE_URL)

    def test_background_command_is_blocked(self):
        self._blocked("curl -s %s &" % OUT_OF_SCOPE_URL)
        self._blocked("wget -qO- %s &" % OUT_OF_SCOPE_URL)

    def test_nested_shell_c_is_blocked(self):
        self._blocked("sh -c 'curl -s %s'" % OUT_OF_SCOPE_URL)
        self._blocked('bash -lc "for u in %s; do curl -s $u; done"' % OUT_OF_SCOPE_URL)

    def test_inline_python_script_is_blocked(self):
        self._blocked(
            "python3 -c \"import requests; requests.get('%s')\"" % OUT_OF_SCOPE_URL
        )

    def test_referenced_shell_script_file_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "probe1.sh")
            with open(script, "w") as handle:
                handle.write(
                    "#!/bin/sh\nfor u in %s; do curl -s \"$u\"; done\n" % OUT_OF_SCOPE_URL
                )
            self._blocked("bash %s" % script)
            # Relative path resolution honours the cwd passed by the caller.
            warning = self.enforcer.check_command("bash probe1.sh", cwd=tmp)
            self.assertIn("BLOCKED", warning)
            # ...and a `cd` prefix inside the command.
            warning = self.enforcer.check_command("cd %s && bash probe1.sh" % tmp)
            self.assertIn("BLOCKED", warning)

    def test_in_scope_control_flow_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "scan.sh")
            allowed = [
                "for u in https://a.mtn.com/ https://b.mtn.com/; do echo $u; done",
                "cat > %s <<'EOF'\ncurl -s https://app.mtn.com/api\nEOF\nbash %s"
                % (script, script),
                "echo $(curl -s https://app.mtn.com/api)",
                "curl -s https://app.mtn.com/api &",
            ]
        for command in allowed:
            self.assertEqual(self.enforcer.check_command(command), "", command)

    def test_variable_host_expansion_is_not_assumed_in_scope(self):
        # A hostname assembled from a variable cannot be verified statically,
        # so even a loop over a base domain that looks in-scope is blocked.
        self._blocked("for h in a b; do curl -s https://$h.mtn.com/; done")

    def test_non_executing_script_reference_does_not_block_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "probe1.sh")
            with open(script, "w") as handle:
                handle.write("#!/bin/sh\ncurl -s %s\n" % OUT_OF_SCOPE_URL)
            for command in (
                "cat %s" % script,
                "ls -la %s" % script,
                "rm -f %s" % script,
            ):
                self.assertEqual(self.enforcer.check_command(command), "", command)
                self.assertIsNone(_check_banned_http_cmd(command))
            self.assertIn("BLOCKED", self.enforcer.check_command("bash %s" % script))


class BannedHttpCommandDetectionTests(unittest.TestCase):
    def test_direct_curl_and_wget_detected(self):
        self.assertEqual(_check_banned_http_cmd("curl -s https://app.mtn.com/x"), "curl")
        self.assertEqual(_check_banned_http_cmd("wget -qO- https://app.mtn.com/x"), "wget")
        self.assertEqual(
            _check_banned_http_cmd("/usr/bin/curl -s https://app.mtn.com/x"), "curl"
        )

    def test_for_loop_curl_detected(self):
        command = "for u in %s; do curl -s \"$u\"; done" % OUT_OF_SCOPE_URL
        self.assertEqual(_check_banned_http_cmd(command), "curl")

    def test_variable_assignment_then_loop_detected(self):
        command = "u=%s; for x in $u; do curl -s \"$x\"; done" % OUT_OF_SCOPE_URL
        self.assertEqual(_check_banned_http_cmd(command), "curl")

    def test_heredoc_script_detected(self):
        command = (
            "cat > /tmp/probe1.sh <<'EOF'\n"
            "for u in %s; do\n"
            "  curl -s \"$u\"\n"
            "done\n"
            "EOF\n"
            "bash /tmp/probe1.sh" % OUT_OF_SCOPE_URL
        )
        self.assertEqual(_check_banned_http_cmd(command), "curl")

    def test_command_substitution_detected(self):
        self.assertEqual(
            _check_banned_http_cmd("echo $(curl -s %s)" % OUT_OF_SCOPE_URL), "curl"
        )
        self.assertEqual(
            _check_banned_http_cmd('echo "$(curl -s %s)"' % OUT_OF_SCOPE_URL), "curl"
        )
        self.assertEqual(
            _check_banned_http_cmd("echo `wget -qO- %s`" % OUT_OF_SCOPE_URL), "wget"
        )

    def test_background_command_detected(self):
        self.assertEqual(_check_banned_http_cmd("wget -qO- %s &" % OUT_OF_SCOPE_URL), "wget")
        self.assertEqual(_check_banned_http_cmd("curl -s %s &" % OUT_OF_SCOPE_URL), "curl")

    def test_nested_shell_script_detected(self):
        self.assertEqual(
            _check_banned_http_cmd("sh -c 'curl -s %s'" % OUT_OF_SCOPE_URL), "curl"
        )
        self.assertEqual(
            _check_banned_http_cmd('bash -lc "wget %s"' % OUT_OF_SCOPE_URL), "wget"
        )

    def test_wrapped_and_obfuscated_names_detected(self):
        commands = [
            "FOO=bar curl -s https://app.mtn.com/x",
            "sudo -u root curl -s https://app.mtn.com/x",
            "timeout 30 curl -s https://app.mtn.com/x",
            "timeout -k 5 30 wget https://app.mtn.com/x",
            "env -i PATH=/x curl -s https://app.mtn.com/x",
            "xargs -n 1 curl < urls.txt",
            "nohup curl https://app.mtn.com/x &",
            "if curl -s https://app.mtn.com/x; then echo ok; fi",
            "c'u'rl -s https://app.mtn.com/x",
            "c\\url -s https://app.mtn.com/x",
            '"curl" -s https://app.mtn.com/x',
            "C=curl; $C https://app.mtn.com/x",
        ]
        for command in commands:
            self.assertIn(_check_banned_http_cmd(command), ("curl", "wget"), command)

    def test_http_and_httpie_in_loops_detected(self):
        self.assertEqual(
            _check_banned_http_cmd(
                "for m in GET POST; do http $m https://app.mtn.com/x; done"
            ),
            "http",
        )
        self.assertEqual(
            _check_banned_http_cmd(
                "for m in GET POST; do httpie $m https://app.mtn.com/x; done"
            ),
            "httpie",
        )

    def test_legitimate_in_scope_scan_commands_are_clean(self):
        clean = [
            "echo hello world",
            "ffuf -u https://app.mtn.com/FUZZ -w wordlist.txt",
            "httpx -l subdomains.txt -sc -td -title -json -o subdomains_live.json",
            "subfinder -d mtn.com -silent",
            "nmap -sV -p 443 app.mtn.com",
            "nmap --script http-title app.mtn.com",
            "python3 -c 'print(1)'",
            "python3 -c 'import http.client'",
            "ffuf -u https://curl.example.com/FUZZ -w wordlist.txt",
        ]
        for command in clean:
            self.assertIsNone(_check_banned_http_cmd(command), command)

    def test_referenced_shell_script_file_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "probe1.sh")
            with open(script, "w") as handle:
                handle.write("#!/bin/sh\nfor u in %s; do curl -s \"$u\"; done\n" % OUT_OF_SCOPE_URL)
            self.assertEqual(_check_banned_http_cmd("bash %s" % script), "curl")
            self.assertEqual(_check_banned_http_cmd("bash probe1.sh", cwd=tmp), "curl")
            self.assertEqual(
                _check_banned_http_cmd("cd %s && bash probe1.sh" % tmp), "curl"
            )


class ExecutionIntegrationTests(unittest.TestCase):
    def test_run_command_blocks_loop_before_subprocess(self):
        command = "for u in %s; do curl -s \"$u\"; done" % OUT_OF_SCOPE_URL
        with patch("hackbot.tools.shell.subprocess.run") as run:
            result = _run_command(command, no_proxy=True, burp_proxy="")
        self.assertIn("BLOCKED", result.get("error", ""))
        self.assertEqual(result.get("returncode"), -1)
        run.assert_not_called()

    def test_run_command_bg_blocks_loop_before_popen(self):
        command = "u=%s; for x in $u; do curl -s $x; done" % OUT_OF_SCOPE_URL
        with patch("hackbot.tools.shell.subprocess.Popen") as popen:
            result = _run_command_bg(command, no_proxy=True, burp_proxy="")
        self.assertIn("BLOCKED", result.get("error", ""))
        popen.assert_not_called()

    def test_scope_wrapper_blocks_control_flow_before_subprocess(self):
        enforcer = ScopeEnforcer("*.mtn.com")
        tools = {
            tool.name: tool
            for tool in _wrap_shell_with_scope(get_shell_tools(scope="*.mtn.com"), enforcer)
        }
        command = "cat > /tmp/probe1.sh <<'EOF'\nfor u in %s; do curl -s \"$u\"; done\nEOF\nbash /tmp/probe1.sh" % OUT_OF_SCOPE_URL
        with patch("hackbot.tools.shell.subprocess.run") as run:
            result = tools["run_command"].handler(command=command)
        self.assertIn("BLOCKED", result.get("error", ""))
        run.assert_not_called()

        with patch("hackbot.tools.shell.subprocess.run") as run:
            result = tools["run_command_background"].handler(command="curl -s %s &" % OUT_OF_SCOPE_URL)
        self.assertIn("BLOCKED", result.get("error", ""))
        run.assert_not_called()

    def test_scope_wrapper_allows_in_scope_command(self):
        enforcer = ScopeEnforcer("*.mtn.com")
        tools = {
            tool.name: tool
            for tool in _wrap_shell_with_scope(get_shell_tools(scope="*.mtn.com"), enforcer)
        }
        completed = SimpleNamespace(returncode=0, stdout="ok\n", stderr="")
        with patch("hackbot.tools.shell.subprocess.run", return_value=completed) as run:
            result = tools["run_command"].handler(
                command="echo https://app.mtn.com/api", no_proxy=True
            )
        self.assertNotIn("error", result)
        self.assertEqual(result.get("stdout"), "ok\n")
        run.assert_called_once()

    def test_blocked_commands_detects_nested_binary(self):
        self.assertEqual(
            _check_blocked_commands(
                "for u in https://app.mtn.com; do sqlmap -u $u --batch; done",
                ["sqlmap", "nuclei"],
            ),
            "sqlmap",
        )
        self.assertEqual(
            _check_blocked_commands(
                "cat > /tmp/x.sh <<'EOF'\nnuclei -u https://app.mtn.com\nEOF\nbash /tmp/x.sh",
                ["sqlmap", "nuclei"],
            ),
            "nuclei",
        )
        self.assertIsNone(
            _check_blocked_commands("echo sqlmap is the blocked binary", ["sqlmap"])
        )


if __name__ == "__main__":
    unittest.main()
