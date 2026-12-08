#!/usr/bin/env python3
"""guards/tests/mcp-server.test.py — the plugin's MCP `scan` tool (mcp/server.py).

The tool runs the bundled scanner locally; no service. Every outcome that is not
a real scan result must come back as {"error": ...} and never as something that
looks clean. All values are fabricated at run time.

  python3 guards/tests/mcp-server.test.py
  MCP_SERVER_PATH=/path/to/other/server.py python3 ...   # negative control

Needs `mcp>=2` (CI installs it). Where they are missing, a local
run prints a skip; with CI=true it fails instead.
"""

import asyncio
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PATH = os.environ.get("MCP_SERVER_PATH") or os.path.join(HERE, "..", "mcp", "server.py")

try:
    spec = importlib.util.spec_from_file_location("guards_mcp_server", PATH)
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)
except ImportError as exc:
    if os.environ.get("CI"):
        sys.exit(f"FAIL: cannot import the MCP server's dependencies in CI: {exc}")
    print(f"skip: {exc} (needs mcp>=2)")
    sys.exit(0)

VAL = "Tq7vN2xLm9Kd4RzP8wYb"  # fabricated here, never a real credential


def run(coro):
    return asyncio.run(coro)


class ScanTool(unittest.TestCase):
    """scan() runs the bundled scanner locally: secrets only, and never a false clean."""

    def assertError(self, result):
        self.assertIsInstance(result, dict)
        self.assertIn("error", result)
        self.assertNotIn("findings", result)
        self.assertNotIn("redacted_text", result)

    def test_clean_text_is_clean(self):
        result = server.scan("hello there")
        self.assertEqual(
            result["findings"],
            [{"type": "secret", "verdict": "clean", "reason_code": None, "detail": {}}],
        )
        self.assertEqual(result["redacted_text"].rstrip("\n"), "hello there")

    def test_a_secret_is_found_and_redacted(self):
        result = server.scan(f"x DB_PASSWORD={VAL} y")
        (finding,) = result["findings"]
        self.assertEqual(finding["type"], "secret")
        self.assertEqual(finding["verdict"], "found")
        self.assertTrue(finding["reason_code"])
        self.assertTrue(all(c.startswith("SECRET_") for c in finding["reason_code"]))
        self.assertNotIn(VAL, json.dumps(result))
        self.assertIn("REDACTED", result["redacted_text"])
        self.assertEqual(finding["detail"]["redacted_text"], result["redacted_text"])

    def test_only_the_secret_axis_is_reported(self):
        result = server.scan(f"mail jane@example.invalid DB_PASSWORD={VAL}")
        self.assertEqual([f["type"] for f in result["findings"]], ["secret"])

    def test_no_scanner_is_an_error_not_clean(self):
        real = server.guards_tools.SCAN_SH
        server.guards_tools.SCAN_SH = os.path.join(
            tempfile.gettempdir(), "no-such-scan.sh"
        )
        try:
            self.assertError(server.scan(f"DB_PASSWORD={VAL}"))
        finally:
            server.guards_tools.SCAN_SH = real

    def test_text_over_the_limit_is_an_error_and_is_not_scanned(self):
        result = server.scan("a" * (server.guards_tools.MAX_TEXT + 1))
        self.assertError(result)
        self.assertIn("nothing was scanned", result["error"])

    def test_makes_no_network_call(self):
        # the server no longer imports an HTTP client at all
        self.assertFalse(hasattr(server, "httpx"))
        self.assertFalse(hasattr(server, "GUARDS_ENDPOINT"))

    def test_result_is_json_serializable(self):
        for text in (
            "hello",
            f"DB_PASSWORD={VAL}",
            "a" * (server.guards_tools.MAX_TEXT + 1),
        ):
            json.dumps(server.scan(text))


GUIDE_URIS = [
    "guards://guide/publishing",
    "guards://guide/false-positives",
    "guards://guide/hooks",
    "guards://guide/diagnosing-a-block",
]


class Instructions(unittest.TestCase):
    """The server instructions land in the agent's system prompt: short, and carrying the three rules."""

    def test_short_enough_for_a_system_prompt(self):
        self.assertLessEqual(len(server.INSTRUCTIONS.split()), 150)
        self.assertEqual(server.mcp.instructions, server.INSTRUCTIONS)

    def test_carries_the_rules_and_the_pointers(self):
        text = server.INSTRUCTIONS
        for needle in (
            "guards:synthetic",
            "SAME line",
            "staged diff",
            "Never put a real credential",
            "Never disable",
            "false positive",
            "check_before_publish",
        ):
            self.assertIn(needle, text)
        for uri in GUIDE_URIS:
            self.assertIn(uri, text)

    def test_reaches_a_client_over_stdio(self):
        try:
            from mcp import ClientSession, StdioServerParameters
            from mcp.client.stdio import stdio_client
        except ImportError as exc:  # pragma: no cover
            self.skipTest(f"mcp client not importable: {exc}")

        async def go():
            params = StdioServerParameters(
                command=sys.executable,
                args=[PATH],
                env={**os.environ},
            )
            async with stdio_client(params) as (r, w), ClientSession(r, w) as session:
                init = await session.initialize()
                uris = [str(x.uri) for x in (await session.list_resources()).resources]
                tools = [t.name for t in (await session.list_tools()).tools]
                return init.instructions, uris, tools

        instructions, uris, tools = asyncio.run(asyncio.wait_for(go(), 60))
        self.assertEqual(instructions, server.INSTRUCTIONS)
        self.assertEqual(sorted(uris), sorted(GUIDE_URIS))
        self.assertIn("check_before_publish", tools)
        self.assertIn("scan", tools)


class Resources(unittest.TestCase):
    def read(self, uri):
        parts = run(server.mcp.read_resource(uri))
        return "".join(p.content for p in parts)

    def test_the_four_guides_are_listed(self):
        listed = [str(r.uri) for r in run(server.mcp.list_resources())]
        self.assertEqual(sorted(listed), sorted(GUIDE_URIS))

    def test_each_guide_reads_as_nonempty_markdown(self):
        for uri in GUIDE_URIS:
            text = self.read(uri)
            self.assertTrue(text.startswith("# "), uri)
            self.assertGreater(len(text), 500, uri)

    def test_the_marker_scope_is_stated_in_the_false_positive_guide(self):
        text = self.read("guards://guide/false-positives")
        for needle in (
            "guards:synthetic",
            "SAME line",
            "ONLY the added lines of the staged diff of a git commit",
            "-m message",
            "--body-file",
            "STARTED",
            "does nothing",
        ):
            self.assertIn(needle, text)

    def test_the_publishing_guide_matches_the_hook_defaults(self):
        text = self.read("guards://guide/publishing")
        for needle in (
            "512 KB",
            "git commit",
            "gh api",
            "auto, bypassPermissions and dontAsk",
            "check_before_publish",
        ):
            self.assertIn(needle, text)

    def test_the_hooks_guide_and_the_agents_guide_teach_the_outbound_safe_forms(self):
        guide = self.read("guards://guide/hooks")
        agents_path = os.path.join(HERE, "..", "..", "docs", "AGENTS-GUIDE.md")
        with open(agents_path) as fh:
            agents = fh.read()
        self.assertIn("outbound-guard", guide)
        self.assertIn("guards://guide/hooks", server.INSTRUCTIONS)
        # The same four forms and two caveats in both places. Each form has a
        # case in outbound-safeforms.test.sh; the caveats are measured there too.
        for needle in (
            "curl -K <file>",
            "--netrc-file <file>",
            "curl -H @headers.txt",
            "curl -d @-",
            "shows it to other users",
            "curl -v",
        ):
            self.assertIn(needle, guide, f"hooks guide lacks: {needle}")
            self.assertIn(needle, agents, f"AGENTS-GUIDE.md lacks: {needle}")

    def test_the_guides_do_not_trip_the_scanner_themselves(self):
        scan_sh = os.path.join(HERE, "..", "vendor", "secret-guard-core", "scan.sh")
        for uri in GUIDE_URIS + [None]:
            text = server.INSTRUCTIONS if uri is None else self.read(uri)
            out = subprocess.run(
                ["bash", scan_sh],
                input=text,
                capture_output=True,
                text=True,
                env={**os.environ},
                check=False,
            ).stdout
            self.assertEqual(
                out,
                text,
                f"the scanner would redact part of {uri or 'the instructions'}",
            )


FAKE = "Zq8xK2mNp4LwTd9v"  # guards:synthetic


@unittest.skipUnless(
    shutil.which("bash") and shutil.which("jq") and shutil.which("git"),
    "needs bash, jq and git",
)
class CheckBeforePublish(unittest.TestCase):
    """The real publish-guard.sh, run through the tool, in throwaway repositories."""

    def setUp(self):
        self._env = dict(os.environ)
        os.environ["GUARDS_ENDPOINT"] = (
            "http://127.0.0.1:1"  # hermetic: no service, the local scanner runs
        )
        os.environ.pop("GUARDS_ALLOW_PUBLISH_SECRETS", None)
        os.environ.pop("GUARDS_PUBLISH_GUARD_HOOK", None)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(self._restore)

    def _restore(self):
        os.environ.clear()
        os.environ.update(self._env)

    def repo(self, name="repo"):
        d = os.path.join(self.tmp, name)
        os.makedirs(d)

        def git(*a):
            return subprocess.run(["git", "-C", d, *a], check=True, capture_output=True)

        git("init", "-q", ".")
        git("config", "user.email", "t@example.invalid")
        git("config", "user.name", "t")
        with open(os.path.join(d, "README.md"), "w") as f:
            f.write("base\n")
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        return d, git

    def assertNoValue(self, result):
        self.assertNotIn(FAKE, json.dumps(result))

    def test_text_with_a_credential_is_denied_with_the_line_located_and_redacted(self):
        text = f"Steps to reproduce\nDB_PASSWORD={FAKE}\nthen it failed"
        result = server.check_before_publish(text, kind="text")
        self.assertEqual(result["decision"], "deny")
        self.assertTrue(result["inspected"])
        self.assertIn(
            "your text, line 2: DB_PASSWORD=***REDACTED:SECRET***",
            result["explanation"],
        )
        self.assertIn("guards:synthetic", result["explanation"])
        self.assertNoValue(result)

    def test_clean_text_is_allowed_and_marked_inspected(self):
        result = server.check_before_publish(
            "The login flow fails after the token expires."
        )
        self.assertEqual(result["decision"], "allow")
        self.assertTrue(result["inspected"])
        self.assertIn("from your text", result["explanation"])

    def test_a_body_only_check_says_the_title_and_labels_were_not_checked(self):
        # coordination#131: the body is clean, the real command's title is not. A body-only check passes, so it must
        # say what it did not look at; the same title passed as a command is denied.
        title = f"DB_PASSWORD={FAKE}"
        body = "The login flow fails after the token expires."
        for kind in ("auto", "text"):
            result = server.check_before_publish(body, kind=kind)
            self.assertEqual(result["decision"], "allow")
            self.assertIn("note", result)
            self.assertIn("title", result["note"])
            self.assertIn("labels", result["note"])
            self.assertIn("kind=command", result["note"])
        full = server.check_before_publish(
            f"gh issue create -R o/r --title '{title}' --body 'x'", kind="command"
        )
        self.assertEqual(full["decision"], "deny")
        self.assertNotIn("note", full)
        self.assertNoValue(full)

    def test_a_text_that_is_denied_also_carries_the_note(self):
        result = server.check_before_publish(f"DB_PASSWORD={FAKE}", kind="text")
        self.assertEqual(result["decision"], "deny")
        self.assertIn("title", result["note"])

    def test_the_guidance_points_at_the_full_command(self):
        doc = server.check_before_publish.__doc__
        self.assertIn('kind="command"', doc)
        self.assertIn("NOT checked", doc)
        self.assertIn("FULL command", server.INSTRUCTIONS)
        self.assertIn("kind=command", server.GUIDE_PUBLISHING)

    def test_the_marker_does_not_excuse_text(self):
        result = server.check_before_publish(
            f"DB_PASSWORD={FAKE} # guards:synthetic", kind="text"
        )
        self.assertEqual(result["decision"], "deny")
        self.assertNoValue(result)

    def test_a_command_that_is_not_a_publish_is_allowed_but_not_inspected(self):
        result = server.check_before_publish("ls -la", kind="command")
        self.assertEqual(result["decision"], "allow")
        self.assertFalse(result["inspected"])

    def test_a_commit_is_checked_against_the_staged_diff_of_the_given_directory(self):
        d, git = self.repo()
        os.makedirs(os.path.join(d, "src"))
        with open(os.path.join(d, "src", "cfg.ts"), "w") as f:
            f.write(f'a = 1\ndb_password: "{FAKE}"\n')
        git("add", "-A")
        result = server.check_before_publish('git commit -m "add cfg"', cwd=d)
        self.assertEqual(result["decision"], "deny")
        self.assertIn(
            'the staged diff, file src/cfg.ts, line 2: db_password: "***REDACTED:SECRET***"',
            result["explanation"],
        )
        self.assertNoValue(result)
        # the marker on the same line is honoured for the staged diff
        with open(os.path.join(d, "src", "cfg.ts"), "w") as f:
            f.write(f'a = 1\ndb_password: "{FAKE}" // guards:synthetic\n')
        git("add", "-A")
        result = server.check_before_publish('git commit -m "add cfg"', cwd=d)
        self.assertEqual(result["decision"], "allow")
        self.assertTrue(result["inspected"])

    def test_an_inline_override_does_not_change_the_answer(self):
        d, git = self.repo()
        with open(os.path.join(d, "cfg.ts"), "w") as f:
            f.write(f'db_password: "{FAKE}"\n')
        git("add", "-A")
        result = server.check_before_publish(
            "GUARDS_ALLOW_PUBLISH_SECRETS=1 git commit -m x", cwd=d
        )
        self.assertEqual(result["decision"], "deny")
        self.assertIn("does nothing", result["explanation"])
        self.assertNoValue(result)

    def test_the_session_override_is_ignored_and_reported(self):
        os.environ["GUARDS_ALLOW_PUBLISH_SECRETS"] = "1"
        result = server.check_before_publish(f"DB_PASSWORD={FAKE}", kind="text")
        self.assertEqual(result["decision"], "deny")
        self.assertIn(
            "GUARDS_ALLOW_PUBLISH_SECRETS=1 is set in this environment",
            result["explanation"],
        )
        self.assertNoValue(result)

    def test_a_private_key_never_comes_back(self):
        key = subprocess.run(
            ["openssl", "ecparam", "-genkey", "-name", "prime256v1", "-noout"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        if not key:
            self.skipTest("openssl cannot make a throwaway key")
        body = key.splitlines()[1]
        result = server.check_before_publish("Here is the key:\n" + key, kind="text")
        self.assertEqual(result["decision"], "deny")
        self.assertNotIn(body, json.dumps(result))

    def test_a_hook_that_cannot_run_is_an_error_never_an_allow(self):
        os.environ["GUARDS_PUBLISH_GUARD_HOOK"] = os.path.join(self.tmp, "missing.sh")
        result = server.check_before_publish("hello", kind="text")
        self.assertIn("error", result)
        self.assertEqual(result["decision"], "unknown")
        crash = os.path.join(self.tmp, "crash.sh")
        with open(crash, "w") as f:
            f.write("#!/usr/bin/env bash\nexit 7\n")
        os.environ["GUARDS_PUBLISH_GUARD_HOOK"] = crash
        result = server.check_before_publish("hello", kind="text")
        self.assertIn("error", result)
        self.assertEqual(result["decision"], "unknown")
        junk = os.path.join(self.tmp, "junk.sh")
        with open(junk, "w") as f:
            f.write("#!/usr/bin/env bash\necho 'not json'\n")
        os.environ["GUARDS_PUBLISH_GUARD_HOOK"] = junk
        result = server.check_before_publish("hello", kind="text")
        self.assertIn("error", result)
        self.assertEqual(result["decision"], "unknown")

    def test_bad_arguments_are_errors(self):
        self.assertIn("error", server.check_before_publish("   "))
        self.assertIn("error", server.check_before_publish("x", kind="nope"))
        self.assertIn(
            "error",
            server.check_before_publish("x", cwd=os.path.join(self.tmp, "no-such-dir")),
        )

    def test_the_result_is_json_serializable(self):
        json.dumps(server.check_before_publish(f"DB_PASSWORD={FAKE}", kind="text"))


if __name__ == "__main__":
    unittest.main(verbosity=0)
