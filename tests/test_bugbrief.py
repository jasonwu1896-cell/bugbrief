import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from bugbrief import cli, collect  # noqa: E402
from bugbrief.redact import Redactor  # noqa: E402
from bugbrief.report import _fence  # noqa: E402


def scrub(text, home="/Users/jasonwu", hostname="jasons-mbp"):
    return Redactor(home=home, hostname=hostname).redact(text)


class RedactSecrets(unittest.TestCase):
    def assertGone(self, text, secret):
        self.assertNotIn(secret, scrub(text))

    def test_vendor_tokens(self):
        for secret in ("ghp_abcdefghijklmnopqrstuvwxyz0123456789",
                       "github_pat_11ABCDEFG0abcdefghijkl_mnopqrstuv",
                       "AKIAIOSFODNN7EXAMPLE",
                       "sk-proj-abcdefghijklmnop1234",
                       "xoxb-123456789012-abcdefghij",
                       "sk_live_abcdefghijklmnop1234",
                       "npm_abcdefghijklmnopqrstuvwxyz0123456789"):
            with self.subTest(secret=secret):
                self.assertGone("value is " + secret + " here", secret)

    def test_jwt(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abc_DEF-123"
        self.assertGone("token " + jwt, jwt)

    def test_bearer_header(self):
        self.assertGone("Authorization: Bearer abcdef1234567890XYZ", "abcdef1234567890XYZ")

    def test_url_credentials(self):
        out = scrub("git clone https://alice:hunter2@github.com/org/repo.git")
        self.assertNotIn("hunter2", out)
        self.assertNotIn("alice", out)
        self.assertIn("github.com/org/repo.git", out)

    def test_key_value_forms(self):
        for text, secret in (("password=hunter2", "hunter2"),
                             ("password: hunter2", "hunter2"),
                             ('"api_key": "abc123"', "abc123"),
                             ("DB_PASSWORD='p@ss w0rd'", "w0rd"),
                             ("export OPENAI_API_KEY=abc123xyz", "abc123xyz")):
            with self.subTest(text=text):
                self.assertGone(text, secret)

    def test_cli_flags(self):
        out = scrub("tool --password hunter2 --token=abc123def")
        self.assertNotIn("hunter2", out)
        self.assertNotIn("abc123def", out)

    def test_private_key_block(self):
        pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\nxyz\n-----END RSA PRIVATE KEY-----"
        self.assertEqual(scrub("before\n" + pem + "\nafter"),
                         "before\n[REDACTED PRIVATE KEY]\nafter")

    def test_truncated_private_key_block(self):
        out = scrub("log\n-----BEGIN PRIVATE KEY-----\nMIIEabc\nmore")
        self.assertNotIn("MIIEabc", out)
        self.assertTrue(out.startswith("log"))

    def test_long_mixed_token(self):
        token = "aB3" * 15
        self.assertGone("secret blob " + token, token)


class RedactIdentity(unittest.TestCase):
    def test_home_directory(self):
        self.assertEqual(scrub("File /Users/jasonwu/proj/app.py"), "File ~/proj/app.py")

    def test_other_users_paths(self):
        out = scrub("File /home/alice/app/main.py")
        self.assertNotIn("alice", out)

    def test_windows_user_path(self):
        self.assertNotIn("bob", scrub(r"C:\Users\bob\proj\x.py"))

    def test_email_and_hostname(self):
        out = scrub("jason.wu@example.com on jasons-mbp")
        self.assertNotIn("jason.wu", out)
        self.assertNotIn("jasons-mbp", out)

    def test_ip_addresses(self):
        self.assertEqual(scrub("host 10.0.0.7 down"), "host <ip> down")
        self.assertEqual(scrub("bind 127.0.0.1"), "bind 127.0.0.1")

    def test_common_hostname_is_kept(self):
        out = Redactor(home="/x/yy", hostname="localhost").redact("connect to localhost")
        self.assertEqual(out, "connect to localhost")


class RedactKeepsUsefulText(unittest.TestCase):
    def test_version_pins_are_not_ips(self):
        for line in ("opencv-python==4.13.0.92", "pkg>=1.2.3.4", "pkg~=1.2.3.4"):
            with self.subTest(line=line):
                self.assertEqual(scrub(line), line)

    def test_package_names_containing_secret_words(self):
        self.assertEqual(scrub("SecretStorage==3.3.1"), "SecretStorage==3.3.1")
        self.assertEqual(scrub("tokenizers==0.15.0"), "tokenizers==0.15.0")

    def test_plain_traceback_survives(self):
        text = 'Traceback (most recent call last):\n  File "app.py", line 5, in <module>\nValueError: bad'
        self.assertEqual(scrub(text), text)

    def test_counts(self):
        r = Redactor(home="/Users/jasonwu", hostname="")
        r.redact("password=a token=b")
        self.assertEqual(r.total, 2)

    def test_empty_input(self):
        self.assertEqual(scrub(""), "")


class Collect(unittest.TestCase):
    def test_tail_by_lines(self):
        text, notes = collect.tail("\n".join(str(i) for i in range(200)), lines=10)
        self.assertEqual(text.splitlines()[0], "190")
        self.assertTrue(any("190 earlier lines" in n for n in notes))

    def test_tail_by_bytes(self):
        text, notes = collect.tail("x" * 100000, lines=500, max_bytes=1024)
        self.assertEqual(len(text), 1024)
        self.assertTrue(notes)

    def test_env_allowlist_ignores_secrets(self):
        os.environ["AWS_SECRET_ACCESS_KEY"] = "do-not-report"
        try:
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", collect.env_vars())
        finally:
            del os.environ["AWS_SECRET_ACCESS_KEY"]

    def test_run_command_captures_exit_and_output(self):
        result = collect.run_command([sys.executable, "-c", "print('hi'); raise SystemExit(3)"], ".", 20)
        self.assertEqual(result["exit_code"], 3)
        self.assertIn("hi", result["output"])

    def test_run_command_merges_stderr(self):
        result = collect.run_command(
            [sys.executable, "-c", "import sys; sys.stderr.write('boom')"], ".", 20)
        self.assertIn("boom", result["output"])

    def test_run_command_timeout(self):
        result = collect.run_command([sys.executable, "-c", "import time; time.sleep(30)"], ".", 1)
        self.assertTrue(result["timed_out"])

    def test_run_command_missing_executable(self):
        result = collect.run_command(["definitely-not-a-real-command-xyz"], ".", 5)
        self.assertIn("Could not start", result["error"])

    def test_read_log_missing_file(self):
        result = collect.read_log("/nonexistent/path/app.log")
        self.assertTrue(result["error"])

    def test_node_packages_ignores_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "package.json").write_text("[1, 2]")
            self.assertEqual(collect.node_packages(tmp), [])
            Path(tmp, "package.json").write_text('{"dependencies": {"left-pad": "^1.0.0"}}')
            self.assertEqual(collect.node_packages(tmp), ["left-pad@^1.0.0"])


class Report(unittest.TestCase):
    def test_fence_outgrows_backticks_in_content(self):
        self.assertEqual(_fence("plain"), "```")
        self.assertEqual(_fence("a ``` b"), "````")


class EndToEnd(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        old = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                Path("app.log").write_text(
                    "GITHUB_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
                    "db postgres://admin:s3cret@db.internal/app from 10.0.0.7\n")
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = cli.main(list(argv))
                files = {p.name: p.read_text() for p in Path(tmp).iterdir()}
            finally:
                os.chdir(old)
        return code, out.getvalue(), err.getvalue(), files

    def test_report_never_contains_secrets(self):
        code, out, _, _ = self.run_cli(
            "--stdout", "-l", "app.log", "--",
            sys.executable, "-c", "print('api_key=abc123xyz'); raise SystemExit(2)")
        self.assertEqual(code, 0)
        for leaked in ("ghp_abcdefghijklmnopqrstuvwxyz", "s3cret", "abc123xyz", "10.0.0.7"):
            self.assertNotIn(leaked, out)
        self.assertIn("Exit code 2", out)
        self.assertIn("automatically redacted", out)

    def test_writes_file_and_refuses_overwrite(self):
        code, _, _, files = self.run_cli("-t", "demo")
        self.assertEqual(code, 0)
        self.assertIn("bugbrief-report.md", files)
        self.assertIn("**Summary:** demo", files["bugbrief-report.md"])

    def test_existing_output_requires_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.getcwd()
            os.chdir(tmp)
            try:
                Path("bugbrief-report.md").write_text("keep me")
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cli.main([]), 1)
                self.assertEqual(Path("bugbrief-report.md").read_text(), "keep me")
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(cli.main(["--force"]), 0)
                self.assertNotEqual(Path("bugbrief-report.md").read_text(), "keep me")
            finally:
                os.chdir(old)

    def test_command_after_double_dash_keeps_its_own_flags(self):
        own, command = cli.split_command(["-t", "x", "--", "pytest", "-o", "addopts="])
        self.assertEqual(own, ["-t", "x"])
        self.assertEqual(command, ["pytest", "-o", "addopts="])


if __name__ == "__main__":
    unittest.main()
