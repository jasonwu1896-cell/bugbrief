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
from bugbrief.template import INSTALL_COMMAND  # noqa: E402


def scrub(text, home="/Users/jasonwu", hostname="jasons-mbp", username=""):
    return Redactor(home=home, hostname=hostname, username=username).redact(text)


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


class RedactUsername(unittest.TestCase):
    def test_bare_username_is_hidden(self):
        out = scrub("user: jasonwu\njasonwu@laptop $ ls", username="jasonwu")
        self.assertNotIn("jasonwu", out)
        self.assertIn("<user>@laptop", out)

    def test_case_is_ignored(self):
        self.assertEqual(scrub("by JasonWu today", username="jasonwu"), "by <user> today")

    def test_not_matched_inside_longer_names(self):
        for text in ("jasonwu-app", "xjasonwu", "jasonwu2", "my_jasonwu"):
            with self.subTest(text=text):
                self.assertEqual(scrub(text, username="jasonwu"), text)

    def test_common_account_names_are_kept(self):
        for name in ("root", "admin", "runner", "ubuntu"):
            with self.subTest(name=name):
                self.assertEqual(scrub(f"{name} logged in", username=name), f"{name} logged in")

    def test_very_short_names_are_kept(self):
        self.assertEqual(scrub("al and me", username="al"), "al and me")

    def test_found_automatically_from_the_home_folder(self):
        r = Redactor(home="/Users/maria.lopez", hostname="")
        self.assertEqual(r.redact("signed by maria.lopez"), "signed by <user>")

    def test_counted_as_username(self):
        r = Redactor(home="/x/yy", hostname="", username="jasonwu")
        r.redact("jasonwu and jasonwu")
        self.assertEqual(r.counts["username"], 2)

    def test_default_hides_the_real_account_name(self):
        import getpass
        name = getpass.getuser()
        if len(name) < 3 or name.lower() in ("root", "user", "users", "admin", "runner", "ubuntu",
                                              "debian", "docker", "nobody", "guest", "test"):
            self.skipTest("this machine's account name is on the keep-as-is list")
        out = Redactor(home="/x/yy", hostname="").redact(f"user: {name}")
        self.assertNotIn(name, out)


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


class CustomWords(unittest.TestCase):
    def words(self, *words):
        return Redactor(home="/x/yy", hostname="", words=words, username="")

    def test_case_and_spacing_are_ignored(self):
        out = self.words("Alice Zhang", "acme").redact("Alice   zhang works at ACME")
        self.assertEqual(out, "[REDACTED] works at [REDACTED]")

    def test_not_matched_inside_longer_words(self):
        r = self.words("acme", "shop")
        self.assertEqual(r.redact("Acmeology ashop"), "Acmeology ashop")
        self.assertEqual(r.redact("shop_db acme-prod"), "[REDACTED]_db [REDACTED]-prod")

    def test_regex_characters_are_literal(self):
        r = self.words("a.b", "c++")
        self.assertEqual(r.redact("a.b axb c++ cc"), "[REDACTED] axb [REDACTED] cc")

    def test_counted_as_custom_word(self):
        r = self.words("acme")
        r.redact("acme acme")
        self.assertEqual(r.counts["custom-word"], 2)

    def test_short_or_blank_word_is_an_error(self):
        for bad in ("", " ", "a"):
            with self.subTest(word=bad):
                with self.assertRaises(ValueError):
                    self.words(bad)

    def test_no_words_changes_nothing(self):
        self.assertEqual(self.words().redact("acme"), "acme")


class InFolder(unittest.TestCase):
    """Base class: run each test inside a fresh empty folder."""

    def setUp(self):
        self._old = os.getcwd()
        self._tmp = tempfile.TemporaryDirectory()
        os.chdir(self._tmp.name)

    def tearDown(self):
        os.chdir(self._old)
        self._tmp.cleanup()

    def run_main(self, *argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        old_stdin = sys.stdin
        sys.stdin = io.StringIO(stdin)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = cli.main(list(argv))
                except SystemExit as exc:
                    code = exc.code
        finally:
            sys.stdin = old_stdin
        return code, out.getvalue(), err.getvalue()


class CustomWordsCli(InFolder):
    SAY = [sys.executable, "-c", "print('Order for Alice Zhang at Acme')"]

    def test_redact_flag(self):
        code, out, _ = self.run_main("--stdout", "-r", "Alice Zhang", "--", *self.SAY)
        self.assertEqual(code, 0)
        self.assertNotIn("Alice", out)
        self.assertIn("Acme", out)

    def test_words_file_with_comments_and_blank_lines(self):
        Path(".bugbrief").write_text("# who to hide\n\nAlice Zhang\n  Acme  \n", encoding="utf-8")
        _, out, _ = self.run_main("--stdout", "--", *self.SAY)
        self.assertNotIn("Alice", out)
        self.assertNotIn("Acme", out)
        self.assertNotIn("who to hide", out)

    def test_flag_and_file_combine(self):
        Path(".bugbrief").write_text("Acme\n", encoding="utf-8")
        _, out, _ = self.run_main("--stdout", "-r", "Alice Zhang", "--", *self.SAY)
        self.assertNotIn("Alice", out)
        self.assertNotIn("Acme", out)

    def test_load_words_reports_unreadable_file(self):
        Path(".bugbrief").mkdir()
        with self.assertRaises(ValueError):
            cli.load_words([], ".")

    def test_unreadable_words_file_stops_the_run(self):
        Path(".bugbrief").mkdir()
        code, out, err = self.run_main("--stdout", "--", *self.SAY)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn(".bugbrief", err)

    def test_too_short_word_stops_the_run(self):
        code, out, err = self.run_main("--stdout", "-r", "a", "--", *self.SAY)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("at least", err)


class Review(InFolder):
    CMD = [sys.executable, "-c", "print('password=hunter2')"]

    def test_yes_writes_the_file(self):
        code, _, err = self.run_main("--review", "--", *self.CMD, stdin="y\n")
        self.assertEqual(code, 0)
        self.assertTrue(Path("bugbrief-report.md").exists())
        self.assertIn("write bugbrief-report.md? [y/N]", err)

    def test_review_shows_the_redacted_report_and_summary(self):
        _, _, err = self.run_main("--review", "--", *self.CMD, stdin="n\n")
        self.assertIn("password=[REDACTED]", err)
        self.assertNotIn("hunter2", err)
        self.assertIn("redacted", err)

    def test_anything_but_yes_writes_nothing(self):
        for answer in ("n\n", "\n", "maybe\n", ""):
            with self.subTest(answer=answer):
                code, _, err = self.run_main("--review", "--", *self.CMD, stdin=answer)
                self.assertEqual(code, 1)
                self.assertFalse(Path("bugbrief-report.md").exists())
                self.assertIn("nothing written", err)

    def test_cannot_combine_with_stdout(self):
        code, _, err = self.run_main("--review", "--stdout")
        self.assertEqual(code, 2)
        self.assertIn("--review", err)


class TerminalEncoding(InFolder):
    SAY = [sys.executable, "-c",
           "import sys; sys.stdout.buffer.write('hello \\u4f60\\u597d \\U0001F600\\n'.encode('utf-8'))"]

    def test_stdout_survives_a_terminal_that_cannot_show_the_characters(self):
        raw = io.BytesIO()
        narrow = io.TextIOWrapper(raw, encoding="cp1252", newline="")
        old = sys.stdout
        sys.stdout = narrow
        try:
            code = cli.main(["--stdout", "--", *self.SAY])
            narrow.flush()
        finally:
            sys.stdout = old
        self.assertEqual(code, 0)
        self.assertIn(b"hello", raw.getvalue())

    def test_the_written_file_keeps_the_original_characters(self):
        code, _, _ = self.run_main("--", *self.SAY)
        self.assertEqual(code, 0)
        text = Path("bugbrief-report.md").read_text(encoding="utf-8")
        self.assertIn("你好", text)


class ResolveProgram(unittest.TestCase):
    def test_a_found_program_becomes_its_full_path(self):
        out = collect.resolve([sys.executable, "-c", "pass"])
        self.assertTrue(os.path.isabs(out[0]))
        self.assertEqual(out[1:], ["-c", "pass"])

    def test_a_missing_program_is_left_alone(self):
        self.assertEqual(collect.resolve(["no-such-program-xyz", "--flag"]),
                         ["no-such-program-xyz", "--flag"])

    def test_empty_command(self):
        self.assertEqual(collect.resolve([]), [])


class ExistingReport(InFolder):
    def test_checked_before_the_command_runs(self):
        Path("bugbrief-report.md").write_text("keep me")
        marker = "import pathlib; pathlib.Path('ran.txt').write_text('x')"
        code, _, err = self.run_main("--", sys.executable, "-c", marker)
        self.assertEqual(code, 1)
        self.assertFalse(Path("ran.txt").exists())
        self.assertEqual(Path("bugbrief-report.md").read_text(), "keep me")
        self.assertIn("already exists", err)

    def test_force_still_runs_and_overwrites(self):
        Path("bugbrief-report.md").write_text("old")
        code, _, _ = self.run_main("--force")
        self.assertEqual(code, 0)
        self.assertNotEqual(Path("bugbrief-report.md").read_text(), "old")


class InitTemplate(InFolder):
    PATH = Path(".github") / "ISSUE_TEMPLATE" / "bug_report.md"

    def test_writes_the_template(self):
        code, _, err = self.run_main("init-template")
        self.assertEqual(code, 0)
        text = self.PATH.read_text(encoding="utf-8")
        self.assertIn(INSTALL_COMMAND, text)
        self.assertTrue(text.startswith("---\nname: Bug report\n"))
        self.assertIn("bug_report.md", err)

    def test_refuses_to_overwrite(self):
        self.PATH.parent.mkdir(parents=True)
        self.PATH.write_text("mine")
        code, _, err = self.run_main("init-template")
        self.assertEqual(code, 1)
        self.assertEqual(self.PATH.read_text(), "mine")
        self.assertIn("--force", err)

    def test_force_overwrites(self):
        self.PATH.parent.mkdir(parents=True)
        self.PATH.write_text("mine")
        code, _, _ = self.run_main("init-template", "--force")
        self.assertEqual(code, 0)
        self.assertIn(INSTALL_COMMAND, self.PATH.read_text())

    def test_a_command_named_init_template_is_still_a_command(self):
        code, out, _ = self.run_main("--stdout", "--", sys.executable, "-c", "print('init-template')")
        self.assertEqual(code, 0)
        self.assertFalse(self.PATH.exists())
        self.assertIn("init-template", out)

    def test_install_command_matches_the_readme(self):
        readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn(INSTALL_COMMAND, readme)


if __name__ == "__main__":
    unittest.main()
