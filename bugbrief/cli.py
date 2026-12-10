"""Command line entry point: bugbrief [options] [-- command ...]"""
import argparse
import os
import sys
from pathlib import Path

from . import __version__, collect
from .redact import Redactor
from .report import footer, render
from .template import ISSUE_TEMPLATE

DEFAULT_OUTPUT = "bugbrief-report.md"
WORDS_FILE = ".bugbrief"
TEMPLATE_PATH = Path(".github") / "ISSUE_TEMPLATE" / "bug_report.md"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="bugbrief",
        usage="bugbrief [options] [-- COMMAND [ARG ...]]\n"
              "       bugbrief init-template [--force]",
        description="Reproduce a failing command and write a redacted, paste-ready "
                    "bug report. Everything stays on your machine.")
    parser.add_argument("-t", "--title", help="one-line summary of the problem")
    parser.add_argument("-l", "--log", action="append", default=[], metavar="FILE",
                        help="attach the tail of a log file (repeatable)")
    parser.add_argument("-o", "--output", default=DEFAULT_OUTPUT, metavar="FILE",
                        help=f"report path (default: {DEFAULT_OUTPUT})")
    parser.add_argument("-r", "--redact", action="append", default=[], metavar="WORD",
                        help=f"also hide this word or phrase (repeatable). Words listed in a "
                             f"{WORDS_FILE} file in the current folder are hidden too.")
    parser.add_argument("--review", action="store_true",
                        help="show the finished report and ask before writing it")
    parser.add_argument("--stdout", action="store_true", help="print the report instead of writing a file")
    parser.add_argument("-f", "--force", action="store_true", help="overwrite the output file if it exists")
    parser.add_argument("--timeout", type=int, default=120, metavar="SECONDS",
                        help="stop the command after this long (default: 120)")
    parser.add_argument("--version", action="version", version=f"bugbrief {__version__}")
    return parser


def split_command(argv):
    """Split argv at the first '--': options before it, the user's command after."""
    if "--" in argv:
        index = argv.index("--")
        return argv[:index], argv[index + 1:]
    return argv, []


def load_words(cli_words, cwd):
    """Words from --redact plus the .bugbrief file (one per line, # starts a comment).

    An unreadable word file is an error, not something to skip: a report that
    silently ignores the user's list would leak the words they asked to hide.
    """
    words = list(cli_words)
    path = Path(cwd) / WORDS_FILE
    if path.exists():
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f"cannot read {WORDS_FILE}: {exc}")
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                words.append(line)
    return words


def gather(args, command, cwd):
    data = {"title": args.title, "system": collect.system(), "tools": collect.tools(),
            "git": collect.git_state(cwd), "env_vars": collect.env_vars(),
            "packages": {}, "logs": [], "run": None}
    ecosystems = collect.detect_ecosystems(cwd)
    if "python" in ecosystems:
        data["packages"]["Python"] = collect.python_packages(cwd)
    if "node" in ecosystems:
        data["packages"]["Node (declared in package.json)"] = collect.node_packages(cwd)
    for path in args.log:
        data["logs"].append(collect.read_log(path))
    if command:
        data["run"] = collect.run_command(command, cwd, args.timeout)
    return data


def lenient(stream):
    """Show a '?' for a character the terminal cannot display, instead of crashing.

    Windows terminals often use an encoding such as cp1252, and a command's
    output can contain any character. The written file is always UTF-8.
    """
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure:
        reconfigure(errors="replace")


def confirm(prompt):
    """Ask a yes/no question on stderr. Anything but y/yes, including EOF, is no."""
    sys.stderr.write(prompt)
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def summary(redactor):
    if not redactor.total:
        return "nothing was redacted"
    parts = ", ".join(f"{name} {count}" for name, count in redactor.counts.most_common())
    return f"redacted {redactor.total} value(s): {parts}"


def report_exists(target):
    print(f"bugbrief: {target} already exists. Use --force to overwrite or -o to choose another path.",
          file=sys.stderr)


def init_template(argv):
    parser = argparse.ArgumentParser(
        prog="bugbrief init-template",
        description=f"Write {TEMPLATE_PATH.as_posix()} so reporters know to attach a bugbrief report.")
    parser.add_argument("-f", "--force", action="store_true", help="overwrite the file if it exists")
    args = parser.parse_args(argv)
    if TEMPLATE_PATH.exists() and not args.force:
        print(f"bugbrief: {TEMPLATE_PATH.as_posix()} already exists. Use --force to overwrite it.",
              file=sys.stderr)
        return 1
    try:
        TEMPLATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with TEMPLATE_PATH.open("w" if args.force else "x", encoding="utf-8") as handle:
            handle.write(ISSUE_TEMPLATE)
    except FileExistsError:
        print(f"bugbrief: {TEMPLATE_PATH.as_posix()} already exists. Use --force to overwrite it.",
              file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"bugbrief: cannot write {TEMPLATE_PATH.as_posix()}: {exc}", file=sys.stderr)
        return 1
    print(f"bugbrief: wrote {TEMPLATE_PATH.as_posix()}. Edit it to fit your project, then commit it.",
          file=sys.stderr)
    return 0


def main(argv=None):
    own, command = split_command(list(sys.argv[1:] if argv is None else argv))
    if own[:1] == ["init-template"] and not command:
        return init_template(own[1:])
    parser = build_parser()
    args = parser.parse_args(own)
    if args.review and args.stdout:
        parser.error("--review cannot be combined with --stdout.")
    if args.timeout < 1:
        print("bugbrief: --timeout must be at least 1 second.", file=sys.stderr)
        return 2
    cwd = os.getcwd()
    target = Path(args.output)

    # Fail before running anything, so a long command is never run for nothing.
    if not args.stdout and not args.force and target.exists():
        report_exists(target)
        return 1
    try:
        redactor = Redactor(words=load_words(args.redact, cwd))
    except ValueError as exc:
        print(f"bugbrief: {exc}", file=sys.stderr)
        return 2

    if command:
        print(f"bugbrief: running {command[0]} (timeout {args.timeout}s)...", file=sys.stderr)
    data = gather(args, command, cwd)

    # The single redaction pass: nothing reaches disk or stdout without it.
    document = redactor.redact(render(data))
    document += footer(redactor.total)

    if args.stdout:
        lenient(sys.stdout)
        sys.stdout.write(document)
        return 0

    if args.review:
        sys.stderr.write(document)
        print(f"\nbugbrief: {summary(redactor)}.", file=sys.stderr)
        if not confirm(f"bugbrief: write {target}? [y/N] "):
            print("bugbrief: nothing written.", file=sys.stderr)
            return 1

    try:
        with target.open("w" if args.force else "x", encoding="utf-8") as handle:
            handle.write(document)
    except FileExistsError:
        report_exists(target)
        return 1
    except OSError as exc:
        print(f"bugbrief: cannot write {target}: {exc}", file=sys.stderr)
        return 1

    print(f"bugbrief: wrote {target} ({redactor.total} value(s) redacted).", file=sys.stderr)
    print("bugbrief: read the report before you post it. Redaction is best effort.", file=sys.stderr)
    return 0
