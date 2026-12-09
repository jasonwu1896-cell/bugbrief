"""Command line entry point: bugbrief [options] [-- command ...]"""
import argparse
import os
import sys
from pathlib import Path

from . import __version__, collect
from .redact import Redactor
from .report import footer, render

DEFAULT_OUTPUT = "bugbrief-report.md"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="bugbrief",
        usage="bugbrief [options] [-- COMMAND [ARG ...]]",
        description="Reproduce a failing command and write a redacted, paste-ready "
                    "bug report. Everything stays on your machine.")
    parser.add_argument("-t", "--title", help="one-line summary of the problem")
    parser.add_argument("-l", "--log", action="append", default=[], metavar="FILE",
                        help="attach the tail of a log file (repeatable)")
    parser.add_argument("-o", "--output", default=DEFAULT_OUTPUT, metavar="FILE",
                        help=f"report path (default: {DEFAULT_OUTPUT})")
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


def main(argv=None):
    own, command = split_command(list(sys.argv[1:] if argv is None else argv))
    args = build_parser().parse_args(own)
    if args.timeout < 1:
        print("bugbrief: --timeout must be at least 1 second.", file=sys.stderr)
        return 2
    cwd = os.getcwd()

    if command:
        print(f"bugbrief: running {command[0]} (timeout {args.timeout}s)...", file=sys.stderr)
    data = gather(args, command, cwd)

    redactor = Redactor()
    # The single redaction pass: nothing reaches disk or stdout without it.
    document = redactor.redact(render(data))
    document += footer(redactor.total)

    if args.stdout:
        sys.stdout.write(document)
        return 0

    target = Path(args.output)
    try:
        with target.open("w" if args.force else "x", encoding="utf-8") as handle:
            handle.write(document)
    except FileExistsError:
        print(f"bugbrief: {target} already exists. Use --force to overwrite or -o to choose another path.",
              file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"bugbrief: cannot write {target}: {exc}", file=sys.stderr)
        return 1

    print(f"bugbrief: wrote {target} ({redactor.total} value(s) redacted).", file=sys.stderr)
    print("bugbrief: read the report before you post it. Redaction is best effort.", file=sys.stderr)
    return 0
