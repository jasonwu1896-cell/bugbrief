"""Gather environment facts, a reproduced command run, and log tails.

Nothing here redacts. Raw values are returned to cli.py, which passes the final
document through Redactor exactly once.
"""
import os
import platform
import shutil
import subprocess
import time
from pathlib import Path

TAIL_LINES = 80
TAIL_BYTES = 16 * 1024
PROBE_TIMEOUT = 10

# Environment variable names whose values are safe and useful to report.
# Everything else is ignored; the environment is never dumped.
ENV_ALLOWLIST = ("CI", "SHELL", "LANG", "LC_ALL", "TERM", "NODE_ENV",
                 "VIRTUAL_ENV", "CONDA_DEFAULT_ENV", "PYTHONPATH")


def resolve(argv):
    """Replace the program name with its full path when it can be found on PATH.

    Windows cannot start `npm` or `yarn` by bare name without a shell, because
    they are `.cmd` files. The full path from shutil.which() works there and is
    harmless elsewhere. If the program is not found, argv is returned unchanged
    so the caller reports the usual "could not start" error.
    """
    if not argv:
        return argv
    found = shutil.which(argv[0])
    return [found, *argv[1:]] if found else list(argv)


def _probe(args, cwd=None):
    """Run a short, read-only probe command. Returns stripped output or None."""
    if not shutil.which(args[0]):
        return None
    try:
        result = subprocess.run(resolve(args), cwd=cwd, capture_output=True, timeout=PROBE_TIMEOUT,
                                check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    out = (result.stdout or result.stderr).decode(errors="replace").strip()
    return out if result.returncode == 0 and out else None


def tail(text, lines=TAIL_LINES, max_bytes=TAIL_BYTES):
    """Keep the end of a log, capped by line count and size."""
    notes = []
    rows = text.splitlines()
    if len(rows) > lines:
        notes.append(f"{len(rows) - lines} earlier lines omitted")
        rows = rows[-lines:]
    joined = "\n".join(rows)
    raw = joined.encode("utf-8", "replace")
    if len(raw) > max_bytes:
        joined = raw[-max_bytes:].decode("utf-8", "replace")
        notes.append("truncated to the last %d KiB" % (max_bytes // 1024))
    return joined, notes


def system():
    info = {
        "OS": f"{platform.system()} {platform.release()}",
        "Architecture": platform.machine(),
    }
    if platform.system() == "Darwin":
        info["macOS"] = platform.mac_ver()[0]
    return info


def tools():
    """Versions of the runtimes and package managers found on PATH."""
    found = {}
    py = "python3" if shutil.which("python3") else "python"
    probes = {
        "python": [py, "--version"],
        "pip": [py, "-m", "pip", "--version"],
        "node": ["node", "--version"],
        "npm": ["npm", "--version"],
        "yarn": ["yarn", "--version"],
        "pnpm": ["pnpm", "--version"],
        "git": ["git", "--version"],
    }
    for name, args in probes.items():
        version = _probe(args)
        if version:
            found[name] = version.splitlines()[0]
    return found


def python_packages(cwd):
    py = "python3" if shutil.which("python3") else "python"
    out = _probe([py, "-m", "pip", "list", "--format=freeze", "--disable-pip-version-check"], cwd)
    return out.splitlines() if out else []


def node_packages(cwd):
    """Declared dependency ranges from package.json (no network, no install)."""
    import json
    path = Path(cwd) / "package.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    rows = []
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section)
        if isinstance(deps, dict):
            rows += [f"{name}@{spec}" for name, spec in sorted(deps.items())
                     if isinstance(name, str) and isinstance(spec, str)]
    return rows


def git_state(cwd):
    if not _probe(["git", "rev-parse", "--is-inside-work-tree"], cwd):
        return {}
    state = {}
    branch = _probe(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd)
    head = _probe(["git", "rev-parse", "--short", "HEAD"], cwd)
    status = _probe(["git", "status", "--porcelain"], cwd)
    if branch:
        state["Branch"] = branch
    if head:
        state["Commit"] = head
    state["Uncommitted changes"] = "yes" if status else "no"
    return state


def env_vars():
    return {name: os.environ[name] for name in ENV_ALLOWLIST if name in os.environ}


def detect_ecosystems(cwd):
    cwd = Path(cwd)
    found = []
    if any((cwd / n).exists() for n in ("pyproject.toml", "setup.py", "setup.cfg", "requirements.txt")):
        found.append("python")
    if (cwd / "package.json").exists():
        found.append("node")
    return found


def run_command(argv, cwd, timeout):
    """Run the user's failing command and return what happened.

    The child inherits the caller's environment so the failure reproduces, but
    the environment itself is never recorded.
    """
    started = time.monotonic()
    result = {"argv": argv, "timed_out": False, "exit_code": None, "error": None}
    try:
        proc = subprocess.run(resolve(argv), cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL, timeout=timeout, check=False)
        result["exit_code"] = proc.returncode
        output = proc.stdout
    except subprocess.TimeoutExpired as exc:
        result["timed_out"] = True
        output = exc.stdout or b""
    except OSError as exc:
        result["error"] = f"Could not start the command: {exc}"
        output = b""
    result["seconds"] = round(time.monotonic() - started, 1)
    text = output.decode("utf-8", "replace")
    result["output"], result["notes"] = tail(text)
    return result


def read_log(path):
    """Read the tail of an existing log file without loading it all into memory."""
    path = Path(path)
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            handle.seek(max(0, size - TAIL_BYTES * 2))
            data = handle.read()
    except OSError as exc:
        return {"path": str(path), "error": str(exc), "output": "", "notes": []}
    text = data.decode("utf-8", "replace")
    out, notes = tail(text)
    if size > TAIL_BYTES * 2:
        notes.insert(0, "start of file omitted")
    return {"path": path.name, "error": None, "output": out, "notes": notes}
