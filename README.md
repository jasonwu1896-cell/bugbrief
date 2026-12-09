# bugbrief

Turn a failing command into a redacted bug report you can paste into a GitHub issue.

```sh
bugbrief -t "build fails on 3.12" -- pytest -x
```

bugbrief runs the command, keeps the end of its output and the exit code, adds your OS, tool versions, dependencies and Git state, scrubs secrets and personal paths, and writes `bugbrief-report.md`. Nothing is uploaded. It has no dependencies and makes no network requests.

![Part of a bugbrief report for a crashing script, with the token, database password, IP address and email replaced by placeholders](https://raw.githubusercontent.com/jasonwu1896-cell/bugbrief/main/docs/report.png)

_Part of a report for a script that crashes on bad input. The GitHub token, database password, IP address and email are hidden. The customer name is not, because bugbrief cannot recognise names in free text._

## Install

Requires Python 3.8 or newer.

```sh
pip install bugbrief
```

The newest unreleased code is on GitHub: `pip install git+https://github.com/jasonwu1896-cell/bugbrief.git`. Or from a clone of this repository:

```sh
pip install .
python3 -m bugbrief     # or run it without installing
```

## Use

| Command | What it does |
| --- | --- |
| `bugbrief -- CMD ARGS` | Run `CMD`, capture the exit code and the last 80 lines of combined output, write the report. |
| `bugbrief -l app.log` | Attach the tail of an existing log file. Repeat `-l` for several files. |
| `bugbrief -t "summary"` | Add a one-line summary at the top. |
| `bugbrief --stdout` | Print the report instead of writing a file. |
| `bugbrief -o FILE --force` | Choose the output path and allow overwriting. |
| `bugbrief --timeout 300` | Stop the command after this many seconds. The default is 120. |
| `bugbrief -r "Alice Zhang"` | Also hide this word or phrase. Repeat `-r` for several. |
| `bugbrief --review` | Show the finished report and ask before writing the file. |
| `bugbrief init-template` | Write `.github/ISSUE_TEMPLATE/bug_report.md` for your project. |

Everything after `--` belongs to your command, so its own flags are never read by bugbrief. bugbrief refuses to overwrite an existing report unless you pass `--force`. It checks this before it runs your command, so a slow command is not run for nothing.

## Hide names and other words

The built-in rules cannot recognise a customer name, a company name or an internal server name. Tell bugbrief what to hide with `-r`, or list the words once in a file called `.bugbrief` in the folder where you run it:

```text
# one word or phrase per line
Alice Zhang
Acme
shop-db
```

Matching ignores capital letters and extra spaces. A word is not matched inside a longer word, so `acme` hides `acme_db` and `ACME-prod` but leaves `Acmeology` alone. Each word needs at least two characters. If `.bugbrief` exists but cannot be read, bugbrief stops with an error rather than writing a report that ignores your list. The file is only read from the folder you run bugbrief in. If it lists real names, add `.bugbrief` to that project's `.gitignore` so it is not committed.

## Check the report before it is written

```sh
bugbrief --review -t "import crashes" -- python3 import.py
```

bugbrief prints the finished, redacted report with a count of what was removed, then asks `write bugbrief-report.md? [y/N]`. Only `y` or `yes` writes the file. Pressing Enter, any other answer, or running without a keyboard writes nothing. `--review` cannot be combined with `--stdout`.

## What the report contains

The command you ran, its result and output tail, any attached log tails, OS and architecture, versions of Python, pip, Node, npm, yarn, pnpm and Git when present, Python packages from `pip list`, dependencies declared in `package.json`, and the Git branch, short commit and whether the tree is dirty. Long sections sit inside collapsed `<details>` blocks.

It also includes the values of a few environment variables: `CI`, `SHELL`, `LANG`, `LC_ALL`, `TERM`, `NODE_ENV`, `VIRTUAL_ENV`, `CONDA_DEFAULT_ENV` and `PYTHONPATH`. No other variable is read into the report. The environment is never dumped.

## What gets redacted

The finished report passes through one redaction step before it is written. It removes private key blocks, credentials inside URLs, JWTs, bearer tokens, AWS, GitHub, Slack, npm, PyPI, Stripe, Google and OpenAI-style keys, values assigned to names such as `password`, `token`, `secret` and `api_key` (as `key=value`, `key: value`, JSON, or `--flag value`), email addresses, IPv4 addresses other than `127.x`, your home directory, other users' `/Users/...` and `/home/...` paths, your hostname, your account name when it appears on its own (for example in `jane@laptop`), and long mixed-case strings that look like keys.

Redaction is best effort. It does not catch IPv6 addresses, a secret split across lines, a secret with no recognisable label or prefix, or personal data in free text such as a customer name in a stack trace. Read the report before you post it. The footer of every report says so.

## Ask reporters for a bugbrief

If you maintain a project, run this in its root folder:

```sh
bugbrief init-template
```

It writes `.github/ISSUE_TEMPLATE/bug_report.md`, which asks reporters to run bugbrief and attach the file. It will not overwrite an existing template unless you pass `--force`. Edit the result to suit your project, then commit it.

To do it by hand, add this to `.github/ISSUE_TEMPLATE/bug_report.md`:

```markdown
**Run this in the project directory and attach the file it creates:**

    pip install bugbrief && bugbrief -t "<one line summary>" -- <the command that fails>

Read `bugbrief-report.md` before attaching it.
```

## Limits in 0.2

Python and Node only. It reports declared Node dependencies, not the installed tree. It runs the command once and does not minimise a reproduction. Windows paths are redacted but the tool has only been tested on Linux.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

## Name

On 2026-12-09 `bugbrief` returned no package on PyPI or npm. GitHub has a handful of small, unrelated repositories with the same name and no stars. Registry names can be claimed at any time, so check PyPI and npm again on the day you publish. Search a trademark database for your country before a public announcement.

## License

MIT.
