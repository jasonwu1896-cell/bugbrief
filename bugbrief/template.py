"""Text written by `bugbrief init-template`."""

# Reporters install bugbrief from PyPI.
INSTALL_COMMAND = "pip install bugbrief"

ISSUE_TEMPLATE = f'''---
name: Bug report
about: Report a problem, with a bugbrief report attached
title: ""
labels: bug
assignees: ""
---

**What happened?**

<!-- One or two sentences. -->

**Attach a bugbrief report**

Run this in the project directory. Replace the last part with the command that fails:

```sh
{INSTALL_COMMAND} && bugbrief -t "<one line summary>" -- <the command that fails>
```

It creates `bugbrief-report.md`. Secrets and personal paths are removed automatically, but names and other free text are not, so read the file before you attach it.

**What did you expect to happen?**

<!-- One or two sentences. -->
'''
