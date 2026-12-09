"""Single exit point that scrubs secrets and personal identifiers from text.

Every string that ends up in a report must pass through Redactor.redact().
The rules lean toward over-redacting: a bug report with an extra [REDACTED]
is fine, a report that leaks a token is not.

Known limits: IPv6 addresses, secrets split across lines, and base64 secrets
that contain "/" or "+" and are shorter than 40 characters per segment are not
caught. Users are told to read the report before posting it.
"""
import getpass
import os
import re
import socket
from collections import Counter
from pathlib import Path

PLACEHOLDER = "[REDACTED]"
MIN_WORD = 2

_WORDS = (r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
          r"private[_-]?key|credentials?|authorization)")
_VALUE = r"""(?:"[^"\n]*"|'[^'\n]*'|(?:(?:Bearer|Basic|Token)[ \t]+)?[^\s"',;&]+)"""

# Hostnames that are also ordinary words in OS names. Redacting them would
# corrupt useful environment information.
_HOST_STOPLIST = {"localhost", "ubuntu", "debian", "fedora", "linux", "darwin",
                  "docker", "alpine", "centos", "windows", "runner", "builder"}

# Account names that are ordinary words or placeholders. Redacting them would
# damage useful output, and they identify nobody.
_USER_STOPLIST = {"root", "user", "users", "admin", "runner", "ubuntu", "debian",
                  "docker", "ec2-user", "vagrant", "default", "nobody", "guest",
                  "test", "tester", "build", "builder", "github", "circleci"}


def _mask_value(match):
    value = match.group("val")
    if value.startswith("[REDACTED"):
        return match.group(0)
    quote = value[0] if value[0] in "\"'" else ""
    return match.group("key") + match.group("sep") + quote + PLACEHOLDER + quote


def _mask_flag(match):
    if match.group("val").startswith("[REDACTED"):
        return match.group(0)
    return match.group("flag") + match.group("sep") + PLACEHOLDER


def _mask_ip(match):
    ip = match.group(0)
    if ip.startswith("127.") or ip == "0.0.0.0":
        return ip
    return "<ip>"


def _mask_long(match):
    token = match.group(0)
    if re.search(r"[a-z]", token) and re.search(r"[A-Z]", token) and re.search(r"\d", token):
        return PLACEHOLDER
    return token


_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

# (name, pattern, replacement). Order matters: earlier rules run first.
_RULES = [
    ("private-key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
        re.S), "[REDACTED PRIVATE KEY]"),
    # An unterminated block (truncated log) is redacted through to the end.
    ("private-key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*", re.S), "[REDACTED PRIVATE KEY]"),
    ("url-credentials", re.compile(
        r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)[^\s/@:]+(?::[^\s/@]*)?@"),
     r"\g<scheme>" + PLACEHOLDER + "@"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), PLACEHOLDER),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"), PLACEHOLDER),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), PLACEHOLDER),
    ("github-token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), PLACEHOLDER),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), PLACEHOLDER),
    ("api-key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), PLACEHOLDER),
    ("api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), PLACEHOLDER),
    ("api-key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b"), PLACEHOLDER),
    ("api-key", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"), PLACEHOLDER),
    ("api-key", re.compile(r"\bpypi-[A-Za-z0-9_-]{30,}\b"), PLACEHOLDER),
    ("bearer", re.compile(r"\b(Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{8,}", re.I),
     r"\1 " + PLACEHOLDER),
    ("flag-secret", re.compile(
        r"(?P<flag>--?[\w-]{0,30}" + _WORDS + r"[\w-]{0,30})(?P<sep>=|[ \t]+(?!-))"
        r"""(?P<val>"[^"\n]*"|'[^'\n]*'|\S+)""", re.I), _mask_flag),
    ("key-value", re.compile(
        r"""(?P<key>["']?[\w.-]{0,40}""" + _WORDS + r"""[\w.-]{0,40}["']?)"""
        r"(?P<sep>[ \t]*(?::|=(?!=))[ \t]*)(?P<val>" + _VALUE + ")", re.I), _mask_value),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"), "<email>"),
    ("ip-address", re.compile(
        # The version-operator lookbehinds keep "pkg==4.13.0.92" from reading as an IP.
        r"(?<![\d.])(?<!==)(?<!>=)(?<!<=)(?<!~=)(?<!!=)" + _OCTET + r"(?:\." + _OCTET + r"){3}(?!\.?\d)"),
     _mask_ip),
    ("user-path", re.compile(r"(/Users/|/home/)(?!<user>)[^/\s:\"']+"), r"\1<user>"),
    ("user-path", re.compile(r"([A-Za-z]:\\Users\\)[^\\\s]+", re.I), r"\1<user>"),
    ("long-token", re.compile(r"(?<![\w-])[A-Za-z0-9_-]{40,}(?![\w-])"), _mask_long),
]


class Redactor:
    """Scrubs text and counts what it removed, by category."""

    def __init__(self, home=None, hostname=None, words=(), username=None):
        self.counts = Counter()
        self._words = _word_pattern(words)
        home = str(home if home is not None else Path.home())
        self._homes = []
        if len(home) > 2 and home not in ("/", "\\"):
            self._homes.append(home)
            alt = home.replace("\\", "/")
            if alt != home:
                self._homes.append(alt)
        self._homes.sort(key=len, reverse=True)
        host = hostname if hostname is not None else _safe_hostname()
        self._host = None
        if host and len(host) >= 3 and host.lower() not in _HOST_STOPLIST:
            self._host = re.compile(r"(?<![\w-])" + re.escape(host) + r"(?![\w-])", re.I)
        # The account name, when it shows up on its own ("user: jane", "jane@laptop").
        # Names in folder paths are already handled by the home-path and user-path rules.
        names = _safe_usernames(home) if username is None else [username]
        names = sorted({n for n in names if len(n) >= 3 and n.lower() not in _USER_STOPLIST},
                       key=len, reverse=True)
        self._user = None
        if names:
            self._user = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(n) for n in names)
                                    + r")(?![\w-])", re.I)

    @property
    def total(self):
        return sum(self.counts.values())

    def redact(self, text):
        if not text:
            return text
        for home in self._homes:
            count = text.count(home)
            if count:
                self.counts["home-path"] += count
                text = text.replace(home, "~")
        if self._words:
            text, n = self._words.subn(PLACEHOLDER, text)
            if n:
                self.counts["custom-word"] += n
        for name, pattern, replacement in _RULES:
            text, n = pattern.subn(replacement, text)
            if n:
                self.counts[name] += n
        if self._host:
            text, n = self._host.subn("<host>", text)
            if n:
                self.counts["hostname"] += n
        if self._user:
            text, n = self._user.subn("<user>", text)
            if n:
                self.counts["username"] += n
        return text


def _word_pattern(words):
    """Compile user-supplied words into one case-insensitive pattern, or None.

    Matching is literal. A word is not matched inside a longer run of letters
    or digits, so "Acme" hides "acme_db" but leaves "Acmeology" alone. Spaces
    inside a phrase match any run of whitespace. An empty or one-character
    word is an error, so a blank shell variable cannot silently disable it.
    """
    cleaned = []
    for word in words:
        word = " ".join(str(word).split())
        if len(word) < MIN_WORD:
            raise ValueError(f"Words to redact must be at least {MIN_WORD} characters: {word!r}")
        cleaned.append(word)
    if not cleaned:
        return None
    cleaned.sort(key=len, reverse=True)
    alternatives = "|".join(r"\s+".join(re.escape(part) for part in word.split()) for word in cleaned)
    return re.compile(r"(?<![A-Za-z0-9])(?:" + alternatives + r")(?![A-Za-z0-9])", re.I)


def _safe_usernames(home):
    """The current account name and the last part of the home folder, if any."""
    names = []
    try:
        names.append(getpass.getuser())
    except (KeyError, OSError, ImportError):
        names.append(os.environ.get("USER") or os.environ.get("USERNAME") or "")
    tail = re.split(r"[\\/]", home.rstrip("\\/"))[-1] if home else ""
    names.append(tail)
    return [n for n in names if n]


def _safe_hostname():
    try:
        return socket.gethostname()
    except OSError:
        return ""
