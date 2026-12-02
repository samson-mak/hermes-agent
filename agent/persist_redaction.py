"""Persist-path secret redaction (F-02): mask provider-shaped secrets BEFORE a message row is bound
to the ``messages`` INSERT/UPDATE parameters, so the session store never holds one.

Rule set: a local, stdlib-only port of ``KNOWN_FORMAT_PATTERNS`` + the ``secret_assign`` detector from
``~/Projects/agent-os/scripts/arch_audit_export.py`` (v1.1.0). It is NOT imported from there: that
script lives outside this repo (absent on any other install / CI), hard-codes ``HOME``, and is a
whole-file *detector* (``scan_sensitive`` returns labels, not spans) — the persist path needs spans to
mask. The exporter's LAN-IP rules are deliberately not ported: an IP in a conversation is not a
credential and masking it would cost conversation utility.

Masking is non-destructive to the conversation: each hit becomes ``<REDACTED:{rule}:{length class}>``.
The placeholder is stable (no per-secret hash, so nothing fingerprints the secret), keeps the rule name
and a power-of-two length class, and can never itself match a rule — so redaction is idempotent and a
row that is re-encoded (flush, compaction clone, kept-prefix compare) is never masked twice.

``python -m agent.persist_redaction --dry-run [--db PATH]`` reports what a scrub of an existing store
WOULD mask (tables, row counts, rule names, counts per rule) through a read-only connection. The
destructive scrub is intentionally not implemented: it needs a separate owner approval.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter
from itertools import pairwise
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

PLACEHOLDER_PREFIX = "<REDACTED:"
_PLACEHOLDER_RE = re.compile(r"<REDACTED:[a-z0-9_]+:len[0-9+\-]+>")
CONTENT_JSON_PREFIX = "\x00json:"  # mirrors persistence...core._CONTENT_JSON_PREFIX (dry-run decode only)

# --- known credential formats (port of arch_audit_export.KNOWN_FORMAT_PATTERNS) -----------------------
# A left alnum boundary keeps "task-…"/"flexapp-…" from false-positiving; each pattern needs the concrete
# token body right after the prefix, so the rule's own regex literal never matches itself.
_PRIVATE_KEY_HEADER = r"BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY"
KNOWN_FORMAT_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple((name, re.compile(rx)) for name, rx in (
    ("slack_token", r"(?<![A-Za-z0-9])xox[bpars]-[A-Za-z0-9]{10,}"),
    ("slack_app_token", r"(?<![A-Za-z0-9])xapp-(?:\d{1,3}-)?[A-Za-z0-9]{10,}"),
    ("sk_key", r"(?<![A-Za-z0-9])sk-(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{20,}"),
    ("aws_akia", r"AKIA[0-9A-Z]{16}"),
    ("github_token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("github_fine_pat", r"github_pat_[A-Za-z0-9_]{22,}"),
    # The exporter only needs to *detect* the header; masking must take the key body with it: the whole
    # armored block when its END line is present, else the header plus the base64 run that follows it.
    ("private_key", r"(?:-----)?" + _PRIVATE_KEY_HEADER + r"(?:-----)?(?:"
                    r"[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
                    r"|(?:(?:\\n|\\r|\s)+[A-Za-z0-9+/=]{16,})*)"),
))
ASSIGN_RULE = "secret_assign"
RULE_NAMES: tuple[str, ...] = tuple(name for name, _ in KNOWN_FORMAT_RULES) + (ASSIGN_RULE,)

# --- custom assignment (port of arch_audit_export._ASSIGN_KEY_RE + assignment_value_is_secret) ---------
_ASSIGN_KEY_RE = re.compile(
    r"(?i)(?:api[_-]?key|access[_-]?key|secret(?:[_-]?key)?|token|passwd|password)"
    r"[\"']?[ \t]*(?::[ \t]*[A-Za-z_][\w\[\]., |]*?[ \t]*)?"
    r"(?::=|=(?!=)|:(?![:=]))[ \t]*")
_FSTRING_RE = re.compile(r"(?i)(?:f[rb]?|[rb]f)['\"]")
_QUOTE_OPEN_RE = re.compile(r"(?i)[rbu]{0,2}(['\"])")
_QUOTED_CHARS_RE = re.compile(r"[A-Za-z0-9+/=_.\-:~!@#%&*,;?]+")
_SNAKE_RE = re.compile(r"[a-z0-9]+(?:_[a-z0-9]+)+|[A-Z0-9]+(?:_[A-Z0-9]+)+")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_BARE_RE = re.compile(r"[A-Za-z0-9+/=_.\-]+")
_NOT_LITERAL_PREFIXES = ("os.environ", "os.getenv", "self.", "cls.", "/", "~", ".",
                         "$", "%", "{", "[", "(", "<", "`", "&", "*")


def _has_digit_and_alpha(s: str) -> bool:
    return any(ch.isdigit() for ch in s) and any(ch.isalpha() for ch in s)


def _alnum_transitions(s: str) -> int:
    return sum(1 for a, b in pairwise(s)
               if (a.isdigit() and b.isalpha()) or (a.isalpha() and b.isdigit()))


def _looks_like_path_or_url(s: str) -> bool:
    return s.startswith(("/", "~", "./", "../")) or "://" in s or s.lower().startswith(("http", "file:"))


def _quoted_value_is_secret(c: str) -> bool:
    return (len(c) >= 20 and _QUOTED_CHARS_RE.fullmatch(c) is not None and _has_digit_and_alpha(c)
            and not _SNAKE_RE.fullmatch(c) and not _looks_like_path_or_url(c))


def _bare_secret_value(s: str) -> str | None:
    """The secret literal at the start of *s* (exporter's ``_bare_value_is_secret``), else None."""
    if s.lower().startswith(_NOT_LITERAL_PREFIXES):
        return None
    if "(" in re.split(r"[ \t]#", s, maxsplit=1)[0]:
        return None
    m = _BARE_RE.match(s)
    if not m:
        return None
    v = m.group(0).rstrip(".,;")
    if s[m.end():m.end() + 1] in ("(", "["):
        return None
    if len(v) < 24 or not _has_digit_and_alpha(v) or v.replace(".", "").isdigit():
        return None
    segs = v.split(".")
    if all(_IDENT_RE.fullmatch(x) for x in segs):
        ok = any("_" not in x and len(x) >= 20 and _alnum_transitions(x) >= 6 for x in segs)
        return v if ok else None
    return v if _alnum_transitions(v) >= 3 and not _looks_like_path_or_url(v) else None


def _assignment_spans(text: str) -> Iterable[tuple[int, int]]:
    for m in _ASSIGN_KEY_RE.finditer(text):
        start = m.end()
        eol = text.find("\n", start)
        rest = text[start:eol if eol >= 0 else len(text)]
        lead = len(rest) - len(rest.lstrip())
        s = rest.strip()
        if not s or _FSTRING_RE.match(s):
            continue
        base = start + lead
        q = _QUOTE_OPEN_RE.match(s)
        if q:
            quote_ch, open_end = q.group(1), q.end()
            if s[open_end:open_end + 2] == quote_ch * 2:  # triple-quoted block
                continue
            close = s.find(quote_ch, open_end)
            if close >= 0 and _quoted_value_is_secret(s[open_end:close]):
                yield base + open_end, base + close
            continue
        value = _bare_secret_value(s)
        if value:
            yield base, base + len(value)


# --- masking -------------------------------------------------------------------------------------------

def length_class(n: int) -> str:
    """Power-of-two bucket: ``len<16``, ``len16-31``, … ``len256+`` — enough to tell a key from a PEM."""
    if n < 16:
        return "len<16"
    if n >= 256:
        return "len256+"
    lo = 1 << (n.bit_length() - 1)
    return f"len{lo}-{2 * lo - 1}"


def placeholder(rule: str, n: int) -> str:
    return f"{PLACEHOLDER_PREFIX}{rule}:{length_class(n)}>"


def find_secrets(text: str) -> list[tuple[int, int, str]]:
    """Non-overlapping ``(start, end, rule)`` hits; earlier start wins, then the longer span, then rule order."""
    if not text:
        return []
    protected = [(m.start(), m.end()) for m in _PLACEHOLDER_RE.finditer(text)]
    spans: list[tuple[int, int, int, str]] = []
    for order, (rule, rx) in enumerate(KNOWN_FORMAT_RULES):
        spans += [(m.start(), m.end(), order, rule) for m in rx.finditer(text) if m.end() > m.start()]
    spans += [(a, b, len(KNOWN_FORMAT_RULES), ASSIGN_RULE) for a, b in _assignment_spans(text) if b > a]
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0]), s[2]))
    out: list[tuple[int, int, str]] = []
    cursor = 0
    for a, b, _, rule in spans:
        if a < cursor or any(pa <= a < pb or pa < b <= pb for pa, pb in protected):
            continue
        out.append((a, b, rule))
        cursor = b
    return out


def redact_text_counts(text: str) -> tuple[str, Counter]:
    """``(masked text, Counter{rule: hits})``; *text* returned unchanged (same object) when clean."""
    hits = find_secrets(text)
    if not hits:
        return text, Counter()
    parts, last = [], 0
    for a, b, rule in hits:
        parts += [text[last:a], placeholder(rule, b - a)]
        last = b
    parts.append(text[last:])
    return "".join(parts), Counter(rule for _, _, rule in hits)


def redact_text(text: str) -> str:
    return redact_text_counts(text)[0] if isinstance(text, str) else text


def redact_value(value: Any) -> Any:
    """Redact every ``str`` leaf of a JSON-shaped value (dict keys untouched); scalars pass through."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    return value


# --- dry-run scrub report (read-only) -----------------------------------------------------------------

def _count_value(value: Any, counts: Counter) -> None:
    if isinstance(value, str):
        if value.startswith(CONTENT_JSON_PREFIX) or value[:1] in ("[", "{"):
            raw = value.removeprefix(CONTENT_JSON_PREFIX)
            try:
                parsed = json.loads(raw)
            except (ValueError, TypeError):
                parsed = None
            if isinstance(parsed, (dict, list)):
                _count_value(parsed, counts)
                return
        counts.update(redact_text_counts(value)[1])
    elif isinstance(value, dict):
        for v in value.values():
            _count_value(v, counts)
    elif isinstance(value, list):
        for v in value:
            _count_value(v, counts)


def _qi(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def dry_run_report(db_path: Path) -> dict[str, Any]:
    """Count what a scrub would mask, per table and rule. Opens ``mode=ro`` + ``query_only``: never writes,
    never creates the file. Virtual (FTS) tables are skipped; their shadow ``*_content`` tables are counted."""
    db_path = Path(db_path)
    if not db_path.is_file():
        raise FileNotFoundError(str(db_path))
    conn = sqlite3.connect(f"file:{quote(str(db_path))}?mode=ro", uri=True, timeout=5)
    try:
        conn.execute("PRAGMA query_only=ON")
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
            "AND COALESCE(sql, '') NOT LIKE 'CREATE VIRTUAL%' ORDER BY name")]
        report: dict[str, Any] = {"db": str(db_path), "mode": "dry-run", "tables": {}, "totals": {}}
        totals: Counter = Counter()
        for table in tables:
            rows = rows_with_hits = 0
            per_rule: Counter = Counter()
            for row in conn.execute(f"SELECT * FROM {_qi(table)}"):
                rows += 1
                row_counts: Counter = Counter()
                for value in row:
                    _count_value(value, row_counts)
                if row_counts:
                    rows_with_hits += 1
                    per_rule.update(row_counts)
            report["tables"][table] = {"rows": rows, "rows_with_hits": rows_with_hits, "hits": dict(sorted(per_rule.items()))}
            totals.update(per_rule)
        report["totals"] = dict(sorted(totals.items()))
        report["rules"] = list(RULE_NAMES)
        return report
    finally:
        conn.close()


def _default_db() -> Path:
    from hermes_constants import get_hermes_home
    return Path(get_hermes_home()) / "state.db"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent.persist_redaction",
                                     description="Report secrets an existing session store holds (read-only).")
    parser.add_argument("--dry-run", action="store_true", help="report only (the only supported mode)")
    parser.add_argument("--db", type=Path, default=None, help="session store path (default: $HERMES_HOME/state.db)")
    args = parser.parse_args(argv)
    if not args.dry_run:
        print("refusing: only --dry-run is implemented; the destructive scrub needs separate owner approval",
              file=sys.stderr)
        return 2
    try:
        report = dry_run_report(args.db or _default_db())
    except (FileNotFoundError, sqlite3.Error) as exc:
        print(f"dry-run failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
