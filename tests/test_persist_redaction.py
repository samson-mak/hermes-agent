"""F-02 persist-path redaction: a secret appended through the PUBLIC ``hermes_state.SessionDB.append_message``
never reaches the ``messages`` table (read straight back out of SQLite); the boot canary passes with the real
redactor, fails closed naming the rule when a rule is broken (in-process and at real module import), honours
its single bypass env var loudly, and runs once per process; placeholders are stable and idempotent; the
``--dry-run`` scrub report is read-only. Every secret here is generated at runtime from random bodies."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

import hermes_constants
import hermes_state
from agent import persist_redaction, persist_redaction_selfcheck
from persistence_assembly import open_persistence, profile_scope

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def legacy(monkeypatch):
    monkeypatch.setattr(hermes_state, "_warned", True)
    handle = open_persistence(profile_scope(), eager=True)
    db = hermes_state.SessionDB()
    yield db
    db.close()
    handle.close()


def _state_db() -> Path:
    return Path(hermes_constants.get_hermes_home()) / "state.db"


def _raw_rows(session_id: str) -> list[dict]:
    """Rows straight out of SQLite on a separate read-only connection — no store code in between."""
    conn = sqlite3.connect(f"file:{_state_db()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM messages WHERE session_id = ? ORDER BY id", (session_id,))]
    finally:
        conn.close()


def _secret_chunks(secret: str) -> list[str]:
    return [c for c in secret.splitlines() if len(c) >= 8]


def test_public_append_message_stores_no_secret(legacy):
    canaries = persist_redaction_selfcheck.generate_canaries()
    assert set(canaries) == set(persist_redaction.RULE_NAMES)
    legacy.create_session("f02", "cli")
    ids = {}
    for rule, (text, _secret) in canaries.items():
        ids[rule] = legacy.append_message("f02", "user", f"please use this: {text}")
    sk_text, sk_secret = canaries["sk_key"]
    gh_secret = canaries["github_token"][1]
    aws_secret = canaries["aws_akia"][1]
    tool_row = legacy.append_message(
        "f02", "assistant", [{"type": "text", "text": sk_text}],  # structured (multimodal) content
        tool_calls=[{"id": "c1", "type": "function",
                     "function": {"name": "setenv", "arguments": json.dumps({"value": gh_secret})}}],
        reasoning=f"the key is {aws_secret}", api_content=f"raw {sk_secret}")

    rows = _raw_rows("f02")
    assert len(rows) == len(canaries) + 1
    by_id = {r["id"]: r for r in rows}
    all_secrets = [c for _, s in canaries.values() for c in _secret_chunks(s)]
    for row in rows:
        blob = json.dumps(row, default=str)
        leaked = [c for c in all_secrets if c in blob]
        assert not leaked, f"secret reached the messages table in row {row['id']}"
    for rule, row_id in ids.items():
        assert f"<REDACTED:{rule}:len" in by_id[row_id]["content"], rule
        assert by_id[row_id]["content"].startswith("please use this: canary for") or rule == "secret_assign"
    t = by_id[tool_row]
    assert "<REDACTED:sk_key:" in t["content"] and "<REDACTED:sk_key:" in t["api_content"]
    assert "<REDACTED:github_token:" in t["tool_calls"] and "<REDACTED:aws_akia:" in t["reasoning"]
    assert json.loads(t["tool_calls"])[0]["function"]["name"] == "setenv"  # structure intact

    # The public read path hands back the masked transcript (nothing re-materialises the secret).
    read_back = json.dumps(legacy.get_messages("f02"), default=str)
    assert not [c for c in all_secrets if c in read_back]


def test_clean_text_and_lookalikes_are_untouched():
    clean = ("Deploy task-0123456789abcdef0123 to /Users/x/sk-notes, see https://example.com/a?token=abc "
             "and the uuid 3f2b8c1e-9d4a-4e7b-8c2f-1a2b3c4d5e6f; api_key = os.environ['X']; ip 192.168.1.20")
    assert persist_redaction.redact_text(clean) is clean


def test_placeholder_is_stable_idempotent_and_keeps_rule_and_length_class():
    text, secret = persist_redaction_selfcheck.generate_canaries()["sk_key"]
    once = persist_redaction.redact_text(text)
    assert secret not in once
    assert f"<REDACTED:sk_key:{persist_redaction.length_class(len(secret))}>" in once
    assert persist_redaction.redact_text(once) == once  # never masked twice
    assert once.startswith("canary for sk_key: ") and once.endswith(" (end)")  # surrounding text kept
    # Stable: two different secrets of one rule and length class mask to the identical placeholder.
    a = "sk-" + "a1" * 20
    b = "sk-" + "b2" * 20
    assert persist_redaction.redact_text(a) == persist_redaction.redact_text(b) == "<REDACTED:sk_key:len32-63>"


def test_boot_canary_passes_with_the_real_redactor():
    assert persist_redaction_selfcheck.run_selfcheck() == []
    persist_redaction_selfcheck.boot_selfcheck(force=True)  # no SystemExit


def _break_sk_rule(monkeypatch):
    real = persist_redaction.redact_text
    monkeypatch.setattr(persist_redaction, "redact_text", lambda s: s if "sk-" in s else real(s))


def test_boot_canary_fails_closed_naming_the_rule(monkeypatch, caplog):
    monkeypatch.delenv(persist_redaction_selfcheck.BYPASS_ENV, raising=False)
    _break_sk_rule(monkeypatch)
    with caplog.at_level(logging.CRITICAL, logger="hermes.persist_redaction"):
        with pytest.raises(SystemExit) as exc:
            persist_redaction_selfcheck.boot_selfcheck(force=True)
    assert exc.value.code == persist_redaction_selfcheck.EXIT_CODE != 0
    assert "sk_key" in caplog.text and "refusing to boot" in caplog.text


def test_boot_canary_bypass_env_boots_but_logs_loudly(monkeypatch, caplog):
    monkeypatch.setenv(persist_redaction_selfcheck.BYPASS_ENV, "1")
    _break_sk_rule(monkeypatch)
    with caplog.at_level(logging.CRITICAL, logger="hermes.persist_redaction"):
        persist_redaction_selfcheck.boot_selfcheck(force=True)  # no SystemExit
    record = next(r for r in caplog.records if r.levelno == logging.CRITICAL)
    assert "sk_key" in record.getMessage() and persist_redaction_selfcheck.BYPASS_ENV in record.getMessage()


def test_boot_canary_runs_at_store_import_and_exits_nonzero():
    """Real boot: a broken redactor makes importing the transcript SQL module exit the process."""
    code = ("import agent.persist_redaction as p\n"
            "p.redact_text = lambda s: s\n"
            "import persistence.sqlite.conversation._store.messages_sql\n"
            "print('BOOTED')\n")
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(REPO_ROOT), "HOME": str(Path.home())}
    proc = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, env=env, capture_output=True, text=True,
                          timeout=120, check=False)
    assert proc.returncode == persist_redaction_selfcheck.EXIT_CODE, proc.stderr[-2000:]
    assert "BOOTED" not in proc.stdout
    assert "sk_key" in proc.stderr and "aws_akia" in proc.stderr


def test_boot_canary_runs_once_not_per_message(legacy, monkeypatch):
    calls = []
    monkeypatch.setattr(persist_redaction_selfcheck, "run_selfcheck", lambda: calls.append(1) or [])
    legacy.create_session("once", "cli")
    legacy.append_message("once", "user", "hello")
    legacy.append_message("once", "assistant", "hi")
    persist_redaction_selfcheck.boot_selfcheck()  # already ran at import: a no-op
    assert calls == []


def test_dry_run_report_is_read_only_and_counts_per_rule(tmp_path, capsys):
    canaries = persist_redaction_selfcheck.generate_canaries()
    store_dir = tmp_path / "store"
    store_dir.mkdir()
    db = store_dir / "state.db"
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, content TEXT, tool_calls TEXT)")
    conn.execute("CREATE TABLE sessions (id TEXT, title TEXT)")
    conn.execute("INSERT INTO messages (content, tool_calls) VALUES (?, ?)",
                 (canaries["sk_key"][0], json.dumps([{"function": {"arguments": canaries["aws_akia"][1]}}])))
    conn.execute("INSERT INTO messages (content) VALUES (?)", ("\x00json:" + json.dumps([{"text": canaries["github_token"][0]}]),))
    conn.execute("INSERT INTO messages (content) VALUES ('nothing here')")
    conn.execute("INSERT INTO sessions VALUES ('s', 'clean')")
    conn.commit()
    conn.close()
    before = hashlib.sha256(db.read_bytes()).hexdigest()

    report = persist_redaction.dry_run_report(db)
    assert report["mode"] == "dry-run"
    assert report["tables"]["messages"] == {"rows": 3, "rows_with_hits": 2,
                                            "hits": {"aws_akia": 1, "github_token": 1, "sk_key": 1}}
    assert report["tables"]["sessions"] == {"rows": 1, "rows_with_hits": 0, "hits": {}}
    assert report["totals"] == {"aws_akia": 1, "github_token": 1, "sk_key": 1}

    assert persist_redaction.main(["--dry-run", "--db", str(db)]) == 0
    out = capsys.readouterr().out
    assert not [c for _, s in canaries.values() for c in _secret_chunks(s) if c in out]
    assert persist_redaction.main(["--db", str(db)]) == 2  # no destructive mode exists
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before
    assert sorted(p.name for p in store_dir.iterdir()) == ["state.db"]  # no -wal/-journal: never opened for write
