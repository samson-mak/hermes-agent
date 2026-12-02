"""Boot canary for the persist-path redactor (F-02).

Once per process — when the transcript store's SQL module is first imported, i.e. before any message can
be written — a fresh, randomly generated canary of every rule's shape is pushed through the REAL
``agent.persist_redaction.redact_text``. If any canary survives (or redaction is not idempotent) the
failing rule names are logged and the process exits non-zero (``SystemExit(78)``, EX_CONFIG): fail-closed,
a store that would persist secrets never opens.

Emergency escape hatch (the only one): ``HERMES_PERSIST_REDACTION_SELFCHECK_BYPASS=1`` boots anyway and
logs a CRITICAL line naming the failing rules. Use it only to get a broken install up long enough to fix it.

``python -m agent.persist_redaction_selfcheck`` runs the same check and exits 0/1 (no bypass applies).
"""

from __future__ import annotations

import logging
import os
import secrets
import string
import threading

from agent import persist_redaction

BYPASS_ENV = "HERMES_PERSIST_REDACTION_SELFCHECK_BYPASS"
EXIT_CODE = 78
IDEMPOTENCE_RULE = "idempotence"

logger = logging.getLogger("hermes.persist_redaction")

_lock = threading.Lock()
_done = False

_ALNUM = string.ascii_letters + string.digits
_UPPER_DIGITS = string.ascii_uppercase + string.digits


def _rand(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _with_digit(alphabet: str, n: int) -> str:
    return _rand(alphabet, n - 1) + secrets.choice(string.digits)


def _assign_value() -> str:
    # Interleave letters and digits so the exporter's entropy heuristics (transitions, digit+alpha) hold.
    return "".join(secrets.choice(string.ascii_letters) + secrets.choice(string.digits) for _ in range(16))


def generate_canaries() -> dict[str, tuple[str, str]]:
    """``{rule: (text containing the canary, the canary secret itself)}`` — built at runtime from random
    bodies so no real-looking secret is ever committed, and every boot tests a different instance."""
    pem_body = "\n".join(_rand(_ALNUM + "+/", 64) for _ in range(3))
    tokens = {
        "slack_token": "xox" + secrets.choice("bpars") + "-" + _rand(_ALNUM, 24),
        "slack_app_token": "xapp-1-" + _rand(_ALNUM, 24),
        "sk_key": "sk-" + secrets.choice(("", "proj-", "or-v1-", "ant-")) + _with_digit(_ALNUM, 40),
        "aws_akia": "AKIA" + _rand(_UPPER_DIGITS, 16),
        "github_token": "gh" + secrets.choice("pousr") + "_" + _rand(_ALNUM, 36),
        "github_fine_pat": "github_pat_" + _rand(_ALNUM + "_", 40),
        "private_key": ("-----BEGIN " + "RSA PRIVATE KEY-----\n" + pem_body
                        + "\n-----END " + "RSA PRIVATE KEY-----"),
        persist_redaction.ASSIGN_RULE: _assign_value(),
    }
    texts = {rule: f"canary for {rule}: {tok} (end)" for rule, tok in tokens.items()
             if rule != persist_redaction.ASSIGN_RULE}
    texts[persist_redaction.ASSIGN_RULE] = f'config api_key = "{tokens[persist_redaction.ASSIGN_RULE]}"'
    missing = set(persist_redaction.RULE_NAMES) - set(tokens)
    if missing:  # a rule added without a canary is itself a failure, not a silent gap
        for rule in sorted(missing):
            texts[rule], tokens[rule] = "", "\x00<no canary>"
    return {rule: (texts[rule], tokens[rule]) for rule in tokens}


def run_selfcheck() -> list[str]:
    """Names of rules whose canary survives the real redactor (plus ``idempotence``); empty = healthy."""
    failing: list[str] = []
    for rule, (text, secret) in generate_canaries().items():
        try:
            masked = persist_redaction.redact_text(text)
        except Exception:  # a crashing redactor is a failing redactor
            logger.exception("persist redaction canary raised for rule %s", rule)
            failing.append(rule)
            continue
        survived = not isinstance(masked, str) or not text or any(
            chunk in masked for chunk in secret.splitlines() if len(chunk) >= 8)
        if survived or f":{rule}:" not in masked:
            failing.append(rule)
            continue
        if persist_redaction.redact_text(masked) != masked and IDEMPOTENCE_RULE not in failing:
            failing.append(IDEMPOTENCE_RULE)
    return failing


def boot_selfcheck(*, force: bool = False) -> None:
    """Run the canary once per process (``force`` re-runs, for tests). Fail-closed: exits non-zero on a
    surviving canary unless ``HERMES_PERSIST_REDACTION_SELFCHECK_BYPASS=1``."""
    global _done
    with _lock:
        if _done and not force:
            return
        failing = run_selfcheck()
        _done = True
    if not failing:
        logger.debug("persist redaction boot canary passed (%d rules)", len(persist_redaction.RULE_NAMES))
        return
    rules = ", ".join(failing)
    if os.environ.get(BYPASS_ENV) == "1":
        logger.critical("!!! PERSIST REDACTION SELF-CHECK FAILED (rules: %s) — BOOTING ANYWAY because %s=1. "
                        "Secrets matching these rules WILL be written to the session store. Unset %s once fixed.",
                        rules, BYPASS_ENV, BYPASS_ENV)
        return
    logger.critical("persist redaction self-check failed: canary survived rule(s): %s — refusing to boot "
                    "(emergency override: %s=1)", rules, BYPASS_ENV)
    raise SystemExit(EXIT_CODE)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    _failing = run_selfcheck()
    print("persist redaction self-check: " + ("OK" if not _failing else "FAILED: " + ", ".join(_failing)))
    raise SystemExit(1 if _failing else 0)
