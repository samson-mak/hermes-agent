"""``skills.index_names_only``: config-driven names-only demotion of skill-index categories."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from agent import coding_context, system_prompt
from agent.prompt_builder import _render_skills_index
from agent.system_prompt import _index_names_only_categories, _skills_prompt
from hermes_cli import config

_SKILLS = {
    "knowledge": [("bazi-reading", "Read a four-pillars chart in depth"),
                  ("tarot-spread", "Lay out and interpret a ten-card spread")],
    "knowledge/deep": [("ziwei-chart", "Plot a purple-star astrology chart")],
    "software-development": [("tdd", "Red-green-refactor loop for every change"),
                             ("code-review", "Review a diff for correctness bugs")],
}
_DEMOTED_DESCS = [d for cat in ("knowledge", "knowledge/deep") for _, d in _SKILLS[cat]]
_KEPT_DESCS = [d for _, d in _SKILLS["software-development"]]


def _set_config(monkeypatch, cfg):
    monkeypatch.setattr(config, "load_config_readonly", lambda: cfg)


def _capture_skills_prompt_call(monkeypatch) -> dict:
    """Run the real _skills_prompt with posture empty; return the kwargs it hands the builder."""
    monkeypatch.setattr(coding_context, "coding_compact_skill_categories", lambda **_: frozenset())
    seen: dict = {}
    monkeypatch.setattr(system_prompt._pb, "build_skills_system_prompt", lambda **kw: seen.update(kw) or "")
    monkeypatch.setattr(system_prompt, "_agent_skills_dir", lambda _agent: None)
    _skills_prompt(SimpleNamespace(valid_tool_names={"skill_view"}, platform="cli"))
    return seen


@pytest.mark.parametrize("cfg", [{}, {"skills": {}}, {"skills": None}])
def test_helper_returns_empty_when_config_absent(monkeypatch, cfg):
    _set_config(monkeypatch, cfg)
    assert _index_names_only_categories() == frozenset()
    # Inert end-to-end: _skills_prompt still hands the builder None, exactly as before the key existed.
    assert _capture_skills_prompt_call(monkeypatch)["compact_categories"] is None


def test_helper_reads_list_and_string(monkeypatch):
    _set_config(monkeypatch, {"skills": {"index_names_only": ["knowledge", "vendor"]}})
    assert _index_names_only_categories() == frozenset({"knowledge", "vendor"})

    _set_config(monkeypatch, {"skills": {"index_names_only": "knowledge"}})
    assert _index_names_only_categories() == frozenset({"knowledge"})

    _set_config(monkeypatch, {"skills": {"index_names_only": ["knowledge", "", "  ", None, 3, {"x": 1}, " vendor "]}})
    assert _index_names_only_categories() == frozenset({"knowledge", "vendor"})

    # Nested entries resolve to their top-level segment, the key _render_skills_index matches on.
    _set_config(monkeypatch, {"skills": {"index_names_only": ["knowledge/bazi-chart-reading"]}})
    assert _index_names_only_categories() == frozenset({"knowledge"})

    # Configured categories reach the builder through the real _skills_prompt.
    _set_config(monkeypatch, {"skills": {"index_names_only": ["knowledge"]}})
    assert _capture_skills_prompt_call(monkeypatch)["compact_categories"] == frozenset({"knowledge"})


def test_helper_fails_open_on_broken_config(monkeypatch):
    def _boom():
        raise RuntimeError("config.yaml is unreadable")

    monkeypatch.setattr(config, "load_config_readonly", _boom)
    assert _index_names_only_categories() == frozenset()

    for bad in (7, 3.5, {"knowledge": True}, True):
        _set_config(monkeypatch, {"skills": {"index_names_only": bad}})
        assert _index_names_only_categories() == frozenset()

    _set_config(monkeypatch, {"skills": "not-a-mapping"})
    assert _index_names_only_categories() == frozenset()


def test_render_demotes_category_to_names_only_but_keeps_every_name():
    out = _render_skills_index(_SKILLS, frozenset({"knowledge"}), {"skill_view"})
    lines = out.splitlines()

    # (a) demoted categories (incl. the nested child) are one names-only line holding every name
    for cat in ("knowledge", "knowledge/deep"):
        [line] = [ln for ln in lines if ln.strip().startswith(f"{cat} [names only]:")]
        for name, _ in _SKILLS[cat]:
            assert name in line
    # (b) none of their descriptions survive anywhere in the block
    for desc in _DEMOTED_DESCS:
        assert desc not in out
    # (c) the other category renders its rows unchanged
    for name, desc in _SKILLS["software-development"]:
        assert f"    - {name}: {desc}" in lines

    # (d) the unconfigured default path keeps every description and demotes nothing
    default = _render_skills_index(_SKILLS, None, {"skill_view"})
    for desc in _DEMOTED_DESCS + _KEPT_DESCS:
        assert desc in default
    assert "[names only]" not in default
