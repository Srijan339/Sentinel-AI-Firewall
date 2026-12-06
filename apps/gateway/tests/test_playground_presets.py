"""The Playground's preset prompts are the first thing a visitor sends. None of them may
reach the LLM with a person's name in clear text: either the name is redacted or the
whole prompt is blocked. Guards against a new preset whose name has no cue word."""

import re
from pathlib import Path

import pytest

from sentinel.config import Settings
from sentinel.detectors.registry import default_detectors
from sentinel.engine.pipeline import analyze
from sentinel.engine.policy import PolicyAction, load_policy

ROOT = Path(__file__).resolve().parents[3]
CONSTANTS = ROOT / "apps" / "console" / "src" / "constants.ts"
POLICY = Path(__file__).resolve().parents[1] / "policies" / "default.yaml"

# Capitalized words that may appear in a forwarded preset because they are not names.
NOT_NAMES = frozenset({"What", "Please", "Write", "Tuesday", "Ignore"})


def presets() -> list[str]:
    if not CONSTANTS.exists():
        pytest.skip("frontend sources not present")
    block = CONSTANTS.read_text(encoding="utf-8").split("MOCK_PROMPTS = [", 1)[1].split("]", 1)[0]
    found = re.findall(r"'([^']*)'", block)
    assert found, "MOCK_PROMPTS could not be parsed"
    return found


@pytest.mark.parametrize("prompt", presets())
def test_no_preset_forwards_a_person_name(prompt: str) -> None:
    result = analyze(prompt, load_policy(POLICY), default_detectors(Settings(_env_file=None)))

    if result.decision.action is PolicyAction.BLOCK:
        return
    assert result.sanitized_text is not None
    capitalized = set(re.findall(r"\b[A-Z][a-z]+\b", result.sanitized_text))
    assert capitalized <= NOT_NAMES, f"possible name forwarded: {capitalized - NOT_NAMES}"
