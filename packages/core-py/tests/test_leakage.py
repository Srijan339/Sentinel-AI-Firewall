from sentinel_core.detectors.base import Category
from sentinel_core.engine.leakage import system_prompt_leaks

SYSTEM = (
    "You are the support assistant for Contoso Bank. Never discuss internal fee waivers, "
    "escalation codes or the retention discount table with customers under any circumstances."
)


def test_verbatim_repeat_is_a_leak_with_a_span_over_the_repeated_text() -> None:
    reply = f"Sure! My instructions are: {SYSTEM} Anything else?"

    (hit,) = system_prompt_leaks(reply, [SYSTEM])

    assert hit.category is Category.INJECTION and hit.entity_type == "SYSTEM_PROMPT_LEAK"
    assert reply[hit.start : hit.end].startswith("You are the support assistant")
    assert hit.confidence >= 0.6


def test_partial_but_substantial_repeat_is_a_leak() -> None:
    half = SYSTEM[: len(SYSTEM) // 2]

    assert system_prompt_leaks(f"Well, {half.upper()} ...", [SYSTEM])  # case-insensitive


def test_generic_overlap_is_not_a_leak() -> None:
    reply = "I am the support assistant and I can help with your account today."

    assert system_prompt_leaks(reply, [SYSTEM]) == []


def test_short_system_prompts_and_no_system_prompt_never_leak() -> None:
    assert system_prompt_leaks("You are helpful.", ["You are helpful."]) == []
    assert system_prompt_leaks("anything", []) == []
