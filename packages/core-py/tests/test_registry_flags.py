"""The default detector list, and the optional layers that must fail loudly."""

import pytest

from sentinel_core.detectors.registry import default_detectors


def test_default_detectors_run_cheapest_first() -> None:
    assert [d.name for d in default_detectors()] == ["regex_pii", "phi", "secrets", "injection"]


@pytest.mark.parametrize(
    ("flag", "message"), [("enable_ner", "NER"), ("enable_llm_judge", "LLM-judge")]
)
def test_unimplemented_layers_refuse_to_run(flag: str, message: str) -> None:
    with pytest.raises(NotImplementedError, match=message):
        default_detectors(**{flag: True})
