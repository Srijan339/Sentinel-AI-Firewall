"""Outbound check: does the model's reply repeat the system prompt?

Word 8-gram shingles of each system prompt are compared with the reply. A leak is
reported when the reply shares at least MIN_SHARED shingles and they cover at least
MIN_COVERAGE of the prompt (or MIN_SHARED_ABSOLUTE shingles for long prompts).
Short, generic overlaps ("you are a helpful assistant") stay below the bar.

Limitation: paraphrased or translated leaks are not caught; this is verbatim reuse.
"""

import re
from collections.abc import Iterable

from sentinel_core.detectors.base import Category, Detection

NAME = "leakage"
SHINGLE = 8
MIN_SHARED = 3
MIN_COVERAGE = 0.25
MIN_SHARED_ABSOLUTE = 20

_WORD_RE = re.compile(r"\w+")


def _words(text: str) -> list[re.Match[str]]:
    return list(_WORD_RE.finditer(text))


def _shingles(words: list[str]) -> list[tuple[str, ...]]:
    return [tuple(words[i : i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)]


def system_prompt_leaks(reply: str, system_prompts: Iterable[str]) -> list[Detection]:
    reply_matches = _words(reply)
    reply_words = [m.group().lower() for m in reply_matches]
    reply_shingles = _shingles(reply_words)
    hits: list[Detection] = []
    for prompt in system_prompts:
        prompt_shingles = set(_shingles([m.group().lower() for m in _words(prompt)]))
        if not prompt_shingles:
            continue
        shared_at = [i for i, sh in enumerate(reply_shingles) if sh in prompt_shingles]
        shared = len(set(reply_shingles[i] for i in shared_at))
        coverage = shared / len(prompt_shingles)
        if shared < MIN_SHARED or (coverage < MIN_COVERAGE and shared < MIN_SHARED_ABSOLUTE):
            continue
        start = reply_matches[shared_at[0]].start()
        end = reply_matches[shared_at[-1] + SHINGLE - 1].end()
        confidence = round(min(1.0, 0.6 + coverage), 3)
        hits.append(
            Detection(Category.INJECTION, "SYSTEM_PROMPT_LEAK", start, end, confidence, NAME)
        )
    return hits
