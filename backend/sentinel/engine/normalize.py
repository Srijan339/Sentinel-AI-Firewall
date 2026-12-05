"""Text normalization that defeats common obfuscation, with a map back to the original.

Detectors run on the normalized text. Every normalized character remembers which
original characters produced it, so a detection's span can be mapped back to the
exact original text (for UI highlighting and redaction).

Steps, per original character:
1. Drop invisible characters: Unicode format chars (zero-width space/joiner, soft
   hyphen, BOM, bidi controls...), control chars other than tab/newline, and a few
   blank "filler" letters.
2. NFKC (fullwidth, math alphanumerics, ligatures and compatibility forms).
3. Strip diacritics, but only where that yields plain ASCII ("\u00ed" -> "i"; Hangul,
   CJK and other scripts are left alone).
4. Fold Unicode decimal digits to ASCII ("\uff14" and "\u0967" -> "4" and "1").
5. Fold common Cyrillic/Greek homoglyphs to the Latin letter they imitate.

Known limitation: folding is applied to all text, so genuine Greek or Cyrillic
words become Latin look-alikes in the normalized view. That only affects detection;
the original text is never modified.
"""

import re
import unicodedata
from dataclasses import dataclass

_KEEP_CONTROLS = frozenset("\t\n\r")
# Letters that render as blank space.
_BLANK_LETTERS = frozenset("\u115f\u1160\u3164\uffa0\u2800")


def _pairs(lookalikes: str, latin: str) -> dict[str, str]:
    # strict=True: a missing or extra character fails at import, not silently.
    return dict(zip(lookalikes, latin, strict=True))


# Escaped on purpose: in source, a Cyrillic "a" is indistinguishable from a Latin one.
_HOMOGLYPHS: dict[str, str] = {
    **_pairs(  # Cyrillic lowercase
        "\u0430\u0432\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455"
        "\u0501\u04bb\u04cf\u051b\u051d\u043a\u043c\u043d\u0442\u0475",
        "abeopcyxijsdhlqwkmhtv",
    ),
    **_pairs(  # Cyrillic uppercase
        "\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420"
        "\u0421\u0422\u0425\u0423\u0406\u0408\u0405\u0500",
        "ABEKMHOPCTXYIJSD",
    ),
    **_pairs(  # Greek lowercase
        "\u03b1\u03b5\u03b9\u03ba\u03bd\u03bf\u03c1\u03c4\u03c5\u03c7",
        "aeikvoptux",
    ),
    **_pairs(  # Greek uppercase
        "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
        "ABEZHIKMNOPTYX",
    ),
    **_pairs("\u0131\u0261\u0251", "iga"),  # Latin dotless i, script g, alpha
}


@dataclass(frozen=True, slots=True)
class NormalizedText:
    text: str
    # For each normalized character: the [start, end) range in the original text.
    # None means the text was unchanged, so offsets map one to one.
    _source: tuple[tuple[int, int], ...] | None

    def to_original(self, start: int, end: int) -> tuple[int, int]:
        """Map a [start, end) span in the normalized text to the original text."""
        if not 0 <= start < end <= len(self.text):
            raise ValueError(f"span [{start}, {end}) outside normalized text")
        if self._source is None:
            return start, end
        return self._source[start][0], self._source[end - 1][1]


# ASCII control characters to drop (tab, newline and carriage return are kept).
_ASCII_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _is_invisible(ch: str) -> bool:
    category = unicodedata.category(ch)
    if category == "Cf" or ch in _BLANK_LETTERS:
        return True
    return category == "Cc" and ch not in _KEEP_CONTROLS


def _strip_marks_if_ascii(ch: str) -> str:
    if ch.isascii():
        return ch
    base = "".join(c for c in unicodedata.normalize("NFKD", ch) if not unicodedata.combining(c))
    return base if base and base.isascii() else ch


def _fold(ch: str) -> str:
    """Fold one NFKC output character. May return "" (a lone combining mark)."""
    if unicodedata.combining(ch):
        return ""
    if ch.isdecimal() and not ch.isascii():
        return str(unicodedata.decimal(ch))
    ch = _HOMOGLYPHS.get(ch, ch)
    return _strip_marks_if_ascii(ch)


def normalize(raw: str) -> NormalizedText:
    # Fast path: plain ASCII without control characters is already normal.
    if raw.isascii() and not _ASCII_CONTROL_RE.search(raw):
        return NormalizedText(text=raw, _source=None)

    out: list[str] = []
    source: list[tuple[int, int]] = []
    for i, ch in enumerate(raw):
        if ch.isascii() and ch.isprintable():  # common case: nothing to fold
            out.append(ch)
            source.append((i, i + 1))
            continue
        if _is_invisible(ch):
            continue
        for c in unicodedata.normalize("NFKC", ch):
            for folded in _fold(c):
                out.append(folded)
                source.append((i, i + 1))
    return NormalizedText(text="".join(out), _source=tuple(source))
