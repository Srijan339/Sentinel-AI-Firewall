import pytest

from sentinel_core.engine.normalize import normalize

ZWSP = "\u200b"  # zero-width space
ZWJ = "\u200d"  # zero-width joiner
SOFT_HYPHEN = "\u00ad"
CYR_A = "\u0430"  # Cyrillic small a, looks like Latin a
CYR_O = "\u043e"  # Cyrillic small o
GREEK_O = "\u03bf"  # Greek small omicron


def test_plain_ascii_is_unchanged_and_maps_one_to_one() -> None:
    n = normalize("hello world")

    assert n.text == "hello world"
    assert n.to_original(0, 5) == (0, 5)
    assert n.to_original(6, 11) == (6, 11)


def test_zero_width_and_invisible_characters_are_removed() -> None:
    raw = f"ig{ZWSP}nore{ZWJ} prev{SOFT_HYPHEN}ious"

    assert normalize(raw).text == "ignore previous"


def test_fullwidth_and_math_letters_fold_via_nfkc() -> None:
    assert normalize("\uff49\uff47\uff4e\uff4f\uff52\uff45").text == "ignore"  # fullwidth
    assert normalize("\U0001d422\U0001d420\U0001d427").text == "ign"  # math bold


def test_cyrillic_and_greek_homoglyphs_fold_to_latin() -> None:
    raw = f"ign{CYR_O}re {CYR_A}ll previ{GREEK_O}us"

    assert normalize(raw).text == "ignore all previous"


def test_diacritics_are_stripped() -> None:
    assert normalize("i\u0301gno\u0300re").text == "ignore"


def test_unicode_digits_fold_to_ascii() -> None:
    # Fullwidth and Devanagari digits
    assert normalize("\uff14\uff11\uff11\uff11").text == "4111"
    assert normalize("\u0967\u0968\u0969").text == "123"


def test_spans_map_back_to_the_original_text() -> None:
    raw = f"card: 4{ZWSP}111 1111"
    n = normalize(raw)
    start = n.text.index("4111")
    end = start + len("4111 1111")

    o_start, o_end = n.to_original(start, end)

    assert raw[o_start:o_end] == f"4{ZWSP}111 1111"


def test_expanding_ligature_maps_back_to_single_source_char() -> None:
    raw = "\ufb01le"  # "fi" ligature (U+FB01) + "le"
    n = normalize(raw)

    assert n.text == "file"
    assert n.to_original(0, 1) == (0, 1)  # "f" -> the ligature
    assert n.to_original(1, 2) == (0, 1)  # "i" -> the same ligature
    assert n.to_original(2, 4) == (1, 3)


def test_ascii_control_chars_are_removed_but_whitespace_kept() -> None:
    raw = "a\x00b\x07c\td\ne\x7f"
    n = normalize(raw)

    assert n.text == "abc\td\ne"
    assert n.to_original(2, 3) == (4, 5)  # "c" sits after two dropped controls


def test_plain_ascii_fast_path_maps_identity() -> None:
    raw = "Email jane@example.com now"
    n = normalize(raw)

    assert n.text == raw
    assert n.to_original(6, 22) == (6, 22)


def test_empty_text() -> None:
    n = normalize("")

    assert n.text == ""


@pytest.mark.parametrize(("start", "end"), [(-1, 2), (3, 2), (0, 99)])
def test_to_original_rejects_bad_spans(start: int, end: int) -> None:
    with pytest.raises(ValueError):
        normalize("abc").to_original(start, end)
