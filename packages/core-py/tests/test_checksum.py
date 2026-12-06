import pytest

from sentinel_core.detectors.checksum import iban_valid, luhn_valid, verhoeff_valid


@pytest.mark.parametrize(
    "number",
    [
        "4111111111111111",  # Visa test card
        "4242424242424242",
        "5555555555554444",  # Mastercard test card
        "378282246310005",  # Amex test card
        "6011111111111117",  # Discover test card
        "79927398713",  # classic Luhn example
    ],
)
def test_luhn_accepts_valid_numbers(number: str) -> None:
    assert luhn_valid(number)


@pytest.mark.parametrize(
    "number",
    ["4111111111111112", "1234567812345678", "79927398710", "", "12a4"],
)
def test_luhn_rejects_invalid_numbers(number: str) -> None:
    assert not luhn_valid(number)


# Reference values from the Verhoeff algorithm's published examples:
# check digit of 236 is 3, of 12345 is 1, of 123456789012 is 0.
@pytest.mark.parametrize("number", ["2363", "123451", "1234567890120"])
def test_verhoeff_accepts_reference_values(number: str) -> None:
    assert verhoeff_valid(number)


@pytest.mark.parametrize("number", ["2364", "123452", "1234567890121", "", "12x4"])
def test_verhoeff_rejects_wrong_check_digit(number: str) -> None:
    assert not verhoeff_valid(number)


def test_verhoeff_catches_adjacent_transposition() -> None:
    assert verhoeff_valid("123451")
    assert not verhoeff_valid("213451")


@pytest.mark.parametrize(
    "iban",
    [
        "GB82WEST12345698765432",  # standard documentation example
        "GB82 WEST 1234 5698 7654 32",
        "DE89370400440532013000",
        "FR1420041010050500013M02606",
        "gb82west12345698765432",
    ],
)
def test_iban_accepts_valid(iban: str) -> None:
    assert iban_valid(iban)


@pytest.mark.parametrize(
    "iban",
    [
        "GB82WEST12345698765433",  # wrong checksum
        "GB82WEST1234569876543",  # wrong length for GB
        "XX82WEST12345698765432",  # unknown country
        "DE8937040044053201300",  # wrong length for DE
        "",
    ],
)
def test_iban_rejects_invalid(iban: str) -> None:
    assert not iban_valid(iban)
