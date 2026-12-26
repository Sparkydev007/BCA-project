"""Automated tests for password_analyzer service."""

from services.password_analyzer import analyze_password


def test_empty_password():
    res = analyze_password("")
    assert res["score"] == 0
    assert res["strength"] == "Weak"
    assert res["length"] == 0
    assert res["checks"]["min_length"] is False


def test_weak_common_password():
    res = analyze_password("password123")
    assert res["strength"] == "Weak"
    assert res["score"] <= 20
    assert res["checks"]["no_common_pattern"] is False


def test_letters_only_password():
    res = analyze_password("abcdefghij")
    assert res["checks"]["lowercase"] is True
    assert res["checks"]["uppercase"] is False
    assert res["checks"]["digit"] is False
    assert res["checks"]["special"] is False
    assert res["strength"] == "Weak"


def test_medium_password():
    res = analyze_password("Secure2025")
    assert res["checks"]["uppercase"] is True
    assert res["checks"]["lowercase"] is True
    assert res["checks"]["digit"] is True
    assert res["strength"] in ("Medium", "Weak")


def test_strong_password():
    res = analyze_password("C0sm!c_V@ult#2027!")
    assert res["strength"] == "Strong"
    assert res["score"] >= 70
    assert all(res["checks"].values())


def test_password_with_symbols_and_digits():
    res = analyze_password("9$7#2@5!8&")
    assert res["checks"]["digit"] is True
    assert res["checks"]["special"] is True
    assert res["checks"]["lowercase"] is False
    assert res["checks"]["uppercase"] is False


def test_common_keyboard_pattern():
    res = analyze_password("Qwerty!234")
    assert res["checks"]["no_common_pattern"] is False
    assert any("keyboard" in issue.lower() for issue in res["issues"])


def test_long_passphrase():
    res = analyze_password("correct horse battery staple river 49!")
    assert res["strength"] == "Strong"
    assert res["length"] > 20


def test_unicode_password():
    res = analyze_password("Sécüré_Pässwørd!99")
    assert res["strength"] == "Strong"
    assert res["entropy_bits"] > 80


def test_raw_password_not_returned():
    secret = "MyUltraSecret!9988"
    res = analyze_password(secret)
    assert secret not in str(res)
