"""Automated tests for static phishing_analyzer service."""

import pytest

from services.phishing_analyzer import analyze_url


def test_valid_https_url():
    res = analyze_url("https://example.com")
    assert res["valid"] is True
    assert res["uses_https"] is True
    assert res["verdict"] == "SAFE-LOOKING"
    assert res["risk_score"] < 25


def test_valid_http_url_flags_no_https():
    res = analyze_url("http://example.com")
    assert res["valid"] is True
    assert res["uses_https"] is False
    assert any(i["code"] == "NO_HTTPS" for i in res["indicators"])


def test_empty_url_raises():
    with pytest.raises(ValueError):
        analyze_url("   ")


def test_invalid_url_format():
    res = analyze_url("not a valid url")
    assert res["valid"] is False
    assert res["verdict"] == "INVALID URL"


def test_ip_based_hostname():
    res = analyze_url("http://192.168.1.5/login")
    assert any(i["code"] == "IP_HOSTNAME" for i in res["indicators"])
    assert res["risk_score"] >= 30


def test_suspicious_keywords():
    res = analyze_url("https://example.com/verify-account-login-password")
    assert any(i["code"] == "SUSPICIOUS_KEYWORDS" for i in res["indicators"])


def test_excessive_subdomains():
    res = analyze_url("http://a.b.c.d.evil-site.xyz/signin")
    assert any(i["code"] == "EXCESSIVE_SUBDOMAINS" for i in res["indicators"])
    assert res["verdict"] in ("SUSPICIOUS", "POTENTIALLY PHISHING")


def test_url_shortener():
    res = analyze_url("https://bit.ly/3xYzAbC")
    assert any(i["code"] == "URL_SHORTENER" for i in res["indicators"])


def test_extremely_long_url():
    long_url = "https://example.com/" + ("a" * 2100)
    res = analyze_url(long_url)
    assert res["valid"] is False
    assert res["verdict"] == "POTENTIALLY PHISHING"


def test_malformed_port():
    res = analyze_url("http://example.com:99999/test")
    assert res["valid"] is False
    assert any(i["code"] == "MALFORMED_URL_PORT" for i in res["indicators"])


def test_encoded_characters():
    res = analyze_url("https://example.com/%6c%6f%67%69%6e")
    assert any(i["code"] == "EXCESSIVE_ENCODING" for i in res["indicators"])
