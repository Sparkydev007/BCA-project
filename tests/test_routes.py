"""Integration tests for Flask pages, API endpoints, CSRF, and security headers."""

import re

import pytest

from app import create_app
from config import TestingConfig


@pytest.fixture()
def client():
    app = create_app(TestingConfig)
    with app.test_client() as test_client:
        yield test_client


def _extract_csrf(client, path="/password-checker") -> str:
    resp = client.get(path)
    assert resp.status_code == 200
    match = re.search(rb'name="csrf-token"\s+content="([^"]+)"', resp.data)
    assert match, "CSRF token meta tag not found"
    return match.group(1).decode("utf-8")


@pytest.mark.parametrize(
    "path",
    ["/", "/password-checker", "/phishing-detector", "/safety-tips", "/about"],
)
def test_all_pages_load_with_security_headers(client, path):
    resp = client.get(path)
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "Content-Security-Policy" in resp.headers


def test_404_page(client):
    resp = client.get("/does-not-exist")
    assert resp.status_code == 404


def test_check_password_api_valid(client, caplog):
    token = _extract_csrf(client, "/password-checker")
    secret = "UltraUnique!Pass#2027"
    resp = client.post(
        "/api/check-password",
        json={"password": secret},
        headers={"X-CSRFToken": token},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["strength"] == "Strong"
    assert secret not in resp.get_data(as_text=True)
    assert secret not in caplog.text
    assert "no-store" in resp.headers.get("Cache-Control", "")


def test_check_password_api_rejects_missing_csrf(client):
    resp = client.post("/api/check-password", json={"password": "abc"})
    assert resp.status_code == 400


def test_check_password_api_rejects_bad_payload(client):
    token = _extract_csrf(client, "/password-checker")
    resp = client.post(
        "/api/check-password",
        json={"wrong": "field"},
        headers={"X-CSRFToken": token},
    )
    assert resp.status_code == 400


def test_analyze_url_api_valid(client):
    token = _extract_csrf(client, "/phishing-detector")
    resp = client.post(
        "/api/analyze-url",
        json={"url": "http://192.168.1.10/login-verify"},
        headers={"X-CSRFToken": token},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["verdict"] in ("SUSPICIOUS", "POTENTIALLY PHISHING")


def test_analyze_url_api_rejects_empty(client):
    token = _extract_csrf(client, "/phishing-detector")
    resp = client.post(
        "/api/analyze-url",
        json={"url": ""},
        headers={"X-CSRFToken": token},
    )
    assert resp.status_code == 400
