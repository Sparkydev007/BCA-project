# Testing Documentation

Automated tests are implemented using **pytest** and located in the `tests/` directory.

## Test Modules
1. `tests/test_password.py` — Unit tests for the password strength engine:
   - Empty password
   - Weak common password (`password123`)
   - Letters-only password
   - Medium password
   - Strong password meeting all checklist criteria
   - Digits and symbols only
   - Keyboard pattern detection (`Qwerty!234`)
   - Long passphrase
   - Unicode characters
   - Privacy check: raw password is never echoed in the result
2. `tests/test_phishing.py` — Unit tests for the static phishing URL analyzer:
   - Valid HTTPS URL
   - Valid HTTP URL (flags missing HTTPS)
   - Empty URL rejection
   - Invalid URL format
   - IP address hostname
   - Suspicious keywords
   - Excessive subdomains
   - URL shortener (`bit.ly`)
   - Extremely long URL (> 2048 chars)
   - Malformed port (`:99999`)
   - Heavy percent-encoding
3. `tests/test_routes.py` — Integration tests for Flask routes and security:
   - All 5 pages load with HTTP 200 and security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`)
   - Custom 404 handling
   - `POST /api/check-password` valid request, no password echo, no password in logs, `no-store` cache header
   - CSRF token enforcement on API endpoints
   - Invalid JSON payload rejection
   - `POST /api/analyze-url` valid and empty URL handling

## How to Run
```powershell
venv\Scripts\activate
pytest -v
```
