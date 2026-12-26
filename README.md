<div align="center">

# CyberShield
### Password Strength Checker & Static Phishing URL Detector

**A Privacy-First Cybersecurity Web Application — BCA Final-Year Academic Project (2026–2027)**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1.0-000000?style=for-the-badge&logo=flask&logoColor=white)
![Security](https://img.shields.io/badge/Security-CSRF%20%7C%20CSP%20%7C%20SSRF--Safe-0EA5E9?style=for-the-badge)
![Tests](https://img.shields.io/badge/Pytest-32%20Passed-10B981?style=for-the-badge&logo=pytest&logoColor=white)
![Offline](https://img.shields.io/badge/External%20APIs-None-22D3EE?style=for-the-badge)

*No password storage. No logging. No external URL fetching. Fully offline-ready.*

</div>

---

## Academic Project Details

| Field | Details |
| :--- | :--- |
| **Project Title** | Cybersecurity: Password Strength Checker and Phishing URL Detector |
| **Institution** | D.M.S. Mandal's College of Computer Applications |
| **Degree** | Bachelor of Computer Applications (BCA) |
| **Academic Year** | 2026–2027 |
| **Project Guide** | Prof. Prashant P. Redekar |
| **Team Members** | Meera B. Halashikar (`U15AQ24S0013`)<br>Manali M. Nevgeri (`U15AQ24S0019`)<br>Sadhana G. Hiroji (`U15AQ24S0057`) |

---

## Overview

**CyberShield** is a modern, dark-themed cybersecurity web application built with **Python 3, Flask, HTML5, CSS3, and Vanilla JavaScript**. It addresses two of the most common everyday security risks:

1. **Weak & Predictable Passwords** — Real-time strength evaluation with a 0–100 score, entropy estimate, pattern detection, checklist indicators, and actionable suggestions.
2. **Phishing & Malicious Links** — Static, string-only URL inspection that flags suspicious patterns without ever visiting, pinging, or resolving the target website.

---

## Key Features

### 1. Password Strength Checker
- **Real-time analysis** as you type with animated progress bar.
- **0–100 score** and **Weak / Medium / Strong** classification.
- **Entropy estimation** (bits) based on character pool size.
- **Individual checklist indicators**: length (8+ and 12+), uppercase, lowercase, digits, special characters, and absence of common patterns.
- **Pattern detection**: common passwords, keyboard walks (`qwerty`, `asdfgh`), sequential letters/digits (`abcd`, `1234`), repeated characters (`aaa`, `111`), repeated blocks, and trailing years.
- **Show / Hide password** toggle and **Reset & Clear** button.
- **Privacy Guarantee**: Evaluated strictly in memory. Never stored, logged, cached, saved in `localStorage`/`sessionStorage`, or sent to third-party services.

### 2. Static Phishing URL Detector
- **SSRF-safe by design**: Uses only Python standard libraries (`urllib.parse`, `ipaddress`, `re`). Never opens, fetches, crawls, or pings submitted URLs.
- **Risk score (0–100)** with clear verdicts: `SAFE-LOOKING`, `SUSPICIOUS`, `POTENTIALLY PHISHING`, or `INVALID URL`.
- **14 heuristic checks**:
  - HTTPS presence (explicitly noting HTTPS does *not* prove safety)
  - Unusual URL schemes
  - Raw IPv4/IPv6 address as hostname
  - Excessive URL length (`> 75`, `> 150`, `> 2048`)
  - Known URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`, etc.)
  - `@` symbol authority confusion
  - Excessive subdomains
  - High-risk / commonly abused TLDs
  - Punycode / IDN homograph risk (`xn--`)
  - Excessive hyphens in hostname
  - Brand impersonation patterns in subdomains/hyphenated hosts
  - Suspicious keywords (`login`, `verify`, `secure`, `bank`, `otp`, etc.)
  - Non-standard ports and malformed port detection
  - Heavy percent-encoding and `//` inside URL paths
- **Detailed explanations** for every detected indicator plus recommended user action.

### 3. Security Hardening
- **CSRF protection** on all API endpoints via `Flask-WTF`.
- **Strict HTTP security headers**: `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Permissions-Policy`.
- **No-cache API responses** (`Cache-Control: no-store, no-cache, must-revalidate`).
- **XSS prevention** via `textContent` rendering in JavaScript (no `innerHTML` with untrusted data).
- **Request size limit** (`MAX_CONTENT_LENGTH = 16 KB`) and safe error handling.
- **Ephemeral secret key** generated at runtime when `SECRET_KEY` is not set.

---

## System Architecture

```mermaid
flowchart LR
    User["User Browser (HTML/CSS/JS)"] -->|"HTTP + CSRF Token"| Flask["Flask App (app.py)"]
    Flask --> MainRoutes["main_routes.py (Pages)"]
    Flask --> PassRoutes["password_routes.py (API)"]
    Flask --> PhishRoutes["phishing_routes.py (API)"]
    PassRoutes --> PassSvc["password_analyzer.py"]
    PhishRoutes --> PhishSvc["phishing_analyzer.py"]
    MainRoutes --> Templates["Jinja2 Templates"]
    PassSvc -->|"JSON Report (No Storage)"| User
    PhishSvc -->|"JSON Report (No Fetch)"| User
```

---

## Project Structure

```text
BCA-project/
├── app.py                     # Flask application factory, CSRF, security headers
├── config.py                  # App & testing configuration
├── requirements.txt           # Python dependencies
├── .gitignore
├── README.md
├── routes/
│   ├── __init__.py
│   ├── main_routes.py         # Page routes (/, /password-checker, /phishing-detector, ...)
│   ├── password_routes.py     # POST /api/check-password
│   └── phishing_routes.py     # POST /api/analyze-url
├── services/
│   ├── __init__.py
│   ├── password_analyzer.py   # Pure heuristic password strength engine
│   └── phishing_analyzer.py   # Static string-only phishing URL engine
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── password_checker.html
│   ├── phishing_detector.html
│   ├── safety_tips.html
│   ├── about.html
│   └── 404.html
├── static/
│   ├── css/style.css          # Dark navy cybersecurity design system
│   └── js/
│       ├── main.js            # Navigation & CSRF helper
│       ├── password.js        # Password checker client
│       └── phishing.js        # Phishing URL detector client
├── tests/
│   ├── test_password.py       # 10 unit tests
│   ├── test_phishing.py       # 11 unit tests
│   └── test_routes.py         # 11 integration & security tests
└── docs/
    ├── architecture.md        # Architecture, DFD, Use-Case & Flowchart (Mermaid)
    ├── testing.md             # Test suite breakdown
    ├── user_manual.md         # Step-by-step usage guide
    └── viva_questions.md      # Viva preparation Q&A
```

---

## Installation & Quick Start

### Windows (PowerShell / Command Prompt)
```powershell
git clone https://github.com/Sparkydev007/BCA-project.git
cd BCA-project
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

### macOS / Linux
```bash
git clone https://github.com/Sparkydev007/BCA-project.git
cd BCA-project
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open your browser and visit: **`http://127.0.0.1:5000`**

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Home / Landing page |
| `GET` | `/password-checker` | Password Strength Checker UI |
| `GET` | `/phishing-detector` | Phishing URL Detector UI |
| `GET` | `/safety-tips` | Cybersecurity Safety Tips |
| `GET` | `/about` | Academic project & team details |
| `POST` | `/api/check-password` | JSON body: `{"password": "..."}` (requires `X-CSRFToken`) |
| `POST` | `/api/analyze-url` | JSON body: `{"url": "..."}` (requires `X-CSRFToken`) |

---

## Automated Testing

Run the full **pytest** suite:

```powershell
pytest -v
```

Latest verified result:
```text
32 passed in 0.47s
```

Tests cover password edge cases, common/keyboard patterns, Unicode passphrases, URL validation, IP hostnames, excessive subdomains, shorteners, malformed ports, encoded characters, CSRF enforcement, security headers, and zero password leakage in responses/logs.

---

## Limitations & Future Scope

**Limitations:**
- Both analyzers use deterministic heuristics and do **not** query live breach databases or external threat-intelligence feeds.
- No URL analysis result guarantees that a website is completely safe.

**Future Scope:**
- Optional k-anonymity breach checking.
- Machine-learning URL classifier trained on verified phishing datasets.
- Browser extension for real-time link warnings.
- Exportable educational awareness reports.

---

## Documentation
- [System Architecture & Mermaid Diagrams](docs/architecture.md)
- [Testing Documentation](docs/testing.md)
- [User Manual](docs/user_manual.md)
- [Viva Questions & Answers](docs/viva_questions.md)

---

## References
- [NIST Digital Identity Guidelines (SP 800-63B)](https://pages.nist.gov/800-63-3/sp800-63b.html)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [Python Standard Library — `urllib.parse` & `ipaddress`](https://docs.python.org/3/library/)
- [Flask Documentation](https://flask.palletsprojects.com/)
