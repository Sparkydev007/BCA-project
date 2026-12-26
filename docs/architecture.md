# System Architecture & Diagrams

## 1. High-Level Architecture
CyberShield follows a modular Flask architecture separating routing, business logic (analysis services), presentation (Jinja2 templates + static CSS/JS), and security middleware (CSRF + HTTP response headers). No database is required because the application intentionally stores zero user data.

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

## 2. Data-Flow Diagram (DFD Level 0)
```mermaid
flowchart TD
    U["User"] -->|"Password string"| P1["Password Strength Analyzer"]
    P1 -->|"Score, Strength, Checklist, Tips"| U
    U -->|"URL string"| P2["Static Phishing URL Analyzer"]
    P2 -->|"Risk Score, Verdict, Indicators"| U
```

## 3. Use-Case Diagram
```mermaid
flowchart LR
    User(("End User"))
    User --- UC1["Check Password Strength"]
    User --- UC2["Toggle Password Visibility"]
    User --- UC3["Analyze Suspicious URL"]
    User --- UC4["Read Cybersecurity Safety Tips"]
    User --- UC5["View Academic Project Info"]
```

## 4. Phishing URL Analysis Flowchart
```mermaid
flowchart TD
    Start(["Receive URL String"]) --> Validate{"Valid non-empty string & <= 2048 chars?"}
    Validate -- No --> ReturnInvalid["Return INVALID / High-Risk Report"]
    Validate -- Yes --> Parse["Parse via urllib.parse (no network I/O)"]
    Parse --> Checks["Check HTTPS, IP host, length, shortener, @, subdomains, TLD, punycode, hyphens, brand mimicry, keywords, port, encoding"]
    Checks --> Score["Clamp risk score 0–100"]
    Score --> Verdict{"Score threshold"}
    Verdict -- "< 25" --> Safe["SAFE-LOOKING"]
    Verdict -- "25–54" --> Suspicious["SUSPICIOUS"]
    Verdict -- ">= 55" --> Phishing["POTENTIALLY PHISHING"]
```

## 5. Module Descriptions
- `app.py` — Application factory, CSRF initialization, security headers middleware, and error handlers.
- `config.py` — Configuration classes (`Config`, `TestingConfig`) with ephemeral secret key generation and request-size limits.
- `services/password_analyzer.py` — Evaluates length, character diversity, entropy estimate, common passwords, keyboard walks, sequences, and repeated characters.
- `services/phishing_analyzer.py` — Static string-only URL parser and heuristic scorer using `urllib.parse`, `ipaddress`, and `re`.
- `routes/` — Blueprints for page rendering and JSON APIs with input validation.
- `templates/` & `static/` — Responsive dark navy UI with Vanilla JS clients using `textContent` to prevent XSS.
