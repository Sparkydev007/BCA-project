# Viva Questions & Answers

1. **Why doesn't the Phishing URL Detector open or ping the URL?**
   Opening user-submitted URLs exposes the server to Server-Side Request Forgery (SSRF), malware downloads, and IP/data leakage. Static string analysis avoids those risks completely.

2. **Does HTTPS mean a website is guaranteed safe?**
   No. HTTPS only encrypts traffic between the browser and the server. Attackers can obtain free TLS certificates for phishing domains, so HTTPS presence is treated as a hygiene signal rather than proof of legitimacy.

3. **How are user passwords protected in CyberShield?**
   Passwords are sent only to the local Flask server over `127.0.0.1`, analyzed in memory, never logged, never stored in a database, never cached (`Cache-Control: no-store`), and never saved in `localStorage` or `sessionStorage`.

4. **Why is CSRF protection included on a local API?**
   Without CSRF protection, a malicious website visited in the same browser could silently submit POST requests to `http://127.0.0.1:5000/api/...`. Flask-WTF CSRF tokens prevent cross-site request forgery.

5. **Why did you use `textContent` instead of `innerHTML` in JavaScript?**
   Using `textContent` ensures user input or API output is rendered strictly as plain text, preventing Cross-Site Scripting (XSS) vulnerabilities.

6. **What is the limitation of heuristic password checking?**
   Heuristic rules evaluate character structure and common patterns, but cannot tell if a password has already appeared in a real-world data breach or is personally guessable (like a pet's name).
