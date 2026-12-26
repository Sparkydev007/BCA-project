# User Manual

## Launching the Application
1. Open the project folder in VS Code.
2. Open a terminal in VS Code (`Ctrl + ~`).
3. Create and activate the virtual environment:
   ```powershell
   python -m venv venv
   venv\Scripts\activate
   ```
4. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
5. Start the server:
   ```powershell
   python app.py
   ```
6. Navigate to `http://127.0.0.1:5000` in your browser.

## Using the Password Strength Checker
1. Click **Password Checker** in the navigation bar.
2. Type a sample password (never use a real sensitive password on any demo machine if someone is watching).
3. View the real-time **0–100 score**, **Weak / Medium / Strong** badge, **length**, **estimated entropy**, **checklist indicators**, and **suggestions**.
4. Use **Show / Hide** to toggle visibility and **Reset & Clear** to clear the field immediately.

## Using the Phishing URL Detector
1. Click **Phishing Detector** in the navigation bar.
2. Paste a URL string (for example, `http://192.168.1.1/login-verify` or `https://example.com`).
3. Click **Analyze URL**.
4. Review the **Risk Score (0–100)**, **verdict badge**, **hostname/scheme/HTTPS details**, **detected indicators**, and **recommended action**.
5. Note that CyberShield never opens or fetches the URL.
