/* Real-time Password Strength Checker client logic.
 * Never persists passwords in localStorage, sessionStorage, or cookies.
 */
(function () {
  "use strict";

  const form = document.getElementById("passwordForm");
  const input = document.getElementById("passwordInput");
  const toggleBtn = document.getElementById("togglePasswordBtn");
  const resetBtn = document.getElementById("resetPasswordBtn");
  const generateBtn = document.getElementById("generatePasswordBtn");
  const copyBtn = document.getElementById("copyPasswordBtn");
  const submitBtn = form ? form.querySelector('button[type="submit"]') : null;
  const strengthBadge = document.getElementById("strengthBadge");
  const scoreText = document.getElementById("scoreText");
  const progressFill = document.getElementById("progressFill");
  const progressTrack = document.getElementById("progressTrack");
  const lengthText = document.getElementById("lengthText");
  const entropyText = document.getElementById("entropyText");
  const checklist = document.getElementById("passwordChecklist");
  const issuesList = document.getElementById("issuesList");
  const suggestionsList = document.getElementById("suggestionsList");
  const limitationNote = document.getElementById("passwordLimitation");
  const errorBox = document.getElementById("passwordError");

  if (!form || !input) return;

  let debounceTimer = null;

  function setError(message) {
    if (!message) {
      errorBox.classList.add("hidden");
      errorBox.textContent = "";
      return;
    }
    errorBox.textContent = message;
    errorBox.classList.remove("hidden");
  }

  function renderList(el, items, emptyText) {
    el.innerHTML = "";
    const list = Array.isArray(items) && items.length > 0 ? items : [emptyText];
    list.forEach(function (text) {
      const li = document.createElement("li");
      li.textContent = text;
      el.appendChild(li);
    });
  }

  function updateUI(data) {
    const score = Number(data.score || 0);
    const strength = data.strength || "Weak";

    scoreText.textContent = score + " / 100";
    lengthText.textContent = String(data.length || 0);
    entropyText.textContent = Number(data.entropy_bits || 0).toFixed(1);
    progressFill.style.width = score + "%";
    progressTrack.setAttribute("aria-valuenow", String(score));

    strengthBadge.className = "status-badge";
    if (data.length === 0) {
      strengthBadge.textContent = "Awaiting Input";
      strengthBadge.classList.add("neutral");
      progressFill.style.backgroundColor = "#38bdf8";
    } else if (strength === "Strong") {
      strengthBadge.textContent = "Strong";
      strengthBadge.classList.add("safe");
      progressFill.style.backgroundColor = "#10b981";
    } else if (strength === "Medium") {
      strengthBadge.textContent = "Medium";
      strengthBadge.classList.add("warn");
      progressFill.style.backgroundColor = "#f59e0b";
    } else {
      strengthBadge.textContent = "Weak";
      strengthBadge.classList.add("danger");
      progressFill.style.backgroundColor = "#ef4444";
    }

    const checks = data.checks || {};
    checklist.querySelectorAll("li[data-check]").forEach(function (item) {
      const key = item.getAttribute("data-check");
      item.classList.remove("passed", "failed");
      if (data.length > 0) {
        item.classList.add(checks[key] ? "passed" : "failed");
      }
    });

    renderList(issuesList, data.issues, "No common weak patterns detected.");
    renderList(suggestionsList, data.suggestions, "Keep using unique passwords and enable MFA.");

    if (data.limitation_note) {
      limitationNote.textContent = data.limitation_note;
    }
  }

  async function checkPassword() {
    setError("");
    const value = input.value;

    try {
      const response = await fetch("/api/check-password", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": window.CyberShield.getCsrfToken()
        },
        body: JSON.stringify({ password: value })
      });

      const payload = await response.json();
      if (!response.ok) {
        setError(payload.error || "Unable to analyze password right now.");
        return;
      }
      updateUI(payload);
    } catch (_err) {
      setError("Network error while communicating with the local analysis server.");
    }
  }

  function resetAll() {
    input.value = "";
    input.type = "password";
    toggleBtn.textContent = "Show";
    toggleBtn.setAttribute("aria-label", "Show password");
    setError("");
    updateUI({
      score: 0,
      strength: "Weak",
      entropy_bits: 0,
      length: 0,
      checks: {},
      issues: ["Start typing to check for weak patterns."],
      suggestions: ["Combine unrelated words or mix character types to raise entropy."]
    });
  }

  input.addEventListener("input", function () {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(checkPassword, 120);
  });

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    if (!input.value) {
      setError("Please enter a password to analyze.");
      input.focus();
      return;
    }
    if (submitBtn) {
      submitBtn.disabled = true;
      submitBtn.textContent = "Analyzing...";
    }
    await checkPassword();
    if (submitBtn) {
      submitBtn.textContent = "Analyzed ✓";
      setTimeout(function () {
        submitBtn.disabled = false;
        submitBtn.textContent = "Analyze Now";
      }, 1200);
    }
  });

  toggleBtn.addEventListener("click", function () {
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    toggleBtn.textContent = showing ? "Show" : "Hide";
    toggleBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
  });

  function generateStrongPassword() {
    const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const lower = "abcdefghijkmnopqrstuvwxyz";
    const digits = "23456789";
    const symbols = "!@#$%^&*_-+=";
    const all = upper + lower + digits + symbols;
    const chars = [
      upper[cryptoRandomInt(upper.length)],
      lower[cryptoRandomInt(lower.length)],
      digits[cryptoRandomInt(digits.length)],
      symbols[cryptoRandomInt(symbols.length)]
    ];
    for (let i = chars.length; i < 16; i++) {
      chars.push(all[cryptoRandomInt(all.length)]);
    }
    for (let i = chars.length - 1; i > 0; i--) {
      const j = cryptoRandomInt(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    input.value = chars.join("");
    input.type = "text";
    toggleBtn.textContent = "Hide";
    toggleBtn.setAttribute("aria-label", "Hide password");
    checkPassword();
  }

  function cryptoRandomInt(max) {
    const buf = new Uint32Array(1);
    window.crypto.getRandomValues(buf);
    return buf[0] % max;
  }

  if (generateBtn) {
    generateBtn.addEventListener("click", generateStrongPassword);
  }

  if (copyBtn) {
    copyBtn.addEventListener("click", async function () {
      if (!input.value) {
        setError("Nothing to copy yet. Enter or generate a password first.");
        return;
      }
      try {
        await navigator.clipboard.writeText(input.value);
        copyBtn.textContent = "Copied ✓";
        setTimeout(function () {
          copyBtn.textContent = "Copy";
        }, 1200);
      } catch (_err) {
        setError("Clipboard permission denied. You can copy manually.");
      }
    });
  }

  resetBtn.addEventListener("click", resetAll);
})();
