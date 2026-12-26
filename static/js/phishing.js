/* Static Phishing URL Detector client logic.
 * Renders all API output safely using textContent (no innerHTML injection).
 */
(function () {
  "use strict";

  const form = document.getElementById("phishingForm");
  const input = document.getElementById("urlInput");
  const clearBtn = document.getElementById("clearUrlBtn");
  const errorBox = document.getElementById("urlError");
  const resultSection = document.getElementById("urlResultSection");
  const verdictBadge = document.getElementById("urlVerdictBadge");
  const riskScoreText = document.getElementById("urlRiskScoreText");
  const riskFill = document.getElementById("urlRiskFill");
  const hostnameEl = document.getElementById("urlHostname");
  const schemeEl = document.getElementById("urlScheme");
  const httpsEl = document.getElementById("urlHttps");
  const recommendationEl = document.getElementById("urlRecommendation");
  const disclaimerEl = document.getElementById("urlDisclaimer");
  const indicatorsContainer = document.getElementById("indicatorsContainer");

  if (!form || !input) return;

  function setError(message) {
    if (!message) {
      errorBox.classList.add("hidden");
      errorBox.textContent = "";
      return;
    }
    errorBox.textContent = message;
    errorBox.classList.remove("hidden");
  }

  function renderResults(data) {
    resultSection.classList.remove("hidden");

    const score = Number(data.risk_score || 0);
    const verdict = data.verdict || "UNKNOWN";

    riskScoreText.textContent = score + " / 100";
    riskFill.style.width = score + "%";

    verdictBadge.className = "status-badge";
    verdictBadge.textContent = verdict;
    if (verdict === "POTENTIALLY PHISHING") {
      verdictBadge.classList.add("danger");
      riskFill.style.backgroundColor = "#ef4444";
    } else if (verdict === "SUSPICIOUS") {
      verdictBadge.classList.add("warn");
      riskFill.style.backgroundColor = "#f59e0b";
    } else if (verdict === "SAFE-LOOKING") {
      verdictBadge.classList.add("safe");
      riskFill.style.backgroundColor = "#10b981";
    } else {
      verdictBadge.classList.add("neutral");
      riskFill.style.backgroundColor = "#38bdf8";
    }

    hostnameEl.textContent = data.hostname || "N/A";
    schemeEl.textContent = data.scheme || "N/A";
    httpsEl.textContent = data.uses_https ? "Yes (encryption only)" : "No";
    recommendationEl.textContent = data.recommendation || "";
    disclaimerEl.textContent = data.disclaimer || "";

    indicatorsContainer.innerHTML = "";
    const indicators = Array.isArray(data.indicators) ? data.indicators : [];
    if (indicators.length === 0) {
      const empty = document.createElement("div");
      empty.className = "indicator-item sev-info";
      const title = document.createElement("div");
      title.className = "indicator-title";
      title.textContent = "No Heuristic Red Flags Found";
      const desc = document.createElement("p");
      desc.className = "indicator-desc";
      desc.textContent = "The URL string did not trigger any phishing heuristics. Still verify the sender and context.";
      empty.appendChild(title);
      empty.appendChild(desc);
      indicatorsContainer.appendChild(empty);
      return;
    }

    indicators.forEach(function (ind) {
      const card = document.createElement("div");
      const sev = ["high", "medium", "low", "info"].includes(ind.severity) ? ind.severity : "info";
      card.className = "indicator-item sev-" + sev;

      const header = document.createElement("div");
      header.className = "indicator-header";

      const title = document.createElement("span");
      title.className = "indicator-title";
      title.textContent = ind.title || "Indicator";

      const pts = document.createElement("span");
      pts.className = "indicator-pts";
      pts.textContent = "+" + Number(ind.points || 0) + " risk";

      header.appendChild(title);
      header.appendChild(pts);

      const desc = document.createElement("p");
      desc.className = "indicator-desc";
      desc.textContent = ind.explanation || "";

      card.appendChild(header);
      card.appendChild(desc);
      indicatorsContainer.appendChild(card);
    });
  }

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    setError("");

    const rawUrl = input.value.trim();
    if (!rawUrl) {
      setError("Please enter a URL to analyze.");
      return;
    }

    try {
      const response = await fetch("/api/analyze-url", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": window.CyberShield.getCsrfToken()
        },
        body: JSON.stringify({ url: rawUrl })
      });

      const payload = await response.json();
      if (!response.ok) {
        setError(payload.error || "Unable to analyze the URL.");
        return;
      }
      renderResults(payload);
    } catch (_err) {
      setError("Network error while communicating with the local analysis server.");
    }
  });

  document.querySelectorAll(".sample-chip[data-sample]").forEach(function (chip) {
    chip.addEventListener("click", function () {
      input.value = chip.getAttribute("data-sample") || "";
      form.dispatchEvent(new Event("submit", { cancelable: true }));
    });
  });

  clearBtn.addEventListener("click", function () {
    input.value = "";
    setError("");
    resultSection.classList.add("hidden");
    indicatorsContainer.innerHTML = "";
  });
})();
