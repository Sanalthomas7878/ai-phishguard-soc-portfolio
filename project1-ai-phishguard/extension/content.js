(() => {
  const OVERLAY_ID = "phishguard-block-overlay";
  const BYPASS_KEY = "phishguard_unsafe_bypass_url";

  const URGENCY_PATTERNS = [
    /\burgent\b/i,
    /\bimmediately\b/i,
    /\baction required\b/i,
    /\bsuspend(?:ed|ing)?\b/i,
    /\baccount\s+(?:locked|disabled|compromised|suspended)\b/i,
    /\bverify\s+(?:your\s+)?(?:account|identity|credentials|now)\b/i,
    /\bpassword\s+(?:expired|expiring|reset)\b/i,
    /\bunauthorized\s+(?:access|login|sign-?in|activity)\b/i,
    /\bsecurity\s+alert\b/i,
    /\bwithin\s+\d+\s+hours?\b/i,
    /\bfinal\s+(?:warning|notice)\b/i,
    /\bconfirm\s+your\s+identity\b/i,
  ];

  function detectExternalFormAction() {
    const currentHost = (window.location.hostname || "").toLowerCase();
    const forms = Array.from(document.querySelectorAll("form"));

    for (const form of forms) {
      const rawAction = (form.getAttribute("action") || "").trim();
      if (!rawAction || rawAction.startsWith("#") || rawAction.startsWith("javascript:")) {
        continue;
      }
      try {
        const resolved = new URL(rawAction, window.location.href);
        if (resolved.protocol === "http:" || resolved.protocol === "https:") {
          const targetHost = (resolved.hostname || "").toLowerCase();
          if (targetHost && targetHost !== currentHost) {
            return true;
          }
        }
      } catch {
        // Ignore malformed relative actions.
      }
    }
    return false;
  }

  function countHiddenIframes() {
    const iframes = Array.from(document.querySelectorAll("iframe"));
    let count = 0;

    for (const iframe of iframes) {
      const style = window.getComputedStyle(iframe);
      const rect = iframe.getBoundingClientRect();
      const isHiddenAttr = iframe.hasAttribute("hidden");
      const isStyleHidden =
        style.display === "none" ||
        style.visibility === "hidden" ||
        parseFloat(style.opacity) === 0;
      const isTiny = rect.width <= 1 || rect.height <= 1;
      const isOffscreen = rect.right < 0 || rect.bottom < 0;

      if (isHiddenAttr || isStyleHidden || isTiny || isOffscreen) {
        count += 1;
      }
    }
    return count;
  }

  function countUrgencyHits() {
    const text = document.body ? document.body.innerText || "" : "";
    let hits = 0;
    for (const pattern of URGENCY_PATTERNS) {
      if (pattern.test(text)) {
        hits += 1;
      }
    }
    return hits;
  }

  function collectDomSignals() {
    const hasPasswordField =
      document.querySelectorAll('input[type="password"]').length > 0;
    const externalFormAction = detectExternalFormAction();
    const hiddenIframes = countHiddenIframes();
    const urgencyHits = countUrgencyHits();

    return {
      url: window.location.href,
      hasPasswordField,
      externalFormAction,
      hiddenIframes,
      urgencyHits,
    };
  }

  function removeOverlay() {
    const existing = document.getElementById(OVERLAY_ID);
    if (existing) {
      existing.remove();
    }
  }

  function injectBlockOverlay(analysis) {
    if (sessionStorage.getItem(BYPASS_KEY) === window.location.href) {
      return;
    }

    removeOverlay();

    const overlay = document.createElement("div");
    overlay.id = OVERLAY_ID;
    overlay.setAttribute("role", "alertdialog");
    overlay.setAttribute("aria-modal", "true");
    Object.assign(overlay.style, {
      position: "fixed",
      inset: "0",
      width: "100vw",
      height: "100vh",
      zIndex: "2147483647",
      background:
        "linear-gradient(145deg, rgba(127, 29, 29, 0.98), rgba(69, 10, 10, 0.99))",
      color: "#ffffff",
      display: "flex",
      alignItems: "center",
      justifyContent: "center",
      padding: "24px",
      boxSizing: "border-box",
      fontFamily:
        "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
    });

    const card = document.createElement("div");
    Object.assign(card.style, {
      maxWidth: "680px",
      width: "100%",
      backgroundColor: "#18181b",
      border: "2px solid #ef4444",
      borderRadius: "14px",
      padding: "28px 32px",
      boxShadow: "0 24px 64px rgba(0, 0, 0, 0.65)",
      boxSizing: "border-box",
    });

    const badge = document.createElement("div");
    badge.textContent = "AI PHISHGUARD — SECURITY BLOCK";
    Object.assign(badge.style, {
      display: "inline-block",
      backgroundColor: "#dc2626",
      color: "#ffffff",
      fontSize: "12px",
      fontWeight: "700",
      letterSpacing: "0.08em",
      padding: "5px 12px",
      borderRadius: "999px",
      marginBottom: "14px",
    });

    const title = document.createElement("h1");
    title.textContent = "Deceptive / Phishing Page Blocked";
    Object.assign(title.style, {
      margin: "0 0 10px 0",
      fontSize: "24px",
      fontWeight: "700",
      color: "#fef2f2",
    });

    const subtitle = document.createElement("p");
    subtitle.textContent =
      "AI PhishGuard detected credential-harvesting or phishing indicators on this page and blocked interaction to protect your credentials.";
    Object.assign(subtitle.style, {
      margin: "0 0 18px 0",
      fontSize: "14px",
      lineHeight: "1.5",
      color: "#d4d4d8",
    });

    const metricsRow = document.createElement("div");
    Object.assign(metricsRow.style, {
      display: "flex",
      flexWrap: "wrap",
      gap: "12px",
      marginBottom: "18px",
    });

    const scorePill = document.createElement("div");
    scorePill.textContent = `Risk Score: ${analysis.risk_score} / 100`;
    Object.assign(scorePill.style, {
      backgroundColor: "#450a0a",
      border: "1px solid #f87171",
      color: "#fecaca",
      padding: "8px 14px",
      borderRadius: "8px",
      fontWeight: "700",
      fontSize: "14px",
    });

    const mitrePill = document.createElement("div");
    mitrePill.textContent = `MITRE ATT&CK: ${analysis.mitre_technique}`;
    Object.assign(mitrePill.style, {
      backgroundColor: "#27272a",
      border: "1px solid #52525b",
      color: "#fde68a",
      padding: "8px 14px",
      borderRadius: "8px",
      fontWeight: "600",
      fontSize: "14px",
    });

    metricsRow.appendChild(scorePill);
    metricsRow.appendChild(mitrePill);

    const reasonsHeader = document.createElement("div");
    reasonsHeader.textContent = "Explainable AI Reasons:";
    Object.assign(reasonsHeader.style, {
      fontSize: "13px",
      fontWeight: "700",
      textTransform: "uppercase",
      letterSpacing: "0.05em",
      color: "#fca5a5",
      marginBottom: "8px",
    });

    const reasonsList = document.createElement("ul");
    Object.assign(reasonsList.style, {
      margin: "0 0 22px 0",
      paddingLeft: "20px",
      color: "#f4f4f5",
      fontSize: "14px",
      lineHeight: "1.55",
    });

    const reasons = Array.isArray(analysis.reasons) ? analysis.reasons : [];
    for (const reason of reasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      li.style.marginBottom = "4px";
      reasonsList.appendChild(li);
    }

    const actions = document.createElement("div");
    Object.assign(actions.style, {
      display: "flex",
      justifyContent: "flex-end",
      gap: "12px",
    });

    const proceedBtn = document.createElement("button");
    proceedBtn.type = "button";
    proceedBtn.textContent = "Proceed Anyway (Unsafe)";
    Object.assign(proceedBtn.style, {
      backgroundColor: "transparent",
      color: "#fca5a5",
      border: "1px solid #ef4444",
      borderRadius: "8px",
      padding: "10px 16px",
      fontSize: "13px",
      fontWeight: "600",
      cursor: "pointer",
    });
    proceedBtn.addEventListener("click", () => {
      sessionStorage.setItem(BYPASS_KEY, window.location.href);
      removeOverlay();
    });

    actions.appendChild(proceedBtn);
    card.appendChild(badge);
    card.appendChild(title);
    card.appendChild(subtitle);
    card.appendChild(metricsRow);
    card.appendChild(reasonsHeader);
    card.appendChild(reasonsList);
    card.appendChild(actions);
    overlay.appendChild(card);

    (document.body || document.documentElement).appendChild(overlay);
  }

  function runScan(sendReply) {
    const payload = collectDomSignals();
    chrome.runtime.sendMessage({ type: "ANALYZE_PAGE", payload }, (res) => {
      if (chrome.runtime.lastError) {
        if (sendReply) {
          sendReply({ ok: false, error: chrome.runtime.lastError.message });
        }
        return;
      }
      if (res?.ok && res.analysis?.is_phishing) {
        injectBlockOverlay(res.analysis);
      }
      if (sendReply) {
        sendReply(res);
      }
    });
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === "RESCAN_PAGE") {
      runScan((res) => sendResponse(res));
      return true;
    }
    return false;
  });

  runScan(null);
})();

