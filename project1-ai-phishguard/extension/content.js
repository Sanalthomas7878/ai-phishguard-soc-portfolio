(() => {
  const OVERLAY_ID = "phishguard-block-overlay";
  const DLP_BANNER_ID = "phishguard-dlp-banner";
  const BYPASS_KEY = "phishguard_unsafe_bypass_url";
  const BLOCKED_CLIPBOARD_TEXT = "BLOCKED BY AI PHISHGUARD";

  const CORPORATE_WHITELIST = [
    "google.com",
    "github.com",
    "microsoft.com",
    "linkedin.com",
  ];

  const AI_CHAT_HOSTS = [
    "chatgpt.com",
    "chat.openai.com",
    "claude.ai",
    "gemini.google.com",
    "copilot.microsoft.com",
    "perplexity.ai",
    "poe.com",
    "chat.deepseek.com",
    "grok.com",
    "aistudio.google.com",
    "huggingface.co",
  ];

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

  // ClickFix / clipboard hijack command execution signatures (T1204.002).
  const CLICKFIX_SIGNATURES = [
    { name: "powershell", regex: /\bpowershell(?:\.exe)?\b/i },
    { name: "cmd.exe", regex: /\bcmd\.exe\b/i },
    { name: "mshta", regex: /\bmshta(?:\.exe)?\b/i },
    { name: "curl", regex: /\bcurl\s+/i },
    { name: "wget", regex: /\bwget\s+/i },
    { name: "bash -c", regex: /\bbash\s+-c\b/i },
    { name: "sh -c", regex: /\bsh\s+-c\b/i },
    { name: "osascript", regex: /\bosascript\b/i },
    { name: "base64 -d", regex: /\bbase64\s+(?:-d|--decode)\b/i },
    { name: "Invoke-Expression", regex: /\bInvoke-Expression\b/i },
    { name: "IEX", regex: /\bIEX\b/i },
  ];

  // Local-only GenAI & Form DLP secret detection patterns (T1567).
  const DLP_SECRET_PATTERNS = [
    { name: "AWS Access Key", regex: /\bAKIA[0-9A-Z]{16}\b/g },
    { name: "GitHub Token", regex: /\bghp_[A-Za-z0-9]{36}\b/g },
    { name: "API Secret Key", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
    {
      name: "Private Key Block",
      regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g,
    },
    { name: "Indian PAN", regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g },
    {
      name: "Indian Aadhaar",
      regex: /\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b/g,
    },
  ];

  function matchesDomainList(host, list) {
    if (!host) {
      return false;
    }
    return list.some((entry) => host === entry || host.endsWith(`.${entry}`));
  }

  function isWhitelistedCorporateHost() {
    const host = (window.location.hostname || "").toLowerCase();
    return matchesDomainList(host, CORPORATE_WHITELIST);
  }

  function isAiChatSite() {
    const host = (window.location.hostname || "").toLowerCase();
    return matchesDomainList(host, AI_CHAT_HOSTS);
  }

  function maskSecret(secret) {
    const raw = String(secret || "");
    if (raw.length <= 8) {
      return raw.slice(0, 2) + "*".repeat(Math.max(raw.length - 2, 2));
    }
    const middleLen = Math.min(Math.max(raw.length - 8, 4), 16);
    return `${raw.slice(0, 4)}${"*".repeat(middleLen)}${raw.slice(-4)}`;
  }

  function matchClickFixSignatures(text) {
    if (typeof text !== "string" || !text) {
      return [];
    }
    const matched = [];
    for (const sig of CLICKFIX_SIGNATURES) {
      if (sig.regex.test(text)) {
        matched.push(sig.name);
      }
    }
    return matched;
  }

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
    return {
      url: window.location.href,
      pageTitle: document.title || "",
      hasPasswordField: document.querySelectorAll('input[type="password"]').length > 0,
      externalFormAction: detectExternalFormAction(),
      hiddenIframes: countHiddenIframes(),
      urgencyHits: countUrgencyHits(),
    };
  }

  function removeOverlay() {
    const existing = document.getElementById(OVERLAY_ID);
    if (existing) {
      existing.remove();
    }
  }

  function injectSecurityOverlay({
    badgeText,
    titleText,
    subtitleText,
    riskScore,
    mitreTechnique,
    reasons,
    allowSessionBypass = true,
  }) {
    if (
      allowSessionBypass &&
      sessionStorage.getItem(BYPASS_KEY) === window.location.href
    ) {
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
      maxWidth: "700px",
      width: "100%",
      backgroundColor: "#18181b",
      border: "2px solid #ef4444",
      borderRadius: "14px",
      padding: "28px 32px",
      boxShadow: "0 24px 64px rgba(0, 0, 0, 0.65)",
      boxSizing: "border-box",
    });

    const badge = document.createElement("div");
    badge.textContent = badgeText;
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
    title.textContent = titleText;
    Object.assign(title.style, {
      margin: "0 0 10px 0",
      fontSize: "24px",
      fontWeight: "700",
      color: "#fef2f2",
    });

    const subtitle = document.createElement("p");
    subtitle.textContent = subtitleText;
    Object.assign(subtitle.style, {
      margin: "0 0 18px 0",
      fontSize: "14px",
      lineHeight: "1.55",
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
    scorePill.textContent = `Risk Score: ${riskScore} / 100`;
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
    mitrePill.textContent = `MITRE ATT&CK: ${mitreTechnique}`;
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
    reasonsHeader.textContent = "Explainable Security Reasons:";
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

    for (const reason of reasons || []) {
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
      if (allowSessionBypass) {
        sessionStorage.setItem(BYPASS_KEY, window.location.href);
      }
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

  function showDlpWarningAlert(targetEl, findings) {
    const existing = document.getElementById(DLP_BANNER_ID);
    if (existing) {
      existing.remove();
    }

    const summary = findings
      .map((f) => `${f.type} (${f.masked})`)
      .join(", ");

    // Inline visual warning indicator on the target input element.
    try {
      targetEl.style.outline = "2px solid #dc2626";
      targetEl.style.boxShadow = "0 0 0 4px rgba(220, 38, 38, 0.25)";
    } catch {
      // Ignore styling errors on exotic elements.
    }

    // Floating modal-style DLP warning alert.
    const modal = document.createElement("div");
    modal.id = DLP_BANNER_ID;
    modal.setAttribute("role", "alert");
    Object.assign(modal.style, {
      position: "fixed",
      top: "20px",
      right: "20px",
      maxWidth: "440px",
      width: "calc(100vw - 40px)",
      zIndex: "2147483647",
      backgroundColor: "#18181b",
      color: "#fef2f2",
      border: "2px solid #f59e0b",
      borderLeft: "6px solid #dc2626",
      borderRadius: "12px",
      padding: "16px 18px",
      boxShadow: "0 20px 50px rgba(0, 0, 0, 0.55)",
      fontFamily:
        "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
    });

    const header = document.createElement("div");
    header.textContent = "AI PHISHGUARD DLP BLOCK (MITRE T1567)";
    Object.assign(header.style, {
      fontSize: "12px",
      fontWeight: "800",
      letterSpacing: "0.06em",
      color: "#fbbf24",
      marginBottom: "6px",
    });

    const title = document.createElement("div");
    title.textContent = "Sensitive Secret Paste Prevented";
    Object.assign(title.style, {
      fontSize: "16px",
      fontWeight: "700",
      marginBottom: "6px",
    });

    const body = document.createElement("div");
    body.textContent = `Blocked pasting sensitive credential/PII (${summary}) into an untrusted or public AI input field. Only masked telemetry was reported.`;
    Object.assign(body.style, {
      fontSize: "13px",
      lineHeight: "1.45",
      color: "#e4e4e7",
      marginBottom: "12px",
    });

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.textContent = "Acknowledge";
    Object.assign(dismissBtn.style, {
      backgroundColor: "#dc2626",
      color: "#ffffff",
      border: "none",
      borderRadius: "6px",
      padding: "6px 12px",
      fontSize: "12px",
      fontWeight: "600",
      cursor: "pointer",
    });
    dismissBtn.addEventListener("click", () => modal.remove());

    modal.appendChild(header);
    modal.appendChild(title);
    modal.appendChild(body);
    modal.appendChild(dismissBtn);
    (document.body || document.documentElement).appendChild(modal);
  }

  function reportThreatTelemetry(payload) {
    chrome.runtime.sendMessage(
      {
        type: "REPORT_THREAT_TELEMETRY",
        payload,
      },
      () => {
        void chrome.runtime.lastError;
      }
    );
  }

  function triggerClickFixDefense(matchedSignatures, commandPreview) {
    const reasons = [
      `Script attempted to hijack clipboard with malicious execution payload (${matchedSignatures.join(", ")}).`,
      "Clipboard contents were neutralized and replaced with 'BLOCKED BY AI PHISHGUARD'.",
      "ClickFix social-engineering attacks trick users into pasting hidden terminal commands via Win+R or a terminal.",
    ];

    injectSecurityOverlay({
      badgeText: "CRITICAL SECURITY BLOCK — CLICKFIX SHIELD",
      titleText: "Malicious Clipboard Hijack Blocked (ClickFix)",
      subtitleText:
        "This webpage attempted to silently place an executable shell/script command into your clipboard (a ClickFix / fake CAPTCHA social-engineering attack). Your clipboard has been overwritten with 'BLOCKED BY AI PHISHGUARD'.",
      riskScore: 95,
      mitreTechnique: "T1204.002 - User Execution: Malicious File",
      reasons,
      allowSessionBypass: false,
    });

    reportThreatTelemetry({
      threat_category: "CLICKFIX_CLIPBOARD_HIJACK",
      url: window.location.href,
      risk_score: 95,
      reasons,
      indicators: {
        matchedSignatures,
        clipboardOverwrittenWith: BLOCKED_CLIPBOARD_TEXT,
        commandPreview: commandPreview || "",
      },
    });
  }

  // 1. ClickFix Defense Engine: listen for MAIN-world writeText hook notifications.
  window.addEventListener("message", (event) => {
    if (
      event.source !== window ||
      event.data?.source !== "AI_PHISHGUARD_MAIN" ||
      event.data?.type !== "CLICKFIX_DETECTED"
    ) {
      return;
    }
    triggerClickFixDefense(
      event.data.matchedSignatures || ["malicious_command"],
      event.data.commandPreview || ""
    );
  });

  // Also hook navigator.clipboard.writeText in isolated world as defense-in-depth.
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      const origIsolatedWrite = navigator.clipboard.writeText.bind(navigator.clipboard);
      navigator.clipboard.writeText = async function isolatedGuardedWrite(text) {
        const matched = matchClickFixSignatures(String(text ?? ""));
        if (matched.length > 0) {
          triggerClickFixDefense(matched, String(text ?? "").slice(0, 90));
          return origIsolatedWrite(BLOCKED_CLIPBOARD_TEXT);
        }
        return origIsolatedWrite(text);
      };
    }
  } catch {
    // Ignore if clipboard property is non-configurable in isolated world.
  }

  // Intercept DOM copy events that attempt to inject execution commands into clipboardData.
  document.addEventListener(
    "copy",
    (event) => {
      const selectedText = window.getSelection ? window.getSelection().toString() : "";
      const clipboardPlain = event.clipboardData?.getData("text/plain") || "";
      const candidateText = clipboardPlain || selectedText;
      const matched = matchClickFixSignatures(candidateText);

      if (matched.length > 0) {
        if (event.clipboardData) {
          event.clipboardData.setData("text/plain", BLOCKED_CLIPBOARD_TEXT);
        }
        event.preventDefault();
        event.stopImmediatePropagation();
        triggerClickFixDefense(matched, candidateText.slice(0, 90));
      }
    },
    true
  );

  // 2. GenAI & Form DLP Secret Guard (T1567): inspect paste events locally on inputs/textareas/contenteditable.
  function isEditableTarget(node) {
    if (!(node instanceof Element)) {
      return false;
    }
    if (node.matches("input, textarea")) {
      return true;
    }
    if (node instanceof HTMLElement && node.isContentEditable) {
      return true;
    }
    return Boolean(node.closest('input, textarea, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]'));
  }

  function scanSecretsLocally(text) {
    const findings = [];
    for (const pattern of DLP_SECRET_PATTERNS) {
      const matches = text.match(pattern.regex);
      if (matches && matches.length > 0) {
        for (const match of matches) {
          findings.push({
            type: pattern.name,
            masked: maskSecret(match),
          });
        }
      }
    }
    return findings;
  }

  document.addEventListener(
    "paste",
    (event) => {
      const target = event.target;
      if (!isEditableTarget(target)) {
        return;
      }

      const pastedText = event.clipboardData?.getData("text/plain") || "";
      if (!pastedText) {
        return;
      }

      const whitelisted = isWhitelistedCorporateHost();
      const aiSite = isAiChatSite();
      if (whitelisted && !aiSite) {
        return;
      }

      const findings = scanSecretsLocally(pastedText);
      if (findings.length === 0) {
        return;
      }

      // Stop the paste locally before any secret enters the DOM or leaves the browser.
      event.preventDefault();
      event.stopImmediatePropagation();

      showDlpWarningAlert(target, findings);

      const secretTypes = Array.from(new Set(findings.map((f) => f.type)));
      const maskedSamples = findings.map((f) => f.masked);
      const reasons = [
        `Blocked paste of sensitive credential/PII (${secretTypes.join(", ")}) on ${aiSite ? "a public AI chat site" : "a non-whitelisted domain"}.`,
        `Masked preview(s): ${maskedSamples.join(", ")}. Raw secret was never transmitted.`,
      ];

      reportThreatTelemetry({
        threat_category: "GENAI_DLP_SECRET_LEAK",
        url: window.location.href,
        risk_score: 90,
        reasons,
        indicators: {
          secretTypes,
          maskedSamples,
          isAiChatSite: aiSite,
          whitelistedDomain: whitelisted,
          targetTag: target.tagName ? target.tagName.toLowerCase() : "editable",
        },
      });
    },
    true
  );

  // 3. Existing ML Phishing & DOM Credential-Harvesting Engine (T1566.002).
  function runPhishingScan(sendReply) {
    const payload = collectDomSignals();
    chrome.runtime.sendMessage({ type: "ANALYZE_PAGE", payload }, (res) => {
      if (chrome.runtime.lastError) {
        if (sendReply) {
          sendReply({ ok: false, error: chrome.runtime.lastError.message });
        }
        return;
      }
      if (res?.ok && res.analysis?.is_phishing) {
        injectSecurityOverlay({
          badgeText: "AI PHISHGUARD — SECURITY BLOCK",
          titleText: "Deceptive / Phishing Page Blocked",
          subtitleText:
            "AI PhishGuard detected credential-harvesting or phishing indicators on this page and blocked interaction to protect your credentials.",
          riskScore: res.analysis.risk_score,
          mitreTechnique: res.analysis.mitre_technique,
          reasons: res.analysis.reasons,
          allowSessionBypass: true,
        });
      }
      if (sendReply) {
        sendReply(res);
      }
    });
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === "RESCAN_PAGE") {
      runPhishingScan((res) => sendResponse(res));
      return true;
    }
    return false;
  });

  runPhishingScan(null);
})();
