const ANALYZE_API_URL = "http://127.0.0.1:8000/analyze";
const TELEMETRY_API_URL = "http://127.0.0.1:8000/telemetry";

const DEFAULT_MODULES = {
  mlPhishing: "ACTIVE",
  clickfixShield: "ACTIVE",
  genaiDlpGuard: "ACTIVE",
};

async function updateBadge(tabId, isThreat) {
  if (typeof tabId !== "number") {
    return;
  }
  try {
    await chrome.action.setBadgeText({
      tabId,
      text: isThreat ? "!" : "OK",
    });
    await chrome.action.setBadgeBackgroundColor({
      tabId,
      color: isThreat ? "#dc2626" : "#16a34a",
    });
  } catch {
    // Ignore badge errors if the tab closed mid-request.
  }
}

async function analyzeAndStore(payload, tabId) {
  const response = await fetch(ANALYZE_API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw new Error(`API error: HTTP ${response.status}`);
  }

  const analysis = await response.json();
  const isThreat = Boolean(analysis.is_phishing);
  const record = {
    ...analysis,
    threat_category:
      analysis.threat_category || (isThreat ? "PHISHING_URL_DOM" : "NONE"),
    activeModules: {
      ...DEFAULT_MODULES,
      mlPhishing: isThreat ? "ALERT" : "ACTIVE",
    },
    scannedAt: new Date().toISOString(),
    tabId: tabId ?? null,
  };

  const storageUpdate = { latestAnalysis: record };
  if (typeof tabId === "number") {
    storageUpdate[`tab_${tabId}`] = record;
    await updateBadge(tabId, isThreat);
  }
  await chrome.storage.local.set(storageUpdate);
  return record;
}

async function reportTelemetryAndStore(payload, tabId) {
  let telemetryResult = null;
  try {
    const response = await fetch(TELEMETRY_API_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (response.ok) {
      telemetryResult = await response.json();
    }
  } catch {
    // Fall back to local state update even if backend is temporarily unreachable.
  }

  const key = typeof tabId === "number" ? `tab_${tabId}` : "latestAnalysis";
  const existingData = await chrome.storage.local.get(key);
  const prior = existingData[key] || {};
  const priorModules = prior.activeModules || { ...DEFAULT_MODULES };

  const category = payload.threat_category;
  const updatedModules = {
    ...DEFAULT_MODULES,
    ...priorModules,
    clickfixShield:
      category === "CLICKFIX_CLIPBOARD_HIJACK"
        ? "BLOCKED"
        : priorModules.clickfixShield || "ACTIVE",
    genaiDlpGuard:
      category === "GENAI_DLP_SECRET_LEAK"
        ? "BLOCKED"
        : priorModules.genaiDlpGuard || "ACTIVE",
  };

  const mitreFallback =
    category === "CLICKFIX_CLIPBOARD_HIJACK"
      ? "T1204.002 - User Execution: Malicious File"
      : "T1567 - Exfiltration Over Web Service";

  const record = {
    ...prior,
    url: payload.url,
    domain: telemetryResult?.domain || prior.domain || "local-file",
    risk_score: Math.max(
      Number(prior.risk_score || 0),
      Number(telemetryResult?.risk_score ?? payload.risk_score ?? 90)
    ),
    is_phishing: true,
    is_threat: true,
    threat_category: category,
    mitre_id: telemetryResult?.mitre_id || (category === "CLICKFIX_CLIPBOARD_HIJACK" ? "T1204.002" : "T1567"),
    mitre_technique: telemetryResult?.mitre_technique || mitreFallback,
    reasons: telemetryResult?.reasons || payload.reasons || [],
    indicators: {
      ...(prior.indicators || {}),
      ...(telemetryResult?.indicators || payload.indicators || {}),
    },
    activeModules: updatedModules,
    scannedAt: new Date().toISOString(),
    tabId: tabId ?? null,
  };

  const storageUpdate = { latestAnalysis: record };
  if (typeof tabId === "number") {
    storageUpdate[`tab_${tabId}`] = record;
    await updateBadge(tabId, true);
  }
  await chrome.storage.local.set(storageUpdate);
  return record;
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "ANALYZE_PAGE") {
    const tabId = sender?.tab?.id;
    analyzeAndStore(message.payload, tabId)
      .then((analysis) => sendResponse({ ok: true, analysis }))
      .catch((error) =>
        sendResponse({ ok: false, error: error?.message || "Backend unreachable" })
      );
    return true;
  }

  if (message?.type === "ANALYZE_URL_FALLBACK") {
    analyzeAndStore(message.payload, message.tabId)
      .then((analysis) => sendResponse({ ok: true, analysis }))
      .catch((error) =>
        sendResponse({ ok: false, error: error?.message || "Backend unreachable" })
      );
    return true;
  }

  if (message?.type === "REPORT_THREAT_TELEMETRY") {
    const tabId = sender?.tab?.id;
    reportTelemetryAndStore(message.payload, tabId)
      .then((record) => sendResponse({ ok: true, record }))
      .catch((error) =>
        sendResponse({ ok: false, error: error?.message || "Telemetry error" })
      );
    return true;
  }

  return false;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`tab_${tabId}`);
});
