const API_URL = "http://127.0.0.1:8000/analyze";

async function analyzeAndStore(payload, tabId) {
  const response = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    throw new Error(`API error: HTTP ${response.status}`);
  }

  const analysis = await response.json();
  const record = {
    ...analysis,
    scannedAt: new Date().toISOString(),
    tabId: tabId ?? null,
  };

  const storageUpdate = { latestAnalysis: record };
  if (typeof tabId === "number") {
    storageUpdate[`tab_${tabId}`] = record;
    await updateBadge(tabId, record.is_phishing);
  }
  await chrome.storage.local.set(storageUpdate);
  return record;
}

async function updateBadge(tabId, isPhishing) {
  try {
    await chrome.action.setBadgeText({
      tabId,
      text: isPhishing ? "!" : "OK",
    });
    await chrome.action.setBadgeBackgroundColor({
      tabId,
      color: isPhishing ? "#dc2626" : "#16a34a",
    });
  } catch {
    // Ignore badge errors if the tab closed mid-request.
  }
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

  return false;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`tab_${tabId}`);
});

