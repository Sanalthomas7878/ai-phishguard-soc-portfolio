const statusBadge = document.getElementById("statusBadge");
const targetUrlEl = document.getElementById("targetUrl");
const threatCategoryEl = document.getElementById("threatCategory");
const riskScoreEl = document.getElementById("riskScore");
const scoreBarEl = document.getElementById("scoreBar");
const mitreTagEl = document.getElementById("mitreTag");
const reasonsListEl = document.getElementById("reasonsList");
const signalsGridEl = document.getElementById("signalsGrid");
const rescanBtn = document.getElementById("rescanBtn");

const modMlStatus = document.getElementById("modMlStatus");
const modClickfixStatus = document.getElementById("modClickfixStatus");
const modDlpStatus = document.getElementById("modDlpStatus");

function setModulePill(el, state) {
  const normalized = String(state || "ACTIVE").toUpperCase();
  el.textContent = normalized;
  el.className =
    normalized === "ALERT" || normalized === "BLOCKED"
      ? "module-pill pill-alert"
      : "module-pill pill-active";
}

function renderError(message) {
  statusBadge.textContent = "Offline";
  statusBadge.className = "status-badge status-neutral";
  threatCategoryEl.textContent = "UNAVAILABLE";
  threatCategoryEl.className = "category-box";
  reasonsListEl.replaceChildren();
  const li = document.createElement("li");
  li.textContent = message;
  reasonsListEl.appendChild(li);
}

function renderAnalysis(analysis) {
  targetUrlEl.textContent = analysis.url || "Unknown URL";
  const score = Number(analysis.risk_score ?? 0);
  riskScoreEl.textContent = `${score} / 100`;
  scoreBarEl.style.width = `${Math.max(0, Math.min(score, 100))}%`;

  const category =
    analysis.threat_category ||
    (analysis.is_phishing ? "PHISHING_URL_DOM" : "NONE");
  const isThreat = Boolean(analysis.is_phishing || analysis.is_threat || category !== "NONE");

  threatCategoryEl.textContent = category;
  threatCategoryEl.className = isThreat ? "category-box category-threat" : "category-box";

  const modules = analysis.activeModules || {};
  setModulePill(
    modMlStatus,
    modules.mlPhishing || (category === "PHISHING_URL_DOM" ? "ALERT" : "ACTIVE")
  );
  setModulePill(
    modClickfixStatus,
    modules.clickfixShield ||
      (category === "CLICKFIX_CLIPBOARD_HIJACK" ? "BLOCKED" : "ACTIVE")
  );
  setModulePill(
    modDlpStatus,
    modules.genaiDlpGuard ||
      (category === "GENAI_DLP_SECRET_LEAK" ? "BLOCKED" : "ACTIVE")
  );

  if (isThreat) {
    statusBadge.textContent =
      category === "CLICKFIX_CLIPBOARD_HIJACK"
        ? "ClickFix"
        : category === "GENAI_DLP_SECRET_LEAK"
          ? "DLP Block"
          : "Phishing";
    statusBadge.className = "status-badge status-phish";
    scoreBarEl.style.background = "#ef4444";
  } else {
    statusBadge.textContent = analysis.whitelisted ? "Trusted" : "Safe";
    statusBadge.className = "status-badge status-safe";
    scoreBarEl.style.background = score >= 40 ? "#f59e0b" : "#22c55e";
  }

  mitreTagEl.textContent =
    analysis.mitre_technique || "T1566.002 - Spearphishing Link";

  reasonsListEl.replaceChildren();
  const reasons =
    Array.isArray(analysis.reasons) && analysis.reasons.length > 0
      ? analysis.reasons
      : ["No risk indicators reported."];

  for (const reason of reasons) {
    const li = document.createElement("li");
    li.textContent = reason;
    reasonsListEl.appendChild(li);
  }

  const ind = analysis.indicators || {};
  signalsGridEl.replaceChildren();
  const items = [
    `Password field: ${ind.hasPasswordField ? "Yes" : "No"}`,
    `External form: ${ind.externalFormAction ? "Yes" : "No"}`,
    `Hidden iframes: ${ind.hiddenIframes ?? 0}`,
    `Urgency hits: ${ind.urgencyHits ?? 0}`,
  ];
  if (Array.isArray(ind.matchedSignatures) && ind.matchedSignatures.length > 0) {
    items.push(`ClickFix sigs: ${ind.matchedSignatures.join(", ")}`);
  }
  if (Array.isArray(ind.secretTypes) && ind.secretTypes.length > 0) {
    items.push(`DLP types: ${ind.secretTypes.join(", ")}`);
  }
  for (const text of items) {
    const div = document.createElement("div");
    div.textContent = text;
    signalsGridEl.appendChild(div);
  }
}

async function getActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function triggerScanForTab(tab) {
  if (!tab?.id || !tab.url) {
    renderError("No active inspectable tab.");
    return;
  }

  targetUrlEl.textContent = tab.url;
  statusBadge.textContent = "Scanning";
  statusBadge.className = "status-badge status-neutral";

  chrome.tabs.sendMessage(tab.id, { type: "RESCAN_PAGE" }, (res) => {
    if (!chrome.runtime.lastError && res?.ok && res.analysis) {
      renderAnalysis(res.analysis);
      return;
    }

    chrome.runtime.sendMessage(
      {
        type: "ANALYZE_URL_FALLBACK",
        tabId: tab.id,
        payload: { url: tab.url },
      },
      (fallbackRes) => {
        if (fallbackRes?.ok && fallbackRes.analysis) {
          renderAnalysis(fallbackRes.analysis);
        } else {
          renderError(
            fallbackRes?.error ||
              "Could not reach http://127.0.0.1:8000/analyze. Ensure api_server.py is running."
          );
        }
      }
    );
  });
}

async function initPopup() {
  const tab = await getActiveTab();
  if (!tab?.id) {
    renderError("No active tab found.");
    return;
  }

  targetUrlEl.textContent = tab.url || "Unknown URL";
  const key = `tab_${tab.id}`;
  const stored = await chrome.storage.local.get(key);
  if (stored[key] && stored[key].url === tab.url) {
    renderAnalysis(stored[key]);
  } else {
    triggerScanForTab(tab);
  }
}

rescanBtn.addEventListener("click", async () => {
  const tab = await getActiveTab();
  triggerScanForTab(tab);
});

initPopup();
