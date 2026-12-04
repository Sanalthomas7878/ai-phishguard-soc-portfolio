(() => {
  if (window.__aiPhishGuardMainHooked) {
    return;
  }
  window.__aiPhishGuardMainHooked = true;

  const BLOCKED_REPLACEMENT = "BLOCKED BY AI PHISHGUARD";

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

  function summarizeCommand(text) {
    const clean = String(text || "").replace(/\s+/g, " ").trim();
    return clean.length > 90 ? `${clean.slice(0, 90)}...` : clean;
  }

  function notifyContentScript(matchedSignatures, rawText) {
    window.postMessage(
      {
        source: "AI_PHISHGUARD_MAIN",
        type: "CLICKFIX_DETECTED",
        matchedSignatures,
        commandPreview: summarizeCommand(rawText),
      },
      "*"
    );
  }

  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      const originalWriteText = navigator.clipboard.writeText.bind(navigator.clipboard);
      Object.defineProperty(navigator.clipboard, "writeText", {
        configurable: true,
        writable: true,
        value: async function guardedWriteText(text) {
          const matched = matchClickFixSignatures(String(text ?? ""));
          if (matched.length > 0) {
            notifyContentScript(matched, String(text ?? ""));
            return originalWriteText(BLOCKED_REPLACEMENT);
          }
          return originalWriteText(text);
        },
      });
    }
  } catch {
    // Some restricted origins may freeze navigator.clipboard.
  }
})();

