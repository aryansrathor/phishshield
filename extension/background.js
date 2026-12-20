// Replace with your deployed HTTPS URL (e.g. "https://phishshield-api.onrender.com/analyze") when going live
const API_URL = "https://phishshield-api-hz0t.onrender.com/analyze";
const REQUEST_TIMEOUT_MS = 6000;

function updateBadge(tabId, verdict) {
  if (verdict === "phishing") {
    chrome.action.setBadgeText({ tabId, text: "RISK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#d93025" });
  } else if (verdict === "suspicious") {
    chrome.action.setBadgeText({ tabId, text: "WARN" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#f29900" });
  } else {
    chrome.action.setBadgeText({ tabId, text: "OK" });
    chrome.action.setBadgeBackgroundColor({ tabId, color: "#188038" });
  }
}

// Clean up stored scan results when a tab is closed to prevent unbounded storage growth
chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.local.remove(`tab_${tabId}`);
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type !== "ANALYZE_PAGE" || !sender.tab || sender.tab.id == null) {
    return false;
  }

  const tabId = sender.tab.id;
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(msg.payload),
    signal: controller.signal,
  })
    .then((res) => {
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return res.json();
    })
    .then((result) => {
      updateBadge(tabId, result.verdict);
      chrome.storage.local.set({
        [`tab_${tabId}`]: { url: msg.payload.url, ...result },
      });
      sendResponse({ ok: true, result });
    })
    .catch((err) => {
      chrome.action.setBadgeText({ tabId, text: "OFF" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#5f6368" });
      sendResponse({
        ok: false,
        error: err.name === "AbortError" ? "Request timed out" : err.message,
      });
    })
    .finally(() => {
      clearTimeout(timeoutId);
    });

  // Returning true tells Chromium we will call sendResponse asynchronously
  return true;
});
