chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  const tab = tabs[0];
  if (!tab || tab.id == null) return;

  chrome.storage.local.get([`tab_${tab.id}`], (data) => {
    const info = data[`tab_${tab.id}`];
    const statusEl = document.getElementById("status");
    const urlEl = document.getElementById("url");
    const reasonsEl = document.getElementById("reasons");

    if (!info) {
      statusEl.textContent = "No scan data yet (reload page or start API).";
      return;
    }

    const badge = document.createElement("span");
    badge.className = `badge ${info.verdict}`;
    badge.textContent = `${info.verdict} (${Math.round(info.risk_score * 100)}%)`;
    statusEl.textContent = "";
    statusEl.appendChild(badge);

    urlEl.textContent = info.url;
    reasonsEl.textContent = "";
    info.reasons.forEach((reason) => {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsEl.appendChild(li);
    });
  });
});
