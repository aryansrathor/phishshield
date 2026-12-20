function collectPageSignals() {
  const hasPasswordField =
    document.querySelector('input[type="password"]') !== null;

  const formDomains = new Set();
  document.querySelectorAll("form").forEach((form) => {
    const rawAction = form.getAttribute("action");
    if (!rawAction || rawAction.trim().startsWith("javascript:")) return;
    try {
      const resolved = new URL(rawAction, window.location.href);
      if (resolved.hostname) {
        formDomains.add(resolved.hostname.toLowerCase());
      }
    } catch {
      // Ignore malformed form action URLs
    }
  });

  return {
    url: window.location.href,
    page_title: document.title || null,
    has_password_field: hasPasswordField,
    form_action_domains: Array.from(formDomains),
  };
}

function showWarningBanner(result) {
  if (document.getElementById("phishshield-warning-banner")) return;

  const isPhishing = result.verdict === "phishing";
  const banner = document.createElement("div");
  banner.id = "phishshield-warning-banner";
  banner.style.cssText = [
    "position: fixed",
    "top: 0",
    "left: 0",
    "right: 0",
    "z-index: 2147483647",
    `background: ${isPhishing ? "#b91c1c" : "#b45309"}`,
    "color: #ffffff",
    "padding: 12px 18px",
    "font-family: system-ui, sans-serif",
    "font-size: 14px",
    "box-shadow: 0 4px 12px rgba(0,0,0,0.3)",
    "display: flex",
    "justify-content: space-between",
    "align-items: flex-start",
    "gap: 12px",
  ].join("; ");

  const textBox = document.createElement("div");
  const title = document.createElement("strong");
  title.textContent = `PhishShield Alert: ${result.verdict.toUpperCase()} (Risk Score: ${Math.round(result.risk_score * 100)}%)`;
  textBox.appendChild(title);

  const list = document.createElement("ul");
  list.style.cssText = "margin: 6px 0 0 18px; padding: 0;";
  result.reasons.forEach((reason) => {
    const li = document.createElement("li");
    li.textContent = reason;
    list.appendChild(li);
  });
  textBox.appendChild(list);

  const closeBtn = document.createElement("button");
  closeBtn.textContent = "Dismiss";
  closeBtn.style.cssText =
    "background: rgba(255,255,255,0.2); color: #fff; border: 1px solid #fff; border-radius: 4px; padding: 4px 10px; cursor: pointer;";
  closeBtn.addEventListener("click", () => banner.remove());

  banner.appendChild(textBox);
  banner.appendChild(closeBtn);
  document.body.prepend(banner);
}

const payload = collectPageSignals();
chrome.runtime.sendMessage({ type: "ANALYZE_PAGE", payload }, (response) => {
  if (chrome.runtime.lastError || !response || !response.ok) return;
  const { result } = response;
  if (result.verdict === "phishing" || result.verdict === "suspicious") {
    showWarningBanner(result);
  }
});
