// ═══════════════════════════════════════════════════════════
//  ScamShield Pro v4.0 — Gmail/Outlook Content Script
//  Adds: AI reasoning section, deep link verification (WHOIS/DNS/SSL),
//  OpenStreetMap address verification
// ═══════════════════════════════════════════════════════════
(function () {
  "use strict";
  let enabled = true;
  const processedEmails = new Set();

  chrome.storage.local.get(["enabled"], (d) => {
    enabled = d.enabled !== false;
    if (enabled) init();
  });

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === "EXTENSION_TOGGLE") {
      enabled = msg.enabled;
      enabled ? init() : removeAllHighlights();
    }
  });

  function init() {
    scanInboxRows();
    const obs = new MutationObserver(debounce(() => {
      if (!enabled) return;
      scanInboxRows();
      tryInjectOpenEmailPanel();
    }, 400));
    obs.observe(document.body, { childList: true, subtree: true });
    let lastUrl = location.href;
    setInterval(() => {
      if (location.href !== lastUrl) {
        lastUrl = location.href;
        setTimeout(() => { scanInboxRows(); tryInjectOpenEmailPanel(); }, 800);
      }
    }, 500);
  }

  // ─── Inbox Row Scanning (local only, fast) ─────────────
  function scanInboxRows() {
    document.querySelectorAll("tr.zA").forEach(row => {
      if (row.dataset.ssDone) return;
      row.dataset.ssDone = "1";

      const subject  = row.querySelector(".bog, .y6")?.textContent || "";
      const senderEl = row.querySelector(".yP, .zF");
      const sender   = senderEl?.getAttribute("email") || senderEl?.textContent || "";
      const senderName = senderEl?.textContent || "";
      const preview  = row.querySelector(".y2")?.textContent || "";
      const emailId  = row.getAttribute("data-legacy-message-id") ||
                       row.getAttribute("data-thread-id") ||
                       (subject + sender).slice(0, 40);
      const hasAtt   = !!row.querySelector(".brd, .aZo, [aria-label*='attachment']");

      chrome.runtime.sendMessage({
        type: "SCAN_EMAIL",
        deep: false,
        data: { emailId, subject, body: preview, links: [], sender, senderName, attachments: [] }
      }, (resp) => {
        if (chrome.runtime.lastError || !resp?.ok) return;
        applyRowHighlight(row, resp.result, hasAtt);
      });
    });
  }

  function applyRowHighlight(row, result, hasAtt) {
    if (!enabled) return;
    row.querySelector(".ss-badge")?.remove();

    const themes = {
      SAFE:       { bg: "rgba(34,197,94,.07)",  border: "rgba(34,197,94,.5)",  text: "#15803d", label: "Safe"       },
      CAUTION:    { bg: "rgba(234,179,8,.08)",   border: "rgba(234,179,8,.5)",  text: "#854d0e", label: "Caution"    },
      SUSPICIOUS: { bg: "rgba(245,158,11,.10)",  border: "rgba(245,158,11,.6)", text: "#b45309", label: "Suspicious" },
      HIGH_RISK:  { bg: "rgba(239,68,68,.13)",   border: "rgba(239,68,68,.65)", text: "#dc2626", label: "High Risk"  }
    };

    const c = themes[result.riskLevel] || themes.SAFE;
    row.style.backgroundColor = c.bg;
    row.style.borderLeft = `3px solid ${c.border}`;
    row.style.transition = "background-color 0.3s ease";

    const cell = row.querySelector("td.xY");
    if (cell) {
      const badge = document.createElement("span");
      badge.className = "ss-badge";
      badge.textContent = c.label + (hasAtt ? " ⬢" : "");
      badge.style.cssText = `
        display:inline-flex;align-items:center;gap:3px;font-size:10px;font-weight:700;
        padding:2px 7px;border-radius:10px;margin-left:6px;color:${c.text};
        background:${c.bg};border:1px solid ${c.border};vertical-align:middle;
        font-family:'Google Sans',sans-serif;cursor:pointer;
        transition:transform 0.15s ease;white-space:nowrap;
      `;
      badge.title = `ScamShield Pro: ${result.summary || c.label} | Score: ${result.riskScore}/100`;
      badge.addEventListener("mouseenter", () => badge.style.transform = "scale(1.05)");
      badge.addEventListener("mouseleave", () => badge.style.transform = "scale(1)");
      badge.addEventListener("click", e => { e.stopPropagation(); showQuickTooltip(badge, result); });
      cell.appendChild(badge);
    }
  }

  function removeAllHighlights() {
    document.querySelectorAll("tr.zA").forEach(row => {
      row.style.backgroundColor = "";
      row.style.borderLeft = "";
      delete row.dataset.ssDone;
      row.querySelector(".ss-badge")?.remove();
    });
    processedEmails.clear();
  }

  // ─── Quick Tooltip ──────────────────────────────────
  function showQuickTooltip(anchor, result) {
    document.querySelector(".ss-quick-tip")?.remove();
    const colors = { SAFE: "#22c55e", CAUTION: "#eab308", SUSPICIOUS: "#f59e0b", HIGH_RISK: "#ef4444" };
    const color = colors[result.riskLevel];
    const tip = document.createElement("div");
    tip.className = "ss-quick-tip";

    const cats = (result.categories || []).slice(0, 3).map(c =>
      `<span style="background:${color}22;color:${color};border:1px solid ${color}44;
       font-size:9px;font-weight:700;padding:1px 6px;border-radius:10px;">${escapeHTML(c)}</span>`
    ).join(" ");

    tip.innerHTML = `
      <div style="background:${color};padding:8px 14px;display:flex;justify-content:space-between;
           align-items:center;color:#fff;font-weight:800;font-size:12px;letter-spacing:.3px;">
        <span>${result.riskLevel.replace("_", " ")}</span>
        <span style="background:rgba(0,0,0,.2);padding:2px 8px;border-radius:20px;">${result.riskScore}/100</span>
      </div>
      <div style="padding:10px 14px;">
        <p style="margin:0 0 8px;font-size:11px;color:#cbd5e1;line-height:1.5;">${escapeHTML((result.summary || "").replace(/[🚨⚠✅🟡]/g, "").trim())}</p>
        ${cats ? `<div style="display:flex;flex-wrap:wrap;gap:4px;">${cats}</div>` : ""}
        <div style="margin-top:8px;font-size:10px;color:#64748b;">Open the email for AI analysis</div>
      </div>
    `;
    tip.style.cssText = `
      position:fixed;z-index:99999;width:260px;
      background:#0f172a;color:#e2e8f0;border-radius:12px;
      box-shadow:0 12px 40px rgba(0,0,0,.5);
      font-family:'Google Sans',sans-serif;overflow:hidden;
      animation:ss-fade-in 0.15s ease;
    `;
    const rect = anchor.getBoundingClientRect();
    tip.style.left = Math.min(rect.left, window.innerWidth - 270) + "px";
    tip.style.top  = (rect.bottom + 8) + "px";
    document.body.appendChild(tip);
    setTimeout(() => document.addEventListener("click", () => tip?.remove(), { once: true }), 50);
  }

  // ─── Open Email Deep Scan ─────────────────────────────
  async function tryInjectOpenEmailPanel() {
    const emailBody = document.querySelector(".a3s.aiL, .ii.gt");
    if (!emailBody) return;
    const container = emailBody.closest(".adn") || emailBody.parentElement;
    if (!container || container.querySelector(".ss-open-panel")) return;

    const subject    = document.querySelector(".hP")?.textContent || "";
    const senderEl   = document.querySelector(".gD");
    const sender     = senderEl?.getAttribute("email") || "";
    const senderName = senderEl?.textContent || "";
    const bodyHTML   = emailBody.innerHTML || "";
    const bodyText   = emailBody.innerText || "";
    const links      = extractLinks(bodyHTML);
    const attachments = extractAttachments();
    const emailId = "open_" + (subject + sender).replace(/\W/g, "").slice(0, 40);

    if (processedEmails.has(emailId)) return;
    processedEmails.add(emailId);

    const loadPanel = buildLoadingPanel();
    container.insertBefore(loadPanel, container.firstChild);

    chrome.runtime.sendMessage({
      type: "SCAN_EMAIL",
      deep: true,
      data: { emailId, subject, body: bodyText, links, sender, senderName, attachments }
    }, async (resp) => {
      if (chrome.runtime.lastError || !resp?.ok) { loadPanel.remove(); return; }
      const result = resp.result;

      // Parallel enrichment: deep link verification + address lookup
      const topLinks = links.slice(0, 3);
      const linkPromises = topLinks.map(u => new Promise(res => {
        chrome.runtime.sendMessage({ type: "VERIFY_LINK_DEEP", url: u }, (r) => res(r?.data || null));
      }));

      const companyName = extractCompany(subject, bodyText);
      const address = extractAddress(bodyText);
      const addrQuery = [companyName, address].filter(Boolean).join(" ").trim();
      const addrPromise = addrQuery ? new Promise(res => {
        chrome.runtime.sendMessage({ type: "VERIFY_ADDRESS", query: addrQuery }, (r) => res(r?.data || null));
      }) : Promise.resolve(null);

      const [deepLinks, addrData] = await Promise.all([Promise.all(linkPromises), addrPromise]);

      const fullPanel = buildFullPanel(result, deepLinks.filter(Boolean), addrData, { companyName, address });
      loadPanel.replaceWith(fullPanel);
    });
  }

  // ─── Helpers ──────────────────────────────────────────
  function extractLinks(html) {
    const div = document.createElement("div");
    div.innerHTML = html;
    const links = [];
    div.querySelectorAll("a[href]").forEach(a => {
      if (a.href?.startsWith("http") && !a.href.includes("mail.google.com") &&
          !a.href.includes("accounts.google.com")) {
        links.push(a.href);
      }
    });
    const rawUrls = html.match(/https?:\/\/[^\s"'<>]{5,}/gi) || [];
    return [...new Set([...links, ...rawUrls])].slice(0, 20);
  }

  function extractAttachments() {
    const atts = [];
    document.querySelectorAll(".aZo, .aQH, .brc, [data-tooltip]").forEach(el => {
      const name = el.querySelector(".aV3, .iO, span")?.textContent ||
                   el.getAttribute("aria-label") || el.getAttribute("data-tooltip") || "";
      if (name && name.includes(".") && name.length < 200) {
        atts.push({ name: name.trim(), size: 0 });
      }
    });
    document.querySelectorAll("a[download]").forEach(a => {
      const name = a.getAttribute("download") || a.textContent.trim();
      if (name && name.includes(".")) atts.push({ name, size: 0 });
    });
    return [...new Map(atts.map(a => [a.name, a])).values()].slice(0, 10);
  }

  function extractCompany(subject, body) {
    const text = subject + " " + body;
    const patterns = [
      /internship\s+(?:at|with|from)\s+([A-Z][A-Za-z\s&.,]{2,40})/gi,
      /job\s+offer\s+(?:from|by|at)\s+([A-Z][A-Za-z\s&.,]{2,40})/gi,
      /(?:from|at)\s+([A-Z][A-Za-z\s]{2,30}(?:Technologies|Solutions|Services|Pvt\.?\s*Ltd|Ltd|Inc|Corp|LLC|Limited))/g,
      /([A-Z][A-Za-z\s]{2,30}(?:Technologies|Solutions|Services|Pvt\.?\s*Ltd|Ltd|Inc|Corp|LLC|Limited))/g
    ];
    for (const p of patterns) {
      const m = text.match(p);
      if (m) return m[0].replace(/^(internship\s+(?:at|with|from)|job\s+offer\s+(?:from|by|at)|from|at)\s*/i, "").trim().slice(0, 60);
    }
    return null;
  }

  function extractAddress(text) {
    const patterns = [
      /(?:address|location|office|located\s+at|situated\s+at|based\s+in)\s*[:\-]?\s*([^\n\r]{10,150})/gi,
      /(\d+[\s,]+[A-Za-z\s]+(?:street|road|nagar|colony|sector|avenue|block)[,\s]+[A-Za-z\s]+[\s,]+\d{5,6})/gi
    ];
    for (const p of patterns) {
      const m = text.match(p);
      if (m) return m[0].replace(/^(address|location|office|located\s+at|situated\s+at|based\s+in)\s*[:\-]?\s*/i, "").trim().slice(0, 150);
    }
    return null;
  }

  function escapeHTML(s) {
    return (s || "").replace(/[&<>"']/g, m => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[m]));
  }

  // ─── Panel Builders ───────────────────────────────────
  function buildLoadingPanel() {
    const d = document.createElement("div");
    d.className = "ss-open-panel";
    d.innerHTML = `
      <div class="ss-loading-bar">
        <div class="ss-loading-inner">
          <div class="ss-spinner"></div>
          <span>ScamShield Pro v4.0 — AI analyzing email, verifying links &amp; addresses…</span>
          <div class="ss-loading-dots"><span>.</span><span>.</span><span>.</span></div>
        </div>
      </div>
    `;
    return d;
  }

  function buildFullPanel(result, deepLinks, addrData, extracted) {
    const panel = document.createElement("div");
    panel.className = "ss-open-panel";

    const THEMES = {
      SAFE:       { bg: "#f0fdf4", border: "#86efac", header: "#16a34a", accent: "#22c55e", icon: "✓", label: "Safe" },
      CAUTION:    { bg: "#fefce8", border: "#fde047", header: "#854d0e", accent: "#eab308", icon: "!", label: "Caution" },
      SUSPICIOUS: { bg: "#fffbeb", border: "#fcd34d", header: "#b45309", accent: "#f59e0b", icon: "!", label: "Suspicious" },
      HIGH_RISK:  { bg: "#fff1f2", border: "#fca5a5", header: "#dc2626", accent: "#ef4444", icon: "✕", label: "HIGH RISK" }
    };

    const T = THEMES[result.riskLevel] || THEMES.SAFE;
    const isHigh = result.riskLevel === "HIGH_RISK";
    const isSusp = result.riskLevel === "SUSPICIOUS" || result.riskLevel === "CAUTION";
    const scoreColor = isHigh ? "#ef4444" : isSusp ? "#f59e0b" : "#22c55e";

    // ── AI Reasoning block ──
    const ai = result.ai;
    const aiBlock = ai ? `
      <div class="ss-ai-block">
        <div class="ss-ai-header">
          <span class="ss-ai-dot"></span>
          <strong>AI Analysis</strong>
          <span class="ss-ai-model">Claude Sonnet 4.5</span>
          <span class="ss-ai-conf">Confidence: ${ai.confidence}%</span>
        </div>
        <div class="ss-ai-reason">${escapeHTML(ai.reasoning)}</div>
        ${ai.redFlags?.length ? `
          <div class="ss-ai-flags">
            <div class="ss-ai-subtitle">Red flags detected:</div>
            <ul>${ai.redFlags.map(f => `<li>${escapeHTML(f)}</li>`).join("")}</ul>
          </div>` : ""}
        ${ai.safeIndicators?.length ? `
          <div class="ss-ai-safes">
            <div class="ss-ai-subtitle">Legitimacy indicators:</div>
            <ul>${ai.safeIndicators.map(f => `<li>${escapeHTML(f)}</li>`).join("")}</ul>
          </div>` : ""}
        ${ai.recommendation ? `
          <div class="ss-ai-rec"><strong>Recommendation:</strong> ${escapeHTML(ai.recommendation)}</div>` : ""}
      </div>
    ` : `
      <div class="ss-ai-offline">
        AI backend unreachable — showing rule-based analysis only
      </div>
    `;

    // ── Deep link verification (backend WHOIS/DNS/SSL) ──
    const deepLinksHTML = (deepLinks && deepLinks.length) ? `
      <div class="ss-section">
        <div class="ss-section-title">Deep Link Verification (WHOIS / DNS / SSL)</div>
        ${deepLinks.map(l => {
          const lvlColor = l.risk_level === "HIGH_RISK" ? "#ef4444"
                         : l.risk_level === "SUSPICIOUS" ? "#f59e0b"
                         : l.risk_level === "CAUTION" ? "#eab308" : "#22c55e";
          const whois = l.whois || {};
          const ssl = l.ssl || {};
          const ips = (l.dns?.ips || []).join(", ") || "—";
          return `
            <div class="ss-deep-link" style="border-left:3px solid ${lvlColor}">
              <div class="ss-deep-head">
                <strong>${escapeHTML(l.hostname || "")}</strong>
                <span class="ss-deep-badge" style="background:${lvlColor}22;color:${lvlColor};border-color:${lvlColor}55">
                  ${l.risk_level} · ${l.risk_score}/100
                </span>
                ${l.is_clone ? `<span class="ss-clone-tag">CLONE of ${escapeHTML(l.brand || '')}</span>` : ""}
              </div>
              <div class="ss-deep-grid">
                <div><span>Age:</span> ${whois.age_days != null ? whois.age_days + " days" : "unknown"}</div>
                <div><span>Registrar:</span> ${escapeHTML(whois.registrar || "unknown")}</div>
                <div><span>IP:</span> ${escapeHTML(ips)}</div>
                <div><span>SSL:</span> ${ssl.valid ? escapeHTML(ssl.issuer || "valid") : "invalid/missing"}</div>
                ${l.official_domain ? `<div><span>Official:</span> ${escapeHTML(l.official_domain)}</div>` : ""}
                <div><span>Country:</span> ${escapeHTML(whois.country || "—")}</div>
              </div>
              ${(l.reasons || []).length ? `
                <ul class="ss-deep-reasons">
                  ${l.reasons.map(r => `<li>${escapeHTML(r)}</li>`).join("")}
                </ul>` : ""}
            </div>
          `;
        }).join("")}
      </div>
    ` : "";

    // ── Address verification ──
    const addrHTML = (extracted.companyName || extracted.address) ? (() => {
      const verified = addrData?.verified;
      const best = addrData?.best;
      const statusColor = verified ? "#22c55e" : "#f59e0b";
      const statusText = verified ? "Verified on OpenStreetMap" : "Unverified — not found in public map data";
      return `
        <div class="ss-section ss-maps-section">
          <div class="ss-section-title">Company Address Verification</div>
          <div class="ss-maps-info">
            <div class="ss-maps-detail">
              ${extracted.companyName ? `<div class="ss-maps-company">⬢ ${escapeHTML(extracted.companyName)}</div>` : ""}
              ${extracted.address ? `<div class="ss-maps-address">◉ ${escapeHTML(extracted.address)}</div>` : ""}
              <div class="ss-maps-status" style="color:${statusColor}">
                <strong>${statusText}</strong>
              </div>
              ${best ? `
                <div class="ss-maps-matched">Best match:<br/><small>${escapeHTML(best.display_name || "")}</small></div>
              ` : ""}
              <div class="ss-maps-note">Always cross-check: fraudsters often use fabricated addresses. If the company's claimed office can't be found on a public map, be extra cautious before applying or paying.</div>
              ${addrData?.map_url ? `<a href="${addrData.map_url}" target="_blank" class="ss-maps-btn">View on OpenStreetMap</a>` : ""}
            </div>
            ${addrData?.embed_url ? `
              <div class="ss-maps-embed-wrap">
                <iframe src="${addrData.embed_url}" class="ss-maps-iframe" loading="lazy" allowfullscreen title="Company Location"></iframe>
                <div class="ss-maps-label">Live map preview (OSM)</div>
              </div>` : ""}
          </div>
        </div>
      `;
    })() : "";

    // ── Score & meter ──
    const meterWidth = result.riskScore + "%";
    const meterColor = isHigh ? "linear-gradient(90deg,#ef4444,#dc2626)" :
                       isSusp ? "linear-gradient(90deg,#f59e0b,#d97706)" :
                                "linear-gradient(90deg,#22c55e,#16a34a)";

    const catsHTML = result.categories?.length > 0 ? `
      <div class="ss-cats">
        ${result.categories.map(c => `
          <span class="ss-cat-tag" style="background:${T.accent}22;color:${T.header};border-color:${T.accent}55;">${escapeHTML(c)}</span>
        `).join("")}
      </div>
    ` : "";

    const cloneLinks = result.linkResults?.filter(l => l.isClone) || [];
    const cloneBanner = cloneLinks.length > 0 ? `
      <div class="ss-clone-banner">
        ◆ <strong>CLONED WEBSITE DETECTED!</strong>
        This email links to fake copies of
        <strong>${cloneLinks.map(l => escapeHTML(l.brand || "a trusted site")).join(", ")}</strong>.
        Do NOT enter any login details or passwords!
      </div>
    ` : "";

    const otpWarning = result.flaggedOTPPatterns?.length > 0 ? `
      <div class="ss-otp-warning">
        ◈ <strong>OTP/PIN REQUEST DETECTED!</strong>
        No legitimate bank, government body, or company will ever ask you to share your OTP, PIN, or CVV.
        This is a scam tactic — <strong>never share these codes with anyone.</strong>
      </div>
    ` : "";

    const warningBox = isHigh ? `
      <div class="ss-warning-box">
        ◆ <strong>DO NOT:</strong> Click any links · Open attachments ·
        Share OTP/PIN/CVV · Make any payment · Call provided numbers
        <br><br>
        <strong>Report:</strong> Forward to <a href="mailto:report@cybercrime.gov.in" style="color:#dc2626;">report@cybercrime.gov.in</a>
        or call <strong>1930</strong> (National Cyber Crime Helpline)
      </div>
    ` : "";

    panel.innerHTML = `
      <div class="ss-panel-inner" style="background:${T.bg};border-color:${T.border}">
        ${cloneBanner}
        ${otpWarning}

        <div class="ss-panel-header" style="border-color:${T.border}">
          <div class="ss-panel-title">
            <span class="ss-shield-icon" style="color:${T.header}">${T.icon}</span>
            <div>
              <div class="ss-risk-label" style="color:${T.header}">${T.label}</div>
              <div class="ss-risk-summary">${escapeHTML((result.summary || "").replace(/[🚨⚠✅🟡🔐]/g, "").trim())}</div>
            </div>
          </div>
          <div class="ss-score-wrap">
            <div class="ss-score-circle" style="border-color:${scoreColor};color:${scoreColor}">
              <span class="ss-score-num">${result.riskScore}</span>
              <span class="ss-score-sub">/100</span>
            </div>
            <div class="ss-threat-count" style="color:${T.header}">
              ${result.threatCount || 0} signal${(result.threatCount || 0) !== 1 ? "s" : ""}
            </div>
          </div>
        </div>

        <div class="ss-meter-wrap">
          <div class="ss-meter-track">
            <div class="ss-meter-fill" style="width:${meterWidth};background:${meterColor}"></div>
          </div>
          <div class="ss-meter-labels">
            <span style="color:#22c55e">Safe</span>
            <span style="color:#eab308">Caution</span>
            <span style="color:#f59e0b">Suspicious</span>
            <span style="color:#ef4444">High Risk</span>
          </div>
        </div>

        ${aiBlock}
        ${catsHTML}
        ${deepLinksHTML}
        ${addrHTML}
        ${warningBox}

        <div class="ss-panel-footer">
          <span>ScamShield Pro v4.0 — AI Fraud Guardian</span>
          <div style="display:flex;gap:8px;align-items:center;">
            <span style="font-size:10px;color:#9ca3af;">Scanned just now</span>
            <button class="ss-dismiss">Dismiss</button>
          </div>
        </div>
      </div>
    `;
    panel.querySelector(".ss-dismiss")?.addEventListener("click", () => panel.style.display = "none");
    return panel;
  }

  function debounce(fn, ms) {
    let t;
    return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
  }

})();
