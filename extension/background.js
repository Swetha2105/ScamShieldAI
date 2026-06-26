// ═══════════════════════════════════════════════════════════
//  ScamShield Pro v4.0 — Background Service Worker
//  Combines local rule-based ScamEngine + Claude Sonnet 4.5 backend
// ═══════════════════════════════════════════════════════════
importScripts("config.js", "engine.js");

const CFG = self.SCAMSHIELD_CONFIG || { BACKEND_URL: "", USE_AI_BACKEND: false };

let extensionEnabled = true;
let backendOnline = null; // null=unknown, true/false
let statsInMemory = { scanCount: 0, blockedCount: 0, suspiciousCount: 0, cautionCount: 0, safeCount: 0 };
let flushTimer = null;
const scanCache = new Map();

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.set({
    enabled: true,
    scanCount: 0, blockedCount: 0, suspiciousCount: 0, cautionCount: 0, safeCount: 0,
    settings: { showBadges: true, highlightRows: true, showPanel: true, autoScan: true, notifications: true, aiEnabled: true }
  });
  checkBackendHealth();
});

chrome.storage.local.get(["enabled","scanCount","blockedCount","suspiciousCount","cautionCount","safeCount"], (data) => {
  extensionEnabled = data.enabled !== false;
  statsInMemory = {
    scanCount: data.scanCount || 0,
    blockedCount: data.blockedCount || 0,
    suspiciousCount: data.suspiciousCount || 0,
    cautionCount: data.cautionCount || 0,
    safeCount: data.safeCount || 0
  };
});

checkBackendHealth();
setInterval(checkBackendHealth, 60_000);

async function checkBackendHealth() {
  if (!CFG.USE_AI_BACKEND || !CFG.BACKEND_URL) { backendOnline = false; return; }
  try {
    const r = await fetch(`${CFG.BACKEND_URL}/api/health`, { method: "GET" });
    backendOnline = r.ok;
  } catch { backendOnline = false; }
}

function scheduleFlush() {
  if (flushTimer) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    chrome.storage.local.set({ ...statsInMemory });
  }, 5000);
}

async function fetchWithTimeout(url, opts = {}, ms = CFG.REQUEST_TIMEOUT_MS || 12000) {
  const ctl = new AbortController();
  const id = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, { ...opts, signal: ctl.signal });
    return r;
  } finally { clearTimeout(id); }
}

async function aiAnalyze(payload, localResult) {
  if (!CFG.USE_AI_BACKEND || !CFG.BACKEND_URL) return null;
  try {
    const r = await fetchWithTimeout(`${CFG.BACKEND_URL}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        subject: payload.subject || "",
        body: (payload.body || "").slice(0, 6000),
        sender: payload.sender || "",
        sender_name: payload.senderName || "",
        links: (payload.links || []).slice(0, 12),
        attachments: (payload.attachments || []).map(a => ({ name: a.name, size: a.size || 0 })),
        local_result: localResult ? {
          riskScore: localResult.riskScore,
          riskLevel: localResult.riskLevel,
          categories: localResult.categories,
        } : null,
      })
    });
    if (!r.ok) return null;
    return await r.json();
  } catch (e) {
    console.warn("[ScamShield] AI backend error:", e?.message || e);
    return null;
  }
}

async function verifyLinkBackend(url) {
  if (!CFG.VERIFY_LINKS || !CFG.BACKEND_URL) return null;
  try {
    const r = await fetchWithTimeout(`${CFG.BACKEND_URL}/api/verify-link`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    }, 10000);
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; }
}

async function verifyAddressBackend(query) {
  if (!CFG.VERIFY_ADDRESSES || !CFG.BACKEND_URL) return null;
  try {
    const r = await fetchWithTimeout(`${CFG.BACKEND_URL}/api/verify-address`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query })
    }, 10000);
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; }
}

async function logStat(riskLevel, riskScore) {
  if (!CFG.USE_AI_BACKEND || !CFG.BACKEND_URL) return;
  try {
    await fetchWithTimeout(`${CFG.BACKEND_URL}/api/stats/log`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ risk_level: riskLevel, risk_score: riskScore, source: "extension" })
    }, 4000);
  } catch {}
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "SCAN_EMAIL") {
    handleScanEmail(msg.data, msg.deep, sendResponse);
    return true;
  }
  if (msg.type === "VERIFY_LINK_DEEP") {
    verifyLinkBackend(msg.url).then(d => sendResponse({ ok: true, data: d }));
    return true;
  }
  if (msg.type === "VERIFY_ADDRESS") {
    verifyAddressBackend(msg.query).then(d => sendResponse({ ok: true, data: d }));
    return true;
  }
  if (msg.type === "GET_STATUS") {
    sendResponse({ enabled: extensionEnabled, backendOnline, ...statsInMemory });
    return false;
  }
  if (msg.type === "GET_STATS") {
    sendResponse({ ...statsInMemory, backendOnline });
    return false;
  }
  if (msg.type === "TOGGLE_EXTENSION") {
    extensionEnabled = msg.enabled;
    chrome.storage.local.set({ enabled: msg.enabled });
    chrome.tabs.query({ url: ["https://mail.google.com/*","https://outlook.live.com/*","https://outlook.office.com/*"] }, (tabs) => {
      tabs.forEach(tab => chrome.tabs.sendMessage(tab.id, { type: "EXTENSION_TOGGLE", enabled: extensionEnabled }).catch(() => {}));
    });
    sendResponse({ ok: true });
    return false;
  }
  if (msg.type === "VERIFY_LINK_LOCAL") {
    sendResponse(ScamEngine.analyzeLink(msg.url));
    return false;
  }
  if (msg.type === "RESET_STATS") {
    statsInMemory = { scanCount: 0, blockedCount: 0, suspiciousCount: 0, cautionCount: 0, safeCount: 0 };
    chrome.storage.local.set({ ...statsInMemory });
    sendResponse({ ok: true });
    return false;
  }
});

async function handleScanEmail(data, deep, sendResponse) {
  try {
    const { emailId, subject, body, links, sender, senderName, attachments } = data;

    if (emailId && scanCache.has(emailId)) {
      sendResponse({ ok: true, result: scanCache.get(emailId), cached: true });
      return;
    }

    // Local instant scan (always)
    const local = ScamEngine.scan({ subject, body, links, sender, senderName, attachments: attachments || [] });

    // AI backend scan (only for deep/open-email scans to save calls)
    let ai = null;
    if (deep) {
      ai = await aiAnalyze(data, local);
    }

    const merged = mergeResults(local, ai);

    if (emailId) {
      scanCache.set(emailId, merged);
      if (scanCache.size > 500) scanCache.delete(scanCache.keys().next().value);
    }

    statsInMemory.scanCount++;
    if (merged.riskLevel === "HIGH_RISK") statsInMemory.blockedCount++;
    else if (merged.riskLevel === "SUSPICIOUS") statsInMemory.suspiciousCount++;
    else if (merged.riskLevel === "CAUTION") statsInMemory.cautionCount++;
    else statsInMemory.safeCount++;

    scheduleFlush();
    updateBadge(merged.riskLevel);
    logStat(merged.riskLevel, merged.riskScore);
    sendResponse({ ok: true, result: merged, cached: false });
  } catch (err) {
    console.error("[ScamShield] Error:", err);
    sendResponse({ ok: false, error: err.message });
  }
}

// Merge local ScamEngine output with AI backend output
function mergeResults(local, ai) {
  const out = { ...local, ai: null, hasAI: false };
  if (!ai) return out;

  out.hasAI = true;
  out.ai = {
    riskScore: ai.risk_score,
    riskLevel: ai.risk_level,
    isScam: ai.is_scam,
    categories: ai.categories || [],
    reasoning: ai.reasoning || "",
    redFlags: ai.red_flags || [],
    safeIndicators: ai.safe_indicators || [],
    recommendation: ai.recommendation || "",
    confidence: ai.llm_confidence,
  };

  // Use backend's combined_score as final
  const finalScore = Math.max(ai.combined_score || 0, local.riskScore || 0);
  out.riskScore = finalScore;
  out.riskLevel = ai.combined_level || (
    finalScore >= 75 ? "HIGH_RISK" :
    finalScore >= 50 ? "SUSPICIOUS" :
    finalScore >= 26 ? "CAUTION" : "SAFE"
  );

  // Enrich categories
  const cats = new Set([...(local.categories || []), ...(ai.categories || [])]);
  out.categories = [...cats];

  // Summary upgrade
  if (ai.reasoning) {
    out.summary = ai.reasoning.slice(0, 200);
  }
  return out;
}

function updateBadge(riskLevel) {
  const map = {
    HIGH_RISK:  { text: "!", color: "#ef4444" },
    SUSPICIOUS: { text: "!", color: "#f59e0b" },
    CAUTION:    { text: "?", color: "#eab308" },
    SAFE:       { text: "✓", color: "#22c55e" }
  };
  const cfg = map[riskLevel] || map.SAFE;
  chrome.action.setBadgeText({ text: cfg.text });
  chrome.action.setBadgeBackgroundColor({ color: cfg.color });
}

chrome.tabs.onActivated.addListener(() => {
  chrome.action.setBadgeText({ text: "" });
});
