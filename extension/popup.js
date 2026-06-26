// ═══════════════════════════════════════════════════════════
//  ScamShield Pro v3.0 — Popup Script
// ═══════════════════════════════════════════════════════════

const toggle         = document.getElementById("enableToggle");
const statusDot      = document.getElementById("statusDot");
const statusText     = document.getElementById("statusText");
const aiPill         = document.getElementById("aiPill");
const disabledOverlay = document.getElementById("disabledOverlay");
const scanBar        = document.getElementById("scanBar");
const statScanned    = document.getElementById("statScanned");
const statBlocked    = document.getElementById("statBlocked");
const statSuspicious = document.getElementById("statSuspicious");
const statSafe       = document.getElementById("statSafe");
const scanNowBtn     = document.getElementById("scanNowBtn");
const resetBtn       = document.getElementById("resetBtn");
const toast          = document.getElementById("toast");

// ── Load initial state ───────────────────────────────────
chrome.runtime.sendMessage({ type: "GET_STATUS" }, (data) => {
  if (!data) return;
  toggle.checked = data.enabled !== false;
  updateUI(data.enabled !== false);
  updateStats(data);
  updateAIPill(data.backendOnline);
});

// ── Toggle ───────────────────────────────────────────────
toggle.addEventListener("change", () => {
  const enabled = toggle.checked;
  chrome.runtime.sendMessage({ type: "TOGGLE_EXTENSION", enabled }, () => {
    updateUI(enabled);
    showToast(enabled ? "✅ ScamShield enabled" : "⏸ ScamShield paused");
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]) chrome.tabs.sendMessage(tabs[0].id, { type: "EXTENSION_TOGGLE", enabled }).catch(() => {});
    });
  });
});

// ── Scan Now ─────────────────────────────────────────────
scanNowBtn.addEventListener("click", () => {
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (!tabs[0]) return;
    const url = tabs[0].url || "";
    if (!url.includes("mail.google.com") && !url.includes("outlook.")) {
      showToast("⚠ Open Gmail or Outlook first");
      return;
    }
    // Show scanning animation
    scanBar.style.display = "block";
    scanNowBtn.textContent = "⏳ Scanning…";
    scanNowBtn.disabled = true;

    chrome.scripting.executeScript({
      target: { tabId: tabs[0].id },
      func: () => {
        document.querySelectorAll("tr.zA").forEach(row => {
          delete row.dataset.ssDone;
          row.querySelector(".ss-badge")?.remove();
          row.style.backgroundColor = "";
          row.style.borderLeft = "";
        });
        document.querySelectorAll(".ss-open-panel").forEach(p => p.remove());
      }
    }).then(() => {
      showToast("⚡ Rescanning inbox…");
      setTimeout(() => {
        scanBar.style.display = "none";
        scanNowBtn.textContent = "⚡ Scan Now";
        scanNowBtn.disabled = false;
        chrome.runtime.sendMessage({ type: "GET_STATS" }, (data) => { if (data) updateStats(data); });
      }, 2800);
    }).catch(() => {
      scanBar.style.display = "none";
      scanNowBtn.textContent = "⚡ Scan Now";
      scanNowBtn.disabled = false;
      showToast("⚠ Open Gmail to scan");
    });
  });
});

// ── Reset ────────────────────────────────────────────────
resetBtn.addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "RESET_STATS" }, () => {
    updateStats({ scanCount: 0, blockedCount: 0, suspiciousCount: 0, cautionCount: 0, safeCount: 0 });
    showToast("↺ Stats reset");
  });
});

// ── Helpers ──────────────────────────────────────────────
function updateUI(enabled) {
  if (enabled) {
    statusDot.classList.remove("off");
    statusText.innerHTML = "<strong>ScamShield active</strong> — real-time fraud monitoring";
    disabledOverlay.classList.remove("show");
  } else {
    statusDot.classList.add("off");
    statusText.innerHTML = "<strong>ScamShield paused</strong> — toggle switch to enable";
    disabledOverlay.classList.add("show");
  }
}

function updateStats(data) {
  const scanned  = data.scanCount || 0;
  const blocked  = data.blockedCount || 0;
  const susp     = (data.suspiciousCount || 0) + (data.cautionCount || 0);
  const safe     = data.safeCount || Math.max(0, scanned - blocked - susp);
  statScanned.textContent    = scanned;
  statBlocked.textContent    = blocked;
  statSuspicious.textContent = susp;
  statSafe.textContent       = scanned > 0 ? safe : "–";
}

function updateAIPill(online) {
  if (!aiPill) return;
  if (online === true) { aiPill.textContent = "AI Live"; aiPill.className = "ai-pill on"; }
  else if (online === false) { aiPill.textContent = "AI Off"; aiPill.className = "ai-pill off"; }
  else { aiPill.textContent = "AI…"; aiPill.className = "ai-pill"; }
}

function showToast(msg) {
  toast.textContent = msg;
  toast.classList.add("show");
  setTimeout(() => toast.classList.remove("show"), 2400);
}

// ── Auto-refresh every 3s ────────────────────────────────
setInterval(() => {
  chrome.runtime.sendMessage({ type: "GET_STATS" }, (data) => {
    if (data) { updateStats(data); updateAIPill(data.backendOnline); }
  });
}, 3000);
