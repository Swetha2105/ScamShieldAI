// ScamShield Pro v4.0 — Configuration
// Change BACKEND_URL if you self-host the ScamShield backend.
const SCAMSHIELD_CONFIG = {
  BACKEND_URL: "https://fake-mail-detector.preview.emergentagent.com",
  USE_AI_BACKEND: true,     // set false to disable remote AI analysis
  VERIFY_LINKS: true,       // WHOIS/DNS/SSL verification for each link
  VERIFY_ADDRESSES: true,   // OpenStreetMap address verification
  REQUEST_TIMEOUT_MS: 12000
};

if (typeof self !== "undefined") self.SCAMSHIELD_CONFIG = SCAMSHIELD_CONFIG;
if (typeof window !== "undefined") window.SCAMSHIELD_CONFIG = SCAMSHIELD_CONFIG;
