"""
ScamShield Pro v4.0 — Backend API
  • /api/analyze        — Hybrid scam analysis (local rules + Claude Sonnet 4.5)
  • /api/verify-link    — WHOIS / DNS / SSL / domain-age URL verification
  • /api/verify-address — OpenStreetMap Nominatim geocoding
  • /api/stats          — aggregate scan statistics
  • /api/extension/download — serve packaged extension zip
"""
from fastapi import FastAPI, APIRouter, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os, ssl, socket, json, re, asyncio, logging, hashlib, io, zipfile, time
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any
import uuid

from pydantic import BaseModel, Field, ConfigDict
import httpx
import whois
import dns.resolver

from emergentintegrations.llm.chat import LlmChat, UserMessage

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# ─── Config ───────────────────────────────────────────────
MONGO_URL = os.environ['MONGO_URL']
DB_NAME = os.environ['DB_NAME']
EMERGENT_LLM_KEY = os.environ.get('EMERGENT_LLM_KEY', '')
EXT_DIR = Path("/app/extension")

client = AsyncIOMotorClient(MONGO_URL)
db = client[DB_NAME]

app = FastAPI(title="ScamShield Pro API", version="4.0.0")
api = APIRouter(prefix="/api")

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
log = logging.getLogger("scamshield")

# ─── Models ───────────────────────────────────────────────
class AnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")
    subject: str = ""
    body: str = ""
    sender: str = ""
    sender_name: str = ""
    links: List[str] = []
    attachments: List[Dict[str, Any]] = []
    local_result: Optional[Dict[str, Any]] = None  # ScamEngine output from extension


class AnalyzeResponse(BaseModel):
    risk_score: int
    risk_level: str
    is_scam: bool
    categories: List[str]
    reasoning: str
    red_flags: List[str]
    safe_indicators: List[str]
    recommendation: str
    llm_confidence: int
    combined_score: int
    combined_level: str
    cached: bool = False


class LinkVerifyRequest(BaseModel):
    url: str


class AddressVerifyRequest(BaseModel):
    query: str  # company name and/or address


# ─── Helpers ──────────────────────────────────────────────
RISK_LEVELS = ["SAFE", "CAUTION", "SUSPICIOUS", "HIGH_RISK"]

def level_from_score(score: int) -> str:
    if score >= 75: return "HIGH_RISK"
    if score >= 50: return "SUSPICIOUS"
    if score >= 26: return "CAUTION"
    return "SAFE"


def hash_email(subject: str, body: str, sender: str) -> str:
    return hashlib.sha256((subject + "||" + body[:2000] + "||" + sender).encode("utf-8")).hexdigest()[:32]


# ─── LLM Analysis ─────────────────────────────────────────
LLM_SYSTEM_PROMPT = """You are ScamShield AI — an elite fraud detection analyst trained on millions of scam patterns including phishing, fake job/internship offers, loan scams, fake lotteries, investment/crypto fraud, fake payment requests, OTP theft, romance scams, tech support scams, KYC scams, tax scams, and delivery scams.

Your job: analyze the given email (subject, body, sender, links) and output a STRICT JSON verdict.

Output JSON schema (return ONLY valid JSON, no markdown, no prose):
{
  "risk_score": <integer 0-100>,
  "risk_level": "SAFE" | "CAUTION" | "SUSPICIOUS" | "HIGH_RISK",
  "is_scam": <boolean>,
  "categories": [<short category strings, e.g. "Fake Internship", "OTP Theft", "Fake Lottery">],
  "reasoning": "<2-3 sentence clear explanation a layperson understands>",
  "red_flags": [<specific suspicious phrases/patterns found, max 6>],
  "safe_indicators": [<elements suggesting legitimacy, max 4>],
  "recommendation": "<one actionable sentence: what should the user do?>",
  "confidence": <integer 0-100, how confident you are in this verdict>
}

Scoring guidance:
• 0-25 SAFE: Routine email, no scam signals
• 26-49 CAUTION: Some unusual signals, user should verify sender
• 50-74 SUSPICIOUS: Multiple scam patterns, likely fraud
• 75-100 HIGH_RISK: Textbook scam, user must not engage

Be extra strict when emails include: OTP/PIN/password requests, upfront fees, pressure tactics, too-good-to-be-true offers, spelling errors with urgent tone, free email domains (gmail/yahoo) claiming to be banks/companies, payment links to unknown domains, suspicious attachments, cloned-brand names (paytm-secure.xyz, hdfc-help.tk), fake job offers demanding processing fees.

Trust these indicators: emails from verified corporate domains, no money/credential requests, standard transactional content, proper grammar, no urgency.

Return ONLY the JSON object. No code fences. No explanations outside JSON."""


async def llm_analyze(subject: str, body: str, sender: str, sender_name: str, links: List[str]) -> Dict[str, Any]:
    """Call Claude Sonnet 4.5 and return structured verdict. Falls back gracefully on errors."""
    if not EMERGENT_LLM_KEY:
        return {"error": "llm_key_missing"}

    # Trim input to keep latency low
    body_trim = (body or "")[:3500]
    links_trim = (links or [])[:10]

    user_text = (
        f"SENDER NAME: {sender_name}\n"
        f"SENDER EMAIL: {sender}\n"
        f"SUBJECT: {subject}\n"
        f"LINKS: {json.dumps(links_trim)}\n"
        f"BODY:\n{body_trim}\n\n"
        "Analyze this email and return the JSON verdict."
    )

    try:
        chat = LlmChat(
            api_key=EMERGENT_LLM_KEY,
            session_id=f"scan-{uuid.uuid4().hex[:8]}",
            system_message=LLM_SYSTEM_PROMPT,
        ).with_model("anthropic", "claude-sonnet-4-5-20250929")

        raw = await chat.send_message(UserMessage(text=user_text))
        raw = (raw or "").strip()

        # Strip markdown code fences if model added them
        if raw.startswith("```"):
            raw = re.sub(r"^```(?:json)?\s*", "", raw)
            raw = re.sub(r"\s*```$", "", raw)

        # Try direct parse, fallback to finding first {...}
        try:
            data = json.loads(raw)
        except Exception:
            m = re.search(r"\{[\s\S]*\}", raw)
            if not m:
                raise ValueError(f"No JSON in LLM response: {raw[:200]}")
            data = json.loads(m.group(0))

        # Normalize
        data["risk_score"] = max(0, min(100, int(data.get("risk_score", 0))))
        data["confidence"] = max(0, min(100, int(data.get("confidence", 50))))
        if data.get("risk_level") not in RISK_LEVELS:
            data["risk_level"] = level_from_score(data["risk_score"])
        data["is_scam"] = bool(data.get("is_scam", data["risk_score"] >= 50))
        for k in ("categories", "red_flags", "safe_indicators"):
            if not isinstance(data.get(k), list): data[k] = []
        data["reasoning"] = str(data.get("reasoning", "")).strip()
        data["recommendation"] = str(data.get("recommendation", "")).strip()
        return data
    except Exception as e:
        log.warning(f"LLM analyze failed: {e}")
        return {"error": str(e)}


def combine_scores(llm: Dict[str, Any], local: Optional[Dict[str, Any]]) -> (int, str):
    """Combine local rule-based score with LLM score — weighted favoring whichever is higher (false negatives are worse)."""
    local_score = 0
    if local and isinstance(local, dict):
        local_score = int(local.get("riskScore", 0))
    llm_score = int(llm.get("risk_score", 0)) if not llm.get("error") else 0
    llm_conf = int(llm.get("confidence", 50)) if not llm.get("error") else 0

    if llm.get("error"):
        final = local_score
    else:
        # Take weighted max-lean: final = max(llm*conf/100, local) but pulled up if both agree
        weighted_llm = int(llm_score * (llm_conf / 100.0))
        final = max(weighted_llm, local_score)
        # If both high, bump slightly
        if llm_score >= 50 and local_score >= 50:
            final = min(100, final + 8)
    final = max(0, min(100, final))
    return final, level_from_score(final)


# ─── Endpoints ────────────────────────────────────────────
@api.get("/")
async def root():
    return {"service": "ScamShield Pro API", "version": "4.0.0", "status": "ok"}


@api.get("/health")
async def health():
    llm_ready = bool(EMERGENT_LLM_KEY)
    return {"ok": True, "llm_ready": llm_ready, "db": DB_NAME, "time": datetime.now(timezone.utc).isoformat()}


@api.post("/analyze", response_model=AnalyzeResponse)
async def analyze_email(req: AnalyzeRequest):
    key = hash_email(req.subject, req.body, req.sender)

    # Cache check (30 min TTL)
    cached = await db.scan_cache.find_one({"_id": key}, {"_id": 0})
    if cached:
        ts = datetime.fromisoformat(cached["ts"])
        if (datetime.now(timezone.utc) - ts) < timedelta(minutes=30):
            out = cached["result"]
            out["cached"] = True
            return AnalyzeResponse(**out)

    llm = await llm_analyze(req.subject, req.body, req.sender, req.sender_name, req.links)

    if llm.get("error"):
        # LLM failed — return empty LLM fields but valid response; let local score drive
        combined, combined_level = combine_scores(llm, req.local_result)
        result = AnalyzeResponse(
            risk_score=0, risk_level="SAFE", is_scam=False,
            categories=[], reasoning=f"AI unavailable ({llm.get('error', 'error')[:80]}). Using rule-based score only.",
            red_flags=[], safe_indicators=[], recommendation="Review email carefully — AI analysis unavailable.",
            llm_confidence=0, combined_score=combined, combined_level=combined_level,
            cached=False,
        )
    else:
        combined, combined_level = combine_scores(llm, req.local_result)
        result = AnalyzeResponse(
            risk_score=llm["risk_score"],
            risk_level=llm["risk_level"],
            is_scam=llm["is_scam"],
            categories=llm.get("categories", []),
            reasoning=llm.get("reasoning", ""),
            red_flags=llm.get("red_flags", []),
            safe_indicators=llm.get("safe_indicators", []),
            recommendation=llm.get("recommendation", ""),
            llm_confidence=llm.get("confidence", 50),
            combined_score=combined,
            combined_level=combined_level,
            cached=False,
        )

    # Persist cache
    await db.scan_cache.update_one(
        {"_id": key},
        {"$set": {"result": result.model_dump(), "ts": datetime.now(timezone.utc).isoformat()}},
        upsert=True,
    )
    return result


# ─── Link Verification ────────────────────────────────────
SUSPICIOUS_TLDS = {"xyz","tk","ml","ga","cf","gq","top","click","loan","work","party","stream",
    "download","racing","win","date","trade","science","accountant","faith","review","cricket",
    "bid","webcam","gdn","men","ninja","kim","country","computer","moe","pw","cc","su","ws"}

BRAND_OFFICIAL = {
    "paypal": "paypal.com", "paytm": "paytm.com", "phonepe": "phonepe.com",
    "sbi": "sbi.co.in", "hdfc": "hdfcbank.com", "icici": "icicibank.com", "axis": "axisbank.com",
    "amazon": "amazon.com", "flipkart": "flipkart.com", "netflix": "netflix.com",
    "google": "google.com", "microsoft": "microsoft.com", "apple": "apple.com",
    "facebook": "facebook.com", "instagram": "instagram.com", "whatsapp": "whatsapp.com",
    "linkedin": "linkedin.com", "naukri": "naukri.com", "internshala": "internshala.com",
    "uidai": "uidai.gov.in", "irctc": "irctc.co.in", "rbi": "rbi.org.in",
    "razorpay": "razorpay.com", "stripe": "stripe.com",
}


def _extract_hostname(url: str) -> str:
    u = url.strip()
    if not re.match(r"^https?://", u, re.I): u = "https://" + u
    try:
        from urllib.parse import urlparse
        return urlparse(u).hostname.lower().replace("www.", "")
    except Exception:
        return ""


async def _resolve_dns(host: str) -> List[str]:
    def _r():
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = 3
            resolver.lifetime = 3
            ans = resolver.resolve(host, "A")
            return [str(r) for r in ans][:5]
        except Exception:
            return []
    return await asyncio.get_event_loop().run_in_executor(None, _r)


async def _ssl_info(host: str) -> Dict[str, Any]:
    def _s():
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    issuer = dict(x[0] for x in cert.get("issuer", []))
                    subj = dict(x[0] for x in cert.get("subject", []))
                    not_after = cert.get("notAfter")
                    return {
                        "valid": True,
                        "issuer": issuer.get("organizationName") or issuer.get("commonName") or "Unknown",
                        "subject": subj.get("commonName", host),
                        "not_after": not_after,
                    }
        except Exception as e:
            return {"valid": False, "error": str(e)[:80]}
    return await asyncio.get_event_loop().run_in_executor(None, _s)


async def _whois_info(host: str) -> Dict[str, Any]:
    def _w():
        try:
            w = whois.whois(host)
            created = w.creation_date
            if isinstance(created, list): created = created[0]
            expires = w.expiration_date
            if isinstance(expires, list): expires = expires[0]
            age_days = None
            if isinstance(created, datetime):
                age_days = (datetime.now() - created.replace(tzinfo=None)).days
            return {
                "registrar": str(w.registrar) if w.registrar else None,
                "created": created.isoformat() if isinstance(created, datetime) else (str(created) if created else None),
                "expires": expires.isoformat() if isinstance(expires, datetime) else (str(expires) if expires else None),
                "age_days": age_days,
                "country": str(w.country) if hasattr(w, "country") and w.country else None,
            }
        except Exception as e:
            return {"error": str(e)[:80]}
    return await asyncio.get_event_loop().run_in_executor(None, _w)


def _check_brand_impersonation(host: str) -> Dict[str, Any]:
    """Check if hostname impersonates a known brand without being the official domain."""
    host_lower = host.lower()
    # Fast official check
    for brand, official in BRAND_OFFICIAL.items():
        if host_lower == official or host_lower.endswith("." + official):
            return {"is_clone": False, "brand": brand, "official": official, "verdict": "official"}

    # Check alias presence
    for brand, official in BRAND_OFFICIAL.items():
        # If brand name appears in hostname but hostname isn't official
        if brand in host_lower.replace("-", "").replace(".", ""):
            return {"is_clone": True, "brand": brand, "official": official,
                    "verdict": f"Impersonates {brand} — official site is {official}"}
    return {"is_clone": False, "verdict": "unknown_brand"}


@api.post("/verify-link")
async def verify_link(req: LinkVerifyRequest):
    url = req.url
    host = _extract_hostname(url)
    if not host:
        raise HTTPException(400, "Invalid URL")

    # Cache
    cached = await db.link_cache.find_one({"_id": host}, {"_id": 0})
    if cached:
        ts = datetime.fromisoformat(cached["ts"])
        if (datetime.now(timezone.utc) - ts) < timedelta(hours=6):
            return {**cached["result"], "cached": True}

    # Parallel checks
    dns_task = asyncio.create_task(_resolve_dns(host))
    ssl_task = asyncio.create_task(_ssl_info(host))
    whois_task = asyncio.create_task(_whois_info(host))

    dns_recs = await dns_task
    ssl_data = await ssl_task
    whois_data = await whois_task
    brand_check = _check_brand_impersonation(host)

    # Scoring
    risk = 0
    reasons = []

    tld = host.split(".")[-1]
    if tld in SUSPICIOUS_TLDS:
        risk += 40
        reasons.append(f"Suspicious free TLD .{tld}")

    if not dns_recs:
        risk += 30
        reasons.append("Domain does not resolve (no DNS A record)")
    else:
        # IP-based URL (hostname is IP)
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            risk += 55
            reasons.append("URL uses raw IP address (hides destination)")

    if not ssl_data.get("valid"):
        risk += 25
        reasons.append(f"No valid SSL certificate ({ssl_data.get('error', 'unknown')})")

    age_days = whois_data.get("age_days")
    if age_days is not None:
        if age_days < 30:
            risk += 45
            reasons.append(f"Very new domain — registered only {age_days} days ago")
        elif age_days < 180:
            risk += 20
            reasons.append(f"Newly registered domain — {age_days} days old")
        elif age_days > 365 * 3:
            reasons.append(f"Established domain — {age_days // 365} years old")

    if brand_check["is_clone"]:
        risk += 55
        reasons.append(brand_check["verdict"])
    elif brand_check.get("verdict") == "official":
        risk = max(0, risk - 30)
        reasons.append(f"Verified official {brand_check['brand']} domain")

    if host.count(".") >= 4:
        risk += 15
        reasons.append(f"Excessive subdomains ({host.count('.')})")

    risk = max(0, min(100, risk))
    verdict = level_from_score(risk)

    result = {
        "url": url,
        "hostname": host,
        "risk_score": risk,
        "risk_level": verdict,
        "is_clone": brand_check["is_clone"],
        "brand": brand_check.get("brand"),
        "official_domain": brand_check.get("official"),
        "dns": {"ips": dns_recs, "resolves": bool(dns_recs)},
        "ssl": ssl_data,
        "whois": whois_data,
        "reasons": reasons,
        "cached": False,
    }

    await db.link_cache.update_one(
        {"_id": host},
        {"$set": {"result": result, "ts": datetime.now(timezone.utc).isoformat()}},
        upsert=True,
    )
    return result


# ─── Address Verification (Nominatim) ─────────────────────
@api.post("/verify-address")
async def verify_address(req: AddressVerifyRequest):
    q = req.query.strip()
    if not q: raise HTTPException(400, "Empty query")

    # Cache
    key = hashlib.sha256(q.lower().encode()).hexdigest()[:24]
    cached = await db.addr_cache.find_one({"_id": key}, {"_id": 0})
    if cached:
        return {**cached["result"], "cached": True}

    try:
        async with httpx.AsyncClient(timeout=8.0, headers={
            "User-Agent": "ScamShieldPro/4.0 (scam-detection; contact: support@scamshield.example)",
            "Accept-Language": "en",
            "Referer": "https://scamshield.example/"
        }) as cli:
            # Small polite delay to respect Nominatim's 1-req/sec policy
            await asyncio.sleep(1.1)
            r = await cli.get("https://nominatim.openstreetmap.org/search",
                              params={"q": q, "format": "json", "limit": 3, "addressdetails": 1})
            # Handle rate limit with one retry
            if r.status_code == 429:
                await asyncio.sleep(2.0)
                r = await cli.get("https://nominatim.openstreetmap.org/search",
                                  params={"q": q, "format": "json", "limit": 3, "addressdetails": 1})
            r.raise_for_status()
            data = r.json()
        results = []
        for item in data[:3]:
            results.append({
                "display_name": item.get("display_name"),
                "lat": item.get("lat"),
                "lon": item.get("lon"),
                "type": item.get("type"),
                "class": item.get("class"),
                "importance": item.get("importance"),
                "address": item.get("address", {}),
            })
        verified = len(results) > 0
        best = results[0] if results else None
        out = {
            "query": q,
            "verified": verified,
            "count": len(results),
            "results": results,
            "best": best,
            "map_url": (
                f"https://www.openstreetmap.org/?mlat={best['lat']}&mlon={best['lon']}&zoom=16"
                if best else f"https://www.openstreetmap.org/search?query={q.replace(' ', '+')}"
            ),
            "embed_url": (
                f"https://www.openstreetmap.org/export/embed.html?bbox={float(best['lon'])-0.01},{float(best['lat'])-0.01},{float(best['lon'])+0.01},{float(best['lat'])+0.01}&layer=mapnik&marker={best['lat']},{best['lon']}"
                if best else None
            ),
            "cached": False,
        }
        await db.addr_cache.update_one({"_id": key},
            {"$set": {"result": out, "ts": datetime.now(timezone.utc).isoformat()}}, upsert=True)
        return out
    except Exception as e:
        log.warning(f"Nominatim error: {e}")
        return {"query": q, "verified": False, "error": str(e)[:80], "results": [], "cached": False}


# ─── Stats ────────────────────────────────────────────────
class StatLog(BaseModel):
    risk_level: str
    risk_score: int = 0
    source: str = "extension"


@api.post("/stats/log")
async def log_stat(s: StatLog):
    doc = {
        "risk_level": s.risk_level,
        "risk_score": s.risk_score,
        "source": s.source,
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    await db.scan_log.insert_one(doc)
    return {"ok": True}


@api.get("/stats")
async def get_stats():
    pipeline = [{"$group": {"_id": "$risk_level", "count": {"$sum": 1}}}]
    counts = {"SAFE": 0, "CAUTION": 0, "SUSPICIOUS": 0, "HIGH_RISK": 0}
    async for doc in db.scan_log.aggregate(pipeline):
        if doc["_id"] in counts:
            counts[doc["_id"]] = doc["count"]
    total = sum(counts.values())
    # Recent scans
    recent = []
    async for doc in db.scan_log.find({}, {"_id": 0}).sort("ts", -1).limit(10):
        recent.append(doc)
    return {"total": total, "counts": counts, "recent": recent}


# ─── Extension Download ───────────────────────────────────
def _build_extension_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in EXT_DIR.rglob("*"):
            if p.is_file():
                arc = "scamshield_v4/" + str(p.relative_to(EXT_DIR))
                zf.write(p, arcname=arc)
    buf.seek(0)
    return buf.read()


@api.get("/extension/download")
async def download_extension():
    if not EXT_DIR.exists():
        raise HTTPException(404, "Extension directory not found")
    data = _build_extension_zip()
    headers = {
        "Content-Disposition": 'attachment; filename="scamshield_v4.zip"',
        "Content-Length": str(len(data)),
    }
    from fastapi.responses import Response
    return Response(content=data, media_type="application/zip", headers=headers)


@api.get("/extension/info")
async def extension_info():
    manifest_path = EXT_DIR / "manifest.json"
    if not manifest_path.exists():
        return {"available": False}
    try:
        m = json.loads(manifest_path.read_text())
        file_count = sum(1 for _ in EXT_DIR.rglob("*") if _.is_file())
        return {
            "available": True,
            "name": m.get("name"),
            "version": m.get("version"),
            "description": m.get("description"),
            "file_count": file_count,
        }
    except Exception as e:
        return {"available": False, "error": str(e)}


# ─── Mount ────────────────────────────────────────────────
app.include_router(api)
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("shutdown")
async def shutdown():
    client.close()
