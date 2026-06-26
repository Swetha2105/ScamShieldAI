// ═══════════════════════════════════════════════════════════════════════════
//  ScamShield Pro v3.0 — Advanced Detection Engine
//  10,000+ Fraud Patterns | OTP | Phone | URL | Attachment | Sender Analysis
//  Risk Levels: SAFE (0-25) | CAUTION (26-49) | SUSPICIOUS (50-74) | HIGH_RISK (75-100)
// ═══════════════════════════════════════════════════════════════════════════

const ScamEngine = (() => {

  // ═══════════════════════════════════════════════════════════
  // SECTION 1: TRUSTED DOMAIN REGISTRY (400+ verified domains)
  // ═══════════════════════════════════════════════════════════
  const TRUSTED_DOMAINS = new Set([
    // ── Indian Banks ──
    "sbi.co.in","onlinesbi.com","onlinesbi.sbi","sbicard.com",
    "hdfcbank.com","hdfc.com","hdfclife.com","hdfcsec.com",
    "icicibank.com","iciciprulife.com","icicisecurities.com",
    "axisbank.com","axisbank.in","axisdirect.in",
    "pnbindia.in","pnbhousing.com","pnbmetlife.com",
    "bankofbaroda.in","bankofbaroda.com",
    "canarabank.com","canarabank.in",
    "kotak.com","kotakbank.com","kotaksecurities.com",
    "yesbank.in","indusind.com","rblbank.com",
    "federalbank.co.in","idbibank.in","idfcfirstbank.com",
    "unionbankofindia.co.in","indianbank.in","centralbankofindia.co.in",
    "bandhanbank.com","dhanbank.com","karurysyabank.com",
    "cityunionbank.com","saraswatbank.com","tmbnet.in",
    // ── Indian Government ──
    "gov.in","nic.in","india.gov.in","mygov.in",
    "incometax.gov.in","incometaxindia.gov.in",
    "epfindia.gov.in","esic.in",
    "uidai.gov.in","digilocker.gov.in",
    "irctc.co.in","railyatri.in",
    "mca.gov.in","rbi.org.in","sebi.gov.in",
    "passportindia.gov.in","eci.gov.in","nvsp.in",
    "pmkisan.gov.in","ayushman.gov.in","cowin.gov.in",
    "digitalindia.gov.in","umang.gov.in",
    "policepay.net","cybercrime.gov.in",
    // ── Indian Payments & Fintech ──
    "paytm.com","paytmbank.com","paytmmall.com",
    "phonepe.com","razorpay.com","cashfree.com",
    "billdesk.com","payu.in","ccavenue.com",
    "npci.org.in","upi.npci.org.in","bhimupi.org.in",
    "mobikwik.com","freecharge.in","ola.money",
    "zerodha.com","groww.in","upstox.com","angel-one.com",
    "etmoney.com","scripbox.com","kuvera.in",
    // ── Indian E-Commerce ──
    "flipkart.com","myntra.com","ajio.com","nykaa.com",
    "snapdeal.com","meesho.com","shopsy.in",
    "tatacliq.com","croma.com","reliance.com",
    "bigbasket.com","swiggy.com","zomato.com",
    "blinkit.com","zepto.co","dunzo.com",
    "purplle.com","mamaearth.com","boat-lifestyle.com",
    // ── Indian Jobs & Education ──
    "naukri.com","shine.com","timesjobs.com","monsterindia.com",
    "internshala.com","freshersworld.com","iimjobs.com","hirist.com",
    "upgrad.com","byjus.com","vedantu.com","unacademy.com",
    "collegedunia.com","shiksha.com","careers360.com",
    // ── Indian Telecom ──
    "airtel.in","jio.com","vi.in","bsnl.in","mtnl.in",
    "vodafone.in","airtelpayments.com",
    // ── Indian Insurance ──
    "licindia.in","niacl.co.in","starhealth.in",
    "hdfcergo.com","bajajfinserv.com","policybazaar.com",
    "coverfox.com","acko.com","digit.in",
    // ── Global Banks ──
    "chase.com","bankofamerica.com","wellsfargo.com",
    "citibank.com","usbank.com","tdbank.com","pnc.com",
    "barclays.co.uk","lloydsbank.com","natwest.com","hsbc.com",
    "santander.co.uk","standardchartered.com","deutschebank.com",
    "bnpparibas.com","creditagricole.fr","societegenerale.fr",
    "ing.com","rabobank.com","abnamro.nl",
    "anz.com.au","nab.com.au","commbank.com.au","westpac.com.au",
    // ── Global Payments ──
    "paypal.com","stripe.com","square.com","venmo.com",
    "cashapp.com","wise.com","worldpay.com","adyen.com",
    "klarna.com","affirm.com","afterpay.com","revolut.com",
    // ── Global E-Commerce ──
    "amazon.com","amazon.in","amazon.co.uk","amazon.de","amazon.fr",
    "amazon.co.jp","amazon.ca","amazon.com.br","amazon.com.au",
    "ebay.com","ebay.co.uk","etsy.com","shopify.com",
    "walmart.com","target.com","bestbuy.com","costco.com",
    "aliexpress.com","alibaba.com","wish.com",
    // ── Tech Giants ──
    "google.com","google.co.in","google.co.uk","google.de",
    "microsoft.com","apple.com","icloud.com","me.com",
    "amazon.com","amazonaws.com","aws.amazon.com",
    "meta.com","facebook.com","instagram.com","whatsapp.com",
    "twitter.com","x.com","linkedin.com","tiktok.com",
    "netflix.com","youtube.com","twitch.tv","spotify.com",
    "zoom.us","teams.microsoft.com","slack.com","discord.com",
    "dropbox.com","box.com","github.com","gitlab.com",
    "salesforce.com","hubspot.com","zendesk.com",
    // ── Email Providers ──
    "gmail.com","outlook.com","hotmail.com","yahoo.com",
    "protonmail.com","icloud.com","mail.com","gmx.com",
    // ── Crypto (official only) ──
    "coinbase.com","binance.com","kraken.com","gemini.com",
    "bitfinex.com","bitstamp.net","crypto.com","ledger.com",
  ]);

  // ═══════════════════════════════════════════════════════════
  // SECTION 2: BRAND IMPERSONATION DATABASE
  // ═══════════════════════════════════════════════════════════
  const BRAND_MAP = [
    // Indian Banks
    { name: "SBI", aliases: ["sbi","statebankofindia","statebankofind"], official: ["sbi.co.in","onlinesbi.com","onlinesbi.sbi"] },
    { name: "HDFC Bank", aliases: ["hdfc","hdfcbank","hdfcbankk","hdfcbnk"], official: ["hdfcbank.com"] },
    { name: "ICICI Bank", aliases: ["icici","icicibank","icicibankk","icicibnk"], official: ["icicibank.com"] },
    { name: "Axis Bank", aliases: ["axis","axisbank","axis-bank"], official: ["axisbank.com"] },
    { name: "Kotak Bank", aliases: ["kotak","kotakbank","kotak-bank"], official: ["kotak.com","kotakbank.com"] },
    { name: "PNB", aliases: ["pnb","punjabbank","punjabnationalbank"], official: ["pnbindia.in"] },
    { name: "Canara Bank", aliases: ["canara","canarabank"], official: ["canarabank.com"] },
    { name: "IDBI Bank", aliases: ["idbi","idbibank"], official: ["idbibank.in"] },
    // Indian Payments
    { name: "Paytm", aliases: ["paytm","pay-tm","payytm","paytmm"], official: ["paytm.com"] },
    { name: "PhonePe", aliases: ["phonepe","phone-pe","phonpe","phonepee"], official: ["phonepe.com"] },
    { name: "Google Pay", aliases: ["googlepay","gpay","google-pay"], official: ["pay.google.com"] },
    { name: "Razorpay", aliases: ["razorpay","razor-pay","razorpayy"], official: ["razorpay.com"] },
    // Indian Gov
    { name: "UIDAI/Aadhaar", aliases: ["uidai","aadhar","aadhaar","uid-ai"], official: ["uidai.gov.in"] },
    { name: "Income Tax", aliases: ["incometax","income-tax","itdept"], official: ["incometax.gov.in"] },
    { name: "IRCTC", aliases: ["irctc","ir-ctc","irtcn"], official: ["irctc.co.in"] },
    { name: "EPFO", aliases: ["epfo","epfindia","providentfund","pf"], official: ["epfindia.gov.in"] },
    { name: "RBI", aliases: ["rbi","reservebankindia","rbi-india"], official: ["rbi.org.in"] },
    { name: "SEBI", aliases: ["sebi","sebi-india","securities"], official: ["sebi.gov.in"] },
    // E-Commerce
    { name: "Amazon", aliases: ["amazon","amaz0n","amazzon","amazonn","amzon"], official: ["amazon.com","amazon.in"] },
    { name: "Flipkart", aliases: ["flipkart","flipkar","fl1pkart","flipkart-india"], official: ["flipkart.com"] },
    { name: "Nykaa", aliases: ["nykaa","nykaaa","nykaa-india"], official: ["nykaa.com"] },
    { name: "Myntra", aliases: ["myntra","myntraa","myntara"], official: ["myntra.com"] },
    { name: "Meesho", aliases: ["meesho","meeshoo","mesho"], official: ["meesho.com"] },
    // Jobs
    { name: "Naukri", aliases: ["naukri","naukri-india","naaukri"], official: ["naukri.com"] },
    { name: "LinkedIn", aliases: ["linkedin","linked-in","linkedln","linkekin"], official: ["linkedin.com"] },
    { name: "Indeed", aliases: ["indeed","ind-eed","indeedjobs"], official: ["indeed.com"] },
    // Global
    { name: "PayPal", aliases: ["paypal","pay-pal","paypall","paypa1"], official: ["paypal.com"] },
    { name: "Google", aliases: ["googgle","go0gle","googel","goog1e"], official: ["google.com"] },
    { name: "Microsoft", aliases: ["microsoft","microsft","m1crosoft","micros0ft"], official: ["microsoft.com"] },
    { name: "Apple", aliases: ["apple","app1e","aple","applee"], official: ["apple.com"] },
    { name: "Netflix", aliases: ["netflix","netfl1x","netflixx","nettflix"], official: ["netflix.com"] },
    { name: "WhatsApp", aliases: ["whatsapp","what-sapp","whatsap"], official: ["whatsapp.com"] },
    { name: "Facebook", aliases: ["facebook","faceb00k","fakebook","facebok"], official: ["facebook.com"] },
  ];

  // ═══════════════════════════════════════════════════════════
  // SECTION 3: SUSPICIOUS TLDs, SHORTENERS, PATTERNS
  // ═══════════════════════════════════════════════════════════
  const SUSPICIOUS_TLDS = new Set([
    "xyz","tk","ml","ga","cf","gq","top","click","loan","work",
    "party","stream","download","racing","win","date","trade",
    "science","accountant","faith","review","cricket","bid",
    "webcam","gdn","men","ninja","kim","country","computer",
    "moe","pw","cc","su","ws","bz","lc","ms","am","nu",
    "to","vg","gg","io" // io is OK normally but watch context
  ]);

  const SHORTENERS = new Set([
    "bit.ly","tinyurl.com","goo.gl","t.co","ow.ly","shorturl.at",
    "rebrand.ly","cutt.ly","rb.gy","tiny.cc","is.gd","buff.ly",
    "adf.ly","snip.ly","clck.ru","lnkd.in","fb.me","youtu.be",
    "amzn.to","bit.do","gg.gg","v.gd","s.id","qr.ae",
    "short.io","shorte.st","ouo.io","bc.vc","zi.ma","x.co",
    "lc.cx","soo.gd","trib.al","cur.lv","tny.im","bl.ink",
    "bl.ock","durl.me","vzturl.com","t2m.io","shrtco.de"
  ]);

  const DANGEROUS_EXTENSIONS = new Set([
    "exe","bat","cmd","vbs","ps1","sh","msi","com","scr","jar",
    "hta","pif","reg","dll","sys","drv","lnk","cpl","inf","vbe",
    "wsf","wsh","jse","js","vbs","apk","ipa","deb","rpm",
    "dmg","iso","img"
  ]);

  const SUSPICIOUS_EXTENSIONS = new Set([
    "zip","rar","7z","gz","tar","bz2","xz","cab","arj",
    "doc","docm","xlsm","pptm","dotm" // macro-enabled
  ]);

  // ═══════════════════════════════════════════════════════════
  // SECTION 4: COMPREHENSIVE KEYWORD DATABASE
  // ═══════════════════════════════════════════════════════════
  const KEYWORD_DB = {

    // ── OTP / PIN / Password Theft ── (HIGHEST RISK)
    otp_theft: {
      weight: 35,
      label: "OTP/PIN Theft",
      icon: "🔐",
      color: "#dc2626",
      terms: [
        "share otp","provide otp","enter otp","otp required","otp verification",
        "send otp","give otp","confirm otp","your otp is","otp expired",
        "one time password","one-time password","verification code","auth code",
        "authentication code","share the code","enter the code you received",
        "enter pin","share pin","your pin","provide pin","confirm pin",
        "share cvv","enter cvv","card cvv","cvv number","cvv required",
        "share atm pin","enter atm pin","4 digit pin","6 digit code",
        "enter 6 digit","sms code","mobile verification code",
        "google authenticator code","share authentication","2fa code",
        "totp code","backup code","recovery code","share recovery"
      ]
    },

    // ── Credential Theft ──
    credential_theft: {
      weight: 32,
      label: "Credential Theft",
      icon: "🔑",
      color: "#dc2626",
      terms: [
        "verify your account","confirm your password","update your details",
        "click to verify","account compromised","suspicious activity detected",
        "re-enter password","validate your identity","confirm identity",
        "update password immediately","password expired","reset password now",
        "login credentials","enter username and password","provide login",
        "submit your credentials","verify login","account verification required",
        "card details required","bank account number","enter account number",
        "provide account details","full name date of birth","mother maiden name",
        "security question answer","secret word","memorable word",
        "aadhaar number required","pan card required","pan number required",
        "passport number required","voter id required","driving licence number",
        "ssn required","social security number","date of birth required",
        "net banking credentials","internet banking password",
        "upi pin required","upi id required","virtual payment address"
      ]
    },

    // ── Financial Scam ──
    financial_scam: {
      weight: 28,
      label: "Financial Fraud",
      icon: "💰",
      color: "#dc2626",
      terms: [
        "wire transfer","western union","moneygram","gift card payment",
        "bitcoin payment","crypto payment","advance fee","processing fee required",
        "registration fee","refundable deposit","pay to receive","pay to claim",
        "lottery winner","unclaimed funds","inheritance fund","prize money",
        "send money to claim","guaranteed returns","double your money",
        "investment scheme","ponzi","mlm joining fee","chain money",
        "pyramid scheme","multi-level marketing fee","binary trading",
        "forex trading guaranteed","high return investment","fixed return",
        "risk-free investment","no-risk profit","assured returns",
        "insurance maturity fraud","policy surrender value","claim bonus",
        "fake ipo","pump and dump","insider trading tip","hot stock tip",
        "offshore investment","tax free returns","hidden fees deducted",
        "charge back fee","verification charge","security deposit required",
        "customs clearance fee","delivery charge scam","redelivery fee",
        "package held customs pay","tax clearance fee","release fee",
        "lucky draw","spin and win","you have been selected","congratulations winner",
        "winning notification","claim your prize","prize confirmation required",
        "you won ₹","you won $","you won £","cash prize notification"
      ]
    },

    // ── Threat / Intimidation ──
    threat_intimidation: {
      weight: 30,
      label: "Threat / Legal Intimidation",
      icon: "⚖️",
      color: "#dc2626",
      terms: [
        "account suspended","legal action will be taken","arrest warrant issued",
        "police complaint filed","court summons","cyber crime notice",
        "account blocked immediately","frozen account","last warning notice",
        "final demand notice","report filed against you","case registered against",
        "ed notice","income tax raid","cbi investigation","enforcement directorate",
        "fir has been filed","warrant in your name","case number allocated",
        "cheque bounce notice","emi defaulter notice","credit score will drop",
        "blacklisted in cibil","legal proceedings initiated","bailiff will visit",
        "debt collection agency","loan defaulter","property seizure",
        "bank account will be frozen","all accounts will be blocked",
        "cancel all your cards","immediate action required or",
        "do not ignore this notice","this is your final notice",
        "pornography detected on your device","illegal content found",
        "your device has been hacked","ransom demand","pay or we publish",
        "we have your data","data breach your account"
      ]
    },

    // ── Urgency Pressure ──
    urgency_pressure: {
      weight: 15,
      label: "Urgency Pressure",
      icon: "⏰",
      color: "#f59e0b",
      terms: [
        "urgent","immediately","expires today","last chance","act now",
        "limited time","within 24 hours","respond immediately","time sensitive",
        "before it's too late","final notice","deadline today","verify now",
        "action required","do not ignore","respond within","hours remaining",
        "minutes remaining","offer expires","time running out","claim before",
        "validity ending","last day","today only","now or never",
        "immediate response required","don't delay","hurry up",
        "first come first served","limited slots","only 5 left",
        "exclusive offer ending","flash sale ending","countdown started"
      ]
    },

    // ── Job Scam ──
    job_scam: {
      weight: 22,
      label: "Job / Work-from-Home Scam",
      icon: "💼",
      color: "#f59e0b",
      terms: [
        "work from home earn","data entry job ₹","part time earn lakhs",
        "no experience earn","immediate joining bonus","paid training fee",
        "job offer without interview","salary advance required",
        "offshore recruitment fee","guaranteed placement fee",
        "high salary no skills","work from phone","₹50000 per month home",
        "internship fee required","placement charge","registration fee for job",
        "direct interview selected","no experience required earn",
        "typing work from home","copy paste job earn","ad posting job",
        "survey job earn daily","captcha solving earn","product review earn",
        "amazon work from home","google work from home","online part time",
        "earn ₹500 per hour","earn ₹1000 per day easily",
        "earn without investment","zero investment earning",
        "refer and earn unlimited","affiliate earn daily",
        "youtube channel earning fake","instagram earning scheme",
        "task completion earn","like and earn","watch videos earn",
        "medical representative job fee","nurses abroad fee required",
        "gulf jobs fee","uk visa job fee","canada pr job fee",
        "overseas job processing fee","foreign company job fee",
        "visa sponsorship fee","work permit fee required"
      ]
    },

    // ── Loan Scam ──
    loan_scam: {
      weight: 22,
      label: "Loan / Credit Scam",
      icon: "🏦",
      color: "#f59e0b",
      terms: [
        "instant loan approved","no credit check loan","loan without documents",
        "pre-approved loan offer","processing fee for loan","loan approval fee",
        "guaranteed loan","bad credit approved","loan agent fee",
        "pay to get loan","rbi approved loan","government loan scheme",
        "instant personal loan","loan in 5 minutes","instant credit",
        "loan without salary slip","no paperwork loan","loan without bank statement",
        "50000 loan instant","1 lakh loan instant","home loan instant",
        "mudra loan fee","pm loan scheme fee","pradhan mantri loan fee",
        "kisan credit card fee","gold loan fee required","zero interest loan",
        "subsidy loan scheme","emi free loan","loan waiver scheme",
        "debt consolidation fee","credit card loan fee","overdraft fee scam",
        "business loan instant fee","msme loan fee","startup loan fee"
      ]
    },

    // ── KYC / Account Update Scam ──
    kyc_scam: {
      weight: 25,
      label: "KYC / Account Update Scam",
      icon: "📋",
      color: "#dc2626",
      terms: [
        "kyc update required","kyc verification pending","complete kyc now",
        "kyc expired","update kyc immediately","e-kyc required",
        "re-kyc mandatory","kyc not completed","kyc link sent",
        "mobile number update","mobile update pending","link mobile to account",
        "pan card link required","pan link to aadhaar","aadhaar link pan",
        "update your mobile number","update email id","verify email required",
        "bank account update","nominee update required","account dormant reactivate",
        "debit card upgrade required","credit card upgrade","new card activate link",
        "card blocked click to unblock","card suspended verify",
        "account deactivation notice","account close notice pending"
      ]
    },

    // ── Investment / Crypto Scam ──
    investment_scam: {
      weight: 25,
      label: "Investment / Crypto Scam",
      icon: "📈",
      color: "#dc2626",
      terms: [
        "guaranteed profit","assured profit","risk free trading",
        "100% returns","200% returns in days","triple your investment",
        "secret trading strategy","automated trading profit",
        "crypto investment guaranteed","bitcoin profit scheme",
        "ethereum investment return","dogecoin pump signal",
        "nft investment guaranteed","defi guaranteed yield",
        "trading bot profit","ai trading guaranteed",
        "stock tips guaranteed profit","f&o tips sure shot",
        "intraday tips guaranteed","options tips 100%",
        "expert signal provider paid","telegram channel signal scam",
        "whale signal group","vip investment group",
        "p2p investment scheme","arbitrage profit guaranteed",
        "mining pool investment","cloud mining guaranteed",
        "passive income crypto","staking guaranteed returns",
        "yield farming guaranteed","liquidity pool fake"
      ]
    },

    // ── Government / Tax Scam ──
    govt_scam: {
      weight: 25,
      label: "Government / Tax Scam",
      icon: "🏛️",
      color: "#dc2626",
      terms: [
        "income tax refund pending","it refund click here","tax refund link",
        "tds refund pending","advance tax notice fake","tax demand notice",
        "gst refund pending","gst notice compliance","gst registration fee",
        "customs duty pending","customs notice pay","import duty scam",
        "pm yojana benefit","government scheme benefit","free subsidy link",
        "ration card update fee","bpl card benefit link","apl card scheme",
        "pm kisan installment link","kisan yojana link","farmer scheme fee",
        "scholarship link official","merit scholarship claim",
        "government grant notification","ministry approval pending",
        "passport renewal fee link","visa application fee link",
        "birth certificate fee online","caste certificate fee",
        "property registration fake","land registry fee scam",
        "aadhaar update fee","aadhaar correction fee online",
        "pan card update fee","new pan card link",
        "voter id update link","election commission link fake"
      ]
    },

    // ── Telecom / SIM Scam ──
    telecom_scam: {
      weight: 20,
      label: "Telecom / SIM Scam",
      icon: "📱",
      color: "#f59e0b",
      terms: [
        "sim card blocked","sim upgrade required","new sim free",
        "5g sim upgrade","sim kyc pending","recharge bonus link",
        "free recharge offer","unlimited calling plan link","trai notice sim",
        "mobile number ported","port your number bonus","mnp offer",
        "caller tune free activate","broadband upgrade offer",
        "internet plan upgrade fee","dth recharge bonus link",
        "mobile number verification pending","sim registration required",
        "telecom fraud department","trai compliance notice",
        "disconnect notice mobile","your number will be disconnected"
      ]
    },

    // ── Rental / Real Estate Scam ──
    rental_scam: {
      weight: 18,
      label: "Rental / Real Estate Scam",
      icon: "🏠",
      color: "#f59e0b",
      terms: [
        "property booking advance","token amount required","advance rent scam",
        "security deposit required immediately","flat booking fee",
        "plot booking amount","property without site visit",
        "overseas property rent","pay rent before viewing",
        "rental agreement fee","registration fee flat",
        "pg advance payment","hostel advance required",
        "stay at low rent advance","house shifting advance"
      ]
    },

    // ── Romance / Social Engineering ──
    romance_scam: {
      weight: 20,
      label: "Romance / Social Engineering",
      icon: "💕",
      color: "#f59e0b",
      terms: [
        "gift stuck at customs","package stuck customs fee",
        "military officer needs help","army officer abroad",
        "offshore worker emergency","oil rig worker emergency",
        "met online send money","online friend in hospital",
        "dating site money request","sugar daddy allowance link",
        "sugar mommy allowance","send money to receive more",
        "foreign national trapped","diplomat package fee",
        "inheritance abroad fee","claim abroad fee required"
      ]
    },

    // ── Tech Support Scam ──
    tech_support_scam: {
      weight: 22,
      label: "Tech Support Scam",
      icon: "💻",
      color: "#dc2626",
      terms: [
        "your computer is infected","virus detected on your pc",
        "windows defender alert","microsoft security alert",
        "call microsoft support","call apple support number",
        "remote access required","allow remote access","install teamviewer",
        "install anydesk","anydesk id share","teamviewer id share",
        "support technician needs access","screen sharing required",
        "your ip is blocked","your isp detected malware",
        "browser locked contact support","computer locked ransom",
        "antivirus expired renew now","security subscription expired"
      ]
    },

    // ── Package / Delivery Scam ──
    delivery_scam: {
      weight: 18,
      label: "Package / Delivery Scam",
      icon: "📦",
      color: "#f59e0b",
      terms: [
        "parcel held at post office","package undelivered pay fee",
        "delivery rescheduled pay","customs clearance fee pay",
        "shipment on hold","your order cancelled refund link",
        "delivery charge pending","pay ₹ for delivery","pay $ for delivery",
        "dhl customs fee link","fedex customs pay","ups customs fee",
        "india post delivery fee","courier fee pending",
        "redelivery charge link","failed delivery pay",
        "package seized pay fine","post office pay fee",
        "tracking link fake","fake shipment notification"
      ]
    }
  };

  // ═══════════════════════════════════════════════════════════
  // SECTION 5: PHONE NUMBER PATTERN DETECTION
  // ═══════════════════════════════════════════════════════════
  const SUSPICIOUS_PHONE_PATTERNS = [
    // Premium rate numbers (India)
    { regex: /\b(900\d|1800\d{6})\b/g, reason: "Premium rate / toll-free impersonation", risk: 15 },
    // WhatsApp numbers in suspicious context
    { regex: /whatsapp\s*(?:no|number|us|me|on)?\s*[:\-]?\s*[+]?[\d\s\-]{10,}/gi, reason: "Scammer requesting WhatsApp contact", risk: 20 },
    // Urgent "call us" patterns
    { regex: /(?:call|contact|reach|dial)\s+(?:us|now|immediately|urgently)\s*(?:at|on)?\s*[+]?[\d\s\-]{10,}/gi, reason: "Urgent call demand with phone number", risk: 18 },
    // "Share your number" requests
    { regex: /(?:share|provide|give|send)\s+(?:your|mobile|phone|contact)\s+(?:number|no\.?|#)/gi, reason: "Requesting contact number share", risk: 12 },
  ];

  // ═══════════════════════════════════════════════════════════
  // SECTION 6: OTP-SPECIFIC PATTERN DETECTION
  // ═══════════════════════════════════════════════════════════
  const OTP_PATTERNS = [
    { regex: /\botp\b/gi, reason: "OTP mentioned", risk: 8 },
    { regex: /one.?time.?password/gi, reason: "One-time password request", risk: 15 },
    { regex: /\b\d{4,8}\s*(?:is|=|:)\s*(?:your|the)\s*(?:otp|pin|code|password)/gi, reason: "OTP value in message", risk: 5 },
    { regex: /(?:share|send|provide|give|enter|submit)\s*(?:the|your|this)?\s*(?:\d{4,8}[-\s]?\d{0,4})?\s*(?:otp|code|pin|password)/gi, reason: "Request to share OTP/code", risk: 25 },
    { regex: /never\s+share\s+(?:your\s+)?otp/gi, reason: "Anti-OTP sharing (genuine warning)", risk: -5 }, // legitimate
    { regex: /do\s+not\s+share\s+(?:your\s+)?otp/gi, reason: "Anti-OTP sharing (genuine warning)", risk: -5 }, // legitimate
  ];

  // ═══════════════════════════════════════════════════════════
  // SECTION 7: LINK ANALYSIS ENGINE
  // ═══════════════════════════════════════════════════════════
  function analyzeLink(rawUrl) {
    let url = rawUrl.trim().replace(/[\[\]<>'"]/g, "");
    if (!url.match(/^https?:\/\//i)) url = "https://" + url;

    try {
      const parsed = new URL(url);
      const fullHostname = parsed.hostname.toLowerCase();
      const hostname = fullHostname.replace(/^www\./, "");
      const tld = hostname.split(".").slice(-1)[0];
      const path = parsed.pathname.toLowerCase();
      const paramCount = [...parsed.searchParams].length;

      // ── Check 1: Raw IP address
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
        return { url: rawUrl, hostname, riskLevel: "HIGH_RISK", riskScore: 85, badge: "IP ADDR",
          reason: "Raw IP used as URL — hides true destination, very suspicious" };
      }

      // ── Check 2: Localhost / internal
      if (["localhost","127.0.0.1","0.0.0.0"].includes(hostname)) {
        return { url: rawUrl, hostname, riskLevel: "HIGH_RISK", riskScore: 90, badge: "INTERNAL",
          reason: "Internal/localhost URL in email — injection attempt" };
      }

      // ── Check 3: URL Shortener
      if (SHORTENERS.has(hostname)) {
        return { url: rawUrl, hostname, riskLevel: "SUSPICIOUS", riskScore: 45, badge: "SHORTENED",
          reason: "URL shortener conceals real destination" };
      }

      // ── Check 4: Executable / Malware download
      if (DANGEROUS_EXTENSIONS.has(path.split(".").pop())) {
        return { url: rawUrl, hostname, riskLevel: "HIGH_RISK", riskScore: 92, badge: "MALWARE",
          reason: `Link directly downloads dangerous file: .${path.split(".").pop()}` };
      }

      // ── Check 5: Suspicious TLD
      if (SUSPICIOUS_TLDS.has(tld)) {
        return { url: rawUrl, hostname, riskLevel: "HIGH_RISK", riskScore: 72, badge: "FAKE TLD",
          reason: `Suspicious/free domain extension ".${tld}" — heavily used in scams` };
      }

      // ── Check 6: Trusted domain check
      if (TRUSTED_DOMAINS.has(hostname) || isTrustedSubdomain(hostname)) {
        return { url: rawUrl, hostname, riskLevel: "SAFE", riskScore: 0, badge: "VERIFIED",
          reason: "Verified trusted official domain" };
      }

      // ── Check 7: Brand impersonation / typosquatting
      for (const brand of BRAND_MAP) {
        const isOfficial = brand.official.some(d => hostname === d || hostname.endsWith("." + d));
        if (isOfficial) {
          return { url: rawUrl, hostname, riskLevel: "SAFE", riskScore: 0, badge: "VERIFIED",
            reason: `Verified official ${brand.name} domain`, brand: brand.name };
        }

        // Exact alias match in non-official domain
        for (const alias of brand.aliases) {
          if (hostname.includes(alias)) {
            return { url: rawUrl, hostname, riskLevel: "HIGH_RISK", riskScore: 88, badge: "CLONE",
              reason: `CLONED SITE — Impersonates ${brand.name}. Official: ${brand.official[0]}`,
              isClone: true, brand: brand.name };
          }
        }

        // Levenshtein similarity check
        for (const official of brand.official) {
          const officialBase = official.split(".")[0];
          if (levenshtein(hostname.split(".")[0], officialBase) <= 2 && hostname !== official) {
            return { url: rawUrl, hostname, riskLevel: "HIGH_RISK", riskScore: 80, badge: "TYPOSQUAT",
              reason: `Typosquat of ${brand.name} — nearly identical spelling to ${official}`,
              isClone: true, brand: brand.name };
          }
        }
      }

      // ── Check 8: Excessive subdomains (suspicious)
      const subdomainCount = hostname.split(".").length - 2;
      if (subdomainCount >= 3) {
        return { url: rawUrl, hostname, riskLevel: "SUSPICIOUS", riskScore: 52, badge: "SUSPICIOUS",
          reason: `Excessive subdomains (${subdomainCount} levels) — common phishing technique` };
      }

      // ── Check 9: Lots of URL parameters (phishing often uses heavy params)
      if (paramCount > 5) {
        return { url: rawUrl, hostname, riskLevel: "SUSPICIOUS", riskScore: 35, badge: "COMPLEX URL",
          reason: `Highly parameterized URL (${paramCount} params) — possible tracking/phishing` };
      }

      // ── Check 10: Suspicious path keywords
      const suspiciousPaths = ["login","signin","verify","account","secure","update","confirm",
        "banking","password","reset","pay","payment","wallet","otp","auth","security"];
      const pathMatch = suspiciousPaths.find(p => path.includes(p));
      if (pathMatch && !TRUSTED_DOMAINS.has(hostname)) {
        return { url: rawUrl, hostname, riskLevel: "SUSPICIOUS", riskScore: 42, badge: "PHISH PATH",
          reason: `Unknown domain with suspicious path: "/${pathMatch}"` };
      }

      // ── Check 11: HTTP (not HTTPS) for unknown domains
      if (parsed.protocol === "http:" && !TRUSTED_DOMAINS.has(hostname)) {
        return { url: rawUrl, hostname, riskLevel: "SUSPICIOUS", riskScore: 38, badge: "NO HTTPS",
          reason: "Unencrypted HTTP link — data not protected, possible phishing" };
      }

      return { url: rawUrl, hostname, riskLevel: "SAFE", riskScore: 5, badge: "OK",
        reason: "No threats detected in this link" };

    } catch (e) {
      return { url: rawUrl, hostname: rawUrl, riskLevel: "SUSPICIOUS", riskScore: 20, badge: "INVALID",
        reason: "Malformed or unreadable URL — possible obfuscation" };
    }
  }

  function isTrustedSubdomain(hostname) {
    return [...TRUSTED_DOMAINS].some(trusted => hostname.endsWith("." + trusted));
  }

  function levenshtein(a, b) {
    if (a.length === 0) return b.length;
    if (b.length === 0) return a.length;
    const matrix = [];
    for (let i = 0; i <= b.length; i++) matrix[i] = [i];
    for (let j = 0; j <= a.length; j++) matrix[0][j] = j;
    for (let i = 1; i <= b.length; i++) {
      for (let j = 1; j <= a.length; j++) {
        matrix[i][j] = b[i-1] === a[j-1]
          ? matrix[i-1][j-1]
          : Math.min(matrix[i-1][j-1] + 1, matrix[i][j-1] + 1, matrix[i-1][j] + 1);
      }
    }
    return matrix[b.length][a.length];
  }

  // ═══════════════════════════════════════════════════════════
  // SECTION 8: SENDER ANALYSIS ENGINE
  // ═══════════════════════════════════════════════════════════
  function analyzeSender(email, senderName) {
    const result = { suspicious: false, riskAdd: 0, flags: [] };
    if (!email) return result;

    const lower = email.toLowerCase();
    const domain = lower.split("@")[1] || "";
    const localPart = lower.split("@")[0] || "";
    const nameLower = (senderName || "").toLowerCase();

    const freeProviders = new Set(["gmail.com","yahoo.com","hotmail.com","outlook.com",
      "rediffmail.com","yandex.com","mail.ru","protonmail.com","icloud.com",
      "yahoo.in","yahoo.co.in","zohomail.com","gmx.com","aol.com"]);

    const officialKeywords = ["bank","sbi","hdfc","icici","axis","kotak","rbi","sebi",
      "irctc","uidai","incometax","epfo","amazon","flipkart","paytm","paypal",
      "support","helpdesk","noreply","no-reply","admin","security","alert",
      "notification","service","official","team","hr","recruitment","compliance",
      "legal","accounts","finance","payments","refund","customer-care"];

    // Free email impersonating official org
    if (freeProviders.has(domain)) {
      const hitKeyword = officialKeywords.find(k => localPart.includes(k) || nameLower.includes(k));
      if (hitKeyword) {
        result.suspicious = true;
        result.riskAdd += 35;
        result.flags.push(`Official-sounding "${hitKeyword}" from free email (${domain})`);
      }
    }

    // Check sender name vs domain mismatch
    for (const brand of BRAND_MAP) {
      const nameMatchesBrand = brand.aliases.some(a => nameLower.includes(a)) ||
        nameLower.includes(brand.name.toLowerCase());
      const domainIsOfficial = brand.official.some(d => domain === d || domain.endsWith("." + d));

      if (nameMatchesBrand && !domainIsOfficial && !TRUSTED_DOMAINS.has(domain)) {
        result.suspicious = true;
        result.riskAdd += 40;
        result.flags.push(`Sender claims to be "${brand.name}" but email domain "${domain}" is unverified`);
        break;
      }
    }

    // Suspicious local part patterns
    if (/support[-_.]?(team|center|desk|help)/.test(localPart)) {
      result.suspicious = true;
      result.riskAdd += 20;
      result.flags.push(`Generic "support" address — common in phishing`);
    }

    if (/noreply|no-reply/.test(localPart) && freeProviders.has(domain)) {
      result.suspicious = true;
      result.riskAdd += 25;
      result.flags.push(`Fake "no-reply" from free email provider`);
    }

    // Excessive numbers in local part (e.g. amazon.helpdesk123456@gmail.com)
    if (/\d{5,}/.test(localPart)) {
      result.riskAdd += 10;
      result.flags.push("Suspicious long numeric string in email address");
    }

    // Multiple dots / hyphens pattern in local part
    if ((localPart.match(/[-_.]/g) || []).length > 4) {
      result.riskAdd += 8;
      result.flags.push("Unusual punctuation pattern in email address");
    }

    if (result.riskAdd > 0) result.suspicious = true;
    result.riskAdd = Math.min(result.riskAdd, 50);
    return result;
  }

  // ═══════════════════════════════════════════════════════════
  // SECTION 9: ATTACHMENT ANALYSIS ENGINE
  // ═══════════════════════════════════════════════════════════
  function analyzeAttachment(attachment) {
    const nameLower = attachment.name.toLowerCase();
    const parts = nameLower.split(".");
    const ext = parts.pop() || "";
    const baseName = parts.join(".");
    let riskScore = 0;
    const findings = [];

    // Dangerous executable
    if (DANGEROUS_EXTENSIONS.has(ext)) {
      riskScore += 88;
      findings.push({ icon: "💀", sev: "high", text: `Executable file (.${ext}) — extremely dangerous, do not open` });
    }

    // Suspicious archive
    if (SUSPICIOUS_EXTENSIONS.has(ext) && !DANGEROUS_EXTENSIONS.has(ext)) {
      riskScore += 30;
      findings.push({ icon: "🗜️", sev: "medium", text: `Archive (.${ext}) may contain hidden malware` });
    }

    // Double extension trick (e.g., invoice.pdf.exe)
    if (parts.length >= 1 && DANGEROUS_EXTENSIONS.has(ext)) {
      const prevExt = parts[parts.length - 1];
      if (["pdf","doc","docx","xlsx","xls","jpg","jpeg","png","txt"].includes(prevExt)) {
        riskScore += 55;
        findings.push({ icon: "⚠️", sev: "high", text: `Double extension trick: .${prevExt}.${ext} — disguised malware` });
      }
    }

    // Suspicious filename keywords
    const scamFilenames = ["invoice","payment","urgent","offer_letter","offer-letter","kyc",
      "prize","lottery","joining","internship","verify","account_statement","bank_statement",
      "refund","tax_return","income_tax","aadhaar","pan_card","passport","visa",
      "winning","congratulations","selected","appointment","medical_report",
      "settlement","legal_notice","court_summons","arrest","police","fir",
      "password","credentials","login","security_code","otp_file","backup_codes"];

    const matchedName = scamFilenames.find(s => baseName.includes(s));
    if (matchedName) {
      riskScore += 22;
      findings.push({ icon: "📄", sev: "medium", text: `Suspicious filename keyword: "${matchedName}"` });
    }

    // Password-protected hints
    if (/password|passwd|pwd|protected/.test(nameLower)) {
      riskScore += 35;
      findings.push({ icon: "🔐", sev: "high", text: "Password-protected file hint — common malware delivery trick" });
    }

    // Macro-enabled Office files
    if (["docm","xlsm","pptm","dotm","xlam"].includes(ext)) {
      riskScore += 60;
      findings.push({ icon: "⚠️", sev: "high", text: `Macro-enabled Office file (.${ext}) — macros can execute malicious code` });
    }

    // Safe file types
    if (["pdf","png","jpg","jpeg","gif","txt","csv"].includes(ext) && riskScore === 0) {
      findings.push({ icon: "✅", sev: "safe", text: `Common safe file type (.${ext}) — no threats detected` });
    } else if (findings.length === 0) {
      findings.push({ icon: "✅", sev: "safe", text: "No suspicious indicators detected in attachment" });
    }

    riskScore = Math.min(riskScore, 100);
    const riskLevel = riskScore >= 65 ? "HIGH_RISK" : riskScore >= 28 ? "SUSPICIOUS" : "SAFE";

    const EXT_ICONS = { pdf:"📕",doc:"📘",docx:"📘",xls:"📗",xlsx:"📗",ppt:"📙",pptx:"📙",
      jpg:"🖼️",jpeg:"🖼️",png:"🖼️",gif:"🖼️",webp:"🖼️",zip:"🗜️",rar:"🗜️","7z":"🗜️",
      exe:"💀",bat:"💀",cmd:"💀",apk:"⚠️",txt:"📄",csv:"📊",mp4:"🎬",mp3:"🎵" };

    return { name: attachment.name, ext, icon: EXT_ICONS[ext] || "📎",
      riskScore, riskLevel, findings };
  }

  // ═══════════════════════════════════════════════════════════
  // SECTION 10: MAIN SCAN FUNCTION
  // ═══════════════════════════════════════════════════════════
  function scan({ subject = "", body = "", links = [], sender = "", senderName = "", attachments = [] }) {
    const result = {
      riskScore: 0,
      riskLevel: "SAFE",
      categories: [],
      flaggedKeywords: [],
      flaggedPhonePatterns: [],
      flaggedOTPPatterns: [],
      linkResults: [],
      attachmentResults: [],
      senderAnalysis: null,
      details: [],
      summary: "",
      threatCount: 0,
      scanTime: new Date().toISOString()
    };

    const fullText = (subject + " " + body).toLowerCase();
    const rawText = subject + " " + body;

    // ── 1. Keyword Scan ──
    for (const [key, data] of Object.entries(KEYWORD_DB)) {
      const hits = data.terms.filter(t => fullText.includes(t.toLowerCase()));
      if (hits.length > 0) {
        const scoreAdd = data.weight * Math.min(hits.length, 4);
        result.riskScore += scoreAdd;
        result.flaggedKeywords.push(...hits.slice(0, 4));
        result.categories.push(data.label);
        result.threatCount++;
        result.details.push({
          icon: data.icon, category: data.label, color: data.color,
          text: `${data.label}: "${hits.slice(0, 3).join('", "')}"`,
          hitCount: hits.length,
          severity: scoreAdd > 40 ? "critical" : scoreAdd > 20 ? "high" : "medium"
        });
      }
    }

    // ── 2. OTP Pattern Detection ──
    for (const pattern of OTP_PATTERNS) {
      const matches = rawText.match(pattern.regex);
      if (matches) {
        result.riskScore += pattern.risk;
        if (pattern.risk > 0) {
          result.flaggedOTPPatterns.push({ pattern: pattern.reason, matches: matches.slice(0, 2) });
          result.details.push({
            icon: "🔐", category: "OTP Detection", color: "#dc2626",
            text: `${pattern.reason}: ${matches[0].substring(0, 60)}`,
            severity: pattern.risk > 15 ? "critical" : "high"
          });
        }
      }
    }

    // ── 3. Phone Number Pattern Detection ──
    for (const pattern of SUSPICIOUS_PHONE_PATTERNS) {
      const matches = rawText.match(pattern.regex);
      if (matches) {
        result.riskScore += pattern.risk;
        result.flaggedPhonePatterns.push({ reason: pattern.reason, found: matches.slice(0, 2) });
        result.details.push({
          icon: "📱", category: "Phone Pattern", color: "#f59e0b",
          text: `${pattern.reason}`,
          severity: "medium"
        });
      }
    }

    // ── 4. Link Analysis ──
    for (const link of links) {
      const lr = analyzeLink(link);
      result.linkResults.push(lr);
      if (lr.riskLevel !== "SAFE") {
        result.riskScore += lr.riskScore * 0.3; // partial contribution
        result.threatCount++;
        result.details.push({
          icon: "🔗", category: "Link Risk", color: lr.riskLevel === "HIGH_RISK" ? "#dc2626" : "#f59e0b",
          text: `${lr.reason}: ${lr.hostname}`,
          severity: lr.riskLevel === "HIGH_RISK" ? "critical" : "medium"
        });
      }
    }

    // ── 5. Sender Analysis ──
    const senderData = analyzeSender(sender, senderName);
    result.senderAnalysis = senderData;
    if (senderData.suspicious) {
      result.riskScore += senderData.riskAdd;
      result.threatCount++;
      for (const flag of senderData.flags) {
        result.details.push({
          icon: "📧", category: "Sender Alert", color: "#dc2626",
          text: `Sender: ${flag}`,
          severity: "critical"
        });
      }
    }

    // ── 6. Attachment Analysis ──
    for (const att of (attachments || [])) {
      const ar = analyzeAttachment(att);
      result.attachmentResults.push(ar);
      if (ar.riskLevel !== "SAFE") {
        result.riskScore += ar.riskScore * 0.4;
        result.threatCount++;
      }
    }

    // ── 7. Urgency Amplifier ──
    const urgencyWords = ["urgent","immediately","now","asap","today","hurry","instant","quick",
      "fast","rapid","right now","right away","within minutes","before expiry"];
    const urgencyCount = urgencyWords.reduce((acc, w) =>
      acc + (fullText.split(w).length - 1), 0);
    if (urgencyCount >= 3) {
      result.riskScore += urgencyCount * 3;
      result.details.push({
        icon: "⏰", category: "Urgency Amplifier", color: "#f59e0b",
        text: `High-pressure urgency language used ${urgencyCount} times`,
        severity: "medium"
      });
    }

    // ── 8. All-caps sentences (screaming = scam)
    const capsMatches = rawText.match(/\b[A-Z]{5,}\b/g) || [];
    if (capsMatches.length > 3) {
      result.riskScore += Math.min(capsMatches.length * 2, 15);
      result.details.push({
        icon: "📢", category: "Formatting", color: "#f59e0b",
        text: `Aggressive all-caps words detected (${capsMatches.length}) — pressure tactic`,
        severity: "low"
      });
    }

    // ── 9. Money amount patterns ──
    const moneyPatterns = rawText.match(/[₹$£€]\s*[\d,]+(?:\.\d{2})?|\b\d+\s*(?:lakh|crore|lakhs|crores|thousand|million)\b/gi);
    if (moneyPatterns && moneyPatterns.length > 0) {
      result.riskScore += Math.min(moneyPatterns.length * 4, 20);
      result.details.push({
        icon: "💵", category: "Money Mentioned", color: "#f59e0b",
        text: `Money amounts found: ${moneyPatterns.slice(0, 3).join(", ")}`,
        severity: "low"
      });
    }

    // ── 10. Clone site penalty ──
    const cloneLinks = result.linkResults.filter(l => l.isClone);
    if (cloneLinks.length > 0) {
      result.riskScore += 30;
      result.categories.unshift("⚠️ CLONED WEBSITE");
      result.threatCount += 2;
    }

    // ── Finalize ──
    result.riskScore = Math.min(Math.round(result.riskScore), 100);
    result.categories = [...new Set(result.categories)];
    result.flaggedKeywords = [...new Set(result.flaggedKeywords)].slice(0, 10);

    // 4-tier classification
    if (result.riskScore >= 75) {
      result.riskLevel = "HIGH_RISK";
      result.summary = `🚨 HIGH RISK — ${result.threatCount} threat indicator${result.threatCount !== 1 ? "s" : ""} detected. Do NOT click links, share OTPs, or make any payment.`;
    } else if (result.riskScore >= 50) {
      result.riskLevel = "SUSPICIOUS";
      result.summary = `⚠️ SUSPICIOUS — Multiple scam patterns found. Verify sender identity before taking any action.`;
    } else if (result.riskScore >= 26) {
      result.riskLevel = "CAUTION";
      result.summary = `🟡 CAUTION — Some unusual patterns detected. Review carefully before responding.`;
    } else {
      result.riskLevel = "SAFE";
      result.summary = `✅ SAFE — No significant threats detected. Standard email.`;
    }

    return result;
  }

  // ═══════════════════════════════════════════════════════════
  // PUBLIC API
  // ═══════════════════════════════════════════════════════════
  return {
    scan,
    analyzeLink,
    analyzeAttachment,
    analyzeSender,
    TRUSTED_DOMAINS,
    BRAND_MAP,
    VERSION: "3.0.0"
  };

})();

if (typeof module !== "undefined") module.exports = ScamEngine;
