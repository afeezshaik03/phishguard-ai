// ── Trusted domains — never scan these ──────────────────
const WHITELIST = [
  "google.com", "youtube.com", "github.com",
  "stackoverflow.com", "linkedin.com", "twitter.com",
  "facebook.com", "instagram.com", "wikipedia.org",
  "microsoft.com", "apple.com", "amazon.com",
  "flipkart.com", "zomato.com", "swiggy.com",
  "hotstar.com", "netflix.com", "spotify.com",
  "college.edu", "nptel.ac.in", "geeksforgeeks.org"
];

// Check if current URL is whitelisted
function isWhitelisted(url) {
  return WHITELIST.some(domain => url.includes(domain));
}

// Stop scanning if whitelisted
if (isWhitelisted(currentURL)) {
  console.log("✅ Whitelisted site — skipping scan");
  // do nothing — no bar shown
} else {
  scanPage(); // your existing function
}const API_URL = "http://127.0.0.1:5000/predict";
const currentURL = window.location.href;

console.log("🛡️ Phishing Detector scanning:", currentURL);

fetch(API_URL, {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ url: currentURL })
})
.then(res => res.json())
.then(data => {
  console.log("✅ API Response:", data);

  // Force show bar regardless of score for testing
  showBar(data);
})
.catch(err => {
  console.error("❌ API Error:", err);
});

function showBar(data) {
  const score = Math.round(data.risk_score || 0);
let barColor, barTitle, barMsg, isPhishing;

if (score >= 80) {
  // 🔴 RED — Dangerous
  isPhishing = true;
  barColor = "linear-gradient(135deg,#7f1d1d,#991b1b)";
  barTitle = "🚨 PHISHING DETECTED!";
  barMsg   = `Risk Score: ${score}% · DANGEROUS · Stay away!`;

} else if (score >= 50) {
  // 🟡 ORANGE — Suspicious  
  isPhishing = false;
  barColor = "linear-gradient(135deg,#78350f,#92400e)";
  barTitle = "⚠️ SUSPICIOUS WEBSITE";
  barMsg   = `Risk Score: ${score}% · SUSPICIOUS · Proceed carefully`;

} else if (score >= 25) {
  // 🔵 BLUE — Low Risk
  isPhishing = false;
  barColor = "linear-gradient(135deg,#1e3a5f,#1e40af)";
  barTitle = "🔵 LOW RISK";
  barMsg   = `Risk Score: ${score}% · LOW RISK · Generally safe`;

} else {
  // 🟢 GREEN — Safe
  isPhishing = false;
  barColor = "linear-gradient(135deg,#064e3b,#065f46)";
  barTitle = "✅ WEBSITE IS SAFE";
  barMsg   = `Risk Score: ${score}% · SAFE · AI Phishing Detector`;
}

  const bar = document.createElement("div");
  bar.id = "phish-bar";

  bar.style.cssText = `
    position: fixed !important;
    top: 0 !important;
    left: 0 !important;
    right: 0 !important;
    z-index: 2147483647 !important;
    padding: 12px 20px !important;
    display: flex !important;
    align-items: center !important;
    justify-content: space-between !important;
    font-family: Arial, sans-serif !important;
    font-size: 13px !important;
    box-shadow: 0 3px 15px rgba(0,0,0,0.4) !important;
    background: ${barColor} !important;
    color: white !important;
    border-bottom: 3px solid ${isPhishing ? "#dc2626" : "#10b981"} !important;
  `;

  bar.innerHTML = `
  <div style="display:flex;align-items:center;gap:12px;flex:1">
    <div>
      <strong>${barTitle}</strong>
      <div style="font-size:11px;margin-top:2px;opacity:0.85">
        ${barMsg}
      </div>
    </div>
  </div>
  <button onclick="document.getElementById('phish-bar').remove()"
    style="position:absolute;top:8px;right:16px;
           background:rgba(255,255,255,0.2);color:white;
           border:1px solid rgba(255,255,255,0.4);
           padding:5px 12px;border-radius:6px;
           cursor:pointer;font-size:12px;font-weight:bold">
    ✕ Dismiss
  </button>
`;

  // Remove existing bar if any
  const old = document.getElementById("phish-bar");
  if (old) old.remove();

  document.body.appendChild(bar);

  // Auto dismiss safe sites after 4 seconds
  if (!isPhishing) {
    setTimeout(() => {
      const b = document.getElementById("phish-bar");
      if (b) b.remove();
    }, 4000);
  }
}