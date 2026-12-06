"""FastAPI inference and multi-vector threat telemetry server for AI PhishGuard v2.1.

Loads the trained scikit-learn pipelines (url_model.joblib and model.joblib),
model_metadata.json, and the Tranco Top 100,000 genuine domains cache:
- Verified Top-100K registrable root domains return risk_score=0, is_phishing=False,
  and reason='Verified Top-100K Genuine Domain' immediately.
- Unranked domains cap standalone URL ML lexical risk at 25 points max so normal
  smaller websites never cross the block threshold (65).
- Blocks unranked domains when concrete phishing indicators appear: brand
  impersonation mismatch, high-risk TLDs, raw IP / punycode xn--, cross-origin
  form action, or phishing keyword-stuffed fake hostnames.
- Keeps ClickFix Clipboard Shield (T1204.002) and GenAI DLP Secret Guard (T1567)
  telemetry logging active on ALL websites regardless of domain rank.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from tranco import Tranco

from train_model import FALLBACK_GENUINE_DOMAINS, extract_url_lexical_features

BACKEND_DIR = Path(__file__).resolve().parent
REPO_ROOT = BACKEND_DIR.parents[1]
THREAT_LOG_PATH = REPO_ROOT / "shared_logs" / "threat_logs.json"

URL_MODEL_PATH = BACKEND_DIR / "url_model.joblib"
FULL_MODEL_PATH = BACKEND_DIR / "model.joblib"
METADATA_PATH = BACKEND_DIR / "model_metadata.json"

PHISHING_THRESHOLD = 65
MAX_STANDALONE_ML_POINTS = 25.0

ThreatCategory = Literal[
    "PHISHING_URL_DOM",
    "CLICKFIX_CLIPBOARD_HIJACK",
    "GENAI_DLP_SECRET_LEAK",
]

THREAT_MITRE_MAP: dict[str, tuple[str, str]] = {
    "PHISHING_URL_DOM": ("T1566.002", "T1566.002 - Spearphishing Link"),
    "CLICKFIX_CLIPBOARD_HIJACK": (
        "T1204.002",
        "T1204.002 - User Execution: Malicious File",
    ),
    "GENAI_DLP_SECRET_LEAK": (
        "T1567",
        "T1567 - Exfiltration Over Web Service",
    ),
}

DEFAULT_CATEGORY_RISK: dict[str, int] = {
    "PHISHING_URL_DOM": 80,
    "CLICKFIX_CLIPBOARD_HIJACK": 95,
    "GENAI_DLP_SECRET_LEAK": 90,
}

# Multi-part public suffixes for accurate registrable root domain extraction.
MULTI_PART_TLDS = {
    "co.uk",
    "org.uk",
    "gov.uk",
    "ac.uk",
    "co.in",
    "org.in",
    "gov.in",
    "net.in",
    "ac.in",
    "edu.in",
    "bank.in",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "or.jp",
    "ne.jp",
    "com.br",
    "co.za",
    "com.sg",
    "com.cn",
    "co.nz",
}

HIGH_RISK_TLDS = {
    "xyz",
    "top",
    "tk",
    "ml",
    "click",
    "icu",
    "ga",
    "cf",
    "gq",
    "work",
    "zip",
    "buzz",
    "rest",
    "cfd",
}

# Protected brands -> official registrable domains allowed to reference them.
BRAND_OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "google": {"google.com", "google.co.in", "accounts.google.com", "gstatic.com"},
    "youtube": {"youtube.com", "youtu.be"},
    "microsoft": {
        "microsoft.com",
        "microsoftonline.com",
        "live.com",
        "office.com",
        "azure.com",
    },
    "office365": {"microsoft.com", "office.com", "office365.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"},
    "onlinesbi": {"onlinesbi.sbi", "sbi.co.in"},
    "hdfc": {"hdfcbank.com", "hdfcbank.co.in", "hdfc.com"},
    "icici": {"icicibank.com", "icici.com"},
    "axisbank": {"axisbank.com", "axisbank.co.in"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "github": {"github.com", "githubusercontent.com"},
    "linkedin": {"linkedin.com"},
    "netflix": {"netflix.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "razorpay": {"razorpay.com"},
}

PHISHING_HOST_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "kyc",
    "secure",
    "update",
    "suspend",
    "account",
    "confirm",
    "auth",
    "sso",
    "unlock",
    "recover",
    "banking",
    "wallet",
    "harvester",
    "steal",
    "evil",
)

RAW_SECRET_SCRUB_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
)

_LOG_LOCK = threading.Lock()


class AnalyzeRequest(BaseModel):
    """Payload submitted by the browser extension or API clients for URL/DOM analysis."""

    url: str = Field(..., min_length=1, description="Target URL to analyze.")
    pageTitle: str = Field(
        default="", description="Optional document.title for brand impersonation checks."
    )
    hasPasswordField: bool = Field(
        default=False, description="Whether the page DOM contains a password input."
    )
    externalFormAction: bool = Field(
        default=False,
        description="Whether a form submits credentials/data to a different host.",
    )
    hiddenIframes: int = Field(
        default=0, ge=0, description="Number of hidden iframes detected in the DOM."
    )
    urgencyHits: int = Field(
        default=0,
        ge=0,
        description="Count of social-engineering urgency phrases found on the page.",
    )
    full_features: dict[str, float] | None = Field(
        default=None,
        description="Optional 49-feature PhiUSIIL dictionary to score with model.joblib.",
    )


class AnalyzeResponse(BaseModel):
    """Structured threat analysis output returned by POST /analyze."""

    url: str
    domain: str
    registrable_domain: str
    risk_score: int
    is_phishing: bool
    threat_category: str
    ml_phishing_probability: float
    model_used: str
    whitelisted: bool
    mitre_id: str
    mitre_technique: str
    reasons: list[str]
    indicators: dict[str, Any]


class TelemetryEventRequest(BaseModel):
    """Multi-vector browser threat telemetry event payload."""

    threat_category: ThreatCategory
    url: str = Field(..., min_length=1, description="Page URL where event occurred.")
    domain: str | None = Field(
        default=None, description="Optional hostname; derived from url if omitted."
    )
    risk_score: int | None = Field(
        default=None,
        ge=0,
        le=100,
        description="Optional 0-100 risk score override.",
    )
    reasons: list[str] = Field(
        default_factory=list,
        description="Human-readable explainable detection reasons.",
    )
    indicators: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured telemetry metadata (secrets must be pre-masked).",
    )


class TelemetryEventResponse(BaseModel):
    """Response returned after ingesting and logging a telemetry event."""

    status: str
    threat_category: ThreatCategory
    url: str
    domain: str
    risk_score: int
    is_phishing: bool
    is_threat: bool
    mitre_id: str
    mitre_technique: str
    reasons: list[str]
    indicators: dict[str, Any]
    timestamp: str


def _load_tranco_top_100k() -> tuple[set[str], str]:
    """Load and cache Tranco Top 100,000 genuine domains with offline fallback."""
    fallback_set = {d.lower() for d in FALLBACK_GENUINE_DOMAINS} | {
        "uidai.gov.in",
        "incometax.gov.in",
        "irctc.co.in",
        "zerodha.com",
        "groww.in",
        "flipkart.com",
        "paytm.com",
        "phonepe.com",
        "swiggy.com",
        "zomato.com",
        "nykaa.com",
        "icloud.com",
        "microsoftonline.com",
        "live.com",
        "office.com",
    }
    try:
        top_list = Tranco(cache=True).list().top(100_000)
        domain_set = {str(d).strip().lower() for d in top_list if str(d).strip()}
        if domain_set:
            return domain_set | fallback_set, "tranco_top_100k"
    except Exception:
        pass
    return fallback_set, "fallback_embedded"


def _load_artifacts() -> dict[str, Any]:
    """Load trained joblib pipelines, metadata, and Tranco Top 100K domain cache."""
    if not METADATA_PATH.exists():
        raise RuntimeError(f"Missing metadata file: {METADATA_PATH}")
    if not URL_MODEL_PATH.exists():
        raise RuntimeError(f"Missing URL model file: {URL_MODEL_PATH}")

    metadata = json.loads(METADATA_PATH.read_text(encoding="utf-8"))
    label_mapping = metadata.get("label_mapping", {})
    if label_mapping.get("0") != "phishing" or label_mapping.get("1") != "legitimate":
        raise RuntimeError(f"Unexpected label mapping in metadata: {label_mapping}")

    url_model = joblib.load(URL_MODEL_PATH)
    url_features = metadata["models"]["url_model.joblib"]["features"]

    full_model = joblib.load(FULL_MODEL_PATH) if FULL_MODEL_PATH.exists() else None
    full_features = (
        metadata["models"]["model.joblib"]["features"]
        if "model.joblib" in metadata.get("models", {})
        else []
    )

    tranco_domains, tranco_source = _load_tranco_top_100k()

    return {
        "metadata": metadata,
        "url_model": url_model,
        "url_features": url_features,
        "full_model": full_model,
        "full_features": full_features,
        "tranco_domains": tranco_domains,
        "tranco_source": tranco_source,
        "phishing_class_index": 0,
    }


ARTIFACTS = _load_artifacts()


def extract_domain(url: str) -> tuple[str, str]:
    """Return (scheme, lowercase_hostname) for an incoming URL."""
    raw = url.strip()
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    scheme = (parsed.scheme or "http").lower()
    host = (parsed.hostname or "").lower()
    if not host and scheme == "file":
        host = "local-file"
    return scheme, host


def extract_registrable_domain(host: str) -> str:
    """Extract registrable root domain (e.g., m.youtube.com -> youtube.com)."""
    clean = host.strip().lower().rstrip(".")
    if not clean or clean == "local-file":
        return clean
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", clean):
        return clean

    parts = clean.split(".")
    if len(parts) <= 2:
        return clean

    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_top_100k_genuine(domain: str, registrable_domain: str) -> bool:
    """Check whether domain or its registrable root is in the Tranco Top 100K."""
    top_set: set[str] = ARTIFACTS["tranco_domains"]
    return bool(
        (registrable_domain and registrable_domain in top_set)
        or (domain and domain in top_set)
    )


def _detect_brand_impersonation(
    url: str, page_title: str, registrable_domain: str
) -> list[str]:
    """Detect brand mentions in URL or page title on a non-official domain."""
    combined_text = f"{url} {page_title}".lower()
    impersonated: list[str] = []
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", combined_text) or (
            brand in url.lower()
        ):
            if registrable_domain not in official_domains:
                impersonated.append(brand)
    return impersonated


def _detect_keyword_stuffed_host(host: str) -> list[str]:
    """Detect phishing keyword-stuffed fake hostnames/subdomains."""
    if not host or host == "local-file":
        return []
    lower_host = host.lower()
    matched = [kw for kw in PHISHING_HOST_KEYWORDS if kw in lower_host]
    has_hyphen_chain = bool(
        re.search(
            r"(?:login|verify|kyc|secure|signin|update|account|auth|sso)-(?:login|verify|kyc|secure|signin|update|account|auth|sso)",
            lower_host,
        )
    )
    if len(matched) >= 2 or has_hyphen_chain:
        return matched
    return []


def _phishing_probability(pipeline: Any, feature_frame: pd.DataFrame) -> float:
    """Return P(label == 0 [phishing]) aligned with trained class ordering."""
    classes = list(pipeline.classes_)
    phish_idx = classes.index(ARTIFACTS["phishing_class_index"])
    probs = pipeline.predict_proba(feature_frame)[0]
    return float(probs[phish_idx])


def _scrub_secrets(value: Any) -> Any:
    """Defense-in-depth scrub ensuring raw secrets are never persisted in logs."""
    if isinstance(value, str):
        scrubbed = value
        for pattern in RAW_SECRET_SCRUB_PATTERNS:
            scrubbed = pattern.sub(
                lambda m: (
                    m.group(0)[:4] + "****" + m.group(0)[-4:]
                    if len(m.group(0)) > 8
                    else "****"
                ),
                scrubbed,
            )
        return scrubbed
    if isinstance(value, list):
        return [_scrub_secrets(item) for item in value]
    if isinstance(value, dict):
        return {k: _scrub_secrets(v) for k, v in value.items()}
    return value


def _read_threat_logs() -> list[dict[str, Any]]:
    """Read existing JSON array from shared_logs/threat_logs.json."""
    if not THREAT_LOG_PATH.exists():
        return []
    raw = THREAT_LOG_PATH.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


def _append_threat_log(alert: dict[str, Any]) -> None:
    """Thread-safely append a scrubbed threat alert to shared_logs/threat_logs.json."""
    THREAT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    sanitized_alert = _scrub_secrets(alert)
    with _LOG_LOCK:
        existing = _read_threat_logs()
        existing.append(sanitized_alert)
        THREAT_LOG_PATH.write_text(json.dumps(existing, indent=2), encoding="utf-8")


def score_request(req: AnalyzeRequest) -> AnalyzeResponse:
    """Score URL + DOM signals with Tranco Top-100K allowlist and anti-FP rules."""
    scheme, domain = extract_domain(req.url)
    registrable_domain = extract_registrable_domain(domain)
    mitre_id, mitre_technique = THREAT_MITRE_MAP["PHISHING_URL_DOM"]

    # Fast-path: verified Tranco Top 100,000 genuine domains always return risk_score=0.
    if is_top_100k_genuine(domain, registrable_domain):
        return AnalyzeResponse(
            url=req.url,
            domain=domain,
            registrable_domain=registrable_domain,
            risk_score=0,
            is_phishing=False,
            threat_category="NONE",
            ml_phishing_probability=0.0,
            model_used="tranco_top_100k",
            whitelisted=True,
            mitre_id=mitre_id,
            mitre_technique=mitre_technique,
            reasons=["Verified Top-100K Genuine Domain"],
            indicators={
                "hasPasswordField": req.hasPasswordField,
                "externalFormAction": req.externalFormAction,
                "hiddenIframes": req.hiddenIframes,
                "urgencyHits": req.urgencyHits,
                "trancoVerified": True,
                "registrableDomain": registrable_domain,
            },
        )

    lexical_map = extract_url_lexical_features(req.url)
    url_cols: list[str] = ARTIFACTS["url_features"]
    url_df = pd.DataFrame([[lexical_map[c] for c in url_cols]], columns=url_cols)
    ml_phish_prob = _phishing_probability(ARTIFACTS["url_model"], url_df)
    model_used = "url_model.joblib"

    if req.full_features is not None:
        if ARTIFACTS["full_model"] is None:
            raise HTTPException(
                status_code=503, detail="Full-feature model.joblib is unavailable."
            )
        full_cols: list[str] = ARTIFACTS["full_features"]
        full_row = [req.full_features.get(col) for col in full_cols]
        full_df = pd.DataFrame([full_row], columns=full_cols)
        ml_phish_prob = _phishing_probability(ARTIFACTS["full_model"], full_df)
        model_used = "model.joblib"

    reasons: list[str] = []

    # Cap standalone URL ML lexical contribution at 25 points max for unranked websites.
    ml_cap = 75.0 if model_used == "model.joblib" else MAX_STANDALONE_ML_POINTS
    score = min(ml_phish_prob * ml_cap, ml_cap)
    if ml_phish_prob >= 0.50:
        reasons.append(
            f"URL lexical classifier flagged elevated risk ({ml_phish_prob * 100:.1f}% ML phishing probability, capped at {int(ml_cap)} pts)."
        )

    # (a) Brand-impersonation mismatch on non-official domain
    impersonated_brands = _detect_brand_impersonation(
        req.url, req.pageTitle, registrable_domain
    )
    if impersonated_brands:
        score += 35.0
        reasons.append(
            f"Brand-impersonation mismatch: references {', '.join(impersonated_brands)} on unverified domain '{registrable_domain or domain}'."
        )

    # (b) High-risk TLD, raw IP, punycode xn--, or cross-origin form action
    tld = domain.rsplit(".", 1)[-1] if "." in domain else ""
    if tld in HIGH_RISK_TLDS:
        score += 20.0
        reasons.append(f"Domain uses high-risk abused TLD (.{tld}).")

    if lexical_map["IsDomainIP"] == 1.0:
        score += 25.0
        reasons.append("URL uses a raw IPv4 address instead of a registered domain name.")

    is_punycode = "xn--" in domain
    if is_punycode:
        score += 25.0
        reasons.append("Domain contains punycode (xn--) homograph encoding.")

    if req.externalFormAction:
        score += 30.0
        reasons.append(
            "Form submits credentials/data to an external cross-origin domain."
        )

    # (c) Phishing keyword-stuffed fake subdomains/hostnames (e.g., login-verify-...)
    stuffed_keywords = _detect_keyword_stuffed_host(domain)
    if stuffed_keywords:
        score += 20.0
        reasons.append(
            f"Hostname stuffed with deceptive phishing keywords: {', '.join(stuffed_keywords[:5])}."
        )

    if req.hasPasswordField:
        pwd_pts = 20.0 if (not lexical_map["IsHTTPS"] or req.externalFormAction) else 12.0
        score += pwd_pts
        reasons.append("Password input field detected on an unranked domain.")

    if req.hiddenIframes > 0:
        score += min(req.hiddenIframes * 10.0, 20.0)
        reasons.append(
            f"Detected {req.hiddenIframes} hidden iframe(s) commonly used for stealth tracking or overlay attacks."
        )

    if req.urgencyHits > 0:
        score += min(req.urgencyHits * 8.0, 25.0)
        reasons.append(
            f"Detected {req.urgencyHits} social-engineering urgency phrase(s) pressuring immediate action."
        )

    if lexical_map["HasObfuscation"] == 1.0:
        score += 12.0
        reasons.append("URL contains percent-encoded character obfuscation.")

    if lexical_map["IsHTTPS"] == 0.0 and scheme in ("http", "file"):
        score += 8.0
        reasons.append(f"Insecure or local transport scheme detected ({scheme}://).")

    risk_score = max(0, min(int(round(score)), 100))
    is_phishing = risk_score >= PHISHING_THRESHOLD
    threat_category = "PHISHING_URL_DOM" if is_phishing else "NONE"

    if not reasons:
        reasons.append("No concrete phishing or brand-impersonation indicators observed.")

    indicators = {
        "ml_phishing_probability": round(ml_phish_prob, 4),
        "registrableDomain": registrable_domain,
        "trancoVerified": False,
        "hasPasswordField": req.hasPasswordField,
        "externalFormAction": req.externalFormAction,
        "hiddenIframes": req.hiddenIframes,
        "urgencyHits": req.urgencyHits,
        "isHTTPS": bool(lexical_map["IsHTTPS"]),
        "isDomainIP": bool(lexical_map["IsDomainIP"]),
        "isPunycode": is_punycode,
        "highRiskTld": tld if tld in HIGH_RISK_TLDS else None,
        "impersonatedBrands": impersonated_brands,
        "stuffedHostKeywords": stuffed_keywords,
        "hasObfuscation": bool(lexical_map["HasObfuscation"]),
        "reasons": reasons,
    }

    if is_phishing:
        _append_threat_log(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "threat_category": "PHISHING_URL_DOM",
                "url": req.url,
                "domain": domain,
                "risk_score": risk_score,
                "mitre_id": mitre_id,
                "mitre_technique": mitre_technique,
                "indicators": indicators,
            }
        )

    return AnalyzeResponse(
        url=req.url,
        domain=domain,
        registrable_domain=registrable_domain,
        risk_score=risk_score,
        is_phishing=is_phishing,
        threat_category=threat_category,
        ml_phishing_probability=round(ml_phish_prob, 4),
        model_used=model_used,
        whitelisted=False,
        mitre_id=mitre_id,
        mitre_technique=mitre_technique,
        reasons=reasons,
        indicators=indicators,
    )


def record_telemetry_event(event: TelemetryEventRequest) -> TelemetryEventResponse:
    """Normalize, enrich with MITRE ATT&CK metadata, and persist a multi-vector alert.

    Runs on ALL websites regardless of Tranco domain rank so ClickFix (T1204.002)
    and GenAI DLP (T1567) threats are always logged.
    """
    _, parsed_domain = extract_domain(event.url)
    domain = (event.domain or parsed_domain or "unknown").lower()
    mitre_id, mitre_technique = THREAT_MITRE_MAP[event.threat_category]
    risk_score = (
        event.risk_score
        if event.risk_score is not None
        else DEFAULT_CATEGORY_RISK[event.threat_category]
    )
    timestamp = datetime.now(timezone.utc).isoformat()
    scrubbed_reasons = _scrub_secrets(event.reasons) or [
        f"Blocked {event.threat_category} threat event ({mitre_technique})."
    ]
    scrubbed_indicators = _scrub_secrets(event.indicators)

    _append_threat_log(
        {
            "timestamp": timestamp,
            "threat_category": event.threat_category,
            "url": event.url,
            "domain": domain,
            "risk_score": risk_score,
            "mitre_id": mitre_id,
            "mitre_technique": mitre_technique,
            "indicators": {
                **scrubbed_indicators,
                "reasons": scrubbed_reasons,
            },
        }
    )

    return TelemetryEventResponse(
        status="logged",
        threat_category=event.threat_category,
        url=event.url,
        domain=domain,
        risk_score=risk_score,
        is_phishing=True,
        is_threat=True,
        mitre_id=mitre_id,
        mitre_technique=mitre_technique,
        reasons=scrubbed_reasons,
        indicators=scrubbed_indicators,
        timestamp=timestamp,
    )


app = FastAPI(
    title="AI PhishGuard v2.1 Inference & Telemetry API",
    version="2.1.0",
    description=(
        "Tranco Top-100K calibrated phishing detection API with brand-impersonation "
        "heuristics, ClickFix clipboard hijack telemetry, and GenAI DLP telemetry."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check() -> dict[str, Any]:
    """Return service readiness, Tranco cache status, and active defense engines."""
    return {
        "status": "ok",
        "version": "2.1.0",
        "active_engines": [
            "PHISHING_URL_DOM",
            "CLICKFIX_CLIPBOARD_HIJACK",
            "GENAI_DLP_SECRET_LEAK",
        ],
        "tranco_source": ARTIFACTS["tranco_source"],
        "tranco_domains_cached": len(ARTIFACTS["tranco_domains"]),
        "url_model_features": len(ARTIFACTS["url_features"]),
        "full_model_loaded": ARTIFACTS["full_model"] is not None,
        "full_model_features": len(ARTIFACTS["full_features"]),
        "label_mapping": ARTIFACTS["metadata"]["label_mapping"],
    }


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze_url(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze a URL and DOM signals for phishing and brand impersonation."""
    return score_request(payload)


@app.post("/telemetry", response_model=TelemetryEventResponse)
def ingest_telemetry(payload: TelemetryEventRequest) -> TelemetryEventResponse:
    """Ingest and log multi-vector browser threat telemetry events."""
    return record_telemetry_event(payload)


@app.get("/logs")
def get_threat_logs(limit: int = 50) -> dict[str, Any]:
    """Return recent threat log entries from shared_logs/threat_logs.json."""
    with _LOG_LOCK:
        logs = _read_threat_logs()
    bounded = logs[-max(1, min(limit, 500)) :]
    return {"count": len(logs), "recent": list(reversed(bounded))}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api_server:app", host="127.0.0.1", port=8000, reload=False)
