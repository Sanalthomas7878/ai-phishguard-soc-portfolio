"""FastAPI inference server for AI PhishGuard.

Loads the trained scikit-learn pipelines (url_model.joblib and model.joblib)
and model_metadata.json to ensure exact feature ordering and label encoding
(0 = phishing, 1 = legitimate). Combines ML phishing probability with DOM
credential-harvesting heuristics and corporate domain allowlisting, and logs
confirmed phishing detections to shared_logs/threat_logs.json.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

BACKEND_DIR = Path(__file__).resolve().parent
REPO_ROOT = BACKEND_DIR.parents[1]
THREAT_LOG_PATH = REPO_ROOT / "shared_logs" / "threat_logs.json"

URL_MODEL_PATH = BACKEND_DIR / "url_model.joblib"
FULL_MODEL_PATH = BACKEND_DIR / "model.joblib"
METADATA_PATH = BACKEND_DIR / "model_metadata.json"

MITRE_TECHNIQUE = "T1566.002 - Spearphishing Link"
PHISHING_THRESHOLD = 65

CORPORATE_WHITELIST = (
    "google.com",
    "github.com",
    "microsoft.com",
    "linkedin.com",
)

SUSPICIOUS_URL_TOKENS = (
    "login",
    "signin",
    "verify",
    "secure",
    "account",
    "update",
    "suspend",
    "password",
    "sso",
    "oauth",
    "microsoft",
    "office365",
    "paypal",
    "steal",
    "harvest",
    "evil",
)

_LOG_LOCK = threading.Lock()


class AnalyzeRequest(BaseModel):
    """Payload submitted by the browser extension or API clients."""

    url: str = Field(..., min_length=1, description="Target URL to analyze.")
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
    risk_score: int
    is_phishing: bool
    ml_phishing_probability: float
    model_used: str
    whitelisted: bool
    mitre_technique: str
    reasons: list[str]
    indicators: dict[str, Any]


def _load_artifacts() -> dict[str, Any]:
    """Load trained joblib pipelines and metadata with strict feature lists."""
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

    return {
        "metadata": metadata,
        "url_model": url_model,
        "url_features": url_features,
        "full_model": full_model,
        "full_features": full_features,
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


def is_whitelisted_domain(domain: str) -> bool:
    """Return True if domain exactly matches or is a subdomain of an allowlisted host."""
    if not domain:
        return False
    return any(
        domain == allowed or domain.endswith(f".{allowed}")
        for allowed in CORPORATE_WHITELIST
    )


def extract_url_lexical_features(url: str) -> dict[str, float]:
    """Extract the 19 PhiUSIIL URL_LEXICAL_COLS features from a URL string."""
    s = url.strip()
    parsed = urlparse(s if "://" in s else f"http://{s}")
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()

    # Align with PhiUSIIL dataset conventions (scheme/www stripped for body counts).
    body = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)
    body_no_www = re.sub(r"^www\.", "", body, flags=re.IGNORECASE)

    url_len = max(len(s) - 1, 1)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    is_ip = int(bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host)))
    num_subdomains = max(host.count(".") - 1, 0) if host else 0

    obfuscated_matches = re.findall(r"%[0-9a-fA-F]{2}", s)
    num_obfuscated = len(obfuscated_matches) * 3
    has_obfuscation = int(num_obfuscated > 0)

    is_root_only = not (parsed.path and parsed.path != "/") and not parsed.query
    dot_offset = 1 if ("." in body_no_www and is_root_only) else 0
    num_letters = max(sum(c.isalpha() for c in body_no_www) - dot_offset, 0)
    num_digits = sum(c.isdigit() for c in body_no_www)

    num_equals = s.count("=")
    num_qmark = s.count("?")
    num_amp = s.count("&")
    num_other_special = sum(
        1 for c in body_no_www if not c.isalnum() and c not in ("=", "?", "&")
    )
    total_special = num_equals + num_qmark + num_amp + num_other_special

    # CharContinuationRate over the primary host label.
    base_host = host.rsplit(".", 1)[0] if "." in host else host
    base_no_www = re.sub(r"^www\.", "", base_host, flags=re.IGNORECASE)
    max_alpha = max(
        (len(m.group(0)) for m in re.finditer(r"[A-Za-z]+", base_no_www)), default=0
    )
    max_digit = max(
        (len(m.group(0)) for m in re.finditer(r"[0-9]+", base_no_www)), default=0
    )
    max_spec = max(
        (len(m.group(0)) for m in re.finditer(r"[^A-Za-z0-9]+", base_no_www)), default=0
    )
    ccr = min((max_alpha + max_digit + max_spec) / max(len(base_no_www), 1), 1.0)

    return {
        "URLLength": float(url_len),
        "DomainLength": float(len(host)),
        "IsDomainIP": float(is_ip),
        "TLDLength": float(len(tld)),
        "NoOfSubDomain": float(num_subdomains),
        "HasObfuscation": float(has_obfuscation),
        "NoOfObfuscatedChar": float(num_obfuscated),
        "ObfuscationRatio": round(num_obfuscated / url_len, 6),
        "NoOfLettersInURL": float(num_letters),
        "LetterRatioInURL": round(num_letters / url_len, 6),
        "NoOfDegitsInURL": float(num_digits),
        "DegitRatioInURL": round(num_digits / url_len, 6),
        "NoOfEqualsInURL": float(num_equals),
        "NoOfQMarkInURL": float(num_qmark),
        "NoOfAmpersandInURL": float(num_amp),
        "NoOfOtherSpecialCharsInURL": float(num_other_special),
        "SpacialCharRatioInURL": round(total_special / url_len, 6),
        "IsHTTPS": float(int(scheme == "https")),
        "CharContinuationRate": round(ccr, 6),
    }


def _phishing_probability(pipeline: Any, feature_frame: pd.DataFrame) -> float:
    """Return P(label == 0 [phishing]) aligned with trained class ordering."""
    classes = list(pipeline.classes_)
    phish_idx = classes.index(ARTIFACTS["phishing_class_index"])
    probs = pipeline.predict_proba(feature_frame)[0]
    return float(probs[phish_idx])


def _append_threat_log(alert: dict[str, Any]) -> None:
    """Thread-safely append a phishing alert to shared_logs/threat_logs.json."""
    THREAT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _LOG_LOCK:
        existing: list[dict[str, Any]] = []
        if THREAT_LOG_PATH.exists():
            raw = THREAT_LOG_PATH.read_text(encoding="utf-8").strip()
            if raw:
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        existing = parsed
                except json.JSONDecodeError:
                    existing = []
        existing.append(alert)
        THREAT_LOG_PATH.write_text(json.dumps(existing, indent=2), encoding="utf-8")


def score_request(req: AnalyzeRequest) -> AnalyzeResponse:
    """Score URL + DOM signals by fusing ML probability and credential-harvesting rules."""
    scheme, domain = extract_domain(req.url)
    whitelisted = is_whitelisted_domain(domain)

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

    # Trusted corporate allowlist unless an external form action indicates tampering.
    if whitelisted and not req.externalFormAction:
        reasons.append(f"Domain '{domain}' is on the trusted corporate whitelist.")
        return AnalyzeResponse(
            url=req.url,
            domain=domain,
            risk_score=min(int(round(ml_phish_prob * 10)), 10),
            is_phishing=False,
            ml_phishing_probability=round(ml_phish_prob, 4),
            model_used=model_used,
            whitelisted=True,
            mitre_technique=MITRE_TECHNIQUE,
            reasons=reasons,
            indicators={
                "hasPasswordField": req.hasPasswordField,
                "externalFormAction": req.externalFormAction,
                "hiddenIframes": req.hiddenIframes,
                "urgencyHits": req.urgencyHits,
                "isHTTPS": bool(lexical_map["IsHTTPS"]),
                "isDomainIP": bool(lexical_map["IsDomainIP"]),
                "hasObfuscation": bool(lexical_map["HasObfuscation"]),
            },
        )

    # Combine ML probability (0-50 pts for URL-only; 0-75 pts when full DOM features supplied)
    # with explicit credential-harvesting and URL heuristic rules.
    ml_weight = 75.0 if model_used == "model.joblib" else 50.0
    score = ml_phish_prob * ml_weight
    if ml_phish_prob >= 0.70:
        reasons.append(
            f"ML classifier flagged URL lexical pattern ({ml_phish_prob * 100:.1f}% phishing probability)."
        )

    if req.externalFormAction:
        score += 30.0
        reasons.append(
            "Form submits credentials/data to an external domain (credential harvesting indicator)."
        )

    if req.hasPasswordField:
        pwd_points = 20.0 if (not lexical_map["IsHTTPS"] or req.externalFormAction) else 12.0
        score += pwd_points
        reasons.append("Password input field detected on an untrusted or unverified page.")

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

    if lexical_map["IsDomainIP"] == 1.0:
        score += 25.0
        reasons.append("URL uses a raw IPv4 address instead of a registered domain name.")

    if lexical_map["HasObfuscation"] == 1.0:
        score += 15.0
        reasons.append("URL contains percent-encoded character obfuscation.")

    if lexical_map["IsHTTPS"] == 0.0 and scheme in ("http", "file"):
        score += 10.0
        reasons.append(f"Insecure or local transport scheme detected ({scheme}://).")

    lowered_url = req.url.lower()
    matched_tokens = [tok for tok in SUSPICIOUS_URL_TOKENS if tok in lowered_url]
    if matched_tokens:
        score += 15.0
        reasons.append(
            f"Untrusted URL contains high-risk credential/brand keywords: {', '.join(matched_tokens[:4])}."
        )

    risk_score = max(0, min(int(round(score)), 100))
    is_phishing = risk_score >= PHISHING_THRESHOLD

    if not reasons:
        reasons.append("No high-risk phishing or credential-harvesting indicators observed.")

    indicators = {
        "ml_phishing_probability": round(ml_phish_prob, 4),
        "hasPasswordField": req.hasPasswordField,
        "externalFormAction": req.externalFormAction,
        "hiddenIframes": req.hiddenIframes,
        "urgencyHits": req.urgencyHits,
        "isHTTPS": bool(lexical_map["IsHTTPS"]),
        "isDomainIP": bool(lexical_map["IsDomainIP"]),
        "hasObfuscation": bool(lexical_map["HasObfuscation"]),
        "matchedUrlKeywords": matched_tokens,
        "reasons": reasons,
    }

    if is_phishing:
        _append_threat_log(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "url": req.url,
                "domain": domain,
                "risk_score": risk_score,
                "mitre_technique": MITRE_TECHNIQUE,
                "indicators": indicators,
            }
        )

    return AnalyzeResponse(
        url=req.url,
        domain=domain,
        risk_score=risk_score,
        is_phishing=is_phishing,
        ml_phishing_probability=round(ml_phish_prob, 4),
        model_used=model_used,
        whitelisted=whitelisted,
        mitre_technique=MITRE_TECHNIQUE,
        reasons=reasons,
        indicators=indicators,
    )


app = FastAPI(
    title="AI PhishGuard Inference API",
    version="1.0.0",
    description="Real-time phishing URL & DOM credential-harvesting detection API.",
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
    """Return service readiness and loaded model metadata."""
    return {
        "status": "ok",
        "url_model_features": len(ARTIFACTS["url_features"]),
        "full_model_loaded": ARTIFACTS["full_model"] is not None,
        "full_model_features": len(ARTIFACTS["full_features"]),
        "label_mapping": ARTIFACTS["metadata"]["label_mapping"],
    }


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze_url(payload: AnalyzeRequest) -> AnalyzeResponse:
    """Analyze a URL and DOM signals for phishing and credential harvesting."""
    return score_request(payload)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api_server:app", host="127.0.0.1", port=8000, reload=False)

