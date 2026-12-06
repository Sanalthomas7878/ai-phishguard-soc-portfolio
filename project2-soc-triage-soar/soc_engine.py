"""Autonomous AI-Driven SOC & Cross-Domain Kill-Chain SOAR Engine.

Provides:
1. Unified Multi-Vector Parser & MITRE ATT&CK Mapper across:
   - Browser telemetry (../shared_logs/threat_logs.json): T1566.002, T1204.002, T1567
   - Linux SSH & endpoint telemetry (sample_auth.log): T1110.001, T1078, T1071.001
2. Unsupervised Behavioral Anomaly Detector (Isolation Forest) trained on
   login_hour, failure_velocity, and ip_entropy to detect low-and-slow /
   off-hours compromises that evade static failure-count rules.
3. Cross-Domain Kill-Chain Correlator linking multi-stage incidents with
   elevated Campaign Risk Scores.
4. Active SOAR Containment Generator (ufw/iptables commands, Cloudflare WAF JSON,
   STIX 2.1 IOC bundles), persistent triage_state.json, and Tier-1 .md/.pdf reports.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from fpdf import FPDF
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

PROJECT_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROJECT_DIR.parent
DEFAULT_THREAT_LOG_PATH = REPO_ROOT / "shared_logs" / "threat_logs.json"
DEFAULT_AUTH_LOG_PATH = PROJECT_DIR / "sample_auth.log"
DEFAULT_TRIAGE_STATE_PATH = PROJECT_DIR / "triage_state.json"

MITRE_CATALOG: dict[str, dict[str, str]] = {
    "T1566.002": {
        "mitre_id": "T1566.002",
        "technique": "T1566.002 - Spearphishing Link",
        "tactic": "Initial Access",
        "category": "PHISHING_URL_DOM",
    },
    "T1204.002": {
        "mitre_id": "T1204.002",
        "technique": "T1204.002 - User Execution: Malicious File",
        "tactic": "Execution",
        "category": "CLICKFIX_CLIPBOARD_HIJACK",
    },
    "T1567": {
        "mitre_id": "T1567",
        "technique": "T1567 - Exfiltration Over Web Service",
        "tactic": "Exfiltration",
        "category": "GENAI_DLP_SECRET_LEAK",
    },
    "T1110.001": {
        "mitre_id": "T1110.001",
        "technique": "T1110.001 - Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "category": "SSH_BRUTE_FORCE",
    },
    "T1078": {
        "mitre_id": "T1078",
        "technique": "T1078 - Valid Accounts",
        "tactic": "Defense Evasion / Persistence",
        "category": "ANOMALOUS_LOGIN",
    },
    "T1071.001": {
        "mitre_id": "T1071.001",
        "technique": "T1071.001 - Application Layer Protocol: Web Protocols",
        "tactic": "Command and Control",
        "category": "C2_BEACON",
    },
}

CATEGORY_TO_MITRE = {
    "PHISHING_URL_DOM": "T1566.002",
    "CLICKFIX_CLIPBOARD_HIJACK": "T1204.002",
    "GENAI_DLP_SECRET_LEAK": "T1567",
    "SSH_BRUTE_FORCE": "T1110.001",
    "ANOMALOUS_LOGIN": "T1078",
    "C2_BEACON": "T1071.001",
}

SSH_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s+"
    r"(?P<status>Accepted|Failed)\s+(?P<method>\S+)\s+for\s+"
    r"(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+"
    r"port\s+(?P<port>\d+)"
)

BEACON_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<host>\S+)\s+phishguard-edr\[(?P<pid>\d+)\]:\s+"
    r"OUTBOUND_C2_BEACON\s+(?P<kv>.+)$"
)


def _parse_ts(raw_ts: str) -> datetime:
    """Parse ISO-8601 timestamp string into timezone-aware UTC datetime."""
    cleaned = str(raw_ts).strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _stable_id(prefix: str, *parts: Any) -> str:
    """Create a deterministic short alert/campaign identifier."""
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{digest.upper()}"


def _severity_from_score(score: float) -> str:
    """Map 0-100 risk score to SOC severity tier."""
    if score >= 85:
        return "CRITICAL"
    if score >= 65:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def compute_ip_entropy(ip_str: str) -> float:
    """Compute Shannon entropy of an IP address string."""
    if not ip_str:
        return 0.0
    counts = Counter(ip_str)
    total = len(ip_str)
    return round(
        -sum((cnt / total) * math.log2(cnt / total) for cnt in counts.values()),
        4,
    )


def _extract_mitre_id(entry: dict[str, Any]) -> str:
    """Resolve MITRE ATT&CK ID from v2 or legacy browser alert payloads."""
    explicit_id = str(entry.get("mitre_id", "")).strip()
    if explicit_id in MITRE_CATALOG:
        return explicit_id

    category = str(entry.get("threat_category", "")).strip()
    if category in CATEGORY_TO_MITRE:
        return CATEGORY_TO_MITRE[category]

    tech = str(entry.get("mitre_technique", ""))
    for mid in MITRE_CATALOG:
        if mid in tech:
            return mid
    return "T1566.002"


def parse_browser_threats(
    threat_log_path: Path = DEFAULT_THREAT_LOG_PATH,
) -> list[dict[str, Any]]:
    """Parse and normalize browser/DLP alerts from ../shared_logs/threat_logs.json."""
    if not threat_log_path.exists():
        return []
    raw = threat_log_path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError:
        return []
    if not isinstance(entries, list):
        return []

    alerts: list[dict[str, Any]] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        ts_raw = str(entry.get("timestamp", datetime.now(timezone.utc).isoformat()))
        try:
            ts = _parse_ts(ts_raw)
        except ValueError:
            ts = datetime.now(timezone.utc)

        mitre_id = _extract_mitre_id(entry)
        meta = MITRE_CATALOG[mitre_id]
        indicators = entry.get("indicators", {})
        if not isinstance(indicators, dict):
            indicators = {}

        risk_score = int(round(float(entry.get("risk_score", 80))))
        domain = str(entry.get("domain", "unknown"))
        url = str(entry.get("url", ""))
        user = str(indicators.get("targetUser", "alice"))
        host = str(indicators.get("targetHost", "ws-eng-04"))
        reasons = indicators.get("reasons", [])
        if not isinstance(reasons, list) or not reasons:
            reasons = [f"Browser sensor triggered {meta['technique']} on {domain}."]

        alert_id = _stable_id("BRW", idx, ts.isoformat(), mitre_id, url)
        alerts.append(
            {
                "alert_id": alert_id,
                "timestamp": ts,
                "timestamp_iso": ts.isoformat(),
                "source": "PhishGuard Browser Sensor",
                "category": str(entry.get("threat_category") or meta["category"]),
                "mitre_id": mitre_id,
                "mitre_technique": str(entry.get("mitre_technique") or meta["technique"]),
                "tactic": meta["tactic"],
                "host": host,
                "user": user,
                "src_ip": "",
                "dst_ip": "",
                "domain": domain,
                "url": url,
                "risk_score": risk_score,
                "severity": _severity_from_score(risk_score),
                "anomaly_score": float(risk_score),
                "is_behavioral_anomaly": False,
                "summary": "; ".join(str(r) for r in reasons[:2]),
                "indicators": indicators,
                "raw_log": json.dumps(entry),
            }
        )
    return alerts


def parse_auth_and_endpoint_logs(
    auth_log_path: Path = DEFAULT_AUTH_LOG_PATH,
) -> tuple[pd.DataFrame, list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse sample_auth.log into raw SSH dataframe, brute-force alerts, and C2 alerts."""
    if not auth_log_path.exists():
        return pd.DataFrame(), [], []

    ssh_rows: list[dict[str, Any]] = []
    c2_rows: list[dict[str, Any]] = []

    for line in auth_log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue

        m_ssh = SSH_RE.match(line)
        if m_ssh:
            ts = _parse_ts(m_ssh.group("ts"))
            ssh_rows.append(
                {
                    "timestamp": ts,
                    "host": m_ssh.group("host"),
                    "pid": int(m_ssh.group("pid")),
                    "status": m_ssh.group("status"),
                    "auth_method": m_ssh.group("method"),
                    "is_invalid_user": bool(m_ssh.group("invalid")),
                    "user": m_ssh.group("user"),
                    "src_ip": m_ssh.group("src_ip"),
                    "port": int(m_ssh.group("port")),
                    "raw_log": line,
                }
            )
            continue

        m_beacon = BEACON_RE.match(line)
        if m_beacon:
            ts = _parse_ts(m_beacon.group("ts"))
            kv_pairs = dict(
                item.split("=", 1)
                for item in m_beacon.group("kv").split()
                if "=" in item
            )
            c2_rows.append(
                {
                    "timestamp": ts,
                    "host": m_beacon.group("host"),
                    "pid": int(m_beacon.group("pid")),
                    "user": kv_pairs.get("user", "alice"),
                    "process": kv_pairs.get("process", "powershell.exe"),
                    "dst_ip": kv_pairs.get("dst_ip", ""),
                    "dst_port": int(kv_pairs.get("dst_port", "443")),
                    "dst_domain": kv_pairs.get("dst_domain", ""),
                    "bytes_out": int(kv_pairs.get("bytes_out", "0")),
                    "trigger": kv_pairs.get("trigger", ""),
                    "raw_log": line,
                }
            )

    ssh_df = pd.DataFrame(ssh_rows)
    if not ssh_df.empty:
        ssh_df = ssh_df.sort_values("timestamp").reset_index(drop=True)

    c2_alerts: list[dict[str, Any]] = []
    if c2_rows:
        # Group consecutive beacons by (host, dst_ip, dst_domain) into high-signal C2 alerts.
        c2_df = pd.DataFrame(c2_rows).sort_values("timestamp")
        for (host, dst_ip, dst_domain), grp in c2_df.groupby(
            ["host", "dst_ip", "dst_domain"], sort=False
        ):
            latest_ts = grp["timestamp"].max().to_pydatetime()
            user = str(grp["user"].iloc[0])
            process = str(grp["process"].iloc[0])
            beacon_count = len(grp)
            risk_score = min(94, 82 + beacon_count * 3)
            meta = MITRE_CATALOG["T1071.001"]
            c2_alerts.append(
                {
                    "alert_id": _stable_id("C2B", host, dst_ip, latest_ts.isoformat()),
                    "timestamp": latest_ts,
                    "timestamp_iso": latest_ts.isoformat(),
                    "source": "Endpoint EDR Telemetry",
                    "category": meta["category"],
                    "mitre_id": "T1071.001",
                    "mitre_technique": meta["technique"],
                    "tactic": meta["tactic"],
                    "host": str(host),
                    "user": user,
                    "src_ip": "",
                    "dst_ip": str(dst_ip),
                    "domain": str(dst_domain),
                    "url": f"https://{dst_domain}",
                    "risk_score": risk_score,
                    "severity": _severity_from_score(risk_score),
                    "anomaly_score": float(risk_score),
                    "is_behavioral_anomaly": True,
                    "summary": (
                        f"{beacon_count} outbound C2 beacon(s) from {process} on {host} "
                        f"to {dst_domain} ({dst_ip}:443)."
                    ),
                    "indicators": {
                        "process": process,
                        "beacon_count": beacon_count,
                        "dst_ip": str(dst_ip),
                        "dst_domain": str(dst_domain),
                        "total_bytes_out": int(grp["bytes_out"].sum()),
                        "trigger": str(grp["trigger"].iloc[0]),
                    },
                    "raw_log": "\n".join(grp["raw_log"].tolist()),
                }
            )

    return ssh_df, c2_alerts, c2_rows


def run_behavioral_anomaly_detector(ssh_df: pd.DataFrame) -> pd.DataFrame:
    """Run Isolation Forest over (login_hour, failure_velocity, ip_entropy)."""
    if ssh_df.empty:
        return ssh_df

    df = ssh_df.copy()
    df["login_hour"] = df["timestamp"].apply(lambda t: round(t.hour + t.minute / 60.0, 3))
    df["ip_entropy"] = df["src_ip"].apply(compute_ip_entropy)

    # Compute rolling failure velocity (failures per minute from same src_ip in +-2 min).
    velocities: list[float] = []
    window = timedelta(minutes=2)
    failed_mask = df["status"] == "Failed"
    for idx, row in df.iterrows():
        ip = row["src_ip"]
        ts = row["timestamp"]
        recent_fails = df[
            failed_mask
            & (df["src_ip"] == ip)
            & (df["timestamp"] >= ts - window)
            & (df["timestamp"] <= ts + window)
        ]
        velocities.append(round(len(recent_fails) / 4.0, 4))
    df["failure_velocity"] = velocities

    feature_cols = ["login_hour", "failure_velocity", "ip_entropy"]
    X = df[feature_cols].fillna(0.0)

    # Fit on the observed baseline + telemetry stream using StandardScaler + IsolationForest.
    if len(df) >= 8:
        model = Pipeline(
            [
                ("scaler", StandardScaler()),
                (
                    "iso",
                    IsolationForest(
                        n_estimators=150,
                        contamination=0.05,
                        random_state=42,
                    ),
                ),
            ]
        )
        preds = model.fit_predict(X)
        raw_scores = model.named_steps["iso"].decision_function(
            model.named_steps["scaler"].transform(X)
        )
        # Convert decision_function (higher = more normal) to 0-100 anomaly_score.
        min_s, max_s = float(np.min(raw_scores)), float(np.max(raw_scores))
        span = max(max_s - min_s, 1e-6)
        anomaly_scores = [round(((max_s - float(s)) / span) * 100.0, 2) for s in raw_scores]
        df["anomaly_score"] = anomaly_scores
        df["is_behavioral_anomaly"] = (preds == -1) & (df["anomaly_score"] >= 60.0)
    else:
        df["anomaly_score"] = 0.0
        df["is_behavioral_anomaly"] = False

    return df


def _build_ssh_alerts(scored_ssh_df: pd.DataFrame) -> list[dict[str, Any]]:
    """Convert scored SSH events into MITRE-mapped T1110.001 and T1078 alerts."""
    if scored_ssh_df.empty:
        return []

    alerts: list[dict[str, Any]] = []

    # 1. Rapid SSH Brute-Force bursts (T1110.001) grouped by (src_ip, host, 15-min bucket).
    failed_df = scored_ssh_df[scored_ssh_df["status"] == "Failed"].copy()
    if not failed_df.empty:
        failed_df["bucket"] = failed_df["timestamp"].dt.floor("15min")
        for (src_ip, host, _bucket), grp in failed_df.groupby(
            ["src_ip", "host", "bucket"], sort=False
        ):
            fail_count = len(grp)
            if fail_count >= 5:
                latest_ts = grp["timestamp"].max().to_pydatetime()
                max_vel = float(grp["failure_velocity"].max())
                max_anom = float(grp["anomaly_score"].max())
                risk_score = min(95, int(round(72 + min(fail_count, 20) * 1.1)))
                meta = MITRE_CATALOG["T1110.001"]
                users_targeted = sorted(grp["user"].unique().tolist())
                alerts.append(
                    {
                        "alert_id": _stable_id("SSH", src_ip, host, latest_ts.isoformat()),
                        "timestamp": latest_ts,
                        "timestamp_iso": latest_ts.isoformat(),
                        "source": "Linux Auth Telemetry (sshd)",
                        "category": meta["category"],
                        "mitre_id": "T1110.001",
                        "mitre_technique": meta["technique"],
                        "tactic": meta["tactic"],
                        "host": str(host),
                        "user": ", ".join(users_targeted[:3]),
                        "src_ip": str(src_ip),
                        "dst_ip": "",
                        "domain": "",
                        "url": "",
                        "risk_score": risk_score,
                        "severity": _severity_from_score(risk_score),
                        "anomaly_score": round(max_anom, 2),
                        "is_behavioral_anomaly": bool(grp["is_behavioral_anomaly"].any()),
                        "summary": (
                            f"{fail_count} rapid failed SSH logins against {host} from {src_ip} "
                            f"(velocity={max_vel:.2f} fails/min, users={', '.join(users_targeted[:3])})."
                        ),
                        "indicators": {
                            "failed_attempts": fail_count,
                            "failure_velocity": round(max_vel, 3),
                            "ip_entropy": float(grp["ip_entropy"].iloc[0]),
                            "users_targeted": users_targeted,
                            "anomaly_score": round(max_anom, 2),
                        },
                        "raw_log": "\n".join(grp["raw_log"].head(6).tolist()),
                    }
                )

    # 2. Low-and-slow / behavioral anomalous Accepted logins (T1078).
    accepted_df = scored_ssh_df[scored_ssh_df["status"] == "Accepted"]
    for _, row in accepted_df.iterrows():
        is_off_hours = row["login_hour"] < 6.0 or row["login_hour"] >= 22.0
        is_external = not str(row["src_ip"]).startswith(("10.", "192.168.", "172.16."))
        if bool(row["is_behavioral_anomaly"]) or (is_off_hours and is_external):
            ts = row["timestamp"].to_pydatetime()
            anom = float(row["anomaly_score"])
            risk_score = min(92, max(74, int(round(max(anom, 75.0)))))
            meta = MITRE_CATALOG["T1078"]
            alerts.append(
                {
                    "alert_id": _stable_id(
                        "ANM", row["src_ip"], row["user"], ts.isoformat()
                    ),
                    "timestamp": ts,
                    "timestamp_iso": ts.isoformat(),
                    "source": "Isolation Forest Behavioral ML",
                    "category": meta["category"],
                    "mitre_id": "T1078",
                    "mitre_technique": meta["technique"],
                    "tactic": meta["tactic"],
                    "host": str(row["host"]),
                    "user": str(row["user"]),
                    "src_ip": str(row["src_ip"]),
                    "dst_ip": "",
                    "domain": "",
                    "url": "",
                    "risk_score": risk_score,
                    "severity": _severity_from_score(risk_score),
                    "anomaly_score": round(anom, 2),
                    "is_behavioral_anomaly": True,
                    "summary": (
                        f"Anomalous off-hours SSH login for '{row['user']}' on {row['host']} "
                        f"from {row['src_ip']} at {ts.strftime('%H:%M UTC')} "
                        f"(Isolation Forest anomaly={anom:.1f}/100, entropy={row['ip_entropy']:.2f})."
                    ),
                    "indicators": {
                        "login_hour_utc": float(row["login_hour"]),
                        "failure_velocity": float(row["failure_velocity"]),
                        "ip_entropy": float(row["ip_entropy"]),
                        "anomaly_score": round(anom, 2),
                        "auth_method": str(row["auth_method"]),
                    },
                    "raw_log": str(row["raw_log"]),
                }
            )

    return alerts


def correlate_kill_chains(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Correlate cross-domain alerts into multi-stage kill-chain campaigns."""
    if not alerts:
        return []

    ordered = sorted(alerts, key=lambda a: a["timestamp"])
    campaigns: list[dict[str, Any]] = []
    window = timedelta(hours=3)

    # Pattern 1: ClickFix (T1204.002) -> Post-ClickFix C2 Beacon (T1071.001) (+ optional T1567 DLP)
    clickfix_alerts = [a for a in ordered if a["mitre_id"] == "T1204.002"]
    c2_alerts = [a for a in ordered if a["mitre_id"] == "T1071.001"]
    dlp_alerts = [a for a in ordered if a["mitre_id"] == "T1567"]

    for cf in clickfix_alerts:
        linked: list[dict[str, Any]] = [cf]
        for c2 in c2_alerts:
            if (
                abs(c2["timestamp"] - cf["timestamp"]) <= window
                or c2["user"] == cf["user"]
                or c2["host"] == cf["host"]
            ):
                linked.append(c2)
        for dlp in dlp_alerts:
            if abs(dlp["timestamp"] - cf["timestamp"]) <= window and dlp["user"] == cf["user"]:
                linked.append(dlp)

        if len({a["mitre_id"] for a in linked}) >= 2:
            campaigns.append(
                _build_campaign_record(
                    name="Endpoint ClickFix-to-C2 Execution Kill-Chain",
                    linked_alerts=linked,
                )
            )

    # Pattern 2: Phishing (T1566.002) -> SSH Brute Force (T1110.001) / Anomalous Login (T1078)
    phish_alerts = [a for a in ordered if a["mitre_id"] == "T1566.002"]
    cred_alerts = [a for a in ordered if a["mitre_id"] in ("T1110.001", "T1078")]

    if phish_alerts and cred_alerts:
        # Cluster latest phishing waves with temporally adjacent credential/takeover events.
        used_cred_ids: set[str] = set()
        for ph in phish_alerts:
            linked = [ph]
            for cr in cred_alerts:
                if cr["alert_id"] in used_cred_ids:
                    continue
                if abs(cr["timestamp"] - ph["timestamp"]) <= timedelta(hours=18):
                    linked.append(cr)
                    used_cred_ids.add(cr["alert_id"])
            if len({a["mitre_id"] for a in linked}) >= 2:
                campaigns.append(
                    _build_campaign_record(
                        name="Credential Phishing-to-SSH Intrusion Kill-Chain",
                        linked_alerts=linked,
                    )
                )

    # Fallback: if there are multiple uncorrelated T1110.001 + T1078 without matching phish window
    if not campaigns and len({a["mitre_id"] for a in ordered}) >= 2:
        campaigns.append(
            _build_campaign_record(
                name="Cross-Domain Multi-Vector Intrusion Campaign",
                linked_alerts=ordered,
            )
        )

    # Deduplicate identical alert-set campaigns and sort by campaign_risk_score descending.
    seen_sigs: set[tuple[str, ...]] = set()
    unique_campaigns: list[dict[str, Any]] = []
    for camp in sorted(campaigns, key=lambda c: c["campaign_risk_score"], reverse=True):
        sig = tuple(sorted(camp["alert_ids"]))
        if sig not in seen_sigs:
            seen_sigs.add(sig)
            unique_campaigns.append(camp)
    return unique_campaigns


def _build_campaign_record(
    name: str, linked_alerts: list[dict[str, Any]]
) -> dict[str, Any]:
    """Construct a correlated campaign summary with elevated Campaign Risk Score."""
    ordered = sorted(linked_alerts, key=lambda a: a["timestamp"])
    mitre_chain: list[str] = []
    tactics: list[str] = []
    for a in ordered:
        if a["mitre_id"] not in mitre_chain:
            mitre_chain.append(a["mitre_id"])
        if a["tactic"] not in tactics:
            tactics.append(a["tactic"])

    base_max = max(int(a["risk_score"]) for a in ordered)
    elevated = min(100, base_max + 4 * max(len(mitre_chain) - 1, 1) + 2 * (len(ordered) - 1))
    if elevated <= base_max and base_max < 100:
        elevated = min(100, base_max + 5)

    hosts = sorted({a["host"] for a in ordered if a["host"]})
    users = sorted({a["user"] for a in ordered if a["user"]})
    ips = sorted({ip for a in ordered for ip in (a["src_ip"], a["dst_ip"]) if ip})
    domains = sorted({a["domain"] for a in ordered if a["domain"] and a["domain"] != "local-file"})

    return {
        "campaign_id": _stable_id("KCC", name, *(a["alert_id"] for a in ordered)),
        "campaign_name": name,
        "stages": mitre_chain,
        "stage_chain_display": " -> ".join(mitre_chain),
        "tactics": tactics,
        "alert_count": len(ordered),
        "alert_ids": [a["alert_id"] for a in ordered],
        "base_max_risk": base_max,
        "campaign_risk_score": elevated,
        "severity": _severity_from_score(elevated),
        "start_time": ordered[0]["timestamp_iso"],
        "end_time": ordered[-1]["timestamp_iso"],
        "affected_hosts": hosts,
        "affected_users": users,
        "iocs_ips": ips,
        "iocs_domains": domains,
        "narrative": (
            f"Linked {len(ordered)} cross-domain alerts across {len(mitre_chain)} MITRE stages "
            f"({' -> '.join(mitre_chain)}), elevating risk from {base_max} to {elevated}/100."
        ),
    }


def generate_soar_containment(alert: dict[str, Any]) -> dict[str, Any]:
    """Generate ufw/iptables commands, Cloudflare WAF JSON, and STIX 2.1 IOC bundle."""
    src_ip = str(alert.get("src_ip") or "").strip()
    dst_ip = str(alert.get("dst_ip") or "").strip()
    domain = str(alert.get("domain") or "").strip()
    url = str(alert.get("url") or "").strip()
    user = str(alert.get("user") or "").strip()
    mitre_id = str(alert.get("mitre_id", "T1566.002"))
    mitre_tech = str(alert.get("mitre_technique", ""))

    target_ip = src_ip or dst_ip or "198.51.100.77"

    # 1. Linux Host Firewall (ufw & iptables) Commands
    fw_lines = [
        f"# Active Containment for {alert['alert_id']} ({mitre_id})",
    ]
    if src_ip:
        fw_lines.extend(
            [
                f"sudo ufw deny from {src_ip} to any comment 'PhishGuard SOAR {alert['alert_id']}'",
                f"sudo iptables -I INPUT 1 -s {src_ip} -j DROP",
            ]
        )
    if dst_ip:
        fw_lines.extend(
            [
                f"sudo ufw deny out to {dst_ip} comment 'Block C2 {alert['alert_id']}'",
                f"sudo iptables -I OUTPUT 1 -d {dst_ip} -j DROP",
            ]
        )
    if not src_ip and not dst_ip:
        fw_lines.append(
            f"# No direct IP IOC; enforce DNS sinkhole for domain '{domain or 'local-file'}'"
        )
    if mitre_id == "T1078" and user:
        fw_lines.extend(
            [
                f"sudo usermod -L {user} && sudo pkill -KILL -u {user}",
            ]
        )

    # 2. Cloudflare WAF Custom Rule JSON
    cf_clauses: list[str] = []
    if src_ip or dst_ip:
        cf_clauses.append(f"(ip.src eq {target_ip})")
    if domain and domain != "local-file":
        cf_clauses.append(f'(http.host eq "{domain}")')
    if url.startswith(("http://", "https://")):
        cf_clauses.append(f'(http.request.full_uri contains "{url[:80]}")')
    expression = " or ".join(cf_clauses) if cf_clauses else '(http.request.uri.path contains "/steal")'

    cloudflare_waf = {
        "description": f"AI PhishGuard SOAR Block - {alert['alert_id']} ({mitre_id})",
        "action": "block",
        "enabled": True,
        "expression": expression,
        "action_parameters": {
            "response": {
                "status_code": 403,
                "content_type": "application/json",
                "content": json.dumps(
                    {
                        "blocked_by": "AI PhishGuard SOAR",
                        "alert_id": alert["alert_id"],
                        "mitre_id": mitre_id,
                    }
                ),
            }
        },
    }

    # 3. STIX 2.1 IOC Bundle
    now_stix = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    bundle_id = f"bundle--{uuid.uuid5(uuid.NAMESPACE_URL, alert['alert_id'])}"
    ap_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_URL, mitre_id)}"
    objects: list[dict[str, Any]] = [
        {
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now_stix,
            "modified": now_stix,
            "name": mitre_tech,
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": mitre_id,
                }
            ],
        }
    ]

    patterns: list[tuple[str, str]] = []
    if src_ip:
        patterns.append(("malicious-src-ip", f"[ipv4-addr:value = '{src_ip}']"))
    if dst_ip:
        patterns.append(("c2-dst-ip", f"[ipv4-addr:value = '{dst_ip}']"))
    if domain and domain != "local-file":
        patterns.append(("malicious-domain", f"[domain-name:value = '{domain}']"))
    if url.startswith(("http://", "https://")):
        patterns.append(("malicious-url", f"[url:value = '{url}']"))

    if not patterns:
        patterns.append(("phishguard-event", f"[artifact:mime_type = 'text/html']"))

    for label, stix_pattern in patterns:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, f'{alert['alert_id']}:{label}')}"
        rel_id = f"relationship--{uuid.uuid5(uuid.NAMESPACE_URL, f'{ind_id}->{ap_id}')}"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind_id,
                "created": now_stix,
                "modified": now_stix,
                "name": f"{alert['category']} IOC ({label})",
                "pattern": stix_pattern,
                "pattern_type": "stix",
                "valid_from": now_stix,
                "labels": ["malicious-activity", alert["category"].lower()],
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": rel_id,
                "created": now_stix,
                "modified": now_stix,
                "relationship_type": "indicates",
                "source_ref": ind_id,
                "target_ref": ap_id,
            }
        )

    stix_bundle = {
        "type": "bundle",
        "id": bundle_id,
        "objects": objects,
    }

    return {
        "ufw_iptables": "\n".join(fw_lines),
        "cloudflare_waf": cloudflare_waf,
        "stix_bundle": stix_bundle,
    }


def load_triage_states(path: Path = DEFAULT_TRIAGE_STATE_PATH) -> dict[str, dict[str, Any]]:
    """Load persistent analyst triage statuses from triage_state.json."""
    if not path.exists():
        return {}
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def update_triage_state(
    alert_id: str,
    status: str,
    analyst_note: str = "",
    path: Path = DEFAULT_TRIAGE_STATE_PATH,
) -> dict[str, dict[str, Any]]:
    """Persist an analyst triage status and note for a specific alert_id."""
    states = load_triage_states(path)
    states[alert_id] = {
        "status": status,
        "analyst_note": analyst_note,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    path.write_text(json.dumps(states, indent=2), encoding="utf-8")
    return states


def run_soc_pipeline(
    threat_log_path: Path = DEFAULT_THREAT_LOG_PATH,
    auth_log_path: Path = DEFAULT_AUTH_LOG_PATH,
    triage_state_path: Path = DEFAULT_TRIAGE_STATE_PATH,
) -> dict[str, Any]:
    """Execute end-to-end ingestion, Isolation Forest scoring, correlation, and triage join."""
    browser_alerts = parse_browser_threats(threat_log_path)
    ssh_df, c2_alerts, _ = parse_auth_and_endpoint_logs(auth_log_path)
    scored_ssh_df = run_behavioral_anomaly_detector(ssh_df)
    ssh_alerts = _build_ssh_alerts(scored_ssh_df)

    all_alerts = browser_alerts + ssh_alerts + c2_alerts
    triage_states = load_triage_states(triage_state_path)

    for alert in all_alerts:
        triage = triage_states.get(alert["alert_id"], {})
        alert["triage_status"] = triage.get("status", "OPEN")
        alert["analyst_note"] = triage.get("analyst_note", "")

    all_alerts.sort(key=lambda a: (a["timestamp"], a["risk_score"]), reverse=True)
    campaigns = correlate_kill_chains(all_alerts)

    mitre_counts = dict(Counter(a["mitre_id"] for a in all_alerts))
    severity_counts = dict(Counter(a["severity"] for a in all_alerts))

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "alerts": all_alerts,
        "campaigns": campaigns,
        "scored_ssh_df": scored_ssh_df,
        "kpis": {
            "total_alerts": len(all_alerts),
            "critical_high_alerts": sum(
                1 for a in all_alerts if a["severity"] in ("CRITICAL", "HIGH")
            ),
            "correlated_campaigns": len(campaigns),
            "behavioral_anomalies": sum(
                1 for a in all_alerts if a["is_behavioral_anomaly"]
            ),
            "contained_alerts": sum(
                1 for a in all_alerts if a["triage_status"] == "CONTAINED"
            ),
            "open_alerts": sum(1 for a in all_alerts if a["triage_status"] == "OPEN"),
            "max_campaign_risk": max(
                (c["campaign_risk_score"] for c in campaigns),
                default=max((a["risk_score"] for a in all_alerts), default=0),
            ),
        },
        "mitre_counts": mitre_counts,
        "severity_counts": severity_counts,
    }


def _latin1_safe(text: str) -> str:
    """Normalize Unicode punctuation so fpdf2 built-in fonts never raise encoding errors."""
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2192": "->",
        "\u2022": "*",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
    out = str(text)
    for src, dst in replacements.items():
        out = out.replace(src, dst)
    return out.encode("latin-1", errors="replace").decode("latin-1")


def generate_markdown_report(analysis: dict[str, Any]) -> str:
    """Render a Tier-1 SOC Incident Report in Markdown."""
    kpis = analysis["kpis"]
    lines = [
        "# Tier-1 Autonomous SOC Incident Report",
        f"- **Generated At (UTC):** {analysis['generated_at']}",
        f"- **Total Alerts:** {kpis['total_alerts']}",
        f"- **Critical / High Threats:** {kpis['critical_high_alerts']}",
        f"- **Correlated Kill-Chains:** {kpis['correlated_campaigns']}",
        f"- **Behavioral Anomalies (Isolation Forest):** {kpis['behavioral_anomalies']}",
        f"- **Max Campaign Risk Score:** {kpis['max_campaign_risk']} / 100",
        "",
        "## Correlated Multi-Stage Kill-Chains",
    ]

    if not analysis["campaigns"]:
        lines.append("No multi-stage correlated campaigns detected.")
    else:
        for camp in analysis["campaigns"]:
            lines.extend(
                [
                    f"### {camp['campaign_id']} - {camp['campaign_name']}",
                    f"- **Stages:** `{camp['stage_chain_display']}`",
                    f"- **Campaign Risk Score:** {camp['campaign_risk_score']} / 100 ({camp['severity']})",
                    f"- **Affected Hosts:** {', '.join(camp['affected_hosts']) or 'N/A'}",
                    f"- **Affected Users:** {', '.join(camp['affected_users']) or 'N/A'}",
                    f"- **Narrative:** {camp['narrative']}",
                    "",
                ]
            )

    lines.append("## Prioritized Alert Queue")
    for alert in analysis["alerts"][:15]:
        soar = generate_soar_containment(alert)
        lines.extend(
            [
                f"### [{alert['severity']}] {alert['alert_id']} - {alert['mitre_technique']}",
                f"- **Timestamp:** {alert['timestamp_iso']}",
                f"- **Source:** {alert['source']} | **Status:** {alert['triage_status']}",
                f"- **Host / User:** {alert['host']} / {alert['user']}",
                f"- **Summary:** {alert['summary']}",
                "```bash",
                soar["ufw_iptables"],
                "```",
                "",
            ]
        )
    return "\n".join(lines)


def generate_pdf_report(analysis: dict[str, Any]) -> bytes:
    """Render a Tier-1 SOC Incident Report as PDF bytes using fpdf2."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def write_line(text: str, height: float = 6.0, bold: bool = False, size: int = 10) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B" if bold else "", size)
        pdf.multi_cell(pdf.epw, height, _latin1_safe(text), new_x="LMARGIN", new_y="NEXT")

    write_line("Tier-1 Autonomous SOC Incident Report", height=9.0, bold=True, size=16)

    kpis = analysis["kpis"]
    write_line(f"Generated (UTC): {analysis['generated_at']}", height=6.0, size=10)
    write_line(
        (
            f"Alerts: {kpis['total_alerts']} | Crit/High: {kpis['critical_high_alerts']} | "
            f"Kill-Chains: {kpis['correlated_campaigns']} | Behavioral Anomalies: {kpis['behavioral_anomalies']} | "
            f"Max Risk: {kpis['max_campaign_risk']}/100"
        ),
        height=6.0,
        size=10,
    )
    pdf.ln(4)

    write_line("Correlated Attack Kill-Chains", height=8.0, bold=True, size=13)
    if not analysis["campaigns"]:
        write_line("No correlated multi-stage campaigns detected.", height=6.0, size=10)
    else:
        for camp in analysis["campaigns"]:
            write_line(
                f"[{camp['severity']} {camp['campaign_risk_score']}/100] "
                f"{camp['campaign_id']}: {camp['campaign_name']} ({camp['stage_chain_display']})",
                height=6.0,
                bold=True,
                size=10,
            )
            write_line(camp["narrative"], height=5.0, size=9)
            pdf.ln(2)

    pdf.ln(3)
    write_line("Top Prioritized Alerts & SOAR Remediation", height=8.0, bold=True, size=13)

    for alert in analysis["alerts"][:12]:
        write_line(
            f"[{alert['severity']} {alert['risk_score']}/100] {alert['alert_id']} | "
            f"{alert['mitre_technique']} | Status: {alert['triage_status']}",
            height=6.0,
            bold=True,
            size=10,
        )
        write_line(
            f"Source: {alert['source']} | Host: {alert['host']} | User: {alert['user']} | {alert['summary']}",
            height=5.0,
            size=9,
        )
        pdf.ln(1.5)

    output = pdf.output()
    return bytes(output) if isinstance(output, (bytes, bytearray)) else str(output).encode("latin-1")

