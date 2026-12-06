"""Telemetry generator for Project 2 Autonomous SOC & Cross-Domain Kill-Chain SOAR.

Generates realistic Linux SSH authentication and endpoint beacon logs in
`sample_auth.log` while preserving live reads from `../shared_logs/threat_logs.json`:
- Business-hours normal SSH logins (healthy baseline for Isolation Forest)
- Rapid SSH brute-force burst (T1110.001)
- Low-and-slow off-hours anomalous login bypassing static thresholds (T1078)
- Simulated post-ClickFix outbound C2 beacon (T1071.001)

Also exposes `simulate_multi_stage_attack()` for the SOC console to inject a
fresh correlated cross-domain attack sequence on demand.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PROJECT_DIR = Path(__file__).resolve().parent
REPO_ROOT = PROJECT_DIR.parent
DEFAULT_AUTH_LOG = PROJECT_DIR / "sample_auth.log"
SHARED_THREAT_LOGS = REPO_ROOT / "shared_logs" / "threat_logs.json"

NORMAL_USERS = ("alice", "bob", "devops", "sre-admin", "ci-runner")
NORMAL_HOSTS = ("prod-bastion-01", "app-node-02", "ws-eng-04")
NORMAL_IPS = ("10.24.12.14", "10.24.12.22", "10.24.14.8", "10.24.16.19")


def _fmt_syslog_ts(dt: datetime) -> str:
    """Format a UTC datetime as ISO-8601 syslog timestamp for deterministic parsing."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_live_threat_logs(path: Path = SHARED_THREAT_LOGS) -> list[dict[str, Any]]:
    """Safely read existing live browser alerts from ../shared_logs/threat_logs.json."""
    if not path.exists():
        return []
    raw = path.read_text(encoding="utf-8").strip()
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except json.JSONDecodeError:
        return []


def _build_baseline_lines(base_day: datetime, seed: int = 42) -> list[str]:
    """Generate normal business-hour SSH login events for behavioral baseline."""
    rng = random.Random(seed)
    lines: list[str] = []
    # Spread 42 normal logins across 09:00-17:30 UTC over the past 2 days.
    for i in range(42):
        day_offset = i // 21
        hour = rng.randint(9, 17)
        minute = rng.randint(0, 59)
        second = rng.randint(0, 59)
        ts = (base_day - timedelta(days=1 - day_offset)).replace(
            hour=hour, minute=minute, second=second, microsecond=0
        )
        host = NORMAL_HOSTS[i % len(NORMAL_HOSTS)]
        user = NORMAL_USERS[i % len(NORMAL_USERS)]
        ip = NORMAL_IPS[i % len(NORMAL_IPS)]
        port = rng.randint(41000, 61000)
        pid = 1200 + i * 7
        lines.append(
            f"{_fmt_syslog_ts(ts)} {host} sshd[{pid}]: "
            f"Accepted publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:corpKey{i:02d}"
        )
    return lines


def _build_brute_force_lines(
    start_ts: datetime,
    attacker_ip: str = "185.220.101.47",
    target_host: str = "prod-bastion-01",
    target_user: str = "admin",
) -> list[str]:
    """Generate a rapid SSH brute-force burst (MITRE T1110.001)."""
    lines: list[str] = []
    users_tried = ["root", "ubuntu", "admin", "postgres", "oracle", target_user]
    for i in range(18):
        ts = start_ts + timedelta(seconds=i * 2)
        tried = users_tried[i % len(users_tried)]
        prefix = "invalid user " if tried not in ("root", target_user) else ""
        pid = 4100 + i
        lines.append(
            f"{_fmt_syslog_ts(ts)} {target_host} sshd[{pid}]: "
            f"Failed password for {prefix}{tried} from {attacker_ip} port {50100 + i} ssh2"
        )
    return lines


def _build_low_and_slow_lines(
    day_ref: datetime,
    attacker_ip: str = "91.132.147.88",
    target_host: str = "prod-bastion-01",
    target_user: str = "svc-deploy",
) -> list[str]:
    """Generate a low-and-slow off-hours anomalous valid login (MITRE T1078)."""
    # 03:14 - 03:21 UTC with only 1 prior failure (stays below static 5-fail thresholds).
    t0 = day_ref.replace(hour=3, minute=14, second=12, microsecond=0)
    t1 = day_ref.replace(hour=3, minute=21, second=48, microsecond=0)
    return [
        (
            f"{_fmt_syslog_ts(t0)} {target_host} sshd[5901]: "
            f"Failed password for {target_user} from {attacker_ip} port 54312 ssh2"
        ),
        (
            f"{_fmt_syslog_ts(t1)} {target_host} sshd[5918]: "
            f"Accepted password for {target_user} from {attacker_ip} port 54399 ssh2"
        ),
    ]


def _build_c2_beacon_lines(
    start_ts: datetime,
    host: str = "ws-eng-04",
    user: str = "alice",
    c2_ip: str = "198.51.100.77",
    c2_domain: str = "evil-c2.example.com",
) -> list[str]:
    """Generate simulated post-ClickFix outbound C2 beacon telemetry (MITRE T1071.001)."""
    lines: list[str] = []
    for i in range(3):
        ts = start_ts + timedelta(seconds=i * 30)
        lines.append(
            f"{_fmt_syslog_ts(ts)} {host} phishguard-edr[{6200 + i}]: "
            f"OUTBOUND_C2_BEACON user={user} process=powershell.exe "
            f"dst_ip={c2_ip} dst_port=443 dst_domain={c2_domain} "
            f"bytes_out={420 + i * 32} trigger=post_clickfix_clipboard"
        )
    return lines


def seed_auth_log(
    output_path: Path = DEFAULT_AUTH_LOG,
    reference_time: datetime | None = None,
) -> dict[str, Any]:
    """Generate a complete baseline + multi-attack sample_auth.log without altering threat_logs.json."""
    now = (reference_time or datetime.now(timezone.utc)).replace(microsecond=0)

    # Align post-ClickFix C2 beacon close to latest ClickFix timestamp if present.
    live_logs = read_live_threat_logs()
    clickfix_ts = now - timedelta(minutes=6)
    for entry in reversed(live_logs):
        if entry.get("threat_category") == "CLICKFIX_CLIPBOARD_HIJACK" or "T1204.002" in str(
            entry.get("mitre_technique", "")
        ):
            try:
                clickfix_ts = datetime.fromisoformat(
                    str(entry["timestamp"]).replace("Z", "+00:00")
                )
            except ValueError:
                pass
            break

    # Align brute force near latest phishing alert if present.
    phish_ts = now - timedelta(minutes=12)
    for entry in reversed(live_logs):
        if entry.get("threat_category") == "PHISHING_URL_DOM" or "T1566.002" in str(
            entry.get("mitre_technique", "")
        ):
            try:
                phish_ts = datetime.fromisoformat(
                    str(entry["timestamp"]).replace("Z", "+00:00")
                )
            except ValueError:
                pass
            break

    lines: list[str] = []
    lines.extend(_build_baseline_lines(now))
    lines.extend(_build_brute_force_lines(phish_ts + timedelta(minutes=2)))
    lines.extend(_build_low_and_slow_lines(now))
    lines.extend(_build_c2_beacon_lines(clickfix_ts + timedelta(seconds=45)))

    lines.sort()
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return {
        "auth_log_path": str(output_path),
        "auth_log_lines": len(lines),
        "live_browser_alerts_preserved": len(live_logs),
    }


def simulate_multi_stage_attack(
    auth_log_path: Path = DEFAULT_AUTH_LOG,
    threat_log_path: Path = SHARED_THREAT_LOGS,
) -> dict[str, Any]:
    """Append a live cross-domain multi-stage campaign for interactive SOC demos."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    campaign_tag = now.strftime("%H%M%S")

    # 1. Append live browser vector events (ClickFix + Phishing) to shared_logs/threat_logs.json.
    existing_threats = read_live_threat_logs(threat_log_path)
    new_browser_events = [
        {
            "timestamp": (now - timedelta(seconds=90)).isoformat(),
            "threat_category": "PHISHING_URL_DOM",
            "url": f"https://sso-corp-auth-{campaign_tag}.example.com/login",
            "domain": f"sso-corp-auth-{campaign_tag}.example.com",
            "risk_score": 96,
            "mitre_id": "T1566.002",
            "mitre_technique": "T1566.002 - Spearphishing Link",
            "indicators": {
                "ml_phishing_probability": 0.99,
                "hasPasswordField": True,
                "externalFormAction": True,
                "hiddenIframes": 1,
                "urgencyHits": 4,
                "targetUser": "alice",
                "reasons": [
                    "Simulated multi-stage spearphishing credential portal targeting corporate SSO.",
                    "Form submits credentials to an unverified external harvester.",
                ],
            },
        },
        {
            "timestamp": (now - timedelta(seconds=45)).isoformat(),
            "threat_category": "CLICKFIX_CLIPBOARD_HIJACK",
            "url": f"https://human-verify-{campaign_tag}.example.com/captcha",
            "domain": f"human-verify-{campaign_tag}.example.com",
            "risk_score": 95,
            "mitre_id": "T1204.002",
            "mitre_technique": "T1204.002 - User Execution: Malicious File",
            "indicators": {
                "matchedSignatures": ["powershell", "curl", "IEX"],
                "clipboardOverwrittenWith": "BLOCKED BY AI PHISHGUARD",
                "targetHost": "ws-eng-04",
                "targetUser": "alice",
                "reasons": [
                    "Simulated ClickFix fake CAPTCHA attempted PowerShell + curl IEX clipboard hijack.",
                ],
            },
        },
    ]
    threat_log_path.parent.mkdir(parents=True, exist_ok=True)
    threat_log_path.write_text(
        json.dumps(existing_threats + new_browser_events, indent=2),
        encoding="utf-8",
    )

    # 2. Append correlated SSH brute force, off-hours valid login, and C2 beacon to sample_auth.log.
    new_auth_lines = (
        _build_brute_force_lines(
            now - timedelta(seconds=35),
            attacker_ip="185.220.101.99",
            target_host="prod-bastion-01",
            target_user="alice",
        )
        + _build_low_and_slow_lines(
            now,
            attacker_ip="45.155.205.91",
            target_host="prod-bastion-01",
            target_user="alice",
        )
        + _build_c2_beacon_lines(
            now - timedelta(seconds=15),
            host="ws-eng-04",
            user="alice",
            c2_ip="203.0.113.88",
            c2_domain=f"c2-stage-{campaign_tag}.example.com",
        )
    )

    existing_auth = (
        auth_log_path.read_text(encoding="utf-8").splitlines()
        if auth_log_path.exists()
        else []
    )
    combined = sorted(existing_auth + new_auth_lines)
    auth_log_path.write_text("\n".join(combined) + "\n", encoding="utf-8")

    return {
        "campaign_tag": campaign_tag,
        "browser_alerts_added": len(new_browser_events),
        "auth_events_added": len(new_auth_lines),
    }


def main() -> None:
    """CLI entrypoint to seed sample_auth.log while reporting live threat log counts."""
    parser = argparse.ArgumentParser(
        description="Generate endpoint and Linux SSH logs for AI SOC Triage."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_AUTH_LOG,
        help="Output path for sample_auth.log",
    )
    parser.add_argument(
        "--simulate-attack",
        action="store_true",
        help="Also append a fresh multi-stage attack campaign.",
    )
    args = parser.parse_args()

    summary = seed_auth_log(output_path=args.output)
    print(
        f"Seeded {summary['auth_log_lines']} log lines into {summary['auth_log_path']} "
        f"(preserved {summary['live_browser_alerts_preserved']} live alerts in {SHARED_THREAT_LOGS})."
    )
    if args.simulate_attack:
        sim = simulate_multi_stage_attack(auth_log_path=args.output)
        print(f"Injected multi-stage attack campaign {sim['campaign_tag']}: {sim}")


if __name__ == "__main__":
    main()

