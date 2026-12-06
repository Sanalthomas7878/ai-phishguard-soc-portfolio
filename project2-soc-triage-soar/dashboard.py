"""Autonomous AI-Driven SOC & Cross-Domain Kill-Chain SOAR Console.

Streamlit + Plotly dark-mode SOC console consuming:
- Live multi-vector browser alerts from ../shared_logs/threat_logs.json
- Endpoint & Linux SSH logs from sample_auth.log
- Isolation Forest anomaly detection, Kill-Chain correlation, and SOAR playbooks
  from soc_engine.py
"""

from __future__ import annotations

import json

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from log_generator import seed_auth_log, simulate_multi_stage_attack
from soc_engine import (
    DEFAULT_AUTH_LOG_PATH,
    DEFAULT_THREAT_LOG_PATH,
    generate_markdown_report,
    generate_pdf_report,
    generate_soar_containment,
    run_soc_pipeline,
    update_triage_state,
)

st.set_page_config(
    page_title="AI SOC Triage & Kill-Chain SOAR",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

SOC_CSS = """
<style>
  .stApp {
    background-color: #090d16;
    color: #f1f5f9;
  }
  [data-testid="stMetric"] {
    background: linear-gradient(145deg, #111827, #0f172a);
    border: 1px solid #1e293b;
    border-radius: 12px;
    padding: 14px 16px;
  }
  .soc-banner {
    background: linear-gradient(90deg, #0f172a 0%, #1e1b4b 55%, #0f172a 100%);
    border: 1px solid #334155;
    border-radius: 14px;
    padding: 18px 22px;
    margin-bottom: 16px;
  }
  .soc-title {
    font-size: 24px;
    font-weight: 800;
    color: #f8fafc;
    margin: 0 0 4px 0;
  }
  .soc-subtitle {
    font-size: 13px;
    color: #94a3b8;
    margin: 0;
  }
  .campaign-card {
    background: #111827;
    border: 1px solid #334155;
    border-left: 5px solid #ef4444;
    border-radius: 10px;
    padding: 14px 16px;
    margin-bottom: 10px;
  }
  .campaign-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-weight: 700;
    color: #f8fafc;
    margin-bottom: 6px;
  }
  .chain-pill {
    display: inline-block;
    background: #450a0a;
    color: #fecaca;
    border: 1px solid #dc2626;
    border-radius: 6px;
    padding: 2px 8px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    margin-right: 8px;
  }
</style>
"""
st.markdown(SOC_CSS, unsafe_allow_html=True)


def _ensure_initial_auth_log() -> None:
    """Seed sample_auth.log automatically if it does not exist yet."""
    if not DEFAULT_AUTH_LOG_PATH.exists():
        seed_auth_log(DEFAULT_AUTH_LOG_PATH)


def main() -> None:
    _ensure_initial_auth_log()

    st.markdown(
        """
        <div class="soc-banner">
          <div class="soc-title">Autonomous AI-Driven SOC &amp; Cross-Domain Kill-Chain SOAR</div>
          <div class="soc-subtitle">
            Live Multi-Vector Telemetry (PhishGuard Browser Sensor + Linux SSH / EDR) ·
            Isolation Forest Behavioral ML · Active SOAR Containment
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Sidebar controls & actions
    with st.sidebar:
        st.header("SOC Operations Control")
        if st.button("🚨 Simulate Multi-Stage Attack", type="primary", use_container_width=True):
            sim = simulate_multi_stage_attack()
            st.success(
                f"Injected campaign {sim['campaign_tag']}: "
                f"+{sim['browser_alerts_added']} browser & +{sim['auth_events_added']} host/SSH events."
            )

        if st.button("🔄 Refresh Telemetry", use_container_width=True):
            st.rerun()

        st.divider()
        st.subheader("Telemetry Sources")
        st.caption(f"Browser Threat Log: `{DEFAULT_THREAT_LOG_PATH.name}`")
        st.caption(f"Host / SSH Log: `{DEFAULT_AUTH_LOG_PATH.name}`")

    analysis = run_soc_pipeline()
    alerts = analysis["alerts"]
    campaigns = analysis["campaigns"]
    kpis = analysis["kpis"]
    ssh_df = analysis["scored_ssh_df"]

    # Sidebar filters (populated from loaded telemetry)
    with st.sidebar:
        st.divider()
        st.subheader("Queue Filters")
        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        selected_severities = st.multiselect(
            "Severity", severities, default=severities
        )
        mitre_options = sorted({a["mitre_id"] for a in alerts})
        selected_mitres = st.multiselect(
            "MITRE ATT&CK Technique", mitre_options, default=mitre_options
        )
        triage_options = ["OPEN", "INVESTIGATING", "CONTAINED", "ESCALATED", "FALSE_POSITIVE"]
        selected_triage = st.multiselect(
            "Triage Status", triage_options, default=triage_options
        )

        st.divider()
        st.subheader("Tier-1 Incident Reports")
        md_report = generate_markdown_report(analysis)
        pdf_report = generate_pdf_report(analysis)
        st.download_button(
            "⬇️ Download Report (.md)",
            data=md_report,
            file_name="soc_tier1_incident_report.md",
            mime="text/markdown",
            use_container_width=True,
        )
        st.download_button(
            "⬇️ Download Report (.pdf)",
            data=pdf_report,
            file_name="soc_tier1_incident_report.pdf",
            mime="application/pdf",
            use_container_width=True,
        )

    # Top KPI Metrics Row
    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("Total Alerts", kpis["total_alerts"])
    c2.metric("Critical / High", kpis["critical_high_alerts"])
    c3.metric("Correlated Kill-Chains", kpis["correlated_campaigns"])
    c4.metric("Behavioral Anomalies", kpis["behavioral_anomalies"])
    c5.metric("Open / Contained", f"{kpis['open_alerts']} / {kpis['contained_alerts']}")
    c6.metric("Max Campaign Risk", f"{kpis['max_campaign_risk']} / 100")

    # Section 1: Correlated Attack Kill-Chains
    st.subheader("Correlated Cross-Domain Attack Kill-Chains")
    if not campaigns:
        st.info("No multi-stage correlated attack chains detected yet.")
    else:
        for camp in campaigns:
            st.markdown(
                f"""
                <div class="campaign-card">
                  <div class="campaign-head">
                    <span>{camp['campaign_id']} · {camp['campaign_name']}</span>
                    <span style="color:#fca5a5;">Campaign Risk: {camp['campaign_risk_score']}/100 ({camp['severity']})</span>
                  </div>
                  <div style="margin-bottom:6px;">
                    <span class="chain-pill">{camp['stage_chain_display']}</span>
                    <span style="font-size:12px; color:#94a3b8;">
                      Hosts: {', '.join(camp['affected_hosts']) or 'N/A'} |
                      Users: {', '.join(camp['affected_users']) or 'N/A'} |
                      Alerts Linked: {camp['alert_count']}
                    </span>
                  </div>
                  <div style="font-size:13px; color:#cbd5e1;">{camp['narrative']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Section 2: MITRE ATT&CK & Isolation Forest Anomaly Visualizations
    st.subheader("MITRE ATT&CK Coverage & Behavioral Anomaly Telemetry")
    viz_col1, viz_col2 = st.columns(2)

    with viz_col1:
        if alerts:
            alert_df = pd.DataFrame(alerts)
            mitre_summary = (
                alert_df.groupby(["mitre_id", "tactic", "severity"], as_index=False)
                .size()
                .rename(columns={"size": "count"})
            )
            fig_mitre = px.bar(
                mitre_summary,
                x="mitre_id",
                y="count",
                color="severity",
                hover_data=["tactic"],
                title="Alert Distribution by MITRE ATT&CK Technique",
                color_discrete_map={
                    "CRITICAL": "#ef4444",
                    "HIGH": "#f97316",
                    "MEDIUM": "#eab308",
                    "LOW": "#22c55e",
                },
                template="plotly_dark",
            )
            fig_mitre.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#0f172a",
                margin=dict(l=20, r=20, t=44, b=20),
                xaxis_title="MITRE Technique ID",
                yaxis_title="Alert Count",
            )
            st.plotly_chart(fig_mitre, use_container_width=True)
        else:
            st.info("No alerts available for MITRE visualization.")

    with viz_col2:
        if not ssh_df.empty:
            plot_ssh = ssh_df.copy()
            plot_ssh["Classification"] = plot_ssh["is_behavioral_anomaly"].map(
                {True: "Behavioral Anomaly (IF)", False: "Baseline / Normal"}
            )
            fig_anom = px.scatter(
                plot_ssh,
                x="login_hour",
                y="anomaly_score",
                color="Classification",
                size="ip_entropy",
                symbol="status",
                hover_data=["user", "src_ip", "host", "failure_velocity"],
                title="Isolation Forest Behavioral Anomaly Scores (SSH)",
                color_discrete_map={
                    "Behavioral Anomaly (IF)": "#ef4444",
                    "Baseline / Normal": "#38bdf8",
                },
                template="plotly_dark",
            )
            fig_anom.add_hline(
                y=60,
                line_dash="dash",
                line_color="#f59e0b",
                annotation_text="Anomaly Threshold (60)",
            )
            fig_anom.update_layout(
                paper_bgcolor="#111827",
                plot_bgcolor="#0f172a",
                margin=dict(l=20, r=20, t=44, b=20),
                xaxis_title="Login Hour (UTC)",
                yaxis_title="Isolation Forest Anomaly Score (0-100)",
            )
            st.plotly_chart(fig_anom, use_container_width=True)
        else:
            st.info("No SSH behavioral telemetry available.")

    # Cross-Domain Timeline
    if alerts:
        tl_df = pd.DataFrame(alerts)
        fig_tl = px.scatter(
            tl_df,
            x="timestamp",
            y="mitre_id",
            color="source",
            size="risk_score",
            hover_data=["alert_id", "severity", "host", "user", "summary"],
            title="Cross-Domain Attack Timeline (Browser Sensor vs Host/SSH/EDR)",
            template="plotly_dark",
        )
        fig_tl.update_layout(
            paper_bgcolor="#111827",
            plot_bgcolor="#0f172a",
            height=290,
            margin=dict(l=20, r=20, t=44, b=20),
            xaxis_title="Timestamp (UTC)",
            yaxis_title="MITRE ATT&CK ID",
        )
        st.plotly_chart(fig_tl, use_container_width=True)

    # Section 3: Interactive Alert Investigation & SOAR Containment Queue
    st.subheader("Interactive Alert Investigation & Active SOAR Containment Queue")

    filtered_alerts = [
        a
        for a in alerts
        if a["severity"] in selected_severities
        and a["mitre_id"] in selected_mitres
        and a["triage_status"] in selected_triage
    ]

    if not filtered_alerts:
        st.warning("No alerts match the current sidebar filters.")
        return

    queue_rows = [
        {
            "Alert ID": a["alert_id"],
            "Time (UTC)": a["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
            "Severity": a["severity"],
            "Risk": a["risk_score"],
            "MITRE": a["mitre_id"],
            "Category": a["category"],
            "Source": a["source"],
            "Host": a["host"],
            "User": a["user"],
            "Triage": a["triage_status"],
        }
        for a in filtered_alerts
    ]
    st.dataframe(pd.DataFrame(queue_rows), use_container_width=True, hide_index=True)

    alert_labels = {
        a["alert_id"]: (
            f"[{a['severity']} {a['risk_score']}] {a['alert_id']} | "
            f"{a['mitre_technique']} ({a['triage_status']})"
        )
        for a in filtered_alerts
    }
    selected_id = st.selectbox(
        "Select Alert to Investigate & Remediate",
        options=list(alert_labels.keys()),
        format_func=lambda aid: alert_labels[aid],
    )
    selected_alert = next(a for a in filtered_alerts if a["alert_id"] == selected_id)
    soar_artifacts = generate_soar_containment(selected_alert)

    inv_col, soar_col = st.columns([1, 1.15])

    with inv_col:
        st.markdown("#### Alert Investigation & Persistent Triage")
        st.write(f"**Summary:** {selected_alert['summary']}")
        st.write(
            f"**MITRE Technique:** `{selected_alert['mitre_technique']}` · "
            f"**Tactic:** `{selected_alert['tactic']}`"
        )
        st.write(
            f"**Host:** `{selected_alert['host']}` · "
            f"**User:** `{selected_alert['user']}` · "
            f"**Src IP:** `{selected_alert['src_ip'] or 'N/A'}` · "
            f"**Dst IP:** `{selected_alert['dst_ip'] or 'N/A'}`"
        )
        if selected_alert["url"]:
            st.write(f"**Target URL:** `{selected_alert['url']}`")

        with st.expander("Parsed Indicators & Behavioral Features", expanded=True):
            st.json(selected_alert["indicators"])

        with st.expander("Raw Telemetry Payload"):
            st.code(selected_alert["raw_log"], language="text")

        with st.form(key=f"triage_form_{selected_alert['alert_id']}"):
            status_choices = [
                "OPEN",
                "INVESTIGATING",
                "CONTAINED",
                "ESCALATED",
                "FALSE_POSITIVE",
            ]
            current_idx = (
                status_choices.index(selected_alert["triage_status"])
                if selected_alert["triage_status"] in status_choices
                else 0
            )
            new_status = st.selectbox("Triage Status", status_choices, index=current_idx)
            analyst_note = st.text_area(
                "Analyst Triage Notes",
                value=selected_alert.get("analyst_note", ""),
                placeholder="Document containment actions, ticket ID, or verification notes...",
            )
            if st.form_submit_button("💾 Save Triage State", type="primary"):
                update_triage_state(
                    alert_id=selected_alert["alert_id"],
                    status=new_status,
                    analyst_note=analyst_note,
                )
                st.success(
                    f"Saved triage state '{new_status}' for {selected_alert['alert_id']} to triage_state.json."
                )
                st.rerun()

    with soar_col:
        st.markdown("#### Active SOAR Containment Playbooks")
        tab_fw, tab_cf, tab_stix = st.tabs(
            ["Firewall (ufw / iptables)", "Cloudflare WAF JSON", "STIX 2.1 IOC Bundle"]
        )
        with tab_fw:
            st.caption("Ready-to-execute Linux host & perimeter containment commands:")
            st.code(soar_artifacts["ufw_iptables"], language="bash")

        with tab_cf:
            st.caption("Cloudflare WAF Custom Rule JSON payload:")
            st.code(json.dumps(soar_artifacts["cloudflare_waf"], indent=2), language="json")

        with tab_stix:
            st.caption("STIX 2.1 Threat Intelligence IOC Bundle:")
            stix_json = json.dumps(soar_artifacts["stix_bundle"], indent=2)
            st.download_button(
                "⬇️ Download STIX 2.1 Bundle (.json)",
                data=stix_json,
                file_name=f"{selected_alert['alert_id']}_stix21_bundle.json",
                mime="application/json",
            )
            st.code(stix_json, language="json")


if __name__ == "__main__":
    main()

