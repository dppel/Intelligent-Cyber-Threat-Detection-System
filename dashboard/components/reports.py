import streamlit as st
import json
import pandas as pd
from datetime import datetime
from dashboard.theme import (
    COLOR_CYAN, COLOR_PINK, COLOR_ORANGE, COLOR_BORDER, COLOR_TEXT, COLOR_MUTED
)
from dashboard.data_service import DashboardDataService

def render_reports_tab(selected_ip: str):
    st.markdown('<h2 class="cyber-font cyber-glow-cyan">EXECUTIVE REPORTING & FORENSIC COMPILER</h2>', unsafe_allow_html=True)
    st.caption("C-Level Threat Intelligence Summaries, Compliance Reports & Incident Forensics Compilation")

    # 1. Report Configuration Bar
    c1, c2 = st.columns([1, 1])
    with c1:
        report_format = st.selectbox("REPORT FORMAT", ["Markdown Analyst Report", "JSON Forensic Dump", "Executive C-Level Summary"])
    with c2:
        include_shap = st.checkbox("Include Explainable AI (SHAP) attributions", value=True)

    st.markdown("---")

    # 2. Generate Report
    if report_format == "Markdown Analyst Report":
        st.markdown(f'<h4 class="cyber-font">SYNTHESIZING REPORT FOR HOST: <span style="color: {COLOR_CYAN}">{selected_ip}</span></h4>', unsafe_allow_html=True)
        report_data = DashboardDataService.generate_analyst_report(selected_ip)
        markdown_body = report_data.get('report_markdown', f"# Security Analyst Report for Host {selected_ip}\n\nNo records available.")

        st.markdown(markdown_body)

        st.download_button(
            label="📥 DOWNLOAD ANALYST REPORT (.MD)",
            data=markdown_body,
            file_name=f"soc_analyst_report_{selected_ip.replace('.', '_')}.md",
            mime="text/markdown"
        )

    elif report_format == "JSON Forensic Dump":
        st.markdown(f'<h4 class="cyber-font">FORENSIC TELEMETRY DUMP: {selected_ip}</h4>', unsafe_allow_html=True)
        fusion = DashboardDataService.get_host_fusion(selected_ip)
        adaptive = DashboardDataService.get_host_adaptive_risk(selected_ip)
        drift = DashboardDataService.get_host_behavioral_drift(selected_ip)
        shap = DashboardDataService.get_host_shap_attributions(selected_ip) if include_shap else {}

        forensic_bundle = {
            "metadata": {
                "generated_at": datetime.now().isoformat(),
                "target_host_ip": selected_ip,
                "platform": "Intelligent Cyber Threat Detection System - v3.0"
            },
            "intelligence_fusion": fusion,
            "adaptive_risk": adaptive,
            "behavioral_drift": drift,
            "explainability": shap
        }

        json_str = json.dumps(forensic_bundle, indent=2)
        st.json(forensic_bundle)

        st.download_button(
            label="📥 DOWNLOAD FORENSIC JSON BUNDLE",
            data=json_str,
            file_name=f"forensic_bundle_{selected_ip.replace('.', '_')}.json",
            mime="application/json"
        )

    else:
        # Executive C-Level Summary
        kpis = DashboardDataService.get_system_kpis()
        gov = DashboardDataService.get_governance_summary()
        threats = DashboardDataService.get_ranked_threats(limit=5)

        exec_summary = f"""# C-LEVEL EXECUTIVE CYBERSECURITY INTELLIGENCE BRIEFING
**Date:** {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}  
**System Posture:** {kpis['risk_status'].upper()}  
**Organizational Risk Index:** {kpis['strategic_risk_index']:.1f}%  
**Governance Framework:** {gov.get('governance_framework_state', 'Enforced')} (SOC-2, GDPR, NIST Compliant)

---

### EXECUTIVE SUMMARY
Over the rolling 24-hour evaluation cycle, the platform monitored **{kpis['total_logs']:,}** total telemetry events, identifying **{kpis['active_threats']}** persistent threat actor IPs with **{kpis['active_criticals']}** hosts classified under critical containment urgency.

The current Mean Time to Mitigate (MTTM) stands at **{kpis['mean_time_to_mitigate_mins']} minutes**, with an overall SLA mitigation resolution rate of **{kpis['mitigation_ratio']}%**.

### TOP PRIORITY THREAT ACTORS
| Host IP | Threat Score | Risk Tier | Active Rules Triggered |
|---|---|---|---|
"""
        for _, r in threats.iterrows():
            exec_summary += f"| {r['source_ip']} | {r['threat_score']:.1f} | {r['risk_tier']} | {r['rules_triggered']} rules |\n"

        st.markdown(exec_summary)

        st.download_button(
            label="📥 DOWNLOAD EXECUTIVE BRIEFING (.MD)",
            data=exec_summary,
            file_name="executive_cybersecurity_briefing.md",
            mime="text/markdown"
        )
