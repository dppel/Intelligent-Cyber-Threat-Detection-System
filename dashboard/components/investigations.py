import streamlit as st
import pandas as pd
from dashboard.theme import (
    COLOR_CYAN, COLOR_PINK, COLOR_ORANGE, COLOR_BLUE, COLOR_GREEN,
    COLOR_BORDER, COLOR_TEXT, COLOR_MUTED
)
from dashboard.data_service import DashboardDataService

def render_investigations_tab(selected_ip: str):
    st.markdown('<h2 class="cyber-font cyber-glow-pink">INCIDENT INVESTIGATION & PLAYBOOK SEQUENCER</h2>', unsafe_allow_html=True)
    st.caption("Active Forensic Backlog Triage, Incident Containment Workflows & Automated Playbook Steps")

    # 1. Active Case Management Queue
    st.markdown('<h4 class="cyber-font">SOC INCIDENT CASES BACKLOG</h4>', unsafe_allow_html=True)
    incidents = DashboardDataService.get_incidents_list()

    if incidents:
        inc_df = pd.DataFrame(incidents)
        st.dataframe(
            inc_df[['id', 'title', 'source_ip', 'severity', 'status', 'created_at']],
            use_container_width=True,
            hide_index=True
        )
        incident_ids = [i['id'] for i in incidents]
        selected_inc_id = st.selectbox("SELECT INCIDENT TICKET FOR PLAYBOOK EXECUTION", incident_ids)
    else:
        st.markdown(f"""
        <div class="cyber-card">
            <span class="badge badge-medium">SYNTHETIC TRIAGE MODE</span>
            <p style="margin-top: 8px; color: {COLOR_TEXT}; font-size: 13px;">
                No active tickets in local database. Demonstrating automated playbook response protocol for target IP: <strong>{selected_ip}</strong>.
            </p>
        </div>
        """, unsafe_allow_html=True)
        selected_inc_id = 1

    st.markdown("---")

    # 2. Automated Playbook Execution Stepper
    c1, c2 = st.columns([1.2, 1])

    with c1:
        st.markdown(f'<h4 class="cyber-font">AUTOMATED PLAYBOOK SEQUENCER (CASE #{selected_inc_id})</h4>', unsafe_allow_html=True)
        playbook = DashboardDataService.get_playbook_workflow(selected_inc_id, selected_ip)

        phases = playbook.get('phases', [
            {
                "phase": "Phase 1: Triage & Identification",
                "status": "Completed",
                "actions": [
                    "Isolate anomaly signatures across security telemetry streams",
                    "Verify target source IP against internal host directories",
                    "Snapshot current active socket connections and flow telemetry"
                ]
            },
            {
                "phase": "Phase 2: Tactical Containment",
                "status": "In Progress",
                "actions": [
                    "Issue dynamic null-route / firewall block rule on perimeter",
                    "Revoke active Kerberos and OAuth authentication tokens",
                    "Quarantine host endpoint to isolation VLAN segment"
                ]
            },
            {
                "phase": "Phase 3: Eradication & Recovery",
                "status": "Pending",
                "actions": [
                    "Audit compromised account credentials and enforce password rotation",
                    "Patch identified open port vulnerabilities and scan for persistence backdoors",
                    "Verify behavioral drift metrics return to established baseline thresholds"
                ]
            }
        ])

        for p_idx, phase in enumerate(phases):
            p_title = phase.get('phase', f'Phase {p_idx+1}')
            p_status = phase.get('status', 'Pending')
            actions = phase.get('actions', [])

            badge_type = "badge-low" if p_status == "Completed" else ("badge-high" if p_status == "In Progress" else "badge-medium")

            with st.expander(f"{p_title} — [{p_status.upper()}]", expanded=(p_status != "Completed")):
                st.markdown(f'<span class="badge {badge_type}">{p_status.upper()}</span>', unsafe_allow_html=True)
                st.write("")
                for a_idx, act in enumerate(actions):
                    st.checkbox(f"{act}", value=(p_status == "Completed"), key=f"pb_{selected_inc_id}_{p_idx}_{a_idx}")

        if st.button("🚀 SIMULATE PLAYBOOK EXECUTION CYCLE", type="primary"):
            st.success(f"Playbook automated actions for Incident #{selected_inc_id} executed successfully! Containment status: ACTIVE.")

    with c2:
        st.markdown(f'<h4 class="cyber-font">EXPLAINABLE ACTION CHECKLIST ({selected_ip})</h4>', unsafe_allow_html=True)
        recs = DashboardDataService.get_operational_recommendations(selected_ip)

        if recs:
            for r_idx, rec in enumerate(recs):
                action = rec.get('action', 'Action Item')
                priority = rec.get('priority', 'Medium')
                rationale = rec.get('rationale', '')
                steps = rec.get('steps', [])

                p_color = COLOR_PINK if priority == 'Critical' else (COLOR_ORANGE if priority == 'High' else COLOR_CYAN)

                st.markdown(f"""
                <div class="cyber-card" style="border-left: 3px solid {p_color}; margin-bottom: 12px; padding: 12px;">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <strong style="color: #FFF; font-size: 13px;">{action}</strong>
                        <span class="badge" style="background: rgba(255,255,255,0.08); color: {p_color}; border: 1px solid {p_color}; font-size: 9px;">{priority.upper()}</span>
                    </div>
                    <p style="color: {COLOR_MUTED}; font-size: 11.5px; margin: 6px 0;">{rationale}</p>
                </div>
                """, unsafe_allow_html=True)

                for s_idx, step in enumerate(steps):
                    st.checkbox(f"{step}", value=False, key=f"rec_{selected_ip}_{r_idx}_{s_idx}")
        else:
            st.info("No urgent operational recommendations required for this host.")
