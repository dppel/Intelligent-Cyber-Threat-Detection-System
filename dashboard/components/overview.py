import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
from dashboard.theme import (
    COLOR_CYAN, COLOR_PINK, COLOR_ORANGE, COLOR_PURPLE, COLOR_BLUE,
    COLOR_GREEN, COLOR_RED, COLOR_DARK_BG, COLOR_CARD_BG, COLOR_BORDER,
    COLOR_TEXT, COLOR_MUTED, create_cyber_figure
)
from dashboard.data_service import DashboardDataService

def render_overview_tab():
    st.markdown('<h2 class="cyber-font cyber-glow-cyan">GLOBAL SOC COMMAND CENTER</h2>', unsafe_allow_html=True)
    st.caption("Next-Generation Real-Time Cybersecurity Operations, Threat Ingestion & Tactical Risk Overview")

    # 1. Fetch KPIs
    kpis = DashboardDataService.get_system_kpis()
    col1, col2, col3, col4, col5 = st.columns(5)

    with col1:
        st.metric(
            label="INGESTED EVENTS",
            value=f"{kpis['total_logs']:,}",
            delta="+14.2% / 24h"
        )
    with col2:
        st.metric(
            label="ACTIVE THREATS",
            value=f"{kpis['active_threats']}",
            delta=f"{kpis['active_criticals']} Critical",
            delta_color="inverse"
        )
    with col3:
        st.metric(
            label="STRATEGIC RISK",
            value=f"{kpis['strategic_risk_index']:.1f}%",
            delta=kpis['risk_status'],
            delta_color="inverse"
        )
    with col4:
        st.metric(
            label="SLA MITIGATION",
            value=f"{kpis['mitigation_ratio']}%",
            delta="Nominal"
        )
    with col5:
        st.metric(
            label="MEAN MTTM",
            value=f"{kpis['mean_time_to_mitigate_mins']}m",
            delta="-2.4m avg"
        )

    st.markdown("---")

    # 2. Charts Row: Risk Gauge & Threat Breakdown
    left_col, right_col = st.columns([1, 1])

    with left_col:
        st.markdown('<h4 class="cyber-font">TACTICAL RISK GAUGE</h4>', unsafe_allow_html=True)
        fig_gauge = go.Figure(go.Indicator(
            mode="gauge+number+delta",
            value=kpis['strategic_risk_index'],
            domain={'x': [0, 1], 'y': [0, 1]},
            title={'text': kpis['risk_status'], 'font': {'size': 14, 'color': COLOR_TEXT, 'family': 'Orbitron'}},
            delta={'reference': 50, 'increasing': {'color': COLOR_PINK}},
            gauge={
                'axis': {'range': [None, 100], 'tickwidth': 1, 'tickcolor': COLOR_MUTED},
                'bar': {'color': COLOR_CYAN if kpis['strategic_risk_index'] < 50 else COLOR_PINK},
                'bgcolor': "rgba(17, 24, 39, 0.7)",
                'borderwidth': 1,
                'bordercolor': COLOR_BORDER,
                'steps': [
                    {'range': [0, 40], 'color': "rgba(16, 185, 129, 0.2)"},
                    {'range': [40, 75], 'color': "rgba(255, 159, 28, 0.2)"},
                    {'range': [75, 100], 'color': "rgba(255, 42, 109, 0.2)"}
                ],
                'threshold': {
                    'line': {'color': COLOR_PINK, 'width': 4},
                    'thickness': 0.8,
                    'value': 80
                }
            }
        ))
        fig_gauge.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color=COLOR_TEXT),
            height=280,
            margin=dict(l=20, r=20, t=30, b=20)
        )
        st.plotly_chart(fig_gauge, use_container_width=True)

    with right_col:
        st.markdown('<h4 class="cyber-font">THREAT SEVERITY BREAKDOWN</h4>', unsafe_allow_html=True)
        ranked_df = DashboardDataService.get_ranked_threats(limit=100)
        if not ranked_df.empty:
            tier_counts = ranked_df['risk_tier'].value_counts().reset_index()
            tier_counts.columns = ['Risk Tier', 'Count']
            
            color_map = {
                'Critical': COLOR_PINK,
                'High': COLOR_ORANGE,
                'Medium': COLOR_BLUE,
                'Low': COLOR_GREEN
            }

            fig_pie = px.pie(
                tier_counts,
                values='Count',
                names='Risk Tier',
                color='Risk Tier',
                color_discrete_map=color_map,
                hole=0.55
            )
            fig_pie.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color=COLOR_TEXT, family="Inter"),
                height=280,
                margin=dict(l=20, r=20, t=20, b=20),
                legend=dict(orientation="h", yanchor="bottom", y=-0.2, xanchor="center", x=0.5)
            )
            fig_pie.update_traces(textposition='inside', textinfo='percent+label', marker=dict(line=dict(color=COLOR_BORDER, width=2)))
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.info("No threat rankings recorded yet.")

    # 3. Correlated Attack Campaigns & Proactive Security Highlights
    st.markdown('<h4 class="cyber-font cyber-glow-pink">CORRELATED ATTACK CAMPAIGNS</h4>', unsafe_allow_html=True)
    campaigns = DashboardDataService.get_attack_campaigns()
    
    if campaigns:
        camp_cols = st.columns(min(len(campaigns), 3))
        for idx, camp in enumerate(campaigns[:3]):
            with camp_cols[idx]:
                st.markdown(f"""
                <div class="cyber-card">
                    <span class="badge badge-critical">{camp.get('campaign_type', 'Tactical Cluster').upper()}</span>
                    <h4 style="margin: 8px 0; color: #FFF;">{camp.get('source_ip', '0.0.0.0')}</h4>
                    <p style="color: {COLOR_MUTED}; font-size: 12px; margin-bottom: 8px;">
                        Rules Matched: <strong>{len(camp.get('rules_matched', []))}</strong> | Escalation: <strong>{camp.get('escalation_level', 'High')}</strong>
                    </p>
                    <p style="color: {COLOR_TEXT}; font-size: 13px;">{camp.get('forensic_narrative', 'Compounded sequential threat patterns detected.')}</p>
                </div>
                """, unsafe_allow_html=True)
    else:
        st.markdown(f"""
        <div class="cyber-card">
            <span class="badge badge-low">NOMINAL POSTURE</span>
            <p style="color: {COLOR_TEXT}; margin-top: 8px; font-size: 13px;">No active multi-stage attack campaigns currently meet critical correlation thresholds.</p>
        </div>
        """, unsafe_allow_html=True)

    # 4. Live Telemetry Stream preview
    st.markdown('<h4 class="cyber-font">RECENT INGESTED SECURITY TELEMETRY</h4>', unsafe_allow_html=True)
    logs_df = DashboardDataService.get_security_logs(limit=15)
    if not logs_df.empty:
        display_df = logs_df[['id', 'timestamp', 'log_type', 'source_ip', 'destination_ip', 'username', 'status', 'bytes_sent', 'dest_port']]
        st.dataframe(
            display_df,
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("Security log catalog is currently empty.")
