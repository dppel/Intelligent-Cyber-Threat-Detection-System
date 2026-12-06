import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
from dashboard.theme import (
    COLOR_CYAN, COLOR_PINK, COLOR_ORANGE, COLOR_BLUE, COLOR_GREEN,
    COLOR_BORDER, COLOR_TEXT, COLOR_MUTED, create_cyber_figure
)
from dashboard.data_service import DashboardDataService

def render_threats_tab(selected_ip: str):
    st.markdown('<h2 class="cyber-font cyber-glow-pink">THREAT INTELLIGENCE & MULTI-SOURCE FUSION</h2>', unsafe_allow_html=True)
    st.caption("Heuristic Rule Compounding, Cognitive Threat Fusion & Host Urgency Ranking")

    # 1. Host Threat Fusion Metrics
    st.markdown(f'<h4 class="cyber-font">HOST FUSION PROFILE: <span style="color: {COLOR_CYAN}">{selected_ip}</span></h4>', unsafe_allow_html=True)
    fusion_data = DashboardDataService.get_host_fusion(selected_ip)

    fused_score = fusion_data.get('fused_threat_score', 0.0)
    confidence = fusion_data.get('intelligence_confidence_score', 0.0)
    classification = fusion_data.get('risk_classification', 'Informational')
    metrics = fusion_data.get('fusion_metrics', {})

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric(label="FUSED THREAT SCORE", value=f"{fused_score:.1f}/100", delta="Multi-Source Weighted")
    with col2:
        st.metric(label="CONFIDENCE SCORE", value=f"{confidence * 100:.1f}%", delta="Algorithm Alignment")
    with col3:
        st.metric(label="ACTIVE RULES HIT", value=f"{metrics.get('active_rules_triggered', 0)} Rules")
    with col4:
        st.metric(label="TELEMETRY SAMPLE", value=f"{metrics.get('telemetry_source_count', 0)} Events")

    st.markdown(f"""
    <div class="cyber-card" style="border-left: 4px solid {'#FF2A6D' if fused_score >= 80 else '#00F5D4'};">
        <span class="badge {'badge-critical' if fused_score >= 80 else ('badge-high' if fused_score >= 50 else 'badge-low')}">{classification.upper()}</span>
        <p style="margin-top: 8px; color: {COLOR_TEXT}; font-size: 13.5px;">
            Cognitive intelligence score combines <strong>Isolation Forest confidence ({metrics.get('ml_escalation_probability', 0.0)*100:.1f}%)</strong>, 
            active heuristic triggers, and telemetry density. Analytics consistency ratio is <strong>{metrics.get('analytics_consistency_ratio', 1.0):.2f}</strong>.
        </p>
    </div>
    """, unsafe_allow_html=True)

    # 2. Polar Radar of Fusion Dimensions & Rule Compounding
    c1, c2 = st.columns([1, 1])

    with c1:
        st.markdown('<h4 class="cyber-font">FUSION VECTOR RADAR</h4>', unsafe_allow_html=True)
        categories = ['ML Escalation', 'Deterministic Score', 'Rules Density', 'Telemetry Density', 'Consistency']
        values = [
            metrics.get('ml_escalation_probability', 0.0) * 100.0,
            fused_score,
            min(100.0, metrics.get('active_rules_triggered', 0) * 20.0),
            min(100.0, metrics.get('telemetry_source_count', 0) * 2.0),
            metrics.get('analytics_consistency_ratio', 1.0) * 100.0
        ]

        fig_radar = go.Figure()
        fig_radar.add_trace(go.Scatterpolar(
            r=values + [values[0]],
            theta=categories + [categories[0]],
            fill='toself',
            fillcolor='rgba(0, 245, 212, 0.25)',
            line=dict(color=COLOR_CYAN, width=2),
            name=selected_ip
        ))
        fig_radar.update_layout(
            polar=dict(
                radialaxis=dict(visible=True, range=[0, 100], gridcolor=COLOR_BORDER, color=COLOR_MUTED),
                angularaxis=dict(gridcolor=COLOR_BORDER, color=COLOR_TEXT),
                bgcolor='rgba(17, 24, 39, 0.5)'
            ),
            paper_bgcolor="rgba(0,0,0,0)",
            font=dict(color=COLOR_TEXT),
            height=320,
            margin=dict(l=30, r=30, t=20, b=20)
        )
        st.plotly_chart(fig_radar, use_container_width=True)

    with c2:
        st.markdown('<h4 class="cyber-font">PROACTIVE SECURITY HIGHLIGHTS</h4>', unsafe_allow_html=True)
        insights = DashboardDataService.get_security_insights()
        if insights:
            for item in insights[:4]:
                title_color = COLOR_PINK if item.get('priority') == 'High' else COLOR_CYAN
                title_text = item.get('title', 'Security Alert').upper()
                msg_text = item.get('message', item.get('insight', ''))
                html_card = (
                    f'<div style="background: rgba(17, 24, 39, 0.6); border: 1px solid {COLOR_BORDER}; '
                    f'border-radius: 8px; padding: 12px; margin-bottom: 8px;">'
                    f'<div style="font-size: 11px; color: {title_color}; font-weight: bold;">{title_text}</div>'
                    f'<div style="font-size: 12px; color: {COLOR_TEXT}; margin-top: 4px;">{msg_text}</div>'
                    f'</div>'
                )
                st.markdown(html_card, unsafe_allow_html=True)
        else:
            st.info("No proactive highlights generated for current window.")

    # 3. Complete Ranked Host Threats Table
    st.markdown('<h4 class="cyber-font">ORGANIZATION-WIDE THREAT ACTOR RANKING</h4>', unsafe_allow_html=True)
    threats_df = DashboardDataService.get_ranked_threats(limit=50)

    if not threats_df.empty:
        # Tier filter
        tier_choice = st.radio("FILTER BY TIER", ["All", "Critical", "High", "Medium", "Low"], horizontal=True)
        filtered_df = threats_df if tier_choice == "All" else threats_df[threats_df['risk_tier'] == tier_choice]

        st.dataframe(
            filtered_df[['source_ip', 'threat_score', 'risk_tier', 'auth_confidence', 'net_confidence', 'rules_triggered', 'rules_list']],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No threat rankings found in catalog.")
