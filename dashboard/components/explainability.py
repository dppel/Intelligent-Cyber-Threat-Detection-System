import streamlit as st
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
from dashboard.theme import (
    COLOR_CYAN, COLOR_PINK, COLOR_ORANGE, COLOR_BLUE, COLOR_GREEN,
    COLOR_BORDER, COLOR_TEXT, COLOR_MUTED, create_cyber_figure
)
from dashboard.data_service import DashboardDataService

def render_explainability_tab(selected_ip: str):
    st.markdown('<h2 class="cyber-font cyber-glow-cyan">EXPLAINABLE AI & SHAP ATTRIBUTION CONSOLE</h2>', unsafe_allow_html=True)
    st.caption("Local Model Interpretability, Normalized Feature Weights & Compliance Bounds Auditing")

    st.markdown(f'<h4 class="cyber-font">EXPLANATIONS FOR HOST IP: <span style="color: {COLOR_CYAN}">{selected_ip}</span></h4>', unsafe_allow_html=True)

    # 1. Fetch SHAP attributions
    shap_data = DashboardDataService.get_host_shap_attributions(selected_ip)
    shap_values = shap_data.get('shap_values', {})
    impacts = shap_data.get('impacts', [])

    if not shap_values:
        st.warning(f"No Explainable AI attributions recorded for host {selected_ip}.")
        return

    # 2. Top Feature Drivers & Bar Chart
    c1, c2 = st.columns([1, 1])

    with c1:
        st.markdown('<h4 class="cyber-font">NORMALIZED FEATURE IMPACT (%)</h4>', unsafe_allow_html=True)
        if impacts:
            impact_df = pd.DataFrame(impacts)
            
            fig_bar = go.Figure()
            colors = [COLOR_PINK if d == 'increase' else COLOR_CYAN for d in impact_df['direction']]

            fig_bar.add_trace(go.Bar(
                x=impact_df['impact_percentage'],
                y=impact_df['friendly_name'],
                orientation='h',
                marker=dict(color=colors, line=dict(color=COLOR_BORDER, width=1.5)),
                text=[f"{v:.1f}% ({d})" for v, d in zip(impact_df['impact_percentage'], impact_df['direction'])],
                textposition='auto'
            ))

            fig_bar.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(17, 24, 39, 0.5)",
                font=dict(color=COLOR_TEXT),
                xaxis=dict(title="Relative Impact Percentage (%)", gridcolor=COLOR_BORDER),
                yaxis=dict(title="", gridcolor=COLOR_BORDER, autorange="reversed"),
                height=320,
                margin=dict(l=10, r=20, t=20, b=30)
            )
            st.plotly_chart(fig_bar, use_container_width=True)
        else:
            st.info("No active non-zero feature impacts found.")

    with c2:
        st.markdown('<h4 class="cyber-font">EXPLANATION COMPLIANCE AUDIT</h4>', unsafe_allow_html=True)
        audit_res = DashboardDataService.get_host_audit(selected_ip)
        audit_status = audit_res.get('audit_compliance_status', 'Nominal')
        violations = audit_res.get('violations_found', [])

        badge_color = "badge-low" if "Verified" in audit_status else ("badge-critical" if "CRITICAL" in audit_status else "badge-high")

        st.markdown(f"""
        <div class="cyber-card">
            <span class="badge {badge_color}">{audit_status.upper()}</span>
            <h4 style="margin: 8px 0; color: #FFF;">Feature Range Compliance Assessment</h4>
            <p style="color: {COLOR_MUTED}; font-size: 12px;">
                Audits model feature impacts against standardized statistical boundaries to detect reasoning anomalies or bias.
            </p>
        </div>
        """, unsafe_allow_html=True)

        if violations:
            st.markdown('<p style="color: #FF2A6D; font-weight: bold; font-size: 12px;">BOUNDARY DEVIATION ALERTS:</p>', unsafe_allow_html=True)
            for v in violations:
                st.markdown(f"""
                <div style="background: rgba(255, 42, 109, 0.1); border-left: 3px solid #FF2A6D; padding: 8px 12px; margin-bottom: 6px; font-size: 11.5px;">
                    <strong>{v.get('feature')}:</strong> Calculated weight ({v.get('calculated_weight')}) exceeds maximum threshold ({v.get('established_max_bound')})
                </div>
                """, unsafe_allow_html=True)
        else:
            st.success("All calculated feature weights are strictly within standard normal bounds.")

    # 3. Cyberpunk Natural Language Reasoning Statements
    st.markdown('<h4 class="cyber-font cyber-glow-pink">EXPRESSIVE SOC REASONING STATEMENTS</h4>', unsafe_allow_html=True)
    statements = DashboardDataService.get_host_reasoning_statements(shap_values)

    if statements:
        for s in statements:
            color = s.get('color_hex', COLOR_CYAN)
            importance = s.get('importance', 'INFO')
            badge = s.get('badge', 'Generic')
            statement_text = s.get('statement', '')

            st.markdown(f"""
            <div class="cyber-card" style="border-left: 4px solid {color}; padding: 14px 18px;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                    <span class="badge" style="background: rgba(255,255,255,0.08); color: {color}; border: 1px solid {color};">{badge.upper()}</span>
                    <span style="font-size: 11px; font-weight: bold; color: {color};">{importance} IMPORTANCE (Weight: {s.get('weight', 0.0):.3f})</span>
                </div>
                <div style="color: {COLOR_TEXT}; font-size: 13px; line-height: 1.5;">
                    {statement_text}
                </div>
            </div>
            """, unsafe_allow_html=True)
    else:
        st.info("No expressive reasoning statements formulated.")
