import streamlit as st
import plotly.graph_objects as go
import pandas as pd
from dashboard.theme import (
    COLOR_CYAN, COLOR_PINK, COLOR_ORANGE, COLOR_BLUE, COLOR_GREEN,
    COLOR_BORDER, COLOR_TEXT, COLOR_MUTED, create_cyber_figure
)
from dashboard.data_service import DashboardDataService

def render_forecasting_tab(selected_ip: str):
    st.markdown('<h2 class="cyber-font cyber-glow-cyan">OPERATIONAL FORECASTING & BEHAVIORAL DRIFT</h2>', unsafe_allow_html=True)
    st.caption("Time-Series Anomaly Growth Projections, Rolling Behavioral Drift & Adaptive Risk Evolution")

    # 1. Fetch Forecasting & Drift Data
    forecast = DashboardDataService.get_host_forecasting(selected_ip)
    drift = DashboardDataService.get_host_behavioral_drift(selected_ip)
    adaptive = DashboardDataService.get_host_adaptive_risk(selected_ip)

    # 2. Key Metrics Row
    m1, m2, m3, m4 = st.columns(4)
    velocity = forecast.get('growth_trend_velocity', 'Stable')
    expected_inc = forecast.get('expected_incidents_24h', 0.0)
    drift_pct = drift.get('behavioral_drift_percentage', 0.0)
    adaptive_score = adaptive.get('adaptive_threat_score', 0.0)

    with m1:
        st.metric(
            label="GROWTH VELOCITY",
            value=velocity.upper(),
            delta="Accelerating" if "Acc" in velocity else "Stable",
            delta_color="inverse"
        )
    with m2:
        st.metric(
            label="EXPECTED INCIDENTS (24H)",
            value=f"{expected_inc:.1f} Cases"
        )
    with m3:
        st.metric(
            label="BEHAVIORAL DRIFT",
            value=f"{drift_pct:.1f}%",
            delta=drift.get('drift_status', 'Nominal'),
            delta_color="inverse"
        )
    with m4:
        st.metric(
            label="ADAPTIVE THREAT SCORE",
            value=f"{adaptive_score:.1f}/100",
            delta=f"{adaptive.get('risk_tier', 'Low')}",
            delta_color="inverse"
        )

    st.markdown("---")

    # 3. 24-Hour Threat Velocity Curve & Adaptive Risk Curve
    col_chart1, col_chart2 = st.columns([1.2, 1])

    with col_chart1:
        st.markdown(f'<h4 class="cyber-font">24-HOUR THREAT VELOCITY PROJECTION ({selected_ip})</h4>', unsafe_allow_html=True)
        projections = forecast.get('hourly_projections', [])

        if projections:
            times = [f"+{(idx + 1) * 4}h" for idx in range(len(projections))]
            volumes = [p.get('projected_cumulative_anomalies', 0.0) for p in projections]
            probs = [p.get('escalation_probability', 0.0) * 100.0 for p in projections]

            fig_forecast = go.Figure()

            # Area trace for cumulative volume
            fig_forecast.add_trace(go.Scatter(
                x=times,
                y=volumes,
                mode='lines+markers',
                name='Projected Cumulative Events',
                line=dict(color=COLOR_PINK if "Acc" in velocity else COLOR_CYAN, width=3),
                fill='tozeroy',
                fillcolor='rgba(255, 42, 109, 0.15)' if "Acc" in velocity else 'rgba(0, 245, 212, 0.15)',
                marker=dict(size=7, color="#FFFFFF", line=dict(color=COLOR_PINK, width=2))
            ))

            fig_forecast.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(17, 24, 39, 0.5)",
                font=dict(color=COLOR_TEXT),
                xaxis=dict(title="Forecasting Horizon", type="category", gridcolor=COLOR_BORDER),
                yaxis=dict(title="Projected Volume", gridcolor=COLOR_BORDER),
                height=320,
                margin=dict(l=20, r=20, t=20, b=20)
            )
            st.plotly_chart(fig_forecast, use_container_width=True)
        else:
            st.info("No time-series projections available.")

    with col_chart2:
        st.markdown('<h4 class="cyber-font">ADAPTIVE RISK PROGRESSION CURVE</h4>', unsafe_allow_html=True)
        curve_points = adaptive.get('risk_progression_curve', [])

        if curve_points:
            total_pts = len(curve_points)
            curve_times = [
                "Now" if idx == total_pts - 1 else f"-{(total_pts - 1 - idx) * 6}h"
                for idx in range(total_pts)
            ]
            curve_scores = [pt.get('simulated_threat_score', 0.0) for pt in curve_points]

            fig_curve = go.Figure()
            fig_curve.add_trace(go.Scatter(
                x=curve_times,
                y=curve_scores,
                mode='lines+markers',
                name='Adaptive Threat Score',
                line=dict(color=COLOR_ORANGE, width=3),
                fill='tozeroy',
                fillcolor='rgba(255, 159, 28, 0.15)',
                marker=dict(size=7, color="#FFFFFF", line=dict(color=COLOR_ORANGE, width=2))
            ))

            fig_curve.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(17, 24, 39, 0.5)",
                font=dict(color=COLOR_TEXT),
                xaxis=dict(title="Historical Progression", type="category", gridcolor=COLOR_BORDER),
                yaxis=dict(title="Risk Score", range=[0, 100], gridcolor=COLOR_BORDER),
                height=320,
                margin=dict(l=20, r=20, t=20, b=20)
            )
            st.plotly_chart(fig_curve, use_container_width=True)
        else:
            st.info("No progression history records available.")

    # 4. Behavioral Profile Feature Drift Analysis
    st.markdown('<h4 class="cyber-font">BEHAVIORAL PROFILE DRIFT BREAKDOWN</h4>', unsafe_allow_html=True)
    shifts = drift.get('shifts_by_feature', {})

    if shifts:
        s_cols = st.columns(min(len(shifts), 3))
        for idx, (feature, val) in enumerate(shifts.items()):
            col_target = s_cols[idx % 3]
            deviation = val.get('shift_deviation', 0.0)
            baseline = val.get('baseline', 0.0)
            recent = val.get('recent', 0.0)

            dev_color = COLOR_PINK if deviation >= 50 else (COLOR_ORANGE if deviation >= 25 else COLOR_GREEN)

            with col_target:
                st.markdown(f"""
                <div class="cyber-card" style="border-top: 3px solid {dev_color};">
                    <strong style="color: #FFF; font-size: 13px;">{feature.replace('_', ' ').upper()}</strong>
                    <h3 style="color: {dev_color}; margin: 8px 0;">+{deviation:.1f}%</h3>
                    <div style="font-size: 11px; color: {COLOR_MUTED};">
                        Baseline: <strong>{baseline:.2f}</strong> | Recent: <strong>{recent:.2f}</strong>
                    </div>
                </div>
                """, unsafe_allow_html=True)
    else:
        st.markdown(f"""
        <div class="cyber-card">
            <span class="badge badge-low">NOMINAL PROFILE STABILITY</span>
            <p style="margin-top: 8px; color: {COLOR_TEXT}; font-size: 13px;">
                No significant statistical deviations detected between recent 6-hour logs and established historical behavioral baselines.
            </p>
        </div>
        """, unsafe_allow_html=True)
