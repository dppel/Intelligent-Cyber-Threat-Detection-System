import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
from dashboard.theme import (
    COLOR_CYAN, COLOR_PINK, COLOR_ORANGE, COLOR_PURPLE, COLOR_BLUE, COLOR_GREEN,
    COLOR_BORDER, COLOR_TEXT, COLOR_MUTED, create_cyber_figure
)
from dashboard.data_service import DashboardDataService

def render_anomalies_tab():
    st.markdown('<h2 class="cyber-font cyber-glow-cyan">ANOMALY DETECTION & TELEMETRY EXPLORER</h2>', unsafe_allow_html=True)
    st.caption("Unsupervised Machine Learning (Isolation Forest) Anomaly Analytics & Forensic Telemetry")

    # 1. Filter bar
    f1, f2, f3 = st.columns([1, 1, 1])
    with f1:
        log_type = st.selectbox("TELEMETRY TYPE", ["All", "auth", "network"])
    with f2:
        ip_filter = st.text_input("FILTER BY SOURCE IP", placeholder="e.g. 192.168.1.100")
    with f3:
        record_limit = st.slider("MAX RECORDS", min_value=50, max_value=1000, value=250, step=50)

    # 2. Fetch logs
    logs_df = DashboardDataService.get_security_logs(
        limit=record_limit,
        log_type=log_type,
        source_ip=ip_filter if ip_filter.strip() else None
    )

    if logs_df.empty:
        st.warning("No telemetry events matched the selected filters.")
        return

    # 3. Anomaly Analytics Visualizations
    chart_col1, chart_col2 = st.columns([1, 1])

    with chart_col1:
        st.markdown('<h4 class="cyber-font">NETWORK FLOW VOLUME DISTRIBUTION</h4>', unsafe_allow_html=True)
        net_logs = logs_df[logs_df['log_type'] == 'network'].copy()
        if not net_logs.empty and 'bytes_sent' in net_logs.columns and 'dest_port' in net_logs.columns:
            net_logs = net_logs.dropna(subset=['dest_port', 'bytes_sent'])
            net_logs['bytes_sent'] = pd.to_numeric(net_logs['bytes_sent'], errors='coerce')
            net_logs = net_logs[net_logs['bytes_sent'] > 0]
        if not net_logs.empty and 'bytes_sent' in net_logs.columns and 'dest_port' in net_logs.columns:
            fig_scatter = px.scatter(
                net_logs,
                x='dest_port',
                y='bytes_sent',
                color='source_ip',
                size='bytes_sent',
                hover_data=['timestamp', 'destination_ip'],
                color_discrete_sequence=[COLOR_CYAN, COLOR_PINK, COLOR_ORANGE, COLOR_BLUE, COLOR_PURPLE]
            )
            fig_scatter.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(17, 24, 39, 0.5)",
                font=dict(color=COLOR_TEXT),
                xaxis=dict(title="Destination Port", gridcolor=COLOR_BORDER),
                yaxis=dict(title="Bytes Transmitted", gridcolor=COLOR_BORDER),
                height=320,
                showlegend=False
            )
            st.plotly_chart(fig_scatter, use_container_width=True)
        else:
            st.info("No network telemetry records in current filter to plot flow volumes.")

    with chart_col2:
        st.markdown('<h4 class="cyber-font">AUTH EVENT OUTLIER CLUSTERING</h4>', unsafe_allow_html=True)
        auth_logs = logs_df[logs_df['log_type'] == 'auth']
        if not auth_logs.empty:
            status_summary = auth_logs.groupby(['source_ip', 'status']).size().reset_index(name='count')
            fig_bar = px.bar(
                status_summary,
                x='source_ip',
                y='count',
                color='status',
                barmode='group',
                color_discrete_map={'Failed': COLOR_PINK, 'Success': COLOR_GREEN}
            )
            fig_bar.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(17, 24, 39, 0.5)",
                font=dict(color=COLOR_TEXT),
                xaxis=dict(title="Host IP", gridcolor=COLOR_BORDER),
                yaxis=dict(title="Login Count", gridcolor=COLOR_BORDER),
                height=320
            )
            st.plotly_chart(fig_bar, use_container_width=True)
        else:
            st.info("No authentication telemetry records in current filter.")

    # 4. Interactive Data Table & Export
    st.markdown('<h4 class="cyber-font">INGESTED FORENSIC LOG STREAM</h4>', unsafe_allow_html=True)
    st.dataframe(
        logs_df,
        use_container_width=True,
        hide_index=True
    )

    csv_data = logs_df.to_csv(index=False).encode('utf-8')
    st.download_button(
        label="📥 EXPORT TELEMETRY TO CSV",
        data=csv_data,
        file_name="telemetry_logs_export.csv",
        mime="text/csv"
    )
