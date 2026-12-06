import os
import sys
import streamlit as st

# Configure wide layout and page metadata
st.set_page_config(
    page_title="CYBER SHIELD SOC | Intelligent Threat Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Ensure backend and root paths take precedence and dashboard/app.py never shadows backend/app
DASHBOARD_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(DASHBOARD_DIR)
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
sys.path = [p for p in sys.path if os.path.abspath(p) != os.path.abspath(DASHBOARD_DIR)]
for _p in (BASE_DIR, BACKEND_DIR):
    if _p in sys.path:
        sys.path.remove(_p)
    sys.path.insert(0, _p)

from dashboard.theme import apply_cyberpunk_theme
from dashboard.data_service import DashboardDataService

# Apply styling
apply_cyberpunk_theme()

# Sidebar: Controls & Navigation
with st.sidebar:
    st.markdown("""
    <div style="text-align: center; padding: 10px 0 20px 0;">
        <h2 class="cyber-font cyber-glow-cyan" style="margin: 0; font-size: 1.3rem;">CYBERSHIELD AI</h2>
        <span style="font-size: 10px; color: #64748B; letter-spacing: 1.5px; font-weight: bold;">DEFENSIVE SOC INTELLIGENCE</span>
    </div>
    """, unsafe_allow_html=True)

    st.markdown('<div class="badge badge-low" style="width: 100%; text-align: center; margin-bottom: 20px;">● SYSTEM STATUS: ONLINE & DEPLOYED</div>', unsafe_allow_html=True)

    # Global IP Selection
    target_ips = DashboardDataService.get_target_ips()
    default_ip = "192.168.1.100" if "192.168.1.100" in target_ips else (target_ips[0] if target_ips else "192.168.1.100")

    st.markdown('<strong style="font-size: 11px; color: #94A3B8; letter-spacing: 0.8px;">TARGET TRIAGE HOST IP</strong>', unsafe_allow_html=True)
    selected_ip = st.selectbox(
        label="Select Target IP",
        options=target_ips,
        index=target_ips.index(default_ip) if default_ip in target_ips else 0,
        label_visibility="collapsed"
    )

    st.markdown("---")

    # Navigation Menu
    st.markdown('<strong style="font-size: 11px; color: #94A3B8; letter-spacing: 0.8px;">OPERATIONAL NAVIGATION</strong>', unsafe_allow_html=True)
    nav_choice = st.radio(
        label="Navigation Menu",
        options=[
            "🎯 Command Center Overview",
            "🔍 Anomaly Detection & Logs",
            "⚡ Threat Intelligence & Fusion",
            "🧠 Explainable AI & SHAP",
            "🛡️ Incident Playbooks & Triage",
            "📈 Forecasting & Behavioral Drift",
            "🏛️ Algorithmic Governance",
            "📑 Executive Reports Compiler"
        ],
        label_visibility="collapsed"
    )

    st.markdown("---")
    if st.button("🔄 Refresh Data Cache", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

    st.markdown("---")
    active_model = DashboardDataService.get_model_traceability()
    st.markdown(f"""
    <div style="padding: 10px; background: rgba(17, 24, 39, 0.6); border-radius: 8px; border: 1px solid #1E293B; font-size: 11px;">
        <span style="color: #64748B;">Active Classifier:</span><br/>
        <strong style="color: #00F5D4;">{active_model.get('model_name', 'threat_classifier')}</strong><br/>
        <span style="color: #64748B;">Version:</span> <strong style="color: #FFF;">{active_model.get('active_version', 'v3.0.0')}</strong><br/>
        <span style="color: #64748B;">Architecture:</span> <strong style="color: #FFF;">100% Python SOC</strong>
    </div>
    """, unsafe_allow_html=True)

# Lazy-load only the active tab module for faster startup and reruns
if "Command Center" in nav_choice:
    from dashboard.components.overview import render_overview_tab
    render_overview_tab()
elif "Anomaly Detection" in nav_choice:
    from dashboard.components.anomalies import render_anomalies_tab
    render_anomalies_tab()
elif "Threat Intelligence" in nav_choice:
    from dashboard.components.threats import render_threats_tab
    render_threats_tab(selected_ip)
elif "Explainable AI" in nav_choice:
    from dashboard.components.explainability import render_explainability_tab
    render_explainability_tab(selected_ip)
elif "Incident Playbooks" in nav_choice:
    from dashboard.components.investigations import render_investigations_tab
    render_investigations_tab(selected_ip)
elif "Forecasting" in nav_choice:
    from dashboard.components.forecasting import render_forecasting_tab
    render_forecasting_tab(selected_ip)
elif "Algorithmic Governance" in nav_choice:
    from dashboard.components.governance import render_governance_tab
    render_governance_tab()
elif "Executive Reports" in nav_choice:
    from dashboard.components.reports import render_reports_tab
    render_reports_tab(selected_ip)
