import streamlit as st
import plotly.graph_objects as go
import plotly.express as px

# Cyberpunk & Dark SOC Palette
COLOR_CYAN = "#00F5D4"
COLOR_PINK = "#FF2A6D"
COLOR_ORANGE = "#FF9F1C"
COLOR_PURPLE = "#9D4EDD"
COLOR_BLUE = "#05D9E8"
COLOR_GREEN = "#10B981"
COLOR_RED = "#EF4444"
COLOR_DARK_BG = "#0B0F19"
COLOR_CARD_BG = "#111827"
COLOR_BORDER = "#1E293B"
COLOR_TEXT = "#E2E8F0"
COLOR_MUTED = "#64748B"

def apply_cyberpunk_theme():
    """Injects custom CSS styling for a cyberpunk, sleek SOC aesthetic."""
    st.markdown(f"""
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@500;700;900&family=Inter:wght@300;400;600;700&display=swap');

        /* Main app background */
        .stApp {{
            background-color: {COLOR_DARK_BG};
            color: {COLOR_TEXT};
            font-family: 'Inter', sans-serif;
        }}

        /* Header font */
        h1, h2, h3, .cyber-font {{
            font-family: 'Orbitron', sans-serif !important;
            letter-spacing: 1.2px;
        }}

        /* Custom metric card */
        .cyber-card {{
            background: rgba(17, 24, 39, 0.85);
            border: 1px solid {COLOR_BORDER};
            border-radius: 12px;
            padding: 18px;
            margin-bottom: 16px;
            box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
            backdrop-filter: blur(8px);
            transition: all 0.25s ease-in-out;
        }}
        .cyber-card:hover {{
            border-color: {COLOR_CYAN};
            box-shadow: 0 0 15px rgba(0, 245, 212, 0.15);
        }}

        /* Glow headers */
        .cyber-glow-cyan {{
            color: {COLOR_CYAN};
            text-shadow: 0 0 10px rgba(0, 245, 212, 0.4);
        }}
        .cyber-glow-pink {{
            color: {COLOR_PINK};
            text-shadow: 0 0 10px rgba(255, 42, 109, 0.4);
        }}
        .cyber-glow-purple {{
            color: {COLOR_PURPLE};
            text-shadow: 0 0 10px rgba(157, 78, 221, 0.4);
        }}

        /* Severity Badges */
        .badge {{
            display: inline-block;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.8px;
            text-transform: uppercase;
        }}
        .badge-critical {{
            background: rgba(255, 42, 109, 0.15);
            color: {COLOR_PINK};
            border: 1px solid {COLOR_PINK};
        }}
        .badge-high {{
            background: rgba(255, 159, 28, 0.15);
            color: {COLOR_ORANGE};
            border: 1px solid {COLOR_ORANGE};
        }}
        .badge-medium {{
            background: rgba(5, 217, 232, 0.15);
            color: {COLOR_BLUE};
            border: 1px solid {COLOR_BLUE};
        }}
        .badge-low {{
            background: rgba(16, 185, 129, 0.15);
            color: {COLOR_GREEN};
            border: 1px solid {COLOR_GREEN};
        }}

        /* Streamlit components refinement */
        div[data-testid="stSidebar"] {{
            background-color: #070A10;
            border-right: 1px solid {COLOR_BORDER};
        }}
        div[data-testid="stMetricValue"] {{
            font-family: 'Orbitron', sans-serif !important;
            font-size: 1.8rem !important;
            color: #FFFFFF !important;
        }}
        div[data-testid="stMetricLabel"] {{
            color: {COLOR_MUTED} !important;
            font-size: 0.8rem !important;
            font-weight: 600 !important;
            letter-spacing: 0.8px !important;
        }}
    </style>
    """, unsafe_allow_html=True)

def create_cyber_figure():
    """Returns a Plotly Figure configured with dark cyberpunk layout defaults."""
    fig = go.Figure()
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(17, 24, 39, 0.5)",
        font=dict(family="Inter, sans-serif", color=COLOR_TEXT, size=11),
        xaxis=dict(
            gridcolor="rgba(30, 41, 59, 0.6)",
            zerolinecolor="rgba(30, 41, 59, 0.8)",
            linecolor="rgba(30, 41, 59, 0.8)"
        ),
        yaxis=dict(
            gridcolor="rgba(30, 41, 59, 0.6)",
            zerolinecolor="rgba(30, 41, 59, 0.8)",
            linecolor="rgba(30, 41, 59, 0.8)"
        ),
        margin=dict(l=30, r=20, t=40, b=30),
        legend=dict(
            bgcolor="rgba(17, 24, 39, 0.8)",
            bordercolor=COLOR_BORDER,
            borderwidth=1,
            font=dict(color=COLOR_TEXT)
        )
    )
    return fig
