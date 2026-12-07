import streamlit as st
from src.authentication import init_auth_state, load_custom_css, login_screen
from src.ui_shell import render_sidebar_footer, render_sidebar_shell

# 1. Configure page once at entry point
st.set_page_config(
    page_title="LogSentrix AI — Log Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# 2. Initialize auth state
init_auth_state()

if not st.session_state.authenticated:
    st.session_state["_nav_managed"] = False
    login_screen()
else:
    load_custom_css()
    st.session_state["_nav_managed"] = True

    pages = {
        "Workspace": [
            st.Page("pages/Dashboard.py", title="Overview", icon=":material/dashboard:", default=True),
            st.Page("pages/Upload.py", title="Log Analysis", icon=":material/upload_file:"),
            st.Page("pages/Threats.py", title="Threat Intelligence", icon=":material/shield:"),
            st.Page("pages/Incidents.py", title="Incidents", icon=":material/timeline:"),
            st.Page("pages/Reports.py", title="Reports", icon=":material/description:"),
        ],
        "Operations & System": [
            st.Page("pages/Analytics.py", title="Analytics", icon=":material/bar_chart:"),
            st.Page("pages/LiveMonitor.py", title="Live Monitor", icon=":material/sensors:"),
            st.Page("pages/History.py", title="Audit History", icon=":material/history:"),
            st.Page("pages/AI_Assistant.py", title="Query Assistant", icon=":material/chat:"),
            st.Page("pages/Settings.py", title="Settings", icon=":material/settings:"),
            st.Page("pages/About.py", title="About", icon=":material/info:"),
        ],
    }

    pg = st.navigation(pages)
    render_sidebar_footer()
    pg.run()
