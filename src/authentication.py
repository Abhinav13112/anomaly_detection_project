import os
import streamlit as st
from src.database import log_action, verify_user


def load_custom_css():
    """Loads custom CSS style overrides into the Streamlit application."""
    css_path = os.path.join("assets", "css", "style.css")
    if os.path.exists(css_path):
        with open(css_path, "r", encoding="utf-8") as f:
            css_content = f.read()
        st.markdown(f"<style>{css_content}</style>", unsafe_allow_html=True)


def init_auth_state():
    """Initializes session state variables for authentication."""
    if "authenticated" not in st.session_state:
        st.session_state.authenticated = False
    if "username" not in st.session_state:
        st.session_state.username = None
    if "role" not in st.session_state:
        st.session_state.role = None


def logout():
    """Logs the current user out and clears session state."""
    if st.session_state.authenticated:
        log_action(st.session_state.username, "LOG_OUT", "User logged out successfully.")
    st.session_state.authenticated = False
    st.session_state.username = None
    st.session_state.role = None
    st.rerun()


def login_screen():
    """Renders the LogSentrix AI login console."""
    load_custom_css()

    st.markdown("<div class='animated-logo'>LOGSENTRIX AI</div>", unsafe_allow_html=True)
    st.markdown(
        "<div style='text-align: center; color: #4b5563; margin-bottom: 2rem;'>"
        "TRANSFORMING SYSTEM LOGS INTO ACTIONABLE INTELLIGENCE</div>",
        unsafe_allow_html=True,
    )

    _, col2, _ = st.columns([1, 2, 1])

    with col2:
        st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
        st.subheader("🔑 Security Console Login")

        username = st.text_input("Username", placeholder="Enter username...")
        password = st.text_input("Password", type="password", placeholder="Enter password...")

        if st.button("Authenticate", use_container_width=True):
            if not username or not password:
                st.error("Please fill in both fields.")
            else:
                user = verify_user(username, password)
                if user:
                    st.session_state.authenticated = True
                    st.session_state.username = user["username"]
                    st.session_state.role = user["role"]
                    log_action(user["username"], "LOG_IN", f"User logged in with role '{user['role']}'")
                    st.success(f"Authenticated as {user['role']}!")
                    st.rerun()
                else:
                    st.error("Access Denied: Invalid username or password.")

        st.markdown("</div>", unsafe_allow_html=True)

        st.markdown(
            """
            <div style='font-size: 0.85rem; text-align: center; color: #4b5563; margin-top: 1.2rem;'>
                Demo Prototype Accounts:<br>
                • Admin: <code>admin</code> / <code>admin123</code><br>
                • Analyst: <code>analyst</code> / <code>analyst123</code><br>
                • Viewer: <code>viewer</code> / <code>viewer123</code>
            </div>
            """,
            unsafe_allow_html=True,
        )


def has_role(required_roles):
    """Checks if the logged-in user matches any of the required roles."""
    if not st.session_state.authenticated:
        return False
    if isinstance(required_roles, str):
        return st.session_state.role == required_roles
    return st.session_state.role in required_roles


def enforce_permission(required_roles):
    """Enforces that the user has specific roles. Displays alert and halts page execution if not."""
    if not has_role(required_roles):
        st.error("🚫 Access Denied: You do not have permissions to perform this action.")
        st.stop()


def render_sidebar():
    """Renders the sidebar navigation branding, operator details, and terminate session button."""
    with st.sidebar:
        st.markdown(
            """
            <div class="cyber-card" style="padding: 12px; text-align: center; border-left: 4px solid #6366f1;">
                <h3 style="margin: 0; color: #111827; font-family: 'Share Tech Mono';">🛡️ LOGSENTRIX AI</h3>
                <span style="font-size: 0.78rem; color: #4b5563;">ANOMALY INTELLIGENCE CONSOLE</span>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.sidebar.markdown("---")

        st.markdown(
            f"""
            <div class="cyber-card" style="margin-bottom: 16px; padding: 12px;">
                <div style="font-size: 0.8rem; color: #4b5563;">Active Operator:</div>
                <div style="font-weight: bold; color: #4f46e5; font-size: 1.05rem;">@{st.session_state.username}</div>
                <div style="font-size: 0.75rem; background: rgba(99, 102, 241, 0.12); border: 1px solid rgba(99, 102, 241, 0.35); border-radius: 4px; padding: 2px 8px; display: inline-block; margin-top: 6px; color: #4338ca;">
                    {st.session_state.role}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.sidebar.button("🔐 Terminate Session", use_container_width=True):
            logout()
