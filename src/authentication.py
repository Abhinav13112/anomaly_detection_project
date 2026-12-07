import os
import streamlit as st
import streamlit.components.v1 as components
from src.database import get_setting, log_action, verify_user

_LOGIN_COMPONENT_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "components", "login_portal")
)
_login_portal = components.declare_component("login_portal", path=_LOGIN_COMPONENT_DIR)


def load_custom_css():
    """Loads the light enterprise stylesheet into Streamlit."""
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
    if "_login_last_submit_id" not in st.session_state:
        st.session_state["_login_last_submit_id"] = None
    if "_login_error_msg" not in st.session_state:
        st.session_state["_login_error_msg"] = None


def authenticate_credentials(username: str, password: str) -> tuple[bool, str | None]:
    """Validates credentials against SQLite and populates session state on success."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        return False, "Please enter both your username and password."

    user = verify_user(clean_user, password)
    if not user:
        return False, "Authentication failed: invalid username or password."

    st.session_state.authenticated = True
    st.session_state.username = user["username"]
    st.session_state.role = user["role"]
    st.session_state["_login_error_msg"] = None
    log_action(user["username"], "LOG_IN", f"User logged in with role '{user['role']}'")
    return True, None


def logout():
    """Logs the current user out and clears session state."""
    if st.session_state.authenticated:
        log_action(st.session_state.username, "LOG_OUT", "User logged out successfully.")
    st.session_state.authenticated = False
    st.session_state.username = None
    st.session_state.role = None
    st.session_state["_login_error_msg"] = None
    st.session_state["_login_last_submit_id"] = None
    st.rerun()


def login_screen():
    """Renders the full-screen 60/40 Three.js 3D split-screen login component."""
    st.markdown(
        """
        <style>
            [data-testid="stSidebar"],
            [data-testid="stHeader"],
            [data-testid="stToolbar"],
            #MainMenu,
            footer {
                display: none !important;
            }
            html, body, .stApp {
                margin: 0 !important;
                padding: 0 !important;
                background-color: #FAFAF7 !important;
                overflow-x: hidden !important;
            }
            .block-container,
            [data-testid="stMainBlockContainer"],
            section.main > div {
                padding: 0 !important;
                margin: 0 !important;
                max-width: 100vw !important;
                width: 100vw !important;
            }
            [data-testid="stVerticalBlock"] {
                gap: 0 !important;
            }
            iframe[title*="login_portal"],
            div[data-testid="stCustomComponentV1"] iframe {
                width: 100vw !important;
                min-height: 100vh !important;
                display: block !important;
                border: none !important;
            }
        </style>
        """,
        unsafe_allow_html=True,
    )

    result = _login_portal(
        error_message=st.session_state.get("_login_error_msg"),
        last_submit_id=st.session_state.get("_login_last_submit_id"),
        key="logsentrix_login_portal",
    )

    if isinstance(result, dict):
        submit_id = result.get("submit_id")
        if submit_id and submit_id != st.session_state.get("_login_last_submit_id"):
            st.session_state["_login_last_submit_id"] = submit_id
            ok, err_msg = authenticate_credentials(
                result.get("username", ""),
                result.get("password", ""),
            )
            if ok:
                st.rerun()
            else:
                st.session_state["_login_error_msg"] = err_msg
                st.rerun()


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
        st.error("Access Denied: Your role does not have permission to access this view.")
        st.stop()


def render_sidebar():
    """Fallback sidebar renderer when a page is executed directly without app.py navigation."""
    threshold = get_setting("detection_threshold", "0.08")
    with st.sidebar:
        st.markdown(
            f"""
            <div style="padding: 4px 4px 10px 4px; border-bottom: 1px solid #E2E8F0; margin-bottom: 10px;">
                <div style="font-size:0.95rem; font-weight:700; color:#111827;">LogSentrix AI</div>
                <div style="font-size:0.72rem; color:#64748B;">Log Intelligence Platform</div>
            </div>
            <div style="background:#F8FAFC; border:1px solid #E2E8F0; border-radius:6px; padding:8px 10px; margin-bottom:10px; font-size:0.78rem; color:#475569;">
                <strong style="color:#111827;">@{st.session_state.username}</strong><br>
                Role: {st.session_state.role} &middot; Threshold: {threshold}
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("Sign out", key="fallback_signout_btn", use_container_width=True):
            logout()
