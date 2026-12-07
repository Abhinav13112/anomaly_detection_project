import time
import streamlit as st
from src.authentication import (
    enforce_permission,
    has_role,
    init_auth_state,
    load_custom_css,
    render_sidebar,
)
from src.database import create_user, get_connection, get_setting, log_action, save_setting

# 1. Enforce Authentication
init_auth_state()
if not st.session_state.authenticated:
    st.switch_page("app.py")
    st.stop()

enforce_permission(["Admin", "Security Analyst"])

# 2. Load Custom CSS & Sidebar
load_custom_css()
render_sidebar()

# 3. Header
st.markdown("<h1 class='cyber-title'>⚙️ CONSOLE CONFIGURATION</h1>", unsafe_allow_html=True)
st.markdown(
    "<p class='cyber-subtitle'>Tune Isolation Forest anomaly sensitivity, alert preferences, and operator accounts.</p>",
    unsafe_allow_html=True,
)

# 4. Load settings from database
db_threshold = float(get_setting("detection_threshold", "0.08"))
db_email_enabled = get_setting("email_alerts_enabled", "False") == "True"
db_email_rec = get_setting("email_alerts_recipient", "security@company.com")
db_sound_enabled = get_setting("sound_alerts_enabled", "True") == "True"

# 5. Tabs
tab_detection, tab_alerts, tab_users = st.tabs([
    "🧠 AI Detection Sensitivity",
    "🔔 Alert Triggers",
    "👤 Admin & Data Maintenance",
])

with tab_detection:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("Isolation Forest Sensitivity Controls")

    st.info(
        "**Active ML Model:** `Scikit-Learn Isolation Forest` (TF-IDF + LSA + HTTP Status + Structural Features). "
        "Adjusting the sensitivity threshold below shifts the `decision_function` cutoff used during batch upload and live monitoring."
    )

    selected_threshold = st.slider(
        "Anomaly Sensitivity Threshold (Expected Contamination Cutoff):",
        min_value=0.01,
        max_value=0.20,
        value=min(max(db_threshold, 0.01), 0.20),
        step=0.01,
        help="Lower values (0.02–0.05) flag only high-deviation outliers. Higher values (0.10–0.20) increase recall on borderline anomalies.",
    )

    if st.button("Apply Model Settings", use_container_width=True):
        save_setting("detection_threshold", f"{selected_threshold:.2f}", st.session_state.username)
        save_setting("active_model", "Isolation Forest", st.session_state.username)
        st.success(f"Sensitivity threshold updated to {selected_threshold:.2f}.")
        time.sleep(0.3)
        st.rerun()

    st.markdown("</div>", unsafe_allow_html=True)

with tab_alerts:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("Notification Channels Setup")

    selected_sound = st.toggle(
        "Enable Browser Alarm Sounds",
        value=db_sound_enabled,
        help="Plays Web Audio beep when anomalies are detected in the UI.",
    )
    selected_email = st.toggle(
        "Enable Simulated Email Notifications",
        value=db_email_enabled,
        help="Writes formatted alert previews to logs/simulated_emails.log and displays toast alerts.",
    )
    selected_email_rec = st.text_input("Simulated Alert Recipient:", value=db_email_rec)

    if st.button("Save Alert Configurations", use_container_width=True):
        save_setting("sound_alerts_enabled", str(selected_sound), st.session_state.username)
        save_setting("email_alerts_enabled", str(selected_email), st.session_state.username)
        save_setting("email_alerts_recipient", selected_email_rec.strip() or "security@company.com", st.session_state.username)
        st.success("Notification settings updated successfully.")
        time.sleep(0.3)
        st.rerun()

    st.markdown("</div>", unsafe_allow_html=True)

with tab_users:
    st.markdown("<div class='cyber-card'>", unsafe_allow_html=True)
    st.subheader("Register Console Operator Account")

    if not has_role("Admin"):
        st.warning("🔒 Access Blocked: Only Administrator accounts can manage operator profiles or reset data.")
    else:
        new_username = st.text_input("Operator Username:", placeholder="e.g. analyst_bob")
        new_password = st.text_input("Password Input:", type="password", placeholder="Set password...")
        new_role = st.selectbox("Assign Permission Role:", options=["Viewer", "Security Analyst", "Admin"])

        if st.button("Provision Operator Profile", use_container_width=True):
            if not new_username or not new_password:
                st.error("Please fill in username and password fields.")
            else:
                success = create_user(new_username.strip(), new_password, new_role, st.session_state.username)
                if success:
                    st.success(f"User account @{new_username.strip()} provisioned as {new_role}!")
                    time.sleep(0.3)
                    st.rerun()
                else:
                    st.error("Username already registered in system directory.")

        st.markdown("---")
        st.subheader("🧹 Database Maintenance")
        st.caption("Clear recorded analysis runs and flagged alerts while preserving user accounts and settings.")
        confirm_reset = st.checkbox("Confirm clearing all recorded analyses and threat alerts")
        if st.button("Reset Analysis & Threat History", use_container_width=True, disabled=not confirm_reset):
            conn = get_connection()
            cur = conn.cursor()
            cur.execute("DELETE FROM detected_threats")
            cur.execute("DELETE FROM analyses_history")
            conn.commit()
            conn.close()
            log_action(st.session_state.username, "RESET_HISTORY", "Cleared detected_threats and analyses_history tables.")
            st.success("Analysis and threat history cleared.")
            time.sleep(0.3)
            st.rerun()

    st.markdown("</div>", unsafe_allow_html=True)
