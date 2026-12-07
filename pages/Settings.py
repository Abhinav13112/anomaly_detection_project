import time
import streamlit as st

from src.authentication import has_role
from src.database import create_user, get_connection, get_setting, log_action, save_setting
from src.ui_shell import init_page

# 1. Shared Shell (Admin / Security Analyst)
init_page(
    title="Settings",
    subtitle="Configure Isolation Forest sensitivity, notification preferences, and operator access.",
    required_roles=["Admin", "Security Analyst"],
)

# 2. Load current DB settings
db_threshold = float(get_setting("detection_threshold", "0.08"))
db_email_enabled = get_setting("email_alerts_enabled", "False") == "True"
db_email_rec = get_setting("email_alerts_recipient", "security@company.com")
db_sound_enabled = get_setting("sound_alerts_enabled", "True") == "True"

# 3. Grouped Configuration Tabs
tab_detection, tab_alerts, tab_users = st.tabs([
    "Detection Sensitivity",
    "Notification Channels",
    "Operator Accounts & Maintenance",
])

with tab_detection:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Isolation Forest Threshold Configuration</div>", unsafe_allow_html=True)
        st.caption(
            "Active model: Scikit-Learn Isolation Forest (TF-IDF + LSA + HTTP status + structural signals). "
            "Adjusting the threshold shifts the decision_function cutoff used in Log Analysis and Live Monitor."
        )

        selected_threshold = st.slider(
            "Anomaly Sensitivity Threshold (Contamination Cutoff)",
            min_value=0.01,
            max_value=0.20,
            value=min(max(db_threshold, 0.01), 0.20),
            step=0.01,
            help="Lower values (0.02–0.05) flag only high-deviation outliers. Higher values (0.10–0.20) increase sensitivity on borderline records.",
        )

        col_save, col_reset, _ = st.columns([1.2, 1.2, 2.6])
        with col_save:
            if st.button("Save Threshold", type="primary", use_container_width=True):
                save_setting("detection_threshold", f"{selected_threshold:.2f}", st.session_state.username)
                save_setting("active_model", "Isolation Forest", st.session_state.username)
                st.success(f"Threshold updated to {selected_threshold:.2f}.")
                time.sleep(0.25)
                st.rerun()
        with col_reset:
            if st.button("Reset to Default (0.08)", use_container_width=True):
                save_setting("detection_threshold", "0.08", st.session_state.username)
                st.success("Threshold reset to default 0.08.")
                time.sleep(0.25)
                st.rerun()

with tab_alerts:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Alert Notification Preferences</div>", unsafe_allow_html=True)
        st.caption("Controls browser audio feedback and simulated alert logging to logs/simulated_emails.log.")

        selected_sound = st.toggle(
            "Enable browser alert sounds",
            value=db_sound_enabled,
            help="Plays a Web Audio notification tone when anomalies are flagged in the UI.",
        )
        selected_email = st.toggle(
            "Enable simulated email alerts",
            value=db_email_enabled,
            help="Writes formatted alert previews to logs/simulated_emails.log and shows toast notifications.",
        )
        selected_email_rec = st.text_input(
            "Simulated Alert Recipient",
            value=db_email_rec,
            help="Target distribution address recorded inside simulated email logs.",
        )

        if st.button("Save Notification Settings", type="primary"):
            save_setting("sound_alerts_enabled", str(selected_sound), st.session_state.username)
            save_setting("email_alerts_enabled", str(selected_email), st.session_state.username)
            save_setting(
                "email_alerts_recipient",
                selected_email_rec.strip() or "security@company.com",
                st.session_state.username,
            )
            st.success("Notification preferences saved.")
            time.sleep(0.25)
            st.rerun()

with tab_users:
    with st.container(border=True):
        st.markdown("<div class='ls-section-title'>Operator Account Provisioning</div>", unsafe_allow_html=True)
        if not has_role("Admin"):
            st.warning("Access Restricted: Only Administrator accounts can provision users or reset analysis data.")
        else:
            c1, c2, c3 = st.columns(3)
            with c1:
                new_username = st.text_input("Username", placeholder="e.g. analyst_bob")
            with c2:
                new_password = st.text_input("Password", type="password", placeholder="Set password")
            with c3:
                new_role = st.selectbox("Role", options=["Viewer", "Security Analyst", "Admin"])

            if st.button("Create Operator Account", type="primary"):
                if not new_username or not new_password:
                    st.error("Both username and password are required.")
                else:
                    if create_user(new_username.strip(), new_password, new_role, st.session_state.username):
                        st.success(f"Operator @{new_username.strip()} created with role '{new_role}'.")
                        time.sleep(0.25)
                        st.rerun()
                    else:
                        st.error("Username already exists.")

            st.markdown("<hr style='margin:1rem 0; border:none; border-top:1px solid #E2E8F0;'>", unsafe_allow_html=True)
            st.markdown("<div class='ls-section-title'>Workspace Data Maintenance</div>", unsafe_allow_html=True)
            st.caption("Clears recorded analysis runs and flagged alerts while preserving user accounts and settings.")
            confirm_reset = st.checkbox("Confirm clearing all analysis runs and threat alerts")
            if st.button("Reset Analysis & Threat History", disabled=not confirm_reset):
                conn = get_connection()
                cur = conn.cursor()
                cur.execute("DELETE FROM detected_threats")
                cur.execute("DELETE FROM analyses_history")
                conn.commit()
                conn.close()
                log_action(st.session_state.username, "RESET_HISTORY", "Cleared detected_threats and analyses_history tables.")
                st.success("Analysis and threat history cleared.")
                time.sleep(0.25)
                st.rerun()
