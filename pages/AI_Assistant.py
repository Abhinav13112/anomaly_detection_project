import streamlit as st
from src.chatbot import chatbot
from src.ui_shell import init_page

# 1. Shared Shell
init_page(
    title="Query Assistant",
    subtitle="Offline rule- and database-backed assistant for querying recorded anomalies, IPs, and detection logic.",
)

if "chat_history" not in st.session_state:
    st.session_state.chat_history = [
        {
            "role": "assistant",
            "content": (
                "Query recorded analysis data offline. Try asking:\n"
                "- **Give today's summary**\n"
                "- **Show correlated incidents**\n"
                "- **Show critical threats**\n"
                "- **Investigate 203.0.113.45** (any IP address in your logs)\n"
                "- **Why was this anomaly detected?**"
            ),
        }
    ]

with st.container(border=True):
    for msg in st.session_state.chat_history:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

user_input = st.chat_input("Ask about recorded threats, correlated incidents, an IP address, or detection logic...")

if user_input:
    st.session_state.chat_history.append({"role": "user", "content": user_input})
    bot_response = chatbot.get_response(user_input)
    st.session_state.chat_history.append({"role": "assistant", "content": bot_response})
    st.rerun()
