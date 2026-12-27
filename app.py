"""AgentShield Streamlit entry point."""
import streamlit as st

from frontend.assistant_ui import render_assistant

st.set_page_config(
    page_title="AgentShield Assistant",
    page_icon="🛡️",
    layout="centered",
)

if __name__ == "__main__":
    render_assistant()
