import streamlit as st

st.title("AI-Powered Phishing Detection System")

url = st.text_input("Enter a URL")

if st.button("Analyze"):
    st.success(f"Scanning URL: {url}")