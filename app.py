import streamlit as st
import requests

API_URL = "http://127.0.0.1:8000/scan"

st.set_page_config(page_title="QR Shield AI", page_icon="🛡️", layout="centered")
st.title("🛡️ QR Shield AI")
st.caption("AI-Based QR Code Phishing Detection & Security Analysis System")

uploaded = st.file_uploader(
    "Upload a QR code image",
    type=["png", "jpg", "jpeg", "bmp", "webp"],
)

if uploaded is not None:
    st.image(uploaded, caption="Uploaded QR Code", width=250)

    if st.button("Analyze QR Code", type="primary"):
        files = {"file": (uploaded.name, uploaded.getvalue(), uploaded.type)}
        with st.spinner("Decoding and analyzing..."):
            try:
                r = requests.post(API_URL, files=files, timeout=30)
            except Exception as e:
                st.error(f"Could not reach backend: {e}")
                st.stop()

        if r.status_code != 200:
            try:
                detail = r.json().get("detail", r.text)
            except Exception:
                detail = r.text
            st.error(f"Error: {detail}")
        else:
            data = r.json()
            verdict = data.get("verdict", "Unknown")
            score = data.get("risk_score")

            if verdict == "Malicious":
                st.error(f"🚨 Verdict: {verdict} — Risk Score: {score}/100")
            elif verdict == "Suspicious":
                st.warning(f"⚠️ Verdict: {verdict} — Risk Score: {score}/100")
            elif verdict == "Safe":
                st.success(f"✅ Verdict: {verdict} — Risk Score: {score}/100")
            else:
                st.info(f"ℹ️ Verdict: {verdict}")

            st.subheader("Decoded Payload")
            st.code(data.get("url") or data.get("payload", "N/A"))

            if data.get("ml_probability") is not None:
                st.metric("ML Phishing Probability", f"{data['ml_probability']*100:.1f}%")

            st.subheader("Reasons")
            for reason in data.get("reasons", []):
                st.write(f"- {reason}")

            with st.expander("Raw Analysis Details"):
                st.json(data)
