# ============================================================
# 🚦 MALICIOUS PACKET ANALYZER DASHBOARD
# Author: Albin Shaji
# Description: Streamlit dashboard for PCAP analysis and
#              AI-powered malicious packet detection with visuals.
# ============================================================

import streamlit as st
import pandas as pd
import joblib
import plotly.express as px
from extract_features import extract_features
import warnings

# ------------------------------------------------------------
# ⚙️ Suppress minor deprecation warnings (optional)
# ------------------------------------------------------------
warnings.filterwarnings("ignore")

# ------------------------------------------------------------
# 🎨 Streamlit Page Configuration
# ------------------------------------------------------------
st.set_page_config(
    page_title="🚦 Malicious Packet Analyzer",
    layout="wide",
    page_icon="🧠"
)

st.title("🚦 Malicious Packet Analyzer Dashboard")
st.markdown("### Analyse PCAP files and visualize network activity with AI-powered insights.")

# ------------------------------------------------------------
# 📂 File Upload Section
# ------------------------------------------------------------
uploaded = st.file_uploader("📥 Upload a PCAP File", type=["pcap"])

if not uploaded:
    st.info("Upload a `.pcap` file to begin the analysis.")
    st.stop()

# Save uploaded file
with open("uploaded.pcap", "wb") as f:
    f.write(uploaded.getbuffer())

# ------------------------------------------------------------
# 🔍 Feature Extraction
# ------------------------------------------------------------
st.info("⏳ Extracting features... please wait.")
df = extract_features("uploaded.pcap")

if df.empty:
    st.error("No valid packets were found in this PCAP file.")
    st.stop()

# Compute average packet size
df["avg_pkt_size"] = df["byte_count"] / df["pkt_count"].replace(0, 1)

# ------------------------------------------------------------
# 🤖 Load Model and Predict
# ------------------------------------------------------------
st.info("🤖 Running AI-based classification...")

model = joblib.load("model.pkl")
preds = model.predict(df[["pkt_count", "byte_count", "avg_pkt_size"]])
df["Prediction"] = ["Malicious" if p == 1 else "Benign" for p in preds]

# Add a Suspicious category for borderline traffic
df["Suspicious_Score"] = (
    (df["avg_pkt_size"].between(300, 600)).astype(int) * 0.5 +
    (df["pkt_count"].between(400, 700)).astype(int) * 0.5
)
df.loc[df["Suspicious_Score"] > 0.8, "Prediction"] = "Suspicious"

# ------------------------------------------------------------
# 📊 Summary Statistics
# ------------------------------------------------------------
total = len(df)
malicious = (df["Prediction"] == "Malicious").sum()
suspicious = (df["Prediction"] == "Suspicious").sum()
benign = total - malicious - suspicious

col1, col2, col3 = st.columns(3)
col1.metric("🔢 Total Flows", total)
col2.metric("🛑 Malicious", malicious)
col3.metric("🟡 Suspicious", suspicious)

# ------------------------------------------------------------
# 🥧 Pie Chart - Traffic Composition
# ------------------------------------------------------------
st.subheader("📊 Traffic Composition Overview")

pie_data = pd.DataFrame({
    "Category": ["Benign", "Suspicious", "Malicious"],
    "Count": [benign, suspicious, malicious]
})

fig_pie = px.pie(
    pie_data,
    names="Category",
    values="Count",
    color="Category",
    color_discrete_map={
        "Benign": "#22c55e",      # Green
        "Suspicious": "#facc15",  # Yellow
        "Malicious": "#ef4444"    # Red
    },
    hole=0.45
)
st.plotly_chart(fig_pie, width="stretch")

# ------------------------------------------------------------
# 📈 Bar Chart - Packets per Protocol
# ------------------------------------------------------------
st.subheader("📈 Packets by Protocol Type")

proto_df = df.groupby("protocol")["pkt_count"].sum().reset_index()
fig_bar = px.bar(
    proto_df,
    x="protocol",
    y="pkt_count",
    color="protocol",
    title="Packets per Protocol",
    labels={"protocol": "Protocol", "pkt_count": "Packet Count"}
)
st.plotly_chart(fig_bar, width="stretch")

# ------------------------------------------------------------
# 🧾 Data Table - Clean White Background + Coloured Text
# ------------------------------------------------------------
st.subheader("🧾 Detailed Flow Analysis")

def color_text(val):
    """Color the Prediction text instead of the cell background."""
    if val == "Malicious":
        return "color: red; font-weight: bold;"
    elif val == "Suspicious":
        return "color: orange; font-weight: bold;"
    elif val == "Benign":
        return "color: green; font-weight: bold;"
    return ""

styled_df = df.style.map(color_text, subset=["Prediction"])
st.dataframe(styled_df, width="stretch")  # ✅ Updated to avoid future warning

# ------------------------------------------------------------
# 📥 Download Results
# ------------------------------------------------------------
st.download_button(
    label="📥 Download Results as CSV",
    data=df.to_csv(index=False),
    file_name="packet_analysis_results.csv",
    mime="text/csv"
)

# ------------------------------------------------------------
# 📋 Final Summary Insights
# ------------------------------------------------------------
st.subheader("📋 Summary Insights")

if malicious > 0:
    st.error(f"⚠️ {malicious} malicious flows detected — potential threats found!")
elif suspicious > 0:
    st.warning(f"⚠️ {suspicious} suspicious flows detected — further investigation advised.")
else:
    st.success("✅ All traffic appears safe. No malicious activity detected.")
