import streamlit as st
import pandas as pd
import plotly.express as px

from parser import parse_auth_log, parse_access_log
from detector import (
    detect_failed_logins,
    detect_bruteforce,
    detect_web_attacks,
    generate_summary
)

# -----------------------------
# Page Config
# -----------------------------

st.set_page_config(
    page_title="Security Log Analyzer",
    page_icon="🛡",
    layout="wide"
)

st.title("🛡 Security Log Analyzer Dashboard")

# -----------------------------
# Read Logs
# -----------------------------

auth_logs = parse_auth_log("logs/auth.log")
access_logs = parse_access_log("logs/access.log")

summary = generate_summary(auth_logs, access_logs)

failed = detect_failed_logins(auth_logs)
brute = detect_bruteforce(auth_logs)
web = detect_web_attacks(access_logs)

# -----------------------------
# Risk Score
# -----------------------------

risk = min(
    summary["failed_logins"] +
    len(brute) * 15 +
    len(web),
    100
)

if risk >= 80:
    color = "red"
    level = "HIGH"

elif risk >= 50:
    color = "orange"
    level = "MEDIUM"

else:
    color = "green"
    level = "LOW"

st.markdown(
f"""
## Risk Score

### :{color}[{risk}/100]

**Overall Risk : {level}**
"""
)

# -----------------------------
# Cards
# -----------------------------

c1,c2,c3,c4 = st.columns(4)

c1.metric(
    "Failed Logins",
    summary["failed_logins"]
)

c2.metric(
    "Successful",
    summary["successful_logins"]
)

c3.metric(
    "Web Requests",
    summary["web_requests"]
)

c4.metric(
    "Brute Force Alerts",
    len(brute)
)

# -----------------------------
# Top Attackers
# -----------------------------

st.header("Top Attackers")

df = pd.DataFrame(

    failed.items(),

    columns=[
        "IP Address",
        "Failed Attempts"
    ]

)

fig = px.bar(

    df,

    x="IP Address",

    y="Failed Attempts",

    text="Failed Attempts",

    title="Failed Login Attempts by IP"

)

st.plotly_chart(
    fig,
    use_container_width=True
)

# -----------------------------
# Web Alerts
# -----------------------------

st.header("Web Attack Alerts")

if len(web)==0:

    st.success("No Web Attacks")

else:

    st.dataframe(pd.DataFrame(web))

# -----------------------------
# Brute Force Alerts
# -----------------------------

st.header("Brute Force Alerts")

if len(brute)==0:

    st.success("No Brute Force")

else:

    st.dataframe(pd.DataFrame(brute))

# -----------------------------
# Authentication Logs
# -----------------------------

st.header("Authentication Logs")

st.dataframe(pd.DataFrame(auth_logs))

# -----------------------------
# Access Logs
# -----------------------------

st.header("Access Logs")

st.dataframe(pd.DataFrame(access_logs))