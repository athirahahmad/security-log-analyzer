import streamlit as st
import pandas as pd
import re
import matplotlib.pyplot as plt
from io import StringIO

st.set_page_config(
    page_title="Security Log Analyzer",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 Security Log Analyzer")

st.write(
    "Analyse security logs, monitor login activities "
    "and identify potentially suspicious behaviour."
)

st.info(
    "This educational tool analyses sample login logs. "
    "It does not replace a professional SIEM system."
)

# Sidebar settings
st.sidebar.header("Detection Settings")

threshold = st.sidebar.number_input(
    "Failed login threshold",
    min_value=2,
    max_value=20,
    value=3,
    help="Number of failed login attempts from one IP address before generating an alert."
)

# Sample log format:
# 2026-12-19 09:00:00 192.168.1.10 LOGIN_SUCCESS

def analyse_logs(log_content):

    records = []

    pattern = (
        r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
        r"(\d{1,3}(?:\.\d{1,3}){3})\s+"
        r"(LOGIN_SUCCESS|LOGIN_FAILED)"
    )

    for line_number, line in enumerate(
        log_content.splitlines(), start=1
    ):

        match = re.search(pattern, line)

        if match:
            timestamp, ip, status = match.groups()

            records.append({
                "Timestamp": timestamp,
                "IP Address": ip,
                "Status": status,
                "Line": line_number
            })

    return pd.DataFrame(records)


# Upload section
st.header("📂 Upload Security Log")

uploaded_file = st.file_uploader(
    "Upload a .txt log file",
    type=["txt"]
)

# Sample data
with st.expander("View sample log format"):

    sample_logs = """2026-12-19 09:00:00 192.168.1.10 LOGIN_SUCCESS
2026-12-19 09:05:00 192.168.1.20 LOGIN_FAILED
2026-12-19 09:06:00 192.168.1.20 LOGIN_FAILED
2026-12-19 09:07:00 192.168.1.20 LOGIN_FAILED
2026-12-19 09:10:00 192.168.1.15 LOGIN_SUCCESS
2026-12-19 09:15:00 192.168.1.30 LOGIN_FAILED
2026-12-19 09:20:00 192.168.1.10 LOGIN_SUCCESS
"""

    st.code(sample_logs)

    st.download_button(
        "Download Sample Log",
        data=sample_logs,
        file_name="sample_security_log.txt",
        mime="text/plain"
    )


if uploaded_file is not None:

    log_content = uploaded_file.getvalue().decode(
        "utf-8", errors="replace"
    )

    df = analyse_logs(log_content)

    st.divider()

    st.header("📊 Security Analysis Dashboard")

    if df.empty:

        st.warning(
            "No valid login records were found. "
            "Please check the log file format."
        )

    else:

        successful = len(
            df[df["Status"] == "LOGIN_SUCCESS"]
        )

        failed = len(
            df[df["Status"] == "LOGIN_FAILED"]
        )

        total = len(df)

        # Count failed attempts by IP
        failed_by_ip = (
            df[df["Status"] == "LOGIN_FAILED"]
            .groupby("IP Address")
            .size()
            .sort_values(ascending=False)
        )

        suspicious_ips = failed_by_ip[
            failed_by_ip >= threshold
        ]

        # Summary metrics
        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Attempts", total)
        col2.metric("Successful Logins", successful)
        col3.metric("Failed Logins", failed)
        col4.metric("Suspicious IPs", len(suspicious_ips))

        st.divider()

        # Security alerts
        st.subheader("🚨 Security Alerts")

        if not suspicious_ips.empty:

            for ip, count in suspicious_ips.items():

                st.error(
                    f"Suspicious activity detected: {ip} "
                    f"recorded {count} failed login attempts."
                )

        else:

            st.success(
                "No IP addresses exceeded the failed login threshold."
            )

        # Login activity chart
        st.subheader("Login Activity Overview")

        activity = pd.Series({
            "Successful": successful,
            "Failed": failed
        })

        fig, ax = plt.subplots()

        activity.plot(
            kind="bar",
            ax=ax
        )

        ax.set_ylabel("Number of Attempts")
        ax.set_xlabel("Login Status")
        ax.set_title("Successful vs Failed Login Attempts")

        st.pyplot(fig)

        # IP analysis
        st.subheader("Failed Login Attempts by IP")

        if not failed_by_ip.empty:

            st.bar_chart(failed_by_ip)

        else:

            st.info("No failed login attempts found.")

        # Detailed records
        st.subheader("📋 Log Records")

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        # Download report
        csv = df.to_csv(index=False).encode("utf-8")

        st.download_button(
            "⬇️ Download Analysis Report",
            data=csv,
            file_name="security_analysis_report.csv",
            mime="text/csv"
        )

        st.success("Security log analysis completed successfully!")


st.divider()

st.caption(
    "Security Log Analyzer | Python | Streamlit | Pandas"
)
