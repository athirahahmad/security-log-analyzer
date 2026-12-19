# Security Log Analyzer

A Python-based web application that analyses security log files to identify suspicious login activities and repeated failed login attempts.

🔗 **Live Demo:** [Try Security Log Analyzer](https://security-log-analyzer-dmkv9wgw4kfbdoaqepeejf.streamlit.app/)

## Features

- Upload security log files in TXT format.
- Analyse successful and failed login attempts.
- Count total login activities.
- Detect repeated failed login attempts from the same IP address.
- Identify potentially suspicious IP addresses.
- Generate security alerts based on a configurable threshold.
- Display login activity charts.
- View detailed security log records.
- Download analysis results as CSV.

## Technologies Used

- Python 3
- Streamlit
- Pandas
- Matplotlib
- Regular Expressions

## Getting Started

1. Clone this repository.
2. Open the project folder.
3. Install the required dependencies:

```bash
pip install -r requirements.txt
```

4. Run the application:

```bash
streamlit run app.py
```

## Project Purpose

This project demonstrates basic cybersecurity monitoring and log analysis techniques.

It helps identify potentially suspicious login activities by analysing failed login attempts and detecting IP addresses that exceed a specified threshold.

The project introduces fundamental concepts related to security monitoring and intrusion detection.

**Disclaimer:** This is an educational tool that analyses logs in a specific format. Repeated failed login attempts do not necessarily confirm malicious activity.

## Author

Developed as part of a personal cybersecurity learning portfolio.
