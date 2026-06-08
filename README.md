# 🔍 Network Traffic Analyzer

Real-time network traffic monitoring and anomaly detection tool, built as a hands-on cybersecurity portfolio project.

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)
![Scapy](https://img.shields.io/badge/Scapy-2.5+-green)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-red?logo=streamlit)
![SQLite](https://img.shields.io/badge/Storage-SQLite-lightgrey?logo=sqlite)
![License](https://img.shields.io/badge/License-MIT-yellow)

## Overview

This tool captures live network packets, extracts key fields (IPs, ports, protocols, TCP flags), applies rule-based detection for suspicious behaviour, persists all events to a SQLite database, and visualises everything in a real-time Streamlit dashboard.

## Architecture


| Module | File | Responsibility |
|---|---|---|
| Capture | `src/capture.py` | Packet capture engine, orchestrates the pipeline |
| Parser | `src/parser.py` | Extracts fields from raw Scapy packets |
| Detector | `src/detector.py` | Rule-based anomaly detection |
| Database | `src/database.py` | SQLite persistence and query layer |
| Dashboard | `src/dashboard.py` | Real-time visualisation with Streamlit |

## Detection Rules

| Rule | Threshold | Description |
|---|---|---|
| Sensitive ports | Any access | SSH (22), Telnet (23), RDP (3389), SMB (445), DBs |
| Port scan | 15 ports/min | Many distinct ports from the same source IP |
| RST flood | 20 resets/min | High volume of TCP resets — possible DoS or scan |
| ICMP flood | 30 pings/min | High volume of ICMP from a single source |

## Installation

```bash
# macOS prerequisite
brew install libpcap

# Clone and set up
git clone https://github.com/YOUR-USERNAME/network-traffic-analyzer.git
cd network-traffic-analyzer
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

## Usage

```bash
# 1. Find your network interface
ifconfig | grep "^en"

# 2. Start capture (requires sudo)
sudo python3 -m src.capture

# 3. Open dashboard (new terminal window)
streamlit run src/dashboard.py
# → http://localhost:8501

# 4. Run tests
python3 tests/test_parser.py
python3 tests/test_detector.py
```

## Tech Stack

| Technology | Version | Purpose |
|---|---|---|
| Python | 3.10+ | Core language |
| Scapy | 2.5+ | Packet capture and parsing |
| SQLite | built-in | Event persistence |
| Streamlit | 1.30+ | Web dashboard |
| Plotly | 5.0+ | Interactive charts |
| Pandas | 2.0+ | Data processing |

## Legal Notice

This tool is intended solely for educational purposes and authorised network monitoring. Capturing traffic on networks you do not own or have explicit permission to monitor is illegal. Use only on your own network or in a lab environment.
