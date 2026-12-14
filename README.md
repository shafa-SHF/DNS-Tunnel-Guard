# DNS-Tunnel-Guard Dashboard

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.x-000000?logo=flask&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-Packet%20Capture-2B5B84)
![Chart.js](https://img.shields.io/badge/Chart.js-4.x-FF6384?logo=chartdotjs&logoColor=white)
![Security](https://img.shields.io/badge/Domain-Network%20Security%20%2F%20SOC-ef4444)

**DNS-Tunnel-Guard** is a real-time network security monitoring tool and web dashboard designed to detect covert **DNS tunneling** and **Shannon Entropy anomalies**. It captures live DNS traffic across active network interfaces, extracts lexical and behavioral features from every query, evaluates subtle exfiltration patterns dynamically without rigid hardcoded thresholds, and streams actionable telemetry to a responsive dark-mode SOC dashboard.

---

## Table of Contents

- [Introduction](#introduction)
- [Key Features](#key-features)
- [Technology Stack](#technology-stack)
- [Wireshark vs. Scapy: Role Distinction](#wireshark-vs-scapy-role-distinction)
- [System Architecture](#system-architecture)
- [Core Detection Concepts](#core-detection-concepts)
- [Project Structure](#project-structure)
- [Installation & Setup](#installation--setup)
- [Usage & Live Testing](#usage--live-testing)
- [API Reference](#api-reference)
- [Visuals / Dashboard Walkthrough](#visuals--dashboard-walkthrough)

---

## Introduction

DNS (UDP port 53) is almost universally allowed through corporate and home firewalls, making it a frequent covert channel for **data exfiltration** and **command-and-control (C2)** communication. Attackers encode stolen data or C2 beacons inside long, high-entropy subdomains (for example, `a9f8k3j2d9s8a7f6b4c1e0x5z2m7n8q4p6r9t1v3.bad-domain.com`) or trickle short encoded chunks across many unique subdomains under the same base domain.

**DNS-Tunnel-Guard** continuously monitors live DNS queries, logs **both normal and suspicious traffic** for baseline visibility, scores every record using statistical and behavioral anomaly detection, and displays real-time alerts, volume trends, and forensic inspection tools in the browser.

---

## Key Features

- **Multi-Interface Live DNS Sniffing:** Captures UDP port 53 DNS query packets (`DNSQR` with `qr == 0`) across all active interfaces (Wi-Fi, VPN/TAP adapters, and Loopback) with an optional simulation mode (`--simulate`) when Npcap or administrator privileges are unavailable.
- **Full Traffic Logging:** Records every observed DNS query—normal and suspicious alike—so dynamic baselines remain accurate and analysts have full forensic context.
- **Dynamic Anomaly Detection (No Static Thresholds):** Replaces brittle hardcoded entropy/length rules with adaptive Modified Z-scores (Median + MAD), alphanumeric transition randomness, cross-record behavioral churn analysis, and `scikit-learn` Isolation Forest outlier detection.
- **Real-Time SOC Web Dashboard:**
  - **KPI Summary Cards:** Total Queries, Suspicious Queries (with percentage rate), Normal Queries, and Peak Shannon Entropy.
  - **Live Query Volume Line Chart (Chart.js):** Plots total vs. suspicious DNS query volume over time with adaptive `Auto`, `Per Second`, `Per Minute`, and `Per Hour` time bucketing.
  - **Interactive Inspection Modal:** Click any table row or its **Inspect** button to fetch and display the record's live `anomaly_score` (percentage + decimal), `detection_reasons`, subdomain/base-domain breakdown, encoding hint, and same-host activity.
  - **Filtering & Auto-Refresh:** Filter by status (`All`, `Suspicious`, `Normal`), DNS record type (`A`, `AAAA`, `TXT`, `CNAME`, `MX`, `NS`, `NULL`), free-text search, and configurable auto-refresh intervals (`Off`, `3s`, `5s`, `10s`, `30s`).
  - **Log Export (CSV & JSON):** One-click export of filtered network logs to timestamped CSV (with spreadsheet formula-injection protection) or structured JSON files.

---

## Technology Stack

| Layer | Technology | Role in DNS-Tunnel-Guard |
| --- | --- | --- |
| **Packet Capture Driver** | **Npcap** | Low-level Windows packet capture driver (libpcap-compatible) granting raw access to active NICs, VPN adapters, and Loopback traffic. |
| **Deep Packet Analysis** | **Wireshark** | Companion forensic tool used by analysts to inspect raw PCAP captures, verify full packet headers/responses, and validate subtle tunneling payloads manually. |
| **Programmatic Sniffing & Parsing** | **Scapy** | Embedded in Python to filter `udp port 53` traffic in real time (`sniff(..., store=False)`) and extract `IP`/`IPv6` source addresses, `DNSQR.qname`, and `qtype`. |
| **Core Processing & Detection** | **Python 3.11+**, `numpy`, `scikit-learn` | Runs live collectors (`dns_collector.py`, `dns_tunnel_guard.py`), computes Shannon Entropy and lexical features, and executes dynamic anomaly/behavioral scoring (`anomaly_detector.py`). |
| **Backend Server & REST API** | **Flask** (`app.py`) | Serves the frontend dashboard and exposes JSON REST endpoints for querying, ingesting, and re-analyzing DNS logs. |
| **Database Layer** | **SQLite / PostgreSQL** | Persistent storage for `dns_queries` (`query_id`, `timestamp`, `client_ip`, `query_domain`, `record_type`, `subdomain_length`, `shannon_entropy`, `is_suspicious`, `anomaly_score`, `detection_reasons`). Lightweight local deployments can use **SQLite**; this repository is pre-configured for **PostgreSQL** (`schema.sql` + `psycopg2` + `.env`) to support concurrent collector writes and Flask reads cleanly. |
| **Frontend Dashboard** | **HTML5, CSS3, JavaScript, Chart.js 4** | Responsive dark-mode interface (`dashboard/`) with live polling, interactive modals, Chart.js visualizations, and CSV/JSON exports. |

---

## Wireshark vs. Scapy: Role Distinction

Although **Wireshark** and **Scapy** both rely on **Npcap** (on Windows) or **libpcap** (on Linux/macOS) underneath to read raw network frames from your network interfaces, they serve completely different roles in this architecture:

| Aspect | Wireshark | Scapy (in `dns_collector.py` / `dns_tunnel_guard.py`) |
| --- | --- | --- |
| **Primary Purpose** | Interactive **deep packet analysis** and manual forensic investigation via GUI (`tshark`/Wireshark). | Automated, **programmatic packet capture and parsing** directly inside Python. |
| **How It Is Used Here** | Used by the analyst alongside DNS-Tunnel-Guard to inspect full packet hex dumps, DNS flags, TTLs, response payloads, and exported `.pcap` files when validating an alert. | Runs continuously in Python with `sniff(filter="udp port 53", prn=handle_packet, store=False)` to intercept live DNS queries (`qr == 0`), decode `DNSQR.qname`, map `qtype`, and pass structured fields directly to the anomaly engine and database. |
| **Memory & Automation** | Stores full multi-layer packet dissections for interactive browsing. | Discards raw packets immediately after callback (`store=False`), extracting only lightweight metadata for continuous real-time backend ingestion. |

In short: **Npcap** captures packets from the OS network stack, **Wireshark** gives humans deep interactive visibility into raw packets and PCAP traces, and **Scapy** acts as the automated parser feeding structured DNS records into the Python backend.

---

## System Architecture

```mermaid
flowchart LR
    NIC["Active Network Interfaces (Wi-Fi / VPN / Loopback)"] --> NPCAP["Npcap Packet Capture Driver"]
    NPCAP --> WS["Wireshark (Deep Packet Analysis & PCAP Forensics)"]
    NPCAP --> SCAPY["Scapy Sniffer (UDP Port 53, DNSQR qr == 0)"]
    SCAPY --> PY["Python Collector & Feature Extractor (dns_collector.py / dns_tunnel_guard.py)"]
    PY --> ENGINE["Dynamic Anomaly & Behavioral Engine (anomaly_detector.py)"]
    ENGINE --> DB["Database (SQLite / PostgreSQL: dns_queries)"]
    DB --> FLASK["Flask REST API Server (app.py)"]
    FLASK --> UI["Responsive Dashboard (HTML/CSS/JS + Chart.js)"]
    UI -- "Manual / Auto-Refresh & Inspect" --> FLASK
    UI -- "Download Filtered Logs" --> EXPORT["CSV / JSON Export"]
```

### Data Flow Summary
1. **Capture:** Npcap mirrors packets on active interfaces; Scapy filters `udp port 53` and isolates outgoing DNS queries (`qr == 0`).
2. **Feature Extraction:** Python strips trailing dots, splits the subdomain payload from the base domain, calculates `subdomain_length`, `shannon_entropy`, digit ratio, and letter↔digit transition ratio.
3. **Storage:** Every query (normal and suspicious) is inserted safely using parameterized SQL queries (`%s`).
4. **Dynamic Evaluation:** `anomaly_detector.py` evaluates the full logged history to compute `anomaly_score`, `is_suspicious`, and human-readable `detection_reasons`, updating PostgreSQL/SQLite.
5. **Visualization & Forensics:** Flask serves `/api/dns-queries` as JSON; the frontend updates KPI cards, the Chart.js time-series graph, the filterable table, and the **Inspect** detail modal in real time.

---

## Core Detection Concepts

### 1. Shannon Entropy Calculation

Shannon Entropy measures the average unpredictability (information density, in bits per character) of a DNS subdomain:

$$H(X) = -\sum_{i=1}^{n} p(x_i)\,\log_2 p(x_i)$$

Where:
- $x_i$ is each unique character in the extracted subdomain.
- $p(x_i) = \frac{\text{count}(x_i)}{\text{length}}$ is that character's relative frequency.
- Empty subdomains (e.g., bare `example.com`) cleanly return `0.0`, and identical-character subdomains (e.g., `www`) return `0.0`.

**Why it matters:**
- Normal human-readable subdomains (`www`, `mail`, `api`, `docs`) reuse a small set of letters and typically score **`0.0 – 3.0` bits**.
- Encoded tunneling payloads (Hex, Base32, Base64, compressed/encrypted chunks) distribute characters evenly and frequently score **`3.5 – 5.5+` bits** (for example, `a9f8k3j2d9s8a7f6b4c1e0x5z2m7n8q4p6r9t1v3` scores **`4.6842` bits**).

### 2. Dynamic Anomaly Detection

Static rules (such as `entropy >= 3.5` or `length >= 30`) produce false positives on legitimate cloud/CDN hostnames (like `signaler-pa.clients6.google.com`) while missing shorter tunneling chunks. Instead, `anomaly_detector.py` combines:

- **Deduplicated Robust Baseline (Modified Z-Scores):** Computes upper-tail Modified Z-scores using the **Median + MAD** (with Mean Absolute Deviation fallback and scale regularization) over the lower 65% bulk of unique domains for `shannon_entropy`, `log1p(subdomain_length)`, `digit_ratio`, and letter↔digit `transition_ratio`.
- **Alphanumeric Transition Randomness:** Natural words rarely alternate between digits and letters (`signaler-pa.clients6` has ~6% transitions), whereas encoded tunneling chunks alternate frequently (`50%–100%`).
- **Unsupervised Isolation Forest (`scikit-learn`):** Automatically activates once ≥12 unique domains are observed to detect multi-dimensional outliers across lexical and behavioral features.
- **Adaptive Decision Cutoff:** Calibrates the `anomaly_score` (`0.0 – 1.0`) threshold dynamically from the baseline score distribution's Tukey upper fence (`Q3 + 1.5 * IQR`), bounded to `[0.50, 0.75]`.

### 3. Behavioral Churn

Subtle ("low-and-slow") tunneling campaigns evade single-query checks by sending **short subdomains** (e.g., 8 characters each: `9f1a2b3c.stealth-c2.io`, `4d5e6f7a.stealth-c2.io`, `8b9c0d1e.stealth-c2.io`, `2f3a4b5c.stealth-c2.io`).

**Behavioral Churn** catches these campaigns by aggregating across all logged records:
- **Unique Subdomain Diversity per Base Domain:** Tracks how many distinct non-empty subdomains target the same base domain and what ratio of queries are unique (`unique_subdomains / total_queries`).
- **Per-Client Subdomain Churn:** Flags individual client IPs querying many distinct subdomains under a single base domain.
- **Domain-Level Randomness Propagation:** Propagates high average lexical randomness from a base domain to shorter probes targeting the same tunneling domain.

---

## Project Structure

```text
DNS-Tunnel-Guard/
├── anomaly_detector.py     # Dynamic statistical, behavioral & Isolation Forest engine
├── app.py                  # Flask backend server & JSON REST API
├── dns_collector.py        # Multi-interface live Scapy DNS sniffer with auto-scoring
├── dns_tunnel_guard.py     # CLI runner (--test, --sniff, --simulate)
├── schema.sql              # Database schema definition for dns_queries
├── .env                    # Local DB & Flask configuration (do not commit)
├── README.md               # Project documentation
├── dashboard/
│   ├── index.html          # Responsive dashboard & Inspect modal markup
│   ├── styles.css          # Dark SOC theme, high-contrast dropdowns & responsive layout
│   └── dashboard.js        # Live API polling, Chart.js graph, modal sync & CSV/JSON export
└── assets/
    ├── dashboard-overview.png       # Full-page dashboard overview screenshot
    ├── query-inspect.png            # Interactive query inspection modal screenshot
    └── dashboard-filtered-view.png  # Filtered live monitoring table screenshot
```

---

## Installation & Setup

### Prerequisites
- **Python 3.11+**
- **Npcap** (Windows): Download and install from [https://npcap.com/](https://npcap.com/) (enable *"Install Npcap in WinPcap API-compatible Mode"* and *"Support loopback traffic"*).
- **Wireshark** *(optional, for deep packet inspection)*: Download from [https://www.wireshark.org/](https://www.wireshark.org/).
- **Database:**
  - **PostgreSQL 16+** *(default configured in this repository)*, **or**
  - **SQLite 3** *(built into Python's `sqlite3` standard library if adapting `get_db_connection()` for a single-file local deployment)*.

### 1. Clone the Repository & Install Python Dependencies

```powershell
git clone <your-repo-url> DNS-Tunnel-Guard
cd DNS-Tunnel-Guard

# Optional: create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install required packages
pip install flask psycopg2-binary python-dotenv scapy numpy scikit-learn
```

### 2. Configure Environment Variables (`.env`)

Create a `.env` file in the project root (never commit real credentials to Git):

```env
DB_HOST=localhost
DB_PORT=5432
DB_NAME=dns_guard
DB_USER=postgres
DB_PASSWORD=your_secure_password

FLASK_HOST=127.0.0.1
FLASK_PORT=5000
FLASK_DEBUG=true
CORS_ORIGIN=*
```

### 3. Initialize the Database Schema

For **PostgreSQL**:
```powershell
createdb -U postgres dns_guard
psql -U postgres -d dns_guard -f schema.sql
```

*(Note: `app.py`, `dns_collector.py`, and `dns_tunnel_guard.py` also run `CREATE TABLE IF NOT EXISTS` / `ADD COLUMN IF NOT EXISTS` automatically on startup to ensure `anomaly_score` and `detection_reasons` exist.)*

---

## Usage & Live Testing

### 1. Start the Flask Backend & Dashboard Server

```powershell
python app.py
```

Open **http://127.0.0.1:5000/** in your browser.

### 2. Start Live Multi-Interface Packet Capture

Open an **Administrator** PowerShell terminal (required by Npcap for live capture) and run:

```powershell
python dns_collector.py
```

The collector prints all active interfaces (e.g., Wi-Fi, OpenVPN TAP, Loopback), captures every UDP port 53 DNS query in real time, runs dynamic anomaly scoring immediately after inserting, and prints `[NORMAL]` or `[SUSPICIOUS]` with the live score.

*(Alternatively, run `python dns_tunnel_guard.py --simulate --count 10 --delay 1` to stream realistic normal + tunneling traffic without Npcap.)*

### 3. Trigger a Live Suspicious Alert (`nslookup`)

In another terminal, run a high-entropy tunneling-style DNS lookup:

```powershell
nslookup -type=TXT a9f8k3j2d9s8a7f6b4c1e0x5z2m7n8q4p6r9t1v3.example.com
```

Within seconds:
1. `dns_collector.py` logs the packet as **`[SUSPICIOUS]`** with its live anomaly score and triggered reasons.
2. The dashboard at `http://127.0.0.1:5000/` updates automatically, plotting the spike on the Chart.js line graph and highlighting the row in red.
3. Click the row or **Inspect** to view its full forensic breakdown.

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Verifies Flask and database connectivity (`{"status": "ok", "database": "connected"}`). |
| `GET` | `/api/dns-queries` | Returns the latest DNS query records as JSON (`?limit=50&suspicious=true\|false`), including `anomaly_score` and `detection_reasons`. |
| `POST` | `/api/dns-queries` | Ingests a single query object or batch (`{"queries": [...]}`), logs all records (normal & suspicious), runs dynamic anomaly detection, and returns `201 Created` with live scores and baseline metrics. |
| `POST` | `/api/dns-queries/analyze` | Re-evaluates all logged records in `dns_queries` dynamically and updates `is_suspicious`, `anomaly_score`, and `detection_reasons`. |

---

## Visuals / Dashboard Walkthrough

### 1. Full Dashboard Overview

![DNS-Tunnel-Guard Full Dashboard Overview](assets/dashboard-overview.png)

*Full-page view of the DNS-Tunnel-Guard dashboard displaying real-time KPI summary cards (`Total Queries`, `Suspicious Queries`, `Normal Queries`, and `Peak Shannon Entropy`), the Chart.js **Query Volume Over Time** line graph, status/search/type filters, **CSV** and **JSON** export controls, and the live DNS query log table.*

---

### 2. Interactive Query Inspection Modal

![DNS-Tunnel-Guard Query Inspection Modal](assets/query-inspect.png)

*Interactive **Inspect** modal opened from a logged DNS record (`Query #647` — `ssl.gstatic.com`), showing the live backend sync status, domain vs. subdomain payload breakdown, **Dynamic Anomaly Assessment** (`27.2%` / `0.2719` score with risk badge and meter), **Detection Reasons** baseline feedback, and forensic lexical details.*

---

### 3. Active Monitoring & Filtered Table View

![DNS-Tunnel-Guard Active Monitoring and Filtered View](assets/dashboard-filtered-view.png)

*Filtered monitoring view scoped to client IP `10.8.135.183`, record type `A`, and the latest `25` records, highlighting `SUSPICIOUS` vs. `NORMAL` query rows alongside per-query subdomain lengths and color-coded Shannon entropy meters.*

**Sample Exported CSV Format:**
```csv
query_id,timestamp,client_ip,query_domain,record_type,subdomain_length,shannon_entropy,is_suspicious,anomaly_score,detection_reasons
51,2026-12-14T00:08:11.549651+07:00,192.168.1.55,2f3a4b5c.stealth-c2.io,A,8,3.0,true,0.9979,"Encoded/random character pattern (digits 50%, transitions 100%); Behavioral churn: 4 unique subdomains on 'stealth-c2.io' (100% unique)"
```

---

## License

This project is intended for educational, defensive security monitoring, and authorized network research use. Always ensure you have permission before capturing traffic on any network.
