[ssh-web-log-threat-detector---readme.md](https://github.com/user-attachments/files/36589739/ssh-web-log-threat-detector---readme.md)
# SSH & Web Log Threat Detector

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python&logoColor=white) ![Security](https://img.shields.io/badge/Domain-Log%20Analysis%20%26%20SIEM-critical) ![Regex](https://img.shields.io/badge/Engine-Regex%20Pattern%20Matching-green) ![Linux](https://img.shields.io/badge/Logs-SSH%20auth.log%20%7C%20Nginx-FCC624?logo=linux&logoColor=black)

A lightweight, Python-based **Security Log Parsing & Threat Detection Engine** designed to analyze Linux SSH (`auth.log`) and web server (`nginx`) logs in real time or batch mode. It automatically detects **SSH Brute-Force attacks**, **SQL Injection (SQLi)** attempts, and **Path Traversal / Local File Inclusion (LFI)** payloads, generating structured security alerts with attacker IPs, timestamps, and severity levels.

---

## ✨ Key Features

* **SSH Brute-Force Detection:** Tracks failed SSH login attempts per IP address across time windows to flag rapid credential stuffing or dictionary attacks (including `root` and invalid user attempts).
* **SQL Injection (SQLi) Detection:** Uses regex signatures to catch common SQLi patterns in web server query strings (e.g., `OR '1'='1`, `UNION SELECT`, comment injections).
* **Path Traversal / LFI Detection:** Identifies directory traversal sequences (e.g., `../../etc/passwd`, `..%2f`) attempting to access sensitive system files.
* **Structured Alert Summaries:** Extracts and formats attacker IP addresses, timestamps, target endpoints, usernames, and HTTP status codes into clear, actionable security reports.
* **Zero Heavy Dependencies:** Built primarily with Python's standard library (`re`, `collections`, `datetime`, `json`), making it fast, portable, and easy to deploy on any Linux server.

---

## 🛠️ Tech Stack

* **Language:** Python 3.10+
* **Core Modules:** `re` (Regular Expressions), `collections.defaultdict`, `datetime`, `json`, `argparse`
* **Target Log Formats:** OpenSSH (`sshd` / `/var/log/auth.log`), Nginx Access Logs (`/var/log/nginx/access.log`)

---

## 🔍 Detected Threat Patterns (from `sample_auth.log`)

| Threat Type | Severity | Sample Log Indicator |
| :--- | :--- | :--- |
| **SSH Brute-Force** | `HIGH` | Multiple `Failed password for (invalid user) <user> from <IP>` within seconds |
| **SQL Injection (SQLi)** | `CRITICAL` | `GET /admin/login.php?id=1' OR '1'='1` (`403 Forbidden`) |
| **Path Traversal (LFI)** | `HIGH` | `GET /../../etc/passwd` (`400 Bad Request`) |
| **Normal Login** | `INFO` | `Accepted password for admin from 192.168.1.10` |

### Sample Input (`sample_auth.log`)

```text
Dec 13 10:01:12 server sshd[1021]: Accepted password for admin from 192.168.1.10 port 51234 ssh2
Dec 13 10:02:01 server sshd[1025]: Failed password for root from 45.33.32.156 port 44120 ssh2
Dec 13 10:02:03 server sshd[1027]: Failed password for root from 45.33.32.156 port 44122 ssh2
Dec 13 10:02:05 server sshd[1029]: Failed password for invalid user guest from 45.33.32.156 port 44125 ssh2
Dec 13 10:02:08 server sshd[1031]: Failed password for invalid user admin from 45.33.32.156 port 44130 ssh2
Dec 13 10:05:44 server nginx: 185.220.101.4 - - "GET /admin/login.php?id=1' OR '1'='1 HTTP/1.1" 403
Dec 13 10:06:12 server nginx: 91.240.118.172 - - "GET /../../etc/passwd HTTP/1.1" 400
```

---

## 📂 Project Structure

```text
ssh-web-threat-detector/
├── detector.py            # Main log parsing & threat detection script
├── rules.py               # Regex patterns & severity thresholds
├── sample_auth.log        # Sample SSH & Nginx log file for testing
├── reports/
│   └── alerts.json        # Exported structured threat alerts (generated)
└── README.md
```

---

## ⚙️ Installation & Usage

### 1. Clone the Repository

```bash
git clone https://github.com/[username]/ssh-web-threat-detector.git
cd ssh-web-threat-detector
```

### 2. Run on Sample Log File

No external packages are required. Run directly with Python 3:

```bash
python detector.py --log sample_auth.log
```

### 3. Optional: Export Alerts to JSON

```bash
python detector.py --log sample_auth.log --output reports/alerts.json
```

---

## 📊 Sample Output

```text
============================================================
           SSH & WEB LOG THREAT DETECTION REPORT
============================================================
[HIGH]     SSH Brute-Force Detected
           IP: 45.33.32.156 | Attempts: 4 (within 7s)
           Users Targeted: root, guest, admin
           Time Window: Dec 13 10:02:01 -> Dec 13 10:02:08

[CRITICAL] SQL Injection (SQLi) Attempt
           IP: 185.220.101.4 | Status: 403
           Endpoint: /admin/login.php?id=1' OR '1'='1
           Timestamp: Dec 13 10:05:44

[HIGH]     Path Traversal / LFI Attempt
           IP: 91.240.118.172 | Status: 400
           Endpoint: /../../etc/passwd
           Timestamp: Dec 13 10:06:12
------------------------------------------------------------
Total Threats Found: 3 | Flagged IPs: 3
============================================================
```

---

## 🔮 Future Enhancements

* **Automated IP Blocking:** Integrate with Linux `ufw` or `iptables` to automatically block flagged IPs after crossing a severity threshold.
* **Real-Time Log Tail Mode:** Support live monitoring (`tail -f` style) for active production servers.
* **Alert Notifications:** Send instant alerts via Slack, Discord webhooks, or Email when a `CRITICAL` threat is detected.
* **FastAPI Dashboard:** Expose detected alerts via a REST API for visual SIEM-style monitoring.

---

## 👨‍💻 Author

**Gajanan**\
Python Backend Developer | B.Tech CS (Data Science) '26

* GitHub: `https://github.com/[username]`
* LinkedIn: `https://linkedin.com/in/[username]`
