# 🛡️ Cloud Security Monitoring & Threat Detection System

![Python](https://img.shields.io/badge/Python-3.11-blue?style=for-the-badge&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.0-green?style=for-the-badge&logo=flask)
![WebSocket](https://img.shields.io/badge/WebSocket-Live-red?style=for-the-badge)
![ML](https://img.shields.io/badge/ML-Threat%20Detection-orange?style=for-the-badge)

> Real-time cloud infrastructure security monitoring system with ML-based threat detection, live dashboard, and automated IP blocking.

## 🌐 Live Demo
🔗 **[View Live Demo](https://cloud-security-monitor.onrender.com)**

---

## 📸 Screenshots

### Dashboard
![Dashboard](https://i.imgur.com/placeholder.png)

---

## ✨ Features

- 🔴 **Real-time Threat Detection** — ML scoring engine analyzes every request
- 🤖 **Auto IP Blocking** — Automatically blocks IPs with threat score 95+
- 🌍 **Global Threat Map** — Live visualization of attack origins
- 📊 **Live Dashboard** — WebSocket-powered, no refresh needed
- 🚨 **Instant Alerts** — Critical, High, Medium severity notifications
- 📄 **Audit Reports** — One-click security audit report generation
- 🔍 **10+ Attack Types** — SQL Injection, DDoS, Brute Force, XSS, Port Scan & more
- 📈 **Analytics Charts** — Threat distribution, timeline, top IPs

---

## 🧠 Attack Types Detected

| Attack Type | Severity | Auto-Block |
|---|---|---|
| SQL Injection | CRITICAL | ✅ |
| Zero Day Exploit | CRITICAL | ✅ |
| Ransomware | CRITICAL | ✅ |
| DDoS Attack | HIGH | ✅ |
| XSS Attack | HIGH | ❌ |
| Brute Force | HIGH | ❌ |
| Directory Traversal | HIGH | ❌ |
| Port Scanning | MEDIUM | ❌ |
| Credential Stuffing | MEDIUM | ❌ |
| Data Exfiltration | MEDIUM | ❌ |

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11, Flask 3.0 |
| Real-time | Flask-SocketIO, Eventlet |
| ML Engine | Custom anomaly detection |
| Frontend | HTML5, CSS3, JavaScript |
| Charts | Chart.js 4.4 |
| Deployment | Render.com |

---

## 🚀 Run Locally

```bash
# Clone the repo
git clone https://github.com/Shaikasif346/cloud-security-monitor.git
cd cloud-security-monitor

# Install dependencies
pip install -r requirements.txt

# Run the app
python app.py

# Open browser
http://localhost:5000
```

---

## 📁 Project Structure

```
cloud-security/
├── app.py                  # Main Flask application
├── requirements.txt        # Python dependencies
├── modules/
│   ├── threat_engine.py    # ML threat detection engine
│   ├── log_simulator.py    # Cloud event simulator
│   ├── geo_tracker.py      # IP geolocation mapper
│   └── report_generator.py # Audit report generator
└── templates/
    └── dashboard.html      # Real-time dashboard UI
```

---

## 👨‍💻 Author

**Shaik Asif**
- GitHub: [@Shaikasif346](https://github.com/Shaikasif346)
- LinkedIn: [Connect with me](https://linkedin.com/in/your-profile)

---

## ⭐ Star this repo if you found it useful!
