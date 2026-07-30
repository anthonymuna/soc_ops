# NGAO SOC — AI-Based Cyber Threat Detection

Defensive SOC system that detects network intrusions using machine learning, simulates real attacks using Atomic Red Team, and visualizes everything on a live dashboard.

> **User documentation:** Read the [NGAO SOC User Guide](docs/USER_GUIDE.md) for account setup, feature-by-feature instructions, operational workflows, troubleshooting, and screenshots.
> A print-ready [PDF edition](docs/NGAO_SOC_User_Guide.pdf) is also available.

---

## How It Works

```
┌─────────────────────────────────────────────────────────────┐
│                     ATTACK SIMULATION                        │
│                                                             │
│                      Python Simulator                       │
│                   (network traffic gen)                     │
│                     HTTP, DNS, SSH, SMB                     │
│                   port scans, C2 beacons                    │
│                     data exfiltration                       │
│                     lateral movement                        │
└─────────────────────────────────────────────────────────────┘
                     │ JSON over UDP
                     ▼
┌─────────────────────────────────────────────────────────────┐
│                      LOG PIPELINE                            │
│                                                              │
│  Logstash (port 5000/5044)                                   │
│  - Parses + enriches JSON logs                               │
│  - Tags internal vs external IPs                             │
│  - Classifies suspicious vs normal                           │
│  - Routes to Elasticsearch                                   │
│                                                              │
│  Filebeat (sidecar)                                          │
│  - Ships /var/log/auth.log, syslog, auditd from host OS      │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│                    ELASTICSEARCH                             │
│                                                              │
│  ngao-logs-YYYY.MM.dd   ← all network events          │
│  ngao-ml-alerts         ← ML-flagged anomalies         │
│  ngao-alerts-*          ← Logstash-flagged suspicious  │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│                   AI DETECTION ENGINE                        │
│                                                              │
│  Runs every 15 seconds. Retrains every 5 minutes.           │
│                                                              │
│  Model 1: IsolationForest (Unsupervised)                    │
│  - Learns what "normal" looks like from live logs           │
│  - Flags statistical outliers as anomalies                  │
│  - Catches zero-day / unknown attack patterns               │
│                                                              │
│  Model 2: RandomForest + NSL-KDD (Supervised)               │
│  - Trained on 125,000+ labeled network intrusion records    │
│  - Classifies exact attack type:                            │
│      DoS  → volumetric flooding attacks                     │
│      Probe → reconnaissance / scanning                      │
│      R2L  → remote-to-local exploitation                    │
│      U2R  → privilege escalation                            │
│  - ~99% accuracy on known attack families                   │
│                                                              │
│  Alert explanation (example):                               │
│  "RF classified as [DOS] confidence=94%;                    │
│   IsolationForest score=-0.312; large transfer=3251KB;      │
│   external destination"                                     │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│                    SOC DASHBOARD (React)                     │
│                  http://<server-ip>:3000                     │
│                                                              │
│  ┌──────────┐ ┌──────────┐ ┌──────────┐ ┌──────────┐       │
│  │ Logs     │ │ ML       │ │ Critical │ │ Session  │       │
│  │ Scanned  │ │ Alerts   │ │ Count    │ │ Alerts   │       │
│  └──────────┘ └──────────┘ └──────────┘ └──────────┘       │
│                                                              │
│  [Alert Timeline — stacked area chart by severity]          │
│                                                              │
│  [Live Alert Feed]          [AI Model Status]               │
│  severity badge             IsolationForest: ACTIVE          │
│  event type                 NSL-KDD RF: ACTIVE (~99%)        │
│  src_ip → dst_ip            trained_at / samples             │
│  explanation text                                            │
│  MITRE technique                                             │
│                                                              │
│  [MITRE ATT&CK Heatmap — technique hit counts]              │
│  T1046 T1018 T1049 T1110 T1021 T1041 T1071 ...              │
│                                                              │
│  [RF Attack Classification breakdown bar chart]             │
│  dos / probe / r2l / u2r / normal                           │
└─────────────────────────────────────────────────────────────┘
```

---

## Services

| Container | Port | Role |
|---|---|---|
| `ngao-es` | 9200 | Elasticsearch — stores all logs and alerts |
| `ngao-logstash` | 5000/udp, 5044 | Ingests and enriches logs |
| `ngao-kibana` | 5601 | Raw data exploration (analysts) |
| `ngao-ml` | 8000 | AI detection engine + REST API |
| `ngao-simulator` | — | Continuous network traffic generator |
| `ngao-filebeat` | — | Ships host OS logs |
| `ngao-frontend` | 3000 | React SOC dashboard (end users) |

---

## What Gets Detected

### From Network Simulator (synthetic traffic)
- Normal: HTTP, HTTPS, DNS, NTP, SSH, SMTP
- Attacks: port scan, brute force, lateral movement (SMB), data exfiltration, C2 beaconing, recon

---

## ML API

Base URL: `http://<server-ip>:8000`

| Endpoint | Description |
|---|---|
| `GET /health` | Model status, training info |
| `GET /alerts?limit=50&minutes=60` | Recent ML-detected anomalies |
| `GET /stats` | Logs scanned, anomalies detected, scan errors |
| `GET /logs/recent` | Raw recent logs from ES |
| `POST /train` | Trigger model retraining |
| `GET /docs` | Interactive Swagger UI |

---

## Alert Severity Levels

| Level | Condition |
|---|---|
| **Critical** | RF classifies as U2R or R2L with >70% confidence, OR IsolationForest score < -0.30 |
| **High** | RF classifies as DoS with >70% confidence, OR IF score < -0.15 |
| **Medium** | RF classifies as Probe with >60% confidence, OR IF score < -0.05 |
| **Low** | Weak anomaly signal |

---

## Quick Start

### Gmail SMTP for password recovery

Password recovery emails use Gmail SMTP with TLS. Create a Google App Password
for the sender account (do not use the normal Gmail password), then configure:

```env
EMAIL_HOST=smtp.gmail.com
EMAIL_PORT=587
EMAIL_USE_SSL=False
EMAIL_USE_TLS=True
EMAIL_HOST_USER=your-account@gmail.com
EMAIL_HOST_PASSWORD=your-16-character-app-password
DEFAULT_FROM_EMAIL=NGAO SOC <your-account@gmail.com>
```

Restart `django_api` after changing the environment. Reset codes and their QR
representations expire after 30 minutes and are invalidated after use.

```bash
# Clone and enter project
cd ngao_soc/

# Deploy to server (first time)
./deploy.sh

# Check everything is running
./deploy.sh --status

# Open dashboard
open http://<server-ip>:3000

# Trigger manual model retrain
curl -X POST http://<server-ip>:8000/train

# Watch live alerts
curl http://<server-ip>:8000/alerts?limit=10 | python3 -m json.tool

# SSH to server
ssh -i AI_lab.pem ubuntu@<server-ip>

# On server — restart all containers
cd /opt/ngao_soc && sudo docker compose up -d
```

---

## Auto-Restart on Reboot

systemd service `ngao_soc.service` is enabled on the server. On every reboot, all containers start automatically via `docker compose up -d`.

```bash
# Check service status
sudo systemctl status ngao_soc

# Manual restart
sudo systemctl restart ngao_soc
```
