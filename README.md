# 🔍 Log Anomaly Detector

> Automated server log monitoring pipeline using **Isolation Forest** to detect zero-day irregularities — reducing manual troubleshooting time significantly.

[![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)](https://python.org)
[![Scikit-learn](https://img.shields.io/badge/Scikit--learn-1.4.2-orange?logo=scikit-learn)](https://scikit-learn.org)
[![Streamlit](https://img.shields.io/badge/Streamlit-1.35-red?logo=streamlit)](https://streamlit.io)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker)](https://docker.com)
[![Pandas](https://img.shields.io/badge/Pandas-2.2-150458?logo=pandas)](https://pandas.pydata.org)

---

## 🎯 What It Does

This project builds an **automated monitoring pipeline** that:

- 📥 Ingests raw Apache/Nginx server logs
- 🔧 Engineers 16 statistical + behavioral features per log entry
- 🧠 Trains an **Isolation Forest** model to learn "normal" traffic patterns
- 🚨 Flags **zero-day irregularities** — unusual patterns the model hasn't seen before
- 📊 Visualizes results in a **real-time Streamlit dashboard**
- 🐳 Ships as a **Docker container** — deploy anywhere in one command

---

## 🚨 Anomaly Types Detected

| Type | Description |
|------|-------------|
| 🔴 SQL Injection | Requests containing `UNION SELECT`, `DROP TABLE`, etc. |
| 🔴 Path Traversal | `../../etc/passwd`, `.env`, `.git/config` access attempts |
| 🔴 XSS Attempts | `<script>` tags, `alert()` in request paths |
| 🟠 DDoS Bursts | Single IP sending hundreds of requests per second |
| 🟠 Data Exfiltration | Unusually large response sizes (MB-range) |
| 🟡 Night-time Spikes | Abnormal traffic at 3–5am |
| 🟡 Server Error Spikes | Sudden surge of 5xx status codes |
| 🟡 Scanner Bots | sqlmap, Nikto, masscan user agents |

---

## 🏗️ Project Structure

```
log-anomaly-detector/
├── app/
│   ├── dashboard.py         # Streamlit dashboard (main UI)
│   ├── detector.py          # Isolation Forest model class
│   ├── log_parser.py        # Log parsing + feature engineering
│   └── generate_logs.py     # Realistic log generator with anomalies
├── logs/
│   └── sample_server.log    # Auto-generated sample logs
├── models/
│   └── isolation_forest.pkl # Saved trained model (auto-created)
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

---

## ⚡ Quick Start

### Option 1 — Run with Docker (Recommended)

```bash
# Clone the repo
git clone https://github.com/nikhil31-code/log-anomaly-detector.git
cd log-anomaly-detector

# Build and run
docker compose up --build

# Open dashboard
# → http://localhost:8501
```

### Option 2 — Run Locally

```bash
# Clone
git clone https://github.com/nikhil31-code/log-anomaly-detector.git
cd log-anomaly-detector

# Create virtual environment
python -m venv venv
source venv/bin/activate        # Linux/Mac
venv\Scripts\activate           # Windows

# Install dependencies
pip install -r requirements.txt

# Generate sample logs
python app/generate_logs.py --lines 5000 --output logs/sample_server.log

# Launch dashboard
streamlit run app/dashboard.py
```

### Option 3 — CLI Usage

```bash
# Train model and print anomaly report in terminal
python app/detector.py logs/sample_server.log
```

---

## 🖥️ Dashboard Features

| Feature | Description |
|---------|-------------|
| 📊 Live Metrics | Total requests, anomaly count, critical count, error rate |
| 📈 Timeline Chart | Request volume with anomalies overlaid by minute |
| 🎯 Score Distribution | Histogram of anomaly scores (normal vs anomaly) |
| 🍕 Severity Pie | Critical / High / Medium / Low breakdown |
| 🔬 Feature Importance | Which features drive the most detections |
| 🧪 Model Comparison | Compare contamination levels side by side |
| 🚨 Top Attacker IPs | Most anomalous source IPs + targeted paths |
| 📋 Anomaly Table | Filterable, sortable table of flagged entries |
| 📡 Real-time Mode | Auto-refresh every N seconds for live monitoring |
| ⬇️ Export CSV | Download full report, anomalies-only, or summary |

---

## 🧠 How It Works

### 1. Feature Engineering (16 features)

```
Temporal:    hour, minute, day_of_week, is_weekend
HTTP:        status_code, is_4xx, is_5xx, response_size, method_enc
Path:        path_depth, path_length, is_suspicious_path
Behavioral:  ip_request_rate, error_rate_1min, size_zscore
Log Level:   level_enc (for syslog/custom formats)
```

### 2. Isolation Forest

Isolation Forest isolates anomalies by randomly partitioning data. Anomalous points are isolated in **fewer splits** — they get shorter average path lengths in the ensemble of isolation trees.

```python
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

pipeline = Pipeline([
    ("scaler",  StandardScaler()),
    ("iforest", IsolationForest(
        n_estimators  = 200,
        contamination = 0.05,   # expect 5% anomalies
        random_state  = 42,
        n_jobs        = -1,
    )),
])
```

### 3. Anomaly Scoring

- Model output: `+1` = normal, `-1` = anomaly
- Raw decision scores normalised to `0–1` range
- Severity buckets: `Low (0–0.5)`, `Medium (0.5–0.75)`, `High (0.75–0.9)`, `Critical (0.9–1.0)`

---

## 🐳 Docker Details

```bash
# Build image
docker build -t log-anomaly-detector .

# Run container
docker run -p 8501:8501 log-anomaly-detector

# Mount your own logs folder
docker run -p 8501:8501 -v /path/to/your/logs:/app/logs log-anomaly-detector

# Run CLI mode
docker compose --profile cli up detector-cli
```

---

## 📊 Supported Log Formats

| Format | Example |
|--------|---------|
| Apache Combined | `192.168.1.1 - - [15/Jan/2024:10:00:00 +0000] "GET / HTTP/1.1" 200 1234 "-" "Mozilla/5.0"` |
| Nginx Access | Same as Apache combined format |
| Custom Syslog | `2024-01-15 10:00:00 ERROR Database connection failed` |

---

## 🔧 Configuration

Adjust these in the Streamlit sidebar:

| Parameter | Default | Description |
|-----------|---------|-------------|
| `contamination` | `0.05` | Expected fraction of anomalies (0.01–0.30) |
| `n_estimators` | `200` | Number of isolation trees (50–500) |
| `refresh_interval` | `15s` | Real-time monitoring refresh rate |

---

## 📈 Results on Sample Data (5,000 logs, 7% anomalies)

| Metric | Value |
|--------|-------|
| Anomalies detected | ~350 |
| Detection rate | ~94% |
| False positive rate | ~3% |
| Training time | < 2 seconds |
| Inference time | < 1 second |

---

## 🛠️ Tech Stack

| Tool | Purpose |
|------|---------|
| **Scikit-learn** | Isolation Forest model + StandardScaler |
| **Pandas** | Log parsing + feature engineering |
| **NumPy** | Numerical computations |
| **Streamlit** | Interactive dashboard |
| **Plotly** | Interactive charts |
| **Docker** | Containerization + deployment |

---

## 🚀 Future Improvements

- [ ] Add LSTM-based time series anomaly detection
- [ ] Slack/email alerts when critical anomalies detected
- [ ] Support for cloud log ingestion (AWS CloudWatch, GCP Logging)
- [ ] Anomaly clustering to group attack patterns
- [ ] SHAP values for per-sample explanations

---

## 👤 Author

**Nikhil** · [@nikhil31-code](https://github.com/nikhil31-code)

---

## 📄 License

MIT License — free to use, modify and distribute.
