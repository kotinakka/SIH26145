# Network Threat Monitor (SIH26145)

A real-time, passive network threat detection dashboard and analysis tool. It ingests PCAP files, analyzes network flows for active threat indicators (such as DDoS, Botnet C2, Port Scans, and DGA/DNS Tunneling), and visualizes security alerts via an enterprise-grade web interface.

# How to Run

## Option 1: Run locally
1. Open a terminal in the `backend/` folder.
2. Install dependencies: `pip install -r requirements.txt`
3. Start the server: `uvicorn main:app --reload`
4. Open http://127.0.0.1:8000 in your browser.

## Option 2: Run with Docker
```bash
docker build -t threat-monitor .
docker run -p 8000:8000 threat-monitor
```
Then open http://localhost:8000.

---

## Features

* **Real-Time Live Streaming:** Replay lab capture files dynamically via WebSockets with adjustable speeds ($1\times$, $10\times$, $50\times$).
* **Batch Analysis:** Upload and instantly analyze local `.pcap` or `.pcapng` files via REST endpoints.
* **Hybrid Detection:** Combines explainable rule-based checks with Random Forest and Isolation Forest models, plus DNS and TLS (JA3) analysis.
* **Passive & Read-Only:** Operates entirely as a passive ingest monitor with no return path or active probing.
* **Intelligent Incident Aggregation:** Automatically groups repetitive or distributed alerts (e.g., volumetric DDoS) into unified, manageable incident rows.
* **Modern IBM Plex UI:** Clean, responsive design system built with CSS variables, interactive severity charts (Chart.js), timeline markers, and detailed evidence breakdown panels.

---

## Project Structure

```text
├── backend/
│   ├── main.py              # FastAPI entry point (REST + WebSocket + serves the dashboard)
│   ├── flow.py              # Packet parsing and flow feature extraction
│   ├── detector.py          # Rule-based, explainable threat detection
│   ├── ml_engine.py         # Loads and runs the trained ML models
│   ├── dns_features.py      # DNS feature extraction (DGA / tunneling signals)
│   ├── tls_features.py      # TLS feature extraction (JA3 / JA3S fingerprints)
│   ├── ja3_blocklist.py     # JA3 blocklist loader (data in ja3_blocklist.csv)
│   ├── streaming.py         # Live PCAP replay over WebSockets
│   ├── database.py          # SQLite alert storage (alerts.db is created at runtime)
│   ├── create_*.py          # Helper scripts that generate demo PCAP files
│   ├── test_*.py            # Test scripts
│   └── requirements.txt     # Python dependencies
├── dashboard/
│   ├── index.html           # Main web dashboard interface
│   ├── style.css            # Dashboard styles and layout
│   └── app.js               # Frontend logic, WebSocket handling, Chart.js rendering
├── data/                    # Lab PCAP captures (benign, ddos, port_scan, c2_beacon, ...)
├── ml/
│   ├── build_dataset.py     # Builds the training dataset from the lab PCAPs
│   ├── train.py             # Trains the Random Forest and Isolation Forest models
│   └── *.joblib             # Trained models and scaler used by the backend
├── Dockerfile               # Container build for the backend + dashboard
└── README.md
```

## API Endpoints

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/` | Serves the dashboard |
| GET | `/health` | Health check |
| POST | `/analyze` | Upload a `.pcap` / `.pcapng` file for batch analysis |
| GET | `/alerts` | List stored alerts |
| GET | `/statistics` | Alert statistics |
| WebSocket | `/ws/alerts` | Live alert stream while replaying a capture |
