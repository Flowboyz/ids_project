# AI-Powered Cybersecurity NOC/SOC Operations Dashboard

A research prototype and defense demonstration platform for the PhD project:  
**"Development of AI-Powered Model for Detection of Cybersecurity Attacks using Predictive Analytics"**

---

## Architecture Overview
* **Backend:** FastAPI + SQLite (SQLAlchemy) + WebSocket (`/live`) + Real PCA-CNN-LSTM model inference engine.
* **Frontend:** Vanilla HTML5 / CSS3 / ES Modules (no framework, no build step, 100% offline-ready with local `vis-network`).
* **Interactive Topology:** `vis-network` graph supporting dynamic attack glows, routing vectors, and 1-click node quarantine/restoration.
* **Telemetry & Alerts:** Live SLA/KPI counters with animated SVG sparklines, real-time alert feed with acknowledgment actions, and an immutable cryptographic audit log.

---

## Quick Start (Defense Demonstration)

### 1. Activate Environment
```powershell
.\.venv\Scripts\activate
```

### 2. Launch the AI-Powered Cybersecurity NOC/SOC Dashboard
```powershell
uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Open your browser at **`http://127.0.0.1:8000`**.

---

## Point-and-Click Defense Demonstration Workflow

1. **Header Inspection:** Point out the `👤 Operator: Security Administrator (SOC Team)` identity matching Chapter 3 Section 3.3.6 Use Case.
2. **Interactive Topology:** Click on any node (`SERVER-01`, `SERVER-02`, etc.) in the central graph to inspect IP address, status, and trust score.
3. **Simulate Live Attacks:**
   - Click **`💥 Inject DoS Flood`** $\rightarrow$ Watch the live terminal capture incoming packets, `SERVER-01` glow in red, and a `CRITICAL` alert appear.
   - Click **`🔍 Simulate Port Scan`** $\rightarrow$ Watch `SERVER-03` trigger a `Reconnaissance` alert.
   - Click **`Acknowledge`** on any alert $\rightarrow$ Marks the alert as resolved and records an audit log entry.
4. **Isolate & Quarantine Node:**
   - Click on the attacked node in the inspector and click **`🛑 Quarantine Node`** $\rightarrow$ Instantly isolates the server, blocks routing edges, and logs an entry to the Audit Trail.
   - Click **`🛡️ Restore to Route`** to bring it back online.
5. **Model Registry:** Inspect the active **PCA-CNN-LSTM (v2.1)** chip showing trained accuracy ($82.6\%$) and attack recall ($98.7\%$).


