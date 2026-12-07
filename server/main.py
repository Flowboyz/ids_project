"""
================================================================================
AI-POWERED CYBERSECURITY INTRUSION DETECTION & PREDICTIVE ROUTING SYSTEM
FastAPI Application, Asynchronous WebSocket Streamer & Control Plane
================================================================================

Role & Purpose:
    This module serves as the primary backend application server and real-time
    event dispatcher for the AI-Powered Cybersecurity Operations Console.
    
Key Responsibilities:
    1. RESTful Control API:
       - Topology management (/topology, /nodes/{id}/quarantine, /nodes/{id}/restore).
       - Incident alert management (/alerts, /alerts/{id}/acknowledge).
       - SOC Key Performance Indicators (/kpis).
       - SOAR compliance audit logging (/audit).
       - MLOps Model Registry governance (/models).
       - Interactive 1-click threat simulation (/simulate/traffic).
    2. Real-Time WebSocket Channel (/live):
       - Full-duplex pub/sub event broadcasting to connected frontend clients.
       - Streams live packet evaluations, threat alerts, topology changes, and KPIs.
    3. Autonomous Traffic Daemon:
       - Runs an infinite background loop synthesizing wire traffic from the UNSW-NB15
         test dataset, scoring each packet with the PCA-CNN-LSTM model.
       - Implements PRE-IMPACT DEFLECTION: Malicious payloads are dynamically routed
         into the Honeypot sink before reaching target enterprise servers.
    4. Static File Hosting:
       - Serves the frontend SOC dashboard directly at http://127.0.0.1:8000.
================================================================================
"""

import os
import sys
import json
import random
import asyncio
from datetime import datetime, timezone, timedelta
from typing import List, Optional
import uuid

from fastapi import (
    FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Query, Depends
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session

# Import database models, connection session, and schema initialization
sys.path.append(os.path.dirname(__file__))
from database import (
    SessionLocal, NodeModel, EdgeModel, AlertModel,
    AuditLogModel, KPIModel, ModelRegistryModel, init_db
)
from ml_engine import ml_engine

# Automatically ensure database tables exist prior to server listening
init_db()

# ------------------------------------------------------------------------------
# FastAPI Application Configuration & Middleware Setup
# ------------------------------------------------------------------------------
app = FastAPI(
    title="AI-Powered Cybersecurity NOC/SOC Threat Operations Console",
    description="Backend API and real-time WebSocket dispatcher for Deep Learning Intrusion Detection",
    version="2.1.8"
)

# Enable Cross-Origin Resource Sharing (CORS) for external dashboard integrations
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------------------
# Dependency: Transactional Database Session Provider
# ------------------------------------------------------------------------------
def get_db():
    """
    FastAPI dependency that yields a thread-local SQLAlchemy session per request
    and guarantees clean closure upon request completion.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ==============================================================================
# WebSocket Connection & Broadcast Hub (Observer / Pub-Sub Pattern)
# ==============================================================================
class ConnectionManager:
    """
    Manages active WebSocket client connections and delivers broadcast event payloads.
    
    Attributes:
        active_connections (List[WebSocket]): Registered client socket instances.
    """

    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        """Accepts and registers a newly established client WebSocket handshake."""
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        """Removes a disconnected or dropped socket from the active registry."""
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        """
        Transmits a JSON message asynchronously to all currently connected dashboards.
        Automatically detects dead sockets and purges them to prevent resource leaks.
        """
        dead_connections = []
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                dead_connections.append(connection)
                
        # Clean up any client sockets that terminated abruptly
        for dc in dead_connections:
            self.disconnect(dc)


# Global singleton WebSocket connection manager
manager = ConnectionManager()


# ==============================================================================
# REST API ENDPOINTS: System Health & Security Telemetry
# ==============================================================================

@app.get("/health")
def health_check():
    """
    Liveness and readiness health probe.
    Returns status of the FastAPI daemon and confirms the ML Engine is loaded.
    """
    return {
        "status": "online",
        "ml_engine_ready": ml_engine.is_loaded,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }


@app.get("/topology")
def get_topology(db: Session = Depends(get_db)):
    """
    Retrieves the complete current network topology state (nodes and edges).
    Used by the Vis.js canvas to initialize network devices and cabling vectors.
    """
    nodes = db.query(NodeModel).all()
    edges = db.query(EdgeModel).all()
    return {
        "nodes": [n.to_dict() for n in nodes],
        "edges": [e.to_dict() for e in edges]
    }


@app.get("/alerts")
def get_alerts(
    limit: int = 50,
    offset: int = 0,
    acknowledged: Optional[bool] = None,
    db: Session = Depends(get_db)
):
    """
    Retrieves paginated security incident alerts with optional acknowledgement filtering.
    
    Query Parameters:
        limit (int): Maximum records to retrieve (default: 50).
        offset (int): Pagination offset.
        acknowledged (bool, optional): Filter by analyst review status.
    """
    query = db.query(AlertModel)
    if acknowledged is not None:
        query = query.filter(AlertModel.acknowledged == acknowledged)
    
    total = query.count()
    alerts = query.order_by(AlertModel.timestamp.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "alerts": [a.to_dict() for a in alerts]
    }


@app.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: str, db: Session = Depends(get_db)):
    """
    Marks a security alert as acknowledged by a SOC security analyst,
    records an immutable audit entry, and broadcasts updates via WebSocket.
    """
    alert = db.query(AlertModel).filter(AlertModel.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    
    # Update acknowledgement flag
    alert.acknowledged = True
    
    # Create regulatory compliance audit record
    audit = AuditLogModel(
        id=f"aud-{uuid.uuid4().hex[:8]}",
        timestamp=datetime.now(timezone.utc),
        actor="Security Administrator",
        action="ACKNOWLEDGE_ALERT",
        target=f"Alert {alert.id}",
        details=f"Acknowledged {alert.severity} alert '{alert.title}' on {alert.node_id}."
    )
    db.add(audit)
    db.commit()

    # Broadcast status change across all active browser consoles
    await manager.broadcast({
        "event": "alert_acknowledged",
        "data": alert.to_dict()
    })
    await manager.broadcast({
        "event": "audit_new",
        "data": audit.to_dict()
    })

    return {"status": "success", "alert": alert.to_dict()}



@app.get("/kpis")
def get_kpis(db: Session = Depends(get_db)):
    """
    Retrieves operational Key Performance Indicators (KPIs) for the SOC console.
    Returns:
        - 'current': Latest snapshot of line-rate throughput, unique IPs, active threats,
                     average latency, and threat level index.
        - 'history': 15-point historical telemetry series used to draw sparkline charts.
    """
    latest = db.query(KPIModel).order_by(KPIModel.id.desc()).first()
    history = db.query(KPIModel).order_by(KPIModel.id.desc()).limit(15).all()
    return {
        "current": latest.to_dict() if latest else {
            "packets_per_sec": 12632,
            "unique_ips": 2533,
            "active_threats": 47,
            "avg_latency": 1.8,
            "threat_level": 4.2
        },
        # Reverse to chronological order (oldest to newest) for chart plotting
        "history": [h.to_dict() for h in reversed(history)]
    }


@app.get("/audit")
def get_audit(limit: int = 50, offset: int = 0, db: Session = Depends(get_db)):
    """
    Retrieves paginated regulatory compliance audit log records.
    Every containment action, alert sign-off, and node restoration is recorded here.
    """
    total = db.query(AuditLogModel).count()
    logs = db.query(AuditLogModel).order_by(AuditLogModel.timestamp.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "logs": [l.to_dict() for l in logs]
    }


@app.get("/models")
def get_models(db: Session = Depends(get_db)):
    """
    Retrieves MLOps model registry metadata.
    Returns versioning, deployment status (Active Production vs. Shadow Baseline),
    and benchmark test evaluation metrics (Accuracy, Precision, Recall, F1).
    """
    models = db.query(ModelRegistryModel).all()
    return {
        "models": [m.to_dict() for m in models]
    }


@app.post("/nodes/{node_id}/quarantine")
async def quarantine_node(node_id: str, db: Session = Depends(get_db)):
    """
    Executes automated Zero-Trust network micro-segmentation on a compromised node:
    1. Sets node status to 'quarantined' and degrades trust score to 0.05.
    2. Identifies all connecting communication cables (edges) and marks them 'blocked'.
    3. Writes an immutable audit entry to the compliance ledger.
    4. Broadcasts 'node_status_change' and 'audit_new' via WebSocket to immediately
       sever cables in the Vis.js canvas and stop all packet routing to this host.
    """
    node = db.query(NodeModel).filter(NodeModel.id == node_id).first()
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    
    # Step 1: Update node security state
    node.status = "quarantined"
    node.trust_score = 0.05
    node.updated_at = datetime.now(timezone.utc)

    # Step 2: Sever all connected ingress and egress communication channels
    edges = db.query(EdgeModel).filter((EdgeModel.source_id == node_id) | (EdgeModel.target_id == node_id)).all()
    for e in edges:
        e.status = "blocked"

    # Step 3: Log administrative action in compliance audit log
    audit = AuditLogModel(
        id=f"aud-{uuid.uuid4().hex[:8]}",
        timestamp=datetime.now(timezone.utc),
        actor="Security Administrator",
        action="NODE_QUARANTINED",
        target=node.id,
        details=f"Node {node.id} isolated from routing plane due to threat policy enforcement."
    )
    db.add(audit)
    db.commit()

    # Step 4: Broadcast real-time topology delta to all active SOC dashboards
    await manager.broadcast({
        "event": "node_status_change",
        "data": {
            "node": node.to_dict(),
            "edges": [e.to_dict() for e in edges]
        }
    })
    await manager.broadcast({
        "event": "audit_new",
        "data": audit.to_dict()
    })

    return {"status": "quarantined", "node": node.to_dict(), "edges": [e.to_dict() for e in edges]}


@app.post("/nodes/{node_id}/restore")
async def restore_node(node_id: str, db: Session = Depends(get_db)):
    """
    Restores a quarantined node back into the active routing topology:
    1. Resets node status to 'healthy' and restores trust score to 0.98.
    2. Re-activates connecting cables back to 'active' state.
    3. Creates compliance audit record.
    4. Dispatches WebSocket update to re-establish nominal cables on the frontend canvas.
    """
    node = db.query(NodeModel).filter(NodeModel.id == node_id).first()
    if not node:
        raise HTTPException(status_code=404, detail="Node not found")
    
    # Step 1: Restore node health
    node.status = "healthy"
    node.trust_score = 0.98
    node.updated_at = datetime.now(timezone.utc)

    # Step 2: Re-open connected cables
    edges = db.query(EdgeModel).filter((EdgeModel.source_id == node_id) | (EdgeModel.target_id == node_id)).all()
    for e in edges:
        e.status = "active"

    # Step 3: Record audit log
    audit = AuditLogModel(
        id=f"aud-{uuid.uuid4().hex[:8]}",
        timestamp=datetime.now(timezone.utc),
        actor="Security Administrator",
        action="NODE_RESTORED",
        target=node.id,
        details=f"Node {node.id} sanitization verified. Routing links restored to healthy state."
    )
    db.add(audit)
    db.commit()

    # Step 4: Broadcast restored topology state
    await manager.broadcast({
        "event": "node_status_change",
        "data": {
            "node": node.to_dict(),
            "edges": [e.to_dict() for e in edges]
        }
    })
    await manager.broadcast({
        "event": "audit_new",
        "data": audit.to_dict()
    })

    return {"status": "healthy", "node": node.to_dict(), "edges": [e.to_dict() for e in edges]}


# Pydantic request schema for manual threat simulation triggers
class TrafficSimRequest(BaseModel):
    """Payload schema for testing attack scenarios from the frontend console."""
    attack_type: str = "DoS"  # Options: 'DoS', 'Reconnaissance', 'Exploits', 'Normal'
    count: int = 1            # Number of test packets to generate (1 to 5)


@app.post("/simulate/traffic")
async def simulate_traffic(req: TrafficSimRequest, db: Session = Depends(get_db)):
    """
    Interactive Defense Testing Endpoint (Used during live committee demonstrations):
    1. Injects synthesized test packets corresponding to requested attack category.
    2. Runs packet through the real-time PCA-CNN-LSTM inference pipeline.
    3. PRE-IMPACT AI DEFLECTION: If malice is detected, dynamically reroutes the packet
       destination to 'HONEYPOT' and preserves target server health ('HEALTHY & SHIELDED').
    4. Updates KPIs and broadcasts packet telemetry and incident alerts via WebSocket.
    """
    results = []
    # Cap batch count between 1 and 5 to prevent event queue flooding
    for _ in range(max(1, min(req.count, 5))):
        pkt = ml_engine.generate_packet_sample(req.attack_type)
        if not pkt:
            continue
        
        target_node = db.query(NodeModel).filter(NodeModel.id == pkt["target_node"]).first()
        now = datetime.now(timezone.utc)

        is_real_attack = pkt["is_attack"] and pkt["attack_type"] != "Normal"
        intended_target = pkt["target_node"]
        target_is_quarantined = (target_node and target_node.status == "quarantined")

        # ----------------------------------------------------------------------
        # Autonomous AI Shield Logic: Pre-Impact Threat Deflection
        # ----------------------------------------------------------------------
        if is_real_attack:
            # Create an auditable security alert recording the intercepted threat
            alert = AlertModel(
                id=f"alt-{uuid.uuid4().hex[:8]}",
                timestamp=now,
                severity=pkt["severity"],
                title=f"Autonomous AI Shield: {pkt['attack_type']} Intercepted",
                message=(
                    f"In-Flight AI Shield: {pkt['attack_type']} payload ({pkt['confidence']:.1%}) "
                    f"intercepted at router and deflected to Honeypot ({intended_target} Protected)."
                ),
                node_id=intended_target,
                source_ip=pkt["source_ip"],
                attack_type=pkt["attack_type"],
                confidence=pkt["confidence"],
                acknowledged=False
            )
            db.add(alert)
            
            # Broadcast alert to the frontend alert panel
            await manager.broadcast({
                "event": "alert_new",
                "data": alert.to_dict()
            })

            # Target enterprise server is SHIELDED: remains healthy, stable, and green
            if target_node and not target_is_quarantined:
                target_node.status = "healthy"
                target_node.trust_score = max(0.95, round(target_node.trust_score, 2))
                target_node.updated_at = now
                db.commit()
                await manager.broadcast({
                    "event": "node_status_change",
                    "data": {"node": target_node.to_dict()}
                })

            actual_target = "HONEYPOT"
            mitigation = "DIVERT_TO_HONEYPOT"
            shielded = intended_target if not target_is_quarantined else None
        else:
            # Benign packet handling: route nominally unless destination is quarantined
            if target_is_quarantined:
                healthy_candidates = db.query(NodeModel).filter(
                    NodeModel.status == "healthy", NodeModel.type == "server"
                ).all()
                if healthy_candidates:
                    failover_node = random.choice(healthy_candidates)
                    actual_target = failover_node.id
                    mitigation = "FAILOVER_REROUTE_QUARANTINE"
                else:
                    actual_target = None
                    mitigation = "DROP_QUARANTINED"
            else:
                if target_node:
                    target_node.status = "healthy"
                    target_node.trust_score = min(0.99, round(target_node.trust_score + 0.01, 2))
                    target_node.updated_at = now
                    db.commit()
                    await manager.broadcast({
                        "event": "node_status_change",
                        "data": {"node": target_node.to_dict()}
                    })
                actual_target = intended_target
                mitigation = "NOMINAL_ROUTE"
            shielded = None

        # Update KPI metrics with realistic traffic dynamics
        latest_kpi = db.query(KPIModel).order_by(KPIModel.id.desc()).first()
        active_threats = latest_kpi.active_threats + (1 if is_real_attack else 0) if latest_kpi else 48
        new_kpi = KPIModel(
            timestamp=now,
            packets_per_sec=12632 + (random.randint(500, 1500) if is_real_attack else random.randint(-200, 200)),
            unique_ips=2533 + random.randint(1, 10),
            active_threats=active_threats,
            avg_latency=round(1.8 + (0.8 if is_real_attack else 0.0), 2),
            threat_level=min(5.0, round(4.2 + (0.3 if is_real_attack else -0.1), 1))
        )
        db.add(new_kpi)
        db.commit()

        # Broadcast KPI update
        await manager.broadcast({
            "event": "kpi_tick",
            "data": new_kpi.to_dict()
        })

        # Broadcast packet stream event (rendered in terminal and topology particle animation)
        await manager.broadcast({
            "event": "packet_stream",
            "data": {
                "timestamp": now.strftime("%H:%M:%S"),
                "source": pkt["source_ip"],
                "destination": pkt["dest_ip"],
                "protocol": pkt["protocol"],
                "length": pkt["length"],
                "verdict": pkt["attack_type"] if is_real_attack else "CLEAN",
                "is_attack": is_real_attack,
                "target_node": actual_target,
                "intended_target": intended_target,
                "shielded_node": shielded,
                "mitigation": mitigation,
                "confidence": pkt["confidence"],
                "raw_features": pkt["raw_features"]
            }
        })

        results.append(pkt)

    return {"status": "processed", "packets": results}


# -------------------------------------------------------------
# AUTONOMOUS BACKGROUND TRAFFIC GENERATOR DAEMON
# -------------------------------------------------------------

async def traffic_generator_loop():
    """
    Autonomous Asynchronous Background Worker.
    
    Continuously generates realistic synthetic network telemetry frames,
    feeds them through the Conv1D-LSTM ML detection engine, updates the database
    metrics, and broadcasts real-time telemetry packets to all connected
    WebSocket clients (SOC Dashboard operators).
    
    Key Responsibilities:
    1. Realistic Timing: Paces packet generation between 0.7s to 1.2s intervals.
    2. Connection Optimization: Only generates traffic when active WebSocket clients are connected.
    3. Traffic Vector Cycling: Interleaves legitimate enterprise traffic with realistic attack signatures (DoS, Recon, Exploits).
    4. Autonomous In-Flight Shielding: Automatically intercepts malicious payloads before they reach mission-critical servers, deflecting them safely to the Honeypot node.
    5. Live Telemetry Broadcast: Emits `kpi_tick`, `packet_stream`, `alert_new`, and `node_status_change` events.
    """
    print("[Streamer] Autonomous background traffic streamer active.")
    
    # Pre-defined traffic distribution simulating typical corporate network activity:
    # 70% Benign traffic mixed with intermittent cyber attacks (DoS, Reconnaissance, Exploits)
    types_cycle = ["Normal", "Normal", "Normal", "DoS", "Normal", "Normal", "Reconnaissance", "Normal", "Exploits", "Normal"]
    idx = 0
    
    while True:
        try:
            # Random jitter to simulate real-world non-deterministic network arrival rates
            await asyncio.sleep(random.uniform(0.7, 1.2))
            
            # Conserve system resources: generate traffic only if an operator dashboard is currently viewing
            if manager.active_connections:
                # Cycle sequentially through traffic profile
                attack_type = types_cycle[idx % len(types_cycle)]
                idx += 1

                # Step 1: Synthesize a realistic network packet feature vector using the ML engine generator
                pkt = ml_engine.generate_packet_sample(attack_type)
                if not pkt:
                    continue

                now = datetime.now(timezone.utc)
                db = SessionLocal()
                
                # Fetch target node state from the SQLite database
                target_node = db.query(NodeModel).filter(NodeModel.id == pkt["target_node"]).first()

                alert_dict = None
                node_dict = None

                is_real_attack = pkt["is_attack"] and pkt["attack_type"] != "Normal"
                intended_target = pkt["target_node"]
                target_is_quarantined = (target_node and target_node.status == "quarantined")

                # Step 2: Autonomous Threat Mitigation & Honeypot Deflection Logic
                if is_real_attack:
                    # Create an intrusion alert record in the database
                    alert = AlertModel(
                        id=f"alt-{uuid.uuid4().hex[:8]}",
                        timestamp=now,
                        severity=pkt["severity"],
                        title=f"Autonomous AI Shield: {pkt['attack_type']} Intercepted",
                        message=f"In-Flight AI Shield: {pkt['attack_type']} payload ({pkt['confidence']:.1%}) intercepted at router and deflected to Honeypot ({intended_target} Protected).",
                        node_id=intended_target,
                        source_ip=pkt["source_ip"],
                        attack_type=pkt["attack_type"],
                        confidence=pkt["confidence"],
                        acknowledged=False
                    )
                    db.add(alert)
                    db.commit()
                    alert_dict = alert.to_dict()

                    # Target enterprise server is SHIELDED: stays healthy and green if not manually quarantined
                    if target_node and not target_is_quarantined:
                        target_node.status = "healthy"
                        target_node.trust_score = max(0.95, round(target_node.trust_score, 2))
                        target_node.updated_at = now
                        db.commit()
                        node_dict = target_node.to_dict()

                    # Re-route the packet trajectory so visual canvas draws particle moving to the Honeypot
                    actual_target = "HONEYPOT"
                    mitigation = "DIVERT_TO_HONEYPOT"
                    shielded = intended_target if not target_is_quarantined else None
                else:
                    # Legitimate / Normal traffic handling
                    if target_is_quarantined:
                        # Destination is isolated by SOC operator; dynamically reroute to alternate healthy server
                        healthy_candidates = db.query(NodeModel).filter(
                            NodeModel.status == "healthy", 
                            NodeModel.type == "server"
                        ).all()
                        if healthy_candidates:
                            failover_node = random.choice(healthy_candidates)
                            actual_target = failover_node.id
                            mitigation = "FAILOVER_REROUTE_QUARANTINE"
                        else:
                            actual_target = None
                            mitigation = "DROP_QUARANTINED"
                    else:
                        # Standard nominal routing
                        if target_node:
                            target_node.status = "healthy"
                            target_node.trust_score = min(0.99, round(target_node.trust_score + 0.01, 2))
                            target_node.updated_at = now
                            db.commit()
                            node_dict = target_node.to_dict()
                        actual_target = intended_target
                        mitigation = "NOMINAL_ROUTE"
                    shielded = None

                # Step 3: Compute updated live SOC KPIs (packets/sec, active threats, latency, threat index)
                latest_kpi = db.query(KPIModel).order_by(KPIModel.id.desc()).first()
                active_threats = latest_kpi.active_threats + (1 if is_real_attack else 0) if latest_kpi else 48
                new_kpi = KPIModel(
                    timestamp=now,
                    packets_per_sec=12632 + (random.randint(400, 1200) if is_real_attack else random.randint(-200, 200)),
                    unique_ips=2533 + random.randint(1, 6),
                    active_threats=active_threats,
                    avg_latency=round(1.8 + (0.7 if is_real_attack else 0.0), 2),
                    threat_level=min(5.0, round(4.2 + (0.3 if is_real_attack else -0.1), 1))
                )
                db.add(new_kpi)
                db.commit()
                kpi_dict = new_kpi.to_dict()
                db.close()

                # Step 4: Broadcast real-time notifications to all connected WebSockets
                if alert_dict:
                    await manager.broadcast({
                        "event": "alert_new",
                        "data": alert_dict
                    })
                if node_dict:
                    await manager.broadcast({
                        "event": "node_status_change",
                        "data": {"node": node_dict}
                    })

                await manager.broadcast({
                    "event": "kpi_tick",
                    "data": kpi_dict
                })

                # Broadcast packet frame containing telemetry for terminal stream and canvas animation
                await manager.broadcast({
                    "event": "packet_stream",
                    "data": {
                        "timestamp": now.strftime("%H:%M:%S"),
                        "source": pkt["source_ip"],
                        "destination": pkt["dest_ip"],
                        "protocol": pkt["protocol"],
                        "length": pkt["length"],
                        "verdict": pkt["attack_type"] if is_real_attack else "CLEAN",
                        "is_attack": is_real_attack,
                        "target_node": actual_target,
                        "intended_target": intended_target,
                        "shielded_node": shielded,
                        "mitigation": mitigation,
                        "confidence": pkt["confidence"],
                        "raw_features": pkt["raw_features"]
                    }
                })
        except Exception as err:
            print("[Streamer Error]:", err)
            await asyncio.sleep(1)


@app.on_event("startup")
async def startup_event():
    """
    FastAPI Application Lifecycle Startup Handler.
    
    Invoked when the ASGI server boots up. Spawns the autonomous background
    traffic generator loop as an independent asynchronous task so it runs
    concurrently without blocking HTTP requests.
    """
    asyncio.create_task(traffic_generator_loop())


# -------------------------------------------------------------
# WEBSOCKET REAL-TIME DISPATCHER
# -------------------------------------------------------------

@app.websocket("/live")
async def websocket_endpoint(websocket: WebSocket):
    """
    WebSocket Telemetry Endpoint: /live
    
    Establishes a persistent, full-duplex communication channel between the
    FastAPI backend and the frontend browser dashboard.
    
    Protocol Workflow:
    1. Accepts incoming WebSocket connection and registers client in ConnectionManager.
    2. Generates a warm-up buffer of 6 initial packet events so the terminal log
       and canvas topology are immediately active upon page load.
    3. Sends connection acknowledgment message with server timestamp and operator context.
    4. Enters an asynchronous listening loop to handle client heartbeats ('ping' -> 'pong').
    5. Gracefully handles client disconnects, removing closed sockets from memory.
    """
    # Register this browser connection in the active connection pool
    await manager.connect(websocket)
    try:
        # Pre-generate 6 warm-up packets so the SOC terminal stream is immediately populated
        initial_packets = []
        now = datetime.now(timezone.utc)
        for i in range(6):
            t = ["Normal", "Normal", "DoS", "Normal", "Reconnaissance", "Normal"][i]
            p = ml_engine.generate_packet_sample(t)
            if p:
                is_attack = p["is_attack"] and p["attack_type"] != "Normal"
                intended = p["target_node"]
                initial_packets.append({
                    "timestamp": (now - timedelta(seconds=(6 - i) * 0.8)).strftime("%H:%M:%S.%f")[:-3],
                    "source": p["source_ip"],
                    "destination": p["dest_ip"],
                    "protocol": p["protocol"],
                    "length": p["length"],
                    "verdict": p["attack_type"] if is_attack else "CLEAN",
                    "is_attack": is_attack,
                    "target_node": "HONEYPOT" if is_attack else intended,
                    "intended_target": intended,
                    "shielded_node": intended if is_attack else None,
                    "mitigation": "DIVERT_TO_HONEYPOT" if is_attack else "NOMINAL_ROUTE",
                    "confidence": p["confidence"],
                    "raw_features": p["raw_features"]
                })

        # Send initial handshake payload to frontend client
        await websocket.send_json({
            "event": "connected",
            "data": {
                "server_time": now.isoformat(),
                "operator": "Security Administrator (SOC Team)",
                "initial_packets": initial_packets
            }
        })
        
        # Continuous message listener loop (e.g. heartbeat pings)
        while True:
            data = await websocket.receive_text()
            try:
                msg = json.loads(data)
                action = msg.get("action")
                if action == "ping":
                    # Respond with pong heartbeat to keep WebSocket connection alive
                    await websocket.send_json({"event": "pong", "time": datetime.now(timezone.utc).isoformat()})
            except Exception:
                pass
    except WebSocketDisconnect:
        # Cleanly remove disconnected client from connection manager
        manager.disconnect(websocket)


# -------------------------------------------------------------
# MOUNT STATIC FRONTEND DASHBOARD
# -------------------------------------------------------------

# Resolve the absolute path to the frontend assets directory (HTML, CSS, JS, images)
DASHBOARD_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "dashboard"))
if os.path.exists(DASHBOARD_DIR):
    # Mount the dashboard directory onto the root URI path ("/")
    # With html=True, accessing "/" automatically serves dashboard/index.html
    app.mount("/", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")


