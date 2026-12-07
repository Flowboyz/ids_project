"""
Database Seeding Script for Autonomous AI-Driven Cyber Defense Framework.

Role & Purpose:
    Initializes the SQLite database schema and populates it with realistic
    baseline cybersecurity data:
    1. Infrastructure Network Topology (Gateways, Routers, Servers, Honeypot).
    2. Interconnect Edges (Network links, Latency in ms, Bandwidth in Mbps).
    3. AI Model Registry records (PCA-CNN-LSTM model architecture & test benchmarks).
    4. Historical Security Audit Logs (Model deployments, baseline checks).
    5. Active Intrusion Alerts (Sample DoS and Port Scan reconnaissance events).
    6. System KPI Performance Baseline (Traffic rate, latency, active threat count).

Usage:
    python server/seed_data.py
"""

import os
import sys
from datetime import datetime, timedelta, timezone
import random

# Ensure the server directory is on the module search path
sys.path.append(os.path.dirname(__file__))
from database import (
    init_db, SessionLocal, NodeModel, EdgeModel, AlertModel,
    AuditLogModel, KPIModel, ModelRegistryModel
)


def seed_database():
    """
    Executes database schema creation and inserts baseline records.
    
    Checks if nodes already exist to prevent redundant duplicate seeding.
    If empty, populates all required relational tables for topology visualization
    and SOC monitoring.
    """
    # Initialize the database schema if tables do not exist
    init_db()
    db = SessionLocal()

    # Guard condition: Check if database is already populated
    if db.query(NodeModel).first():
        print("[Seed] Database already contains topology data. Skipping initialization.")
        db.close()
        return

    print("[Seed] Initializing SQLite database with topology, ML model records, and SOC state...")

    # -------------------------------------------------------------
    # 1. NETWORK TOPOLOGY NODES
    # -------------------------------------------------------------
    # Fixed Cartesian (x, y) coordinates ensure a visually stable network diagram
    # in the frontend vis-network canvas without erratic physics oscillations.
    # Layout Structure:
    # - Ingress Gateway on far left (x = -320)
    # - Two Core Routers (RAT, ROS) in the middle tier (x = -140, -120)
    # - Decoy AI Honeypot centrally accessible to routers (x = -20, y = 0)
    # - Enterprise Production Servers on the right tier (x = 100 to 300)
    nodes = [
        # Ingress Perimeter Gateway
        NodeModel(
            id="NODE", 
            name="Ingress Gateway Node", 
            type="gateway", 
            ip_address="192.168.0.1", 
            status="healthy", 
            trust_score=0.99, 
            x=-320, 
            y=0
        ),
        # Internal Routing Layer
        NodeModel(
            id="RAT", 
            name="Remote Access Terminal (RAT)", 
            type="router", 
            ip_address="192.168.0.10", 
            status="healthy", 
            trust_score=0.98, 
            x=-140, 
            y=100
        ),
        NodeModel(
            id="ROS", 
            name="Routing Operations Switch (ROS)", 
            type="router", 
            ip_address="192.168.0.11", 
            status="healthy", 
            trust_score=0.99, 
            x=-120, 
            y=-160
        ),
        # Enterprise Application Servers (Protected Zone)
        NodeModel(
            id="SERVER-01", 
            name="Core Web Frontend (SERVER-01)", 
            type="server", 
            ip_address="192.168.1.100", 
            status="healthy", 
            trust_score=0.95, 
            x=100, 
            y=-80
        ),
        NodeModel(
            id="SERVER-02", 
            name="App & Microservices (SERVER-02)", 
            type="server", 
            ip_address="192.168.1.101", 
            status="healthy", 
            trust_score=0.98, 
            x=300, 
            y=-160
        ),
        NodeModel(
            id="SERVER-03", 
            name="Database Cluster (SERVER-03)", 
            type="server", 
            ip_address="192.168.1.102", 
            status="healthy", 
            trust_score=0.97, 
            x=300, 
            y=80
        ),
        NodeModel(
            id="SERVER-05", 
            name="Auth & Directory (SERVER-05)", 
            type="server", 
            ip_address="192.168.1.104", 
            status="healthy", 
            trust_score=0.96, 
            x=100, 
            y=190
        ),
        # AI Deception HoneyNet Node (Autonomous Deflection Target)
        NodeModel(
            id="HONEYPOT", 
            name="AI Containment Honeypot", 
            type="honeypot", 
            ip_address="10.99.99.99", 
            status="active", 
            trust_score=1.0, 
            x=-20, 
            y=0
        ),
    ]
    db.add_all(nodes)
    db.commit()

    # -------------------------------------------------------------
    # 2. NETWORK TOPOLOGY EDGES (ROUTING INTERCONNECTS)
    # -------------------------------------------------------------
    # Defines directional physical and logical links between nodes.
    # High-speed low-latency links connect routers to the Honeypot (e10, e11)
    # for near-instantaneous (<0.2ms) autonomous deflection of cyber attacks.
    edges = [
        # Gateway to Routers
        EdgeModel(id="e1", source_id="NODE", target_id="RAT", status="active", latency_ms=0.8, bandwidth_mbps=10000),
        EdgeModel(id="e2", source_id="NODE", target_id="ROS", status="active", latency_ms=0.9, bandwidth_mbps=10000),
        # Routers to Primary Web Server
        EdgeModel(id="e3", source_id="RAT", target_id="SERVER-01", status="active", latency_ms=1.4, bandwidth_mbps=5000),
        EdgeModel(id="e4", source_id="ROS", target_id="SERVER-01", status="active", latency_ms=1.2, bandwidth_mbps=5000),
        # Router to Microservices
        EdgeModel(id="e5", source_id="ROS", target_id="SERVER-02", status="active", latency_ms=1.6, bandwidth_mbps=2500),
        # Server Inter-tier Traffic (Internal bus)
        EdgeModel(id="e6", source_id="SERVER-01", target_id="SERVER-02", status="active", latency_ms=0.5, bandwidth_mbps=10000),
        EdgeModel(id="e7", source_id="SERVER-01", target_id="SERVER-03", status="active", latency_ms=0.7, bandwidth_mbps=10000),
        EdgeModel(id="e8", source_id="SERVER-01", target_id="SERVER-05", status="active", latency_ms=0.6, bandwidth_mbps=5000),
        # Redundant Router connection to Auth server
        EdgeModel(id="e9", source_id="RAT", target_id="SERVER-05", status="active", latency_ms=1.1, bandwidth_mbps=2500),
        # Fast Dedicated Autonomous Deflection Channels to the Honeypot
        EdgeModel(id="e10", source_id="ROS", target_id="HONEYPOT", status="active", latency_ms=0.2, bandwidth_mbps=10000),
        EdgeModel(id="e11", source_id="RAT", target_id="HONEYPOT", status="active", latency_ms=0.2, bandwidth_mbps=10000),
    ]
    db.add_all(edges)
    db.commit()

    # -------------------------------------------------------------
    # 3. AI MODEL REGISTRY RECORDS
    # -------------------------------------------------------------
    # Tracks production and experimental machine learning models, their architectures,
    # and their empirical classification metrics on test sets.
    now = datetime.now(timezone.utc)
    models = [
        ModelRegistryModel(
            id="mod-01",
            name="PCA-CNN-LSTM Hybrid Classifier",
            version="v2.1.0-prod",
            architecture="PCA (22 PCs) + Conv1D(64,128) + LSTM(100,50) + Dense(50)",
            status="active",
            accuracy=0.8258,
            precision=0.7647,
            recall=0.9875,
            f1_score=0.8619,
            trained_at=now - timedelta(hours=2)
        ),
        ModelRegistryModel(
            id="mod-02",
            name="Standalone CNN Baseline",
            version="v1.0.4-legacy",
            architecture="Conv1D(64) + MaxPooling + Dense",
            status="shadow",
            accuracy=0.7812,
            precision=0.7105,
            recall=0.9120,
            f1_score=0.7988,
            trained_at=now - timedelta(days=5)
        )
    ]
    db.add_all(models)

    # -------------------------------------------------------------
    # 4. INITIAL SECURITY AUDIT LOG ENTRIES
    # -------------------------------------------------------------
    # Provides realistic audit history visible in the SOC compliance table.
    logs = [
        AuditLogModel(
            id="aud-01",
            timestamp=now - timedelta(minutes=45),
            actor="System Daemon",
            action="MODEL_ONLINE",
            target="PCA-CNN-LSTM v2.1.0",
            details="Loaded 22 PCA components and trained neural network weights. Pipeline validated."
        ),
        AuditLogModel(
            id="aud-02",
            timestamp=now - timedelta(minutes=30),
            actor="Security Administrator",
            action="TOPOLOGY_MAP_INITIALIZED",
            target="7 Infrastructure Nodes",
            details="Routing topology mapped to internal security zone subnet 192.168.1.0/24."
        ),
        AuditLogModel(
            id="aud-03",
            timestamp=now - timedelta(minutes=15),
            actor="ML Routing Engine",
            action="TRUST_SCORE_BASELINE",
            target="SERVER-01, SERVER-02",
            details="Baseline telemetry normal across core web nodes. Avg latency 1.2ms."
        )
    ]
    db.add_all(logs)

    # -------------------------------------------------------------
    # 5. INITIAL SECURITY INCIDENT ALERTS
    # -------------------------------------------------------------
    # Provides initial data for the live alert feed and modal inspector.
    alerts = [
        AlertModel(
            id="alt-101",
            timestamp=now - timedelta(minutes=18),
            severity="CRITICAL",
            title="SYN Flood Pattern Detected",
            message="High packet velocity from 185.2.45.19 targeting port 80 on SERVER-01.",
            node_id="SERVER-01",
            source_ip="185.2.45.19",
            attack_type="DoS",
            confidence=0.9942,
            acknowledged=False
        ),
        AlertModel(
            id="alt-102",
            timestamp=now - timedelta(minutes=8),
            severity="HIGH",
            title="Sequential Port Probe (Reconnaissance)",
            message="Rapid port scanning activity detected across ports 21-8080 from 192.168.1.104.",
            node_id="SERVER-03",
            source_ip="192.168.1.104",
            attack_type="Reconnaissance",
            confidence=0.9650,
            acknowledged=True
        )
    ]
    db.add_all(alerts)

    # -------------------------------------------------------------
    # 6. SYSTEM KPI PERFORMANCE SNAPSHOT
    # -------------------------------------------------------------
    # Initial telemetry counters for header HUD cards and dials.
    kpi = KPIModel(
        packets_per_sec=12632,
        unique_ips=2533,
        active_threats=47,
        avg_latency=1.8,
        threat_level=4.2
    )
    db.add(kpi)

    # Commit all staged records to SQLite and release connection
    db.commit()
    db.close()
    print("[Seed] Database seeding completed successfully.")


if __name__ == "__main__":
    seed_database()

