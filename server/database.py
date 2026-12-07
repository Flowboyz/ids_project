"""
================================================================================
AI-POWERED CYBERSECURITY INTRUSION DETECTION & PREDICTIVE ROUTING SYSTEM
Database Architecture & ORM Schema Layer (SQLAlchemy)
================================================================================

Role & Purpose:
    This module defines the relational database schema and persistence layer
    for the Security Operations Center (SOC) console. It manages:
    
    1. Network Topology: Physical/logical nodes (Gateway, Routers, Servers, Honeypot)
       and directional network edges with dynamic status and latency telemetry.
    2. Incident Management: Threat alerts triggered by the deep learning inference engine.
    3. Audit Trails: Immutable records of SOC operator actions (quarantine, restores, acknowledgements).
    4. Operational KPIs: Real-time telemetry snapshots (packet throughput, active threats, EWMA threat index).
    5. MLOps Model Registry: Versioning and performance benchmarks for active and shadow models.

Storage Engine:
    SQLite database stored at '../secure_routing.db'. Thread-safe with check_same_thread=False
    to support asynchronous FastAPI endpoints and background streaming workers.
================================================================================
"""

import os
from datetime import datetime
from sqlalchemy import (
    create_engine, Column, String, Integer, Float, Boolean, DateTime, ForeignKey, Text
)
from sqlalchemy.orm import declarative_base, sessionmaker

# ------------------------------------------------------------------------------
# Database Connection & Engine Configuration
# ------------------------------------------------------------------------------
# Locate database file relative to this script: ../secure_routing.db
DB_PATH = os.path.join(os.path.dirname(__file__), "..", "secure_routing.db")
DATABASE_URL = f"sqlite:///{os.path.abspath(DB_PATH)}"

# Create SQLAlchemy engine with thread-safety enabled for async FastAPI workers
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

# Factory for creating transactional database sessions per request
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Declarative base class from which all ORM entities inherit
Base = declarative_base()


# ==============================================================================
# Model 1: Network Topology Nodes (Routers, Gateways, Servers, Honeypots)
# ==============================================================================
class NodeModel(Base):
    """
    Represents an infrastructure asset within the protected network topology.
    
    Attributes:
        id (str): Unique node identifier (e.g., 'NODE', 'RAT', 'ROS', 'SERVER-01', 'HONEYPOT').
        name (str): Human-readable descriptive name of the server/appliance.
        type (str): Functional role ('gateway', 'router', 'server', 'honeypot').
        ip_address (str): Local network IP assignment (e.g., '192.168.1.100', '10.99.99.99').
        status (str): Current security state:
            - 'healthy': Operating normally; nominal traffic permitted.
            - 'under_attack': Ingress traffic has triggered an AI alert.
            - 'quarantined': Manually or autonomously isolated from all network routes.
            - 'active': Used specifically for the decoy Honeypot sink.
        trust_score (float): Dynamic health indicator (0.00 to 1.00) based on anomaly history.
        x, y (float): Canvas Cartesian coordinates for initial fixed graph layout in Vis.js.
        updated_at (datetime): Timestamp of most recent status or telemetry change.
    """
    __tablename__ = "nodes"

    id = Column(String(50), primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    type = Column(String(50), nullable=False)       # 'gateway', 'router', 'server', 'honeypot'
    ip_address = Column(String(50), nullable=False)
    status = Column(String(50), default="healthy")  # 'healthy', 'under_attack', 'quarantined'
    trust_score = Column(Float, default=1.0)        # 1.0 = 100% trusted; decays on malicious traffic
    x = Column(Float, default=0.0)                  # Fixed visual X coordinate
    y = Column(Float, default=0.0)                  # Fixed visual Y coordinate
    updated_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self):
        """Serialize database model into a clean JSON-compatible dictionary for API responses."""
        return {
            "id": self.id,
            "name": self.name,
            "type": self.type,
            "ip_address": self.ip_address,
            "status": self.status,
            "trust_score": round(self.trust_score, 3),
            "x": self.x,
            "y": self.y,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None
        }


# ==============================================================================
# Model 2: Network Topology Edges (Cables, Trunks, Containment Routes)
# ==============================================================================
class EdgeModel(Base):
    """
    Represents a directional communication link between two network nodes.
    
    Attributes:
        id (str): Edge identifier (e.g., 'edge-node-rat', 'edge-ros-hp').
        source_id (str): Foreign key to the transmitting node.
        target_id (str): Foreign key to the receiving node.
        status (str): Cable operational state:
            - 'active': Nominal communications flow.
            - 'degraded': Experiencing congestion or elevated packet loss.
            - 'blocked': Severed due to node quarantine (zero-traffic isolation barrier).
        latency_ms (float): Real-time cable delay in milliseconds.
        bandwidth_mbps (float): Maximum link capacity in megabits per second.
    """
    __tablename__ = "edges"

    id = Column(String(50), primary_key=True, index=True)
    source_id = Column(String(50), ForeignKey("nodes.id"), nullable=False)
    target_id = Column(String(50), ForeignKey("nodes.id"), nullable=False)
    status = Column(String(50), default="active")   # 'active', 'degraded', 'blocked'
    latency_ms = Column(Float, default=1.2)
    bandwidth_mbps = Column(Float, default=1000.0)

    def to_dict(self):
        """Serialize edge record for frontend visualization rendering."""
        return {
            "id": self.id,
            "source": self.source_id,
            "target": self.target_id,
            "status": self.status,
            "latency_ms": round(self.latency_ms, 2),
            "bandwidth_mbps": self.bandwidth_mbps
        }


# ==============================================================================
# Model 3: Incident Security Alerts (Triggered by Deep Learning Classifier)
# ==============================================================================
class AlertModel(Base):
    """
    Stores security incident events identified by the PCA-CNN-LSTM model.
    
    Attributes:
        id (str): Unique alert ID (e.g., 'alt-a1b2c3d4').
        timestamp (datetime): UTC time of threat interception.
        severity (str): Threat priority tier ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW').
        title (str): Concise incident headline (e.g., 'Autonomous AI Shield: Exploits Intercepted').
        message (str): Detailed forensic summary of payload and automated action taken.
        node_id (str): Destination server targeted by the threat.
        source_ip (str): External IP address of the attacker.
        attack_type (str): Specific threat taxonomy ('DoS', 'Exploits', 'Reconnaissance', etc.).
        confidence (float): AI model prediction probability score (0.0 to 1.0).
        acknowledged (bool): Flag indicating whether a SOC analyst has reviewed the incident.
    """
    __tablename__ = "alerts"

    id = Column(String(50), primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    severity = Column(String(20), default="HIGH")   # 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
    title = Column(String(200), nullable=False)
    message = Column(Text, nullable=False)
    node_id = Column(String(50), ForeignKey("nodes.id"), nullable=True)
    source_ip = Column(String(50), nullable=True)
    attack_type = Column(String(50), default="Generic")
    confidence = Column(Float, default=0.95)
    acknowledged = Column(Boolean, default=False)

    def to_dict(self):
        """Serialize alert object into dictionary format for WebSocket broadcast and REST APIs."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "node_id": self.node_id,
            "source_ip": self.source_ip,
            "attack_type": self.attack_type,
            "confidence": round(self.confidence, 4),
            "acknowledged": self.acknowledged
        }


# ==============================================================================
# Model 4: Regulatory Compliance & Administrative Audit Logs (SOAR)
# ==============================================================================
class AuditLogModel(Base):
    """
    Immutable compliance log recording all human and automated administrative actions.
    
    Attributes:
        id (str): Audit entry ID (e.g., 'aud-8f9e0a1b').
        timestamp (datetime): UTC timestamp of the operation.
        actor (str): Identity performing action ('Security Administrator', 'Autonomous AI Shield').
        action (str): Standardized verb ('QUARANTINE_NODE', 'RESTORE_NODE', 'ACKNOWLEDGE_ALERT').
        target (str): The entity acted upon (e.g., 'Node SERVER-01', 'Alert alt-1234').
        details (str): Narrative explanation of justification and operational impact.
    """
    __tablename__ = "audit_logs"

    id = Column(String(50), primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    actor = Column(String(100), default="Security Administrator")
    action = Column(String(100), nullable=False)
    target = Column(String(100), nullable=False)
    details = Column(Text, nullable=True)

    def to_dict(self):
        """Serialize audit log record for dashboard table rendering."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "details": self.details
        }


# ==============================================================================
# Model 5: Operational Key Performance Indicators (KPI Telemetry Snapshots)
# ==============================================================================
class KPIModel(Base):
    """
    Periodic telemetry samples capturing enterprise security posture metrics.
    
    Attributes:
        id (int): Sequential auto-incrementing primary key.
        timestamp (datetime): Sampling timestamp.
        packets_per_sec (int): Line-rate packet volume evaluated at ingress boundary.
        unique_ips (int): Count of distinct source IP addresses in current telemetry window.
        active_threats (int): Aggregate count of intercepted threats.
        avg_latency (float): Average transit delay across active routing trunks (ms).
        threat_level (float): Composite threat score (1.0 to 5.0 scale) computed via EWMA.
    """
    __tablename__ = "kpis"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    packets_per_sec = Column(Integer, default=12632)
    unique_ips = Column(Integer, default=2533)
    active_threats = Column(Integer, default=47)
    avg_latency = Column(Float, default=1.8)
    threat_level = Column(Float, default=4.2)

    def to_dict(self):
        """Serialize KPI snapshot for top dashboard banner cards."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "packets_per_sec": self.packets_per_sec,
            "unique_ips": self.unique_ips,
            "active_threats": self.active_threats,
            "avg_latency": round(self.avg_latency, 2),
            "threat_level": round(self.threat_level, 1)
        }


# ==============================================================================
# Model 6: MLOps Model Registry (Version Control & Governance)
# ==============================================================================
class ModelRegistryModel(Base):
    """
    Maintains governance, versioning, and test performance metrics for deep learning models.
    
    Attributes:
        id (str): Unique model registration key (e.g., 'pca-cnn-lstm-v2.1.8').
        name (str): Marketing / architectural name.
        version (str): Semantic version string (e.g., 'v2.1.8-prod').
        architecture (str): Model type description ('PCA-CNN-LSTM Hybrid Classifier').
        status (str): Lifecycle state ('active', 'shadow', 'candidate', 'retired').
        accuracy (float): Test set accuracy achieved on benchmark data (0.0 to 1.0).
        precision (float): True positive ratio among predicted positives.
        recall (float): Sensitivity / attack capture rate.
        f1_score (float): Harmonic mean of precision and recall.
        trained_at (datetime): Date and time model weights were serialized.
    """
    __tablename__ = "models"

    id = Column(String(50), primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    version = Column(String(50), nullable=False)
    architecture = Column(String(100), default="PCA-CNN-LSTM")
    status = Column(String(50), default="active")    # 'active', 'shadow', 'candidate', 'retired'
    accuracy = Column(Float, default=0.826)
    precision = Column(Float, default=0.765)
    recall = Column(Float, default=0.987)
    f1_score = Column(Float, default=0.862)
    trained_at = Column(DateTime, default=datetime.utcnow)

    def to_dict(self):
        """Serialize model registry metadata for dashboard display cards."""
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "architecture": self.architecture,
            "status": self.status,
            "accuracy": round(self.accuracy, 4),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1_score": round(self.f1_score, 4),
            "trained_at": self.trained_at.isoformat() if self.trained_at else None
        }


# ------------------------------------------------------------------------------
# Database Initialization Function
# ------------------------------------------------------------------------------
def init_db():
    """
    Creates all relational tables defined above in SQLite if they do not yet exist.
    Called automatically on FastAPI startup before data seeding.
    """
    Base.metadata.create_all(bind=engine)

