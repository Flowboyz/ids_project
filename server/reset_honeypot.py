"""
Honeypot & Topology Recovery / Reset Script.

Role & Purpose:
    Administrative maintenance script used by developers or SOC operators to
    reset the network topology to its clean, fully operational baseline:
    1. Reverts any quarantined enterprise servers back to "healthy" status (trust score: 0.98).
    2. Re-enables router and gateway node statuses to "healthy" (trust score: 0.99).
    3. Restores or creates the AI Containment Honeypot node at coordinates (x=-20, y=0).
    4. Re-establishes dedicated deflection edges (e10, e11) from routers (ROS, RAT) to the Honeypot.
    5. Re-activates all communication edges across the network.

Usage:
    python server/reset_honeypot.py
"""

import os
import sys

# Ensure server module path resolution
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "..", "projects", "ids_project", "server")))

from database import SessionLocal, NodeModel, EdgeModel

# Open database transaction session
db = SessionLocal()

print("[Reset] Starting topology and Honeypot baseline restoration...")

# -------------------------------------------------------------
# STEP 1: RESTORE ENTERPRISE PRODUCTION SERVERS TO HEALTHY
# -------------------------------------------------------------
# Clears any operator-imposed quarantines, restoring high trust ratings.
servers = ["SERVER-01", "SERVER-02", "SERVER-03", "SERVER-05"]
for sid in servers:
    node = db.query(NodeModel).filter(NodeModel.id == sid).first()
    if node:
        node.status = "healthy"
        node.trust_score = 0.98
        print(f"  [+] Reset {sid} -> healthy (trust score: 0.98)")

# -------------------------------------------------------------
# STEP 2: RESTORE ROUTING & GATEWAY NODES TO HEALTHY
# -------------------------------------------------------------
for rid in ["NODE", "RAT", "ROS"]:
    node = db.query(NodeModel).filter(NodeModel.id == rid).first()
    if node:
        node.status = "healthy"
        node.trust_score = 0.99
        print(f"  [+] Reset {rid} -> healthy (trust score: 0.99)")

# -------------------------------------------------------------
# STEP 3: ENSURE AI CONTAINMENT HONEYPOT EXISTS & IS ACTIVE
# -------------------------------------------------------------
hp = db.query(NodeModel).filter(NodeModel.id == "HONEYPOT").first()
if not hp:
    hp = NodeModel(
        id="HONEYPOT",
        name="AI Containment Honeypot",
        type="honeypot",
        ip_address="10.99.99.99",
        status="active",
        trust_score=1.0,
        x=-20,
        y=0
    )
    db.add(hp)
    print("  [+] Created new HONEYPOT node at coordinate (-20, 0)")
else:
    hp.status = "active"
    hp.trust_score = 1.0
    hp.x = -20
    hp.y = 0
    print("  [+] Re-activated existing HONEYPOT node")

# -------------------------------------------------------------
# STEP 4: ENSURE DEFLECTION CHANNELS (EDGES e10 & e11) EXIST
# -------------------------------------------------------------
# Ensures physical/logical routing paths exist from ROS and RAT routers to HONEYPOT.
for eid, src, tgt in [("e10", "ROS", "HONEYPOT"), ("e11", "RAT", "HONEYPOT")]:
    edge = db.query(EdgeModel).filter(EdgeModel.id == eid).first()
    if not edge:
        edge = EdgeModel(
            id=eid, 
            source_id=src, 
            target_id=tgt, 
            status="active", 
            latency_ms=0.2, 
            bandwidth_mbps=10000
        )
        db.add(edge)
        print(f"  [+] Created deflection edge {eid} ({src} -> {tgt})")
    else:
        edge.status = "active"
        print(f"  [+] Re-activated deflection edge {eid} ({src} -> {tgt})")

# -------------------------------------------------------------
# STEP 5: RE-ACTIVATE ALL NETWORK EDGES
# -------------------------------------------------------------
# If any edges were marked "quarantined" or "down", re-enable them.
all_edges = db.query(EdgeModel).all()
for e in all_edges:
    e.status = "active"

# Commit all changes to the database and close the session
db.commit()
db.close()
print("[Reset] Database topology reset complete! All servers healthy and Honeypot active.")

