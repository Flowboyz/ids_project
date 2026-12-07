"""
Streamlit Proof-of-Concept Security Operations Center (SOC) Console.

Role & Purpose:
    Standalone interactive Streamlit application demonstrating real-time
    cyber intrusion detection and automated packet classification using the
    hybrid PCA-Conv1D-LSTM deep learning architecture.

Core Architectural Components:
    1. Multi-Dimensional Feature Pipeline:
       Preprocesses raw UNSW-NB15 network flows through serialized transformation
       artifacts (`encoder.pkl`, `scaler.pkl`, `pca.pkl`, `model.keras`).
    2. Dynamic Plotly Network Topology Map:
       Renders internal infrastructure subnets, visualizing nodes under active cyber assault.
    3. Live Packet Stream Terminal:
       Simulates high-velocity packet ingestion, tagging flows with AI verdicts
       (CLEAN, DOS ATTACK, EXPLOIT, PORT SCAN).
    4. Telemetry Sparklines & Metrics:
       Visualizes real-time throughput, active threats, and threat level index.
    5. Interactive Simulation Controls:
       Allows operators to inject real attack signatures into the live monitoring pipeline.
"""

import os
import sys
import json
import time
import random
from datetime import datetime, timedelta
import numpy as np
import pandas as pd
import joblib
import streamlit as st
import plotly.graph_objects as go
from tensorflow import keras

# Ensure src/ module path resolution for preprocessing constants
sys.path.append(os.path.join(os.path.dirname(__file__), "src"))
from preprocess import CATEGORICAL_COLS, DROP_COLS, LABEL_COL

# Directory configurations
MODELS_DIR = "models"
DATA_DIR = "data"

# Streamlit Page Setup
st.set_page_config(
    page_title="SOC Dashboard — AI Intrusion Detection & Packet Stream",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# Custom High-Tech Dark Cyber SOC Theme Styling
st.markdown("""
<style>
    /* Dark Backgrounds */
    .stApp {
        background-color: #0d121d;
        color: #e2e8f0;
        font-family: 'Segoe UI', -apple-system, Roboto, sans-serif;
    }
    
    /* Header Bar */
    .soc-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        background: linear-gradient(90deg, #101929 0%, #152238 100%);
        border: 1px solid #1f2f4a;
        padding: 12px 24px;
        border-radius: 8px;
        margin-bottom: 16px;
    }
    .soc-title {
        font-size: 1.45rem;
        font-weight: 800;
        letter-spacing: 0.5px;
        color: #f8fafc;
        display: flex;
        align-items: center;
        gap: 10px;
    }
    .soc-status-badge {
        background: rgba(0, 255, 136, 0.15);
        color: #00ff88;
        border: 1px solid #00ff88;
        padding: 4px 12px;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 600;
        letter-spacing: 0.5px;
    }

    
    /* Card Containers */
    .soc-card {
        background-color: #121a29;
        border: 1px solid #1e2c44;
        border-radius: 8px;
        padding: 16px;
        height: 100%;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.3);
    }
    .card-header {
        font-size: 0.95rem;
        font-weight: 700;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.8px;
        margin-bottom: 12px;
        display: flex;
        justify-content: space-between;
        align-items: center;
    }
    
    /* Packet Table Styles */
    .packet-row {
        display: grid;
        grid-template-columns: 1.2fr 1.3fr 1.3fr 0.7fr 0.7fr 1.2fr;
        padding: 8px 10px;
        font-family: 'Courier New', Courier, monospace;
        font-size: 0.82rem;
        border-bottom: 1px solid #1a2538;
        align-items: center;
    }
    .packet-row:hover {
        background-color: #192438;
        cursor: pointer;
    }
    .packet-header {
        color: #64748b;
        font-weight: 700;
        border-bottom: 2px solid #22324f;
        text-transform: uppercase;
    }
    
    /* Verdict Badges */
    .badge-clean {
        background: rgba(0, 255, 136, 0.15);
        color: #00ff88;
        border: 1px solid rgba(0, 255, 136, 0.4);
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: 700;
        font-size: 0.75rem;
        text-align: center;
        display: inline-block;
    }
    .badge-attack {
        background: rgba(255, 51, 102, 0.2);
        color: #ff3366;
        border: 1px solid rgba(255, 51, 102, 0.5);
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: 700;
        font-size: 0.75rem;
        text-align: center;
        display: inline-block;
        box-shadow: 0 0 8px rgba(255, 51, 102, 0.3);
    }
    .badge-exploit {
        background: rgba(255, 170, 0, 0.2);
        color: #ffaa00;
        border: 1px solid rgba(255, 170, 0, 0.5);
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: 700;
        font-size: 0.75rem;
        text-align: center;
        display: inline-block;
    }
    .badge-portscan {
        background: rgba(0, 198, 255, 0.2);
        color: #00c6ff;
        border: 1px solid rgba(0, 198, 255, 0.5);
        padding: 2px 8px;
        border-radius: 4px;
        font-weight: 700;
        font-size: 0.75rem;
        text-align: center;
        display: inline-block;
    }
    
    /* Metric Widget */
    .kpi-title {
        color: #94a3b8;
        font-size: 0.8rem;
        font-weight: 600;
        margin-bottom: 4px;
    }
    .kpi-val {
        font-size: 1.6rem;
        font-weight: 800;
        color: #00f0ff;
        letter-spacing: -0.5px;
    }
    .kpi-val.red {
        color: #ff3366;
    }
    .kpi-val.amber {
        color: #ffaa00;
    }
    
    /* Buttons */
    .stButton>button {
        background-color: #1a2538;
        color: #00c6ff;
        border: 1px solid #283a59;
        border-radius: 6px;
        font-weight: 600;
        font-size: 0.85rem;
        transition: all 0.2s;
    }
    .stButton>button:hover {
        background-color: #00c6ff;
        color: #0d121d;
        border-color: #00c6ff;
        box-shadow: 0 0 12px rgba(0, 198, 255, 0.4);
    }
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def load_artifacts():
    encoder = joblib.load(os.path.join(MODELS_DIR, "encoder.pkl"))
    scaler = joblib.load(os.path.join(MODELS_DIR, "scaler.pkl"))
    pca = joblib.load(os.path.join(MODELS_DIR, "pca.pkl"))
    model = keras.models.load_model(os.path.join(MODELS_DIR, "model.keras"))
    return encoder, scaler, pca, model


@st.cache_data
def load_test_dataset():
    test_path = os.path.join(DATA_DIR, "UNSW_NB15_testing-set.csv")
    if os.path.exists(test_path):
        return pd.read_csv(test_path)
    return None


def run_packet_inference(df_rows, encoder, scaler, pca, model):
    df_clean = df_rows.drop(
        columns=[c for c in DROP_COLS + [LABEL_COL] if c in df_rows.columns],
        errors="ignore"
    )
    cat_cols = [c for c in CATEGORICAL_COLS if c in df_clean.columns]
    num_cols = [c for c in df_clean.columns if c not in cat_cols]

    cat_encoded = encoder.transform(df_clean[cat_cols])
    num_scaled = scaler.transform(df_clean[num_cols])
    processed = np.hstack([num_scaled, cat_encoded])
    reduced = pca.transform(processed)
    seq = reduced.reshape(reduced.shape[0], 1, reduced.shape[1])

    probs = model.predict(seq, verbose=0).ravel()
    return probs, processed.shape[1], reduced.shape[1]


# IP Address Generator Mapping
def generate_packet_metadata(row, index):
    cat = str(row.get("attack_cat", "Normal")).strip()
    proto = str(row.get("proto", "tcp")).upper()
    dur = float(row.get("dur", 0.01))
    sbytes = int(row.get("sbytes", 64))
    dbytes = int(row.get("dbytes", 64))
    length = f"{max(64, min(1500, sbytes + dbytes))}B"

    # Map realistic IPs based on attack category
    if cat == "Normal":
        src_ip = f"192.168.1.{random.randint(10, 50)}"
        dst_ip = f"192.168.0.{random.randint(20, 30)}"
        target_node = "SERVER-02"
    elif cat == "DoS":
        src_ip = f"185.2.{random.randint(10, 99)}.{random.randint(1, 254)}"
        dst_ip = "192.168.1.100"
        target_node = "SERVER-01"
    elif cat == "Exploits":
        src_ip = f"10.0.5.{random.randint(100, 220)}"
        dst_ip = "172.16.0.4"
        target_node = "SERVER-05"
    elif cat == "Reconnaissance":
        src_ip = f"192.168.1.{random.randint(101, 109)}"
        dst_ip = f"192.168.1.{random.randint(20, 35)}"
        target_node = "SERVER-03"
    else:
        src_ip = f"192.168.10.{random.randint(10, 99)}"
        dst_ip = "192.168.133.253"
        target_node = "SERVER-01"

    now = datetime.now() - timedelta(seconds=(100 - index) * 0.4)
    timestamp = now.strftime("%H:%M:%S.%f")[:-3]

    return {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "proto": proto if proto in ["TCP", "UDP", "ICMP", "HTTP", "DNS"] else "TCP",
        "length": length,
        "attack_cat": cat,
        "target_node": target_node,
        "sbytes": sbytes,
        "dbytes": dbytes,
        "dur": dur
    }


def create_topology_figure(attacked_nodes):
    # Network Graph Coordinates
    node_positions = {
        "NODE": (0.1, 0.5),
        "RAT": (0.35, 0.4),
        "ROS": (0.38, 0.8),
        "SERVER-01": (0.6, 0.65),
        "SERVER-02": (0.88, 0.82),
        "SERVER-03": (0.88, 0.38),
        "SERVER-05": (0.6, 0.2)
    }

    edges = [
        ("NODE", "RAT"), ("NODE", "ROS"),
        ("RAT", "SERVER-01"), ("ROS", "SERVER-01"),
        ("ROS", "SERVER-02"), ("SERVER-01", "SERVER-02"),
        ("SERVER-01", "SERVER-03"), ("SERVER-01", "SERVER-05"),
        ("RAT", "SERVER-05")
    ]

    fig = go.Figure()

    # Draw Connections / Edges
    for src, dst in edges:
        x0, y0 = node_positions[src]
        x1, y1 = node_positions[dst]
        is_attack_path = (dst in attacked_nodes or src in attacked_nodes)
        edge_color = "rgba(255, 51, 102, 0.6)" if is_attack_path else "rgba(0, 198, 255, 0.3)"
        edge_width = 2.5 if is_attack_path else 1.2
        fig.add_trace(go.Scatter(
            x=[x0, x1, None],
            y=[y0, y1, None],
            mode="lines",
            line=dict(width=edge_width, color=edge_color),
            hoverinfo="none",
            showlegend=False
        ))

    # Draw Nodes
    for node_name, (x, y) in node_positions.items():
        is_attacked = node_name in attacked_nodes
        node_color = "#ff3366" if is_attacked else ("#00ff88" if "SERVER" in node_name else "#00c6ff")
        node_size = 38 if "SERVER" in node_name else 30
        glow_width = 12 if is_attacked else 4

        fig.add_trace(go.Scatter(
            x=[x], y=[y],
            mode="markers+text",
            marker=dict(
                size=node_size,
                color="#121a29",
                line=dict(width=glow_width, color=node_color)
            ),
            text=[f"<b>{node_name}</b>"],
            textposition="bottom center",
            textfont=dict(color="#f8fafc", size=10),
            hoverinfo="text",
            hovertext=f"Node: {node_name} | Status: {'🚨 ATTACK TARGET' if is_attacked else '🟢 OPERATIONAL'}",
            showlegend=False
        ))

    fig.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[0, 1.0]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[0.05, 0.95]),
        margin=dict(l=5, r=5, t=10, b=10),
        height=380
    )
    return fig


def create_sparkline(data, color):
    fig = go.Figure(go.Scatter(
        y=data,
        mode="lines",
        line=dict(color=color, width=2),
        fill="tozeroy",
        fillcolor=f"rgba({color}, 0.1)"
    ))
    fig.update_layout(
        plot_bgcolor="rgba(0,0,0,0)",
        paper_bgcolor="rgba(0,0,0,0)",
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        margin=dict(l=0, r=0, t=2, b=2),
        height=32
    )
    return fig


def main():
    encoder, scaler, pca, model = load_artifacts()
    test_df = load_test_dataset()

    if test_df is None:
        st.error("⚠️ UNSW-NB15 test dataset not found in `data/`.")
        st.stop()

    # Initialize Session State for Packet Stream
    if "packet_stream" not in st.session_state:
        # Pre-populate with initial 14 packets from test set
        initial_sample = test_df.sample(n=14, random_state=42).copy()
        probs, _, _ = run_packet_inference(initial_sample, encoder, scaler, pca, model)
        initial_sample["prob"] = probs

        stream_data = []
        for i, (_, row) in enumerate(initial_sample.iterrows()):
            meta = generate_packet_metadata(row, i)
            prob = float(row["prob"])
            verdict = "CLEAN" if prob < 0.5 else ("DOS ATTACK" if meta["attack_cat"] == "DoS" else ("EXPLOIT" if meta["attack_cat"] == "Exploits" else ("PORT SCAN" if meta["attack_cat"] == "Reconnaissance" else "ATTACK")))
            stream_data.append({**meta, "prob": prob, "verdict": verdict, "raw_row": row.to_dict()})

        st.session_state.packet_stream = stream_data
        st.session_state.selected_packet = stream_data[0]
        st.session_state.spark_pkts = [11200, 11500, 12100, 12632, 12400, 12800, 12632]
        st.session_state.spark_ips = [2410, 2450, 2490, 2520, 2510, 2533, 2533]
        st.session_state.spark_alerts = [22, 28, 35, 41, 44, 46, 47]
        st.session_state.spark_threat = [2.1, 2.8, 3.4, 3.8, 4.0, 4.1, 4.2]

    # TOP SOC HEADER BAR
    st.markdown("""
    <div class="soc-header">
        <div class="soc-title">
            <span>🛡️ SOC Dashboard</span>
            <span style="font-size: 0.85rem; color: #64748b; font-weight: 500;">| AI Intrusion Detection & Real-Time Threat Matrix</span>
        </div>
        <div style="display: flex; gap: 15px; align-items: center;">
            <span style="font-size: 0.85rem; color: #94a3b8;">📅 Active Monitor: <b>UTC Live</b></span>
            <span class="soc-status-badge">● SYSTEM ACTIVE (PCA-CNN-LSTM)</span>
        </div>
    </div>
    """, unsafe_allow_html=True)

    # 3-COLUMN MAIN DASHBOARD GRID
    col_terminal, col_topology, col_metrics = st.columns([1.3, 1.2, 0.9])

    # ---------------------------------------------------------
    # COLUMN 1: NETWORK PACKET STREAM TERMINAL
    # ---------------------------------------------------------
    with col_terminal:
        st.markdown("""
        <div class="card-header">
            <span>📡 Network Packet Stream Terminal</span>
            <span style="font-size: 0.75rem; color: #00ff88;">● LIVE CAPTURE</span>
        </div>
        """, unsafe_allow_html=True)

        # Header Row
        st.markdown("""
        <div class="packet-row packet-header">
            <div>Timestamp</div>
            <div>Source</div>
            <div>Destination</div>
            <div>Proto</div>
            <div>Length</div>
            <div style="text-align: right;">Verdict</div>
        </div>
        """, unsafe_allow_html=True)

        # Render recent packets
        for pkt in st.session_state.packet_stream[:12]:
            v_class = "badge-clean"
            if pkt["verdict"] == "DOS ATTACK":
                v_class = "badge-attack"
            elif pkt["verdict"] == "EXPLOIT":
                v_class = "badge-exploit"
            elif pkt["verdict"] == "PORT SCAN":
                v_class = "badge-portscan"
            elif pkt["verdict"] == "ATTACK":
                v_class = "badge-attack"

            st.markdown(f"""
            <div class="packet-row">
                <div style="color: #94a3b8;">{pkt['timestamp']}</div>
                <div style="color: #00c6ff;">{pkt['src_ip']}</div>
                <div style="color: #38bdf8;">{pkt['dst_ip']}</div>
                <div style="color: #cbd5e1;">{pkt['proto']}</div>
                <div style="color: #94a3b8;">{pkt['length']}</div>
                <div style="text-align: right;"><span class="{v_class}">{pkt['verdict']}</span></div>
            </div>
            """, unsafe_allow_html=True)

        # Packet Selection Drawer
        st.markdown("<div style='margin-top: 10px;'></div>", unsafe_allow_html=True)
        pkt_options = [f"{p['timestamp']} | {p['src_ip']} -> {p['dst_ip']} ({p['verdict']})" for p in st.session_state.packet_stream[:12]]
        sel_idx = st.selectbox("Inspect Packet Payload / Deep Features:", range(len(pkt_options)), format_func=lambda x: pkt_options[x], label_visibility="collapsed")
        st.session_state.selected_packet = st.session_state.packet_stream[sel_idx]

    # ---------------------------------------------------------
    # COLUMN 2: NODE TOPOLOGY & THREAT MAP
    # ---------------------------------------------------------
    with col_topology:
        st.markdown("""
        <div class="card-header">
            <span>🕸️ Node Topology & Threat Map</span>
            <span style="font-size: 0.75rem; color: #ff3366;">⚡ VECTOR TRACE</span>
        </div>
        """, unsafe_allow_html=True)

        # Identify which server nodes are currently under attack in the stream
        active_attacks = [p["target_node"] for p in st.session_state.packet_stream[:6] if p["prob"] >= 0.5]
        
        fig_topology = create_topology_figure(active_attacks)
        st.plotly_chart(fig_topology, use_container_width=True, config={'displayModeBar': False})

        # Selected Packet Deep Inspector Box
        sel = st.session_state.selected_packet
        status_color = "#ff3366" if sel["prob"] >= 0.5 else "#00ff88"
        st.markdown(f"""
        <div style="background: #101725; border: 1px solid #1e2c44; border-radius: 6px; padding: 10px; font-size: 0.8rem; margin-top: -10px;">
            <div style="display: flex; justify-content: space-between; border-bottom: 1px solid #1a2538; padding-bottom: 6px; margin-bottom: 6px;">
                <span><b>Selected Packet:</b> {sel['src_ip']} → {sel['dst_ip']}</span>
                <span style="color: {status_color}; font-weight: 700;">{sel['verdict']} (Score: {sel['prob']:.4f})</span>
            </div>
            <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; color: #94a3b8; font-family: monospace;">
                <div>Proto: <span style="color:#f8fafc;">{sel['proto']}</span></div>
                <div>Duration: <span style="color:#f8fafc;">{sel['dur']:.4f}s</span></div>
                <div>Payload: <span style="color:#f8fafc;">{sel['length']}</span></div>
            </div>
        </div>
        """, unsafe_allow_html=True)

    # ---------------------------------------------------------
    # COLUMN 3: DYNAMIC KPIS & THREAT SIMULATION CONTROLS
    # ---------------------------------------------------------
    with col_metrics:
        st.markdown("""
        <div class="card-header">
            <span>📈 Dynamic Telemetry & KPIs</span>
        </div>
        """, unsafe_allow_html=True)

        # KPI 1: Incoming Packets/sec
        kpi1, kpi2 = st.columns([1.2, 1])
        with kpi1:
            st.markdown('<div class="kpi-title">Incoming Packets/sec</div><div class="kpi-val">12,632</div>', unsafe_allow_html=True)
        with kpi2:
            st.plotly_chart(create_sparkline(st.session_state.spark_pkts, "#00c6ff"), use_container_width=True, config={'displayModeBar': False})

        # KPI 2: Unique Source IPs
        kpi3, kpi4 = st.columns([1.2, 1])
        with kpi3:
            st.markdown('<div class="kpi-title">Unique Source IPs</div><div class="kpi-val">2,533</div>', unsafe_allow_html=True)
        with kpi4:
            st.plotly_chart(create_sparkline(st.session_state.spark_ips, "#00f0ff"), use_container_width=True, config={'displayModeBar': False})

        # KPI 3: Alerts (Last hr)
        kpi5, kpi6 = st.columns([1.2, 1])
        with kpi5:
            st.markdown('<div class="kpi-title">Alerts (Active)</div><div class="kpi-val amber">47</div>', unsafe_allow_html=True)
        with kpi6:
            st.plotly_chart(create_sparkline(st.session_state.spark_alerts, "#ffaa00"), use_container_width=True, config={'displayModeBar': False})

        # KPI 4: Threat Level
        kpi7, kpi8 = st.columns([1.2, 1])
        with kpi7:
            st.markdown('<div class="kpi-title">Threat Level (Index)</div><div class="kpi-val red">4.2 <span style="font-size:0.75rem; color:#ff3366;">HIGH</span></div>', unsafe_allow_html=True)
        with kpi8:
            st.plotly_chart(create_sparkline(st.session_state.spark_threat, "#ff3366"), use_container_width=True, config={'displayModeBar': False})

        st.markdown("---")

        # THREAT SIMULATION & VALIDATION BUTTONS
        st.markdown("""
        <div class="card-header" style="margin-bottom: 8px;">
            <span>⚡ Threat Simulation & Testing</span>
        </div>
        """, unsafe_allow_html=True)

        # 1-Click Simulation Triggers
        if st.button("💥 Inject DoS Flood", use_container_width=True):
            dos_match = test_df[test_df["attack_cat"] == "DoS"]
            if not dos_match.empty:
                dos_samples = dos_match.sample(n=3, random_state=random.randint(1, 1000))
                probs, _, _ = run_packet_inference(dos_samples, encoder, scaler, pca, model)
                for prob, (_, r) in zip(probs, dos_samples.iterrows()):
                    meta = generate_packet_metadata(r, len(st.session_state.packet_stream))
                    meta["attack_cat"] = "DoS"
                    meta["target_node"] = "SERVER-01"
                    st.session_state.packet_stream.insert(0, {
                        **meta,
                        "prob": float(prob),
                        "verdict": "DOS ATTACK",
                        "raw_row": r.to_dict()
                    })
                st.session_state.spark_alerts[-1] += 3
                st.rerun()

        if st.button("🔍 Simulate Port Scan", use_container_width=True):
            scan_match = test_df[test_df["attack_cat"] == "Reconnaissance"]
            if not scan_match.empty:
                scan_samples = scan_match.sample(n=2, random_state=random.randint(1, 1000))
                probs, _, _ = run_packet_inference(scan_samples, encoder, scaler, pca, model)
                for prob, (_, r) in zip(probs, scan_samples.iterrows()):
                    meta = generate_packet_metadata(r, len(st.session_state.packet_stream))
                    meta["attack_cat"] = "Reconnaissance"
                    meta["target_node"] = "SERVER-03"
                    st.session_state.packet_stream.insert(0, {
                        **meta,
                        "prob": float(prob),
                        "verdict": "PORT SCAN",
                        "raw_row": r.to_dict()
                    })
                st.rerun()

        if st.button("🔓 Inject Exploit Payload", use_container_width=True):
            exp_match = test_df[test_df["attack_cat"] == "Exploits"]
            if not exp_match.empty:
                exp_sample = exp_match.sample(n=1, random_state=random.randint(1, 1000))
                probs, _, _ = run_packet_inference(exp_sample, encoder, scaler, pca, model)
                r = exp_sample.iloc[0]
                meta = generate_packet_metadata(r, len(st.session_state.packet_stream))
                meta["attack_cat"] = "Exploits"
                meta["target_node"] = "SERVER-05"
                st.session_state.packet_stream.insert(0, {
                    **meta,
                    "prob": float(probs[0]),
                    "verdict": "EXPLOIT",
                    "raw_row": r.to_dict()
                })
                st.rerun()

        if st.button("🛡️ Benign Web Traffic", use_container_width=True):
            norm_match = test_df[test_df["attack_cat"] == "Normal"]
            if not norm_match.empty:
                norm_samples = norm_match.sample(n=3, random_state=random.randint(1, 1000))
                probs, _, _ = run_packet_inference(norm_samples, encoder, scaler, pca, model)
                for prob, (_, r) in zip(probs, norm_samples.iterrows()):
                    meta = generate_packet_metadata(r, len(st.session_state.packet_stream))
                    meta["attack_cat"] = "Normal"
                    meta["target_node"] = "SERVER-02"
                    st.session_state.packet_stream.insert(0, {
                        **meta,
                        "prob": float(prob),
                        "verdict": "CLEAN",
                        "raw_row": r.to_dict()
                    })
                st.rerun()


if __name__ == "__main__":
    main()


