/**
 * Application Coordinator & Real-Time Event Hub.
 * 
 * Module: dashboard/js/main.js
 * Role & Purpose:
 *   Central controller orchestrating all frontend dashboard components:
 *   1. Lifecycle Bootstrap: Coordinates parallel data loading on DOM readiness.
 *   2. Real-Time Telemetry Pipeline: Subscribes to WebSocket events and routes
 *      incoming packets, alerts, and node mutations to their respective visual components.
 *   3. Live Terminal Stream: Maintains high-performance scrolling packet log with
 *      verdict badges, destination sink routing indicators, and memory pruning.
 *   4. AI Inference Decision HUD: Updates real-time classification probability score,
 *      feature attributes, and autonomous shielding state.
 *   5. Operator Threat Injection Controls: Handles interactive manual attack simulations
 *      (DoS, Reconnaissance, Exploits, and Traffic Stream Acceleration).
 */

import * as api from './api.js';
import { wsClient } from './ws.js';
import { initTopology, updateNodeStatus, updateEdges, emitPacketParticle } from './topology.js';
import { initAlerts, addAlert, updateAlert } from './alerts.js';
import { initKPIs, tickKPI } from './kpi.js';
import { initAuditTable, addAuditEntry } from './audit-table.js';

/** @type {number|null} Handle for high-velocity traffic streamer timer */
let streamInterval = null;

// =========================================================================
// APPLICATION BOOTSTRAPPER
// =========================================================================

document.addEventListener('DOMContentLoaded', async () => {
  console.log('[App] Bootstrapping AI-Powered Cybersecurity Dashboard...');

  // Step 1: Parallel asynchronous initialization of all visual components
  await Promise.all([
    initTopology(),    // Vis-network canvas & particle loop
    initAlerts(),      // Incident alert feed
    initKPIs(),        // SLA / KPI cards & SVG sparklines
    initAuditTable(),  // Compliance audit trail table
    loadModelChips()   // Machine learning model registry chips
  ]);

  // Step 2: Establish persistent WebSocket connection with backend
  wsClient.connect();

  // Step 3: Register event routing callbacks with the WebSocket client
  
  // Handshake acknowledgment & initial packet buffer
  wsClient.on('connected', (data) => {
    console.log('[App] Connected to live backend stream. Operator context:', data.operator);
    if (data.initial_packets && Array.isArray(data.initial_packets)) {
      const tbody = document.getElementById('packet-terminal-body');
      if (tbody) tbody.innerHTML = '';
      
      // Populate terminal with warm-up packets
      data.initial_packets.forEach((pkt) => {
        appendPacketRow(pkt, false);
      });
      
      // Synchronize AI Decision HUD with the most recent warm-up packet
      if (data.initial_packets.length > 0) {
        updateAiHud(data.initial_packets[data.initial_packets.length - 1]);
      }
    }
  });

  // Newly triggered intrusion alert
  wsClient.on('alert_new', (data) => {
    addAlert(data);
  });

  // Alert acknowledgment state update
  wsClient.on('alert_acknowledged', (data) => {
    updateAlert(data);
  });

  // Node health or quarantine status change
  wsClient.on('node_status_change', (data) => {
    if (data.node) {
      updateNodeStatus(data.node);
    }
    if (data.edges && Array.isArray(data.edges)) {
      updateEdges(data.edges);
    }
  });

  // Live KPI metric tick
  wsClient.on('kpi_tick', (data) => {
    tickKPI(data);
  });

  // New administrative audit log
  wsClient.on('audit_new', (data) => {
    addAuditEntry(data);
  });

  // Live in-flight network packet frame
  wsClient.on('packet_stream', (data) => {
    // 1. Append packet to terminal stream table
    appendPacketRow(data, true);
    
    // 2. Launch animated glowing canvas particle along routing edge
    emitPacketParticle('NODE', data.target_node || 'SERVER-01', data.is_attack, data.shielded_node);
    
    // 3. Update AI Decision HUD with model inference details
    updateAiHud(data);
  });

  // Step 4: Bind event listeners to manual attack simulation buttons
  bindSimulationButtons();
});

// =========================================================================
// PACKET TERMINAL STREAM RENDERER
// =========================================================================

/**
 * Appends a new network packet record to the live terminal table.
 * Enforces a sliding window (max 30 rows) to keep browser memory usage low.
 * 
 * @param {Object} pkt - Network packet telemetry payload.
 * @param {boolean} [animate=true] - Whether to apply neon glow flash animation on entry.
 */
function appendPacketRow(pkt, animate = true) {
  const tbody = document.getElementById('packet-terminal-body');
  if (!tbody) return;

  // Classify verdict badge and flash highlight styling
  let badgeClass = 'badge-clean';
  let badgeLabel = 'CLEAN';
  let flashClass = animate ? 'flash-clean' : '';

  if (pkt.verdict === 'DoS' || pkt.verdict === 'DOS ATTACK' || pkt.verdict === 'DOS') {
    badgeClass = 'badge-attack';
    badgeLabel = 'DOS';
    flashClass = animate ? 'flash-attack' : '';
  } else if (pkt.verdict === 'Exploits' || pkt.verdict === 'EXPLOIT') {
    badgeClass = 'badge-exploit';
    badgeLabel = 'EXPLOIT';
    flashClass = animate ? 'flash-attack' : '';
  } else if (pkt.verdict === 'Reconnaissance' || pkt.verdict === 'PORT SCAN' || pkt.verdict === 'RECON') {
    badgeClass = 'badge-portscan';
    badgeLabel = 'RECON';
    flashClass = animate ? 'flash-attack' : '';
  } else if (pkt.is_attack) {
    badgeClass = 'badge-attack';
    badgeLabel = 'ATTACK';
    flashClass = animate ? 'flash-attack' : '';
  }

  // Format clean HH:MM:SS timestamp
  const timeFormatted = (pkt.timestamp || '').split('.')[0];

  // Deflected malicious packets display Honeypot sink destination in golden amber
  const destHtml = pkt.is_attack
    ? `<span style="color:#ffaa00; font-weight:700;" title="Threat Deflected to AI Containment Honeypot">HONEYPOT</span>`
    : `<span style="color:#38bdf8;">${pkt.destination}</span>`;

  // Create new DOM row element
  const rowElem = document.createElement('div');
  rowElem.className = `packet-row ${flashClass}`;
  rowElem.innerHTML = `
    <div style="color:#94a3b8;" title="${timeFormatted}">${timeFormatted}</div>
    <div style="color:#00f0ff; font-weight:600;" title="${pkt.source}">${pkt.source}</div>
    <div title="${pkt.is_attack ? 'HONEYPOT [SINK]' : pkt.destination}">${destHtml}</div>
    <div style="color:#cbd5e1;">${pkt.protocol}</div>
    <div style="color:#94a3b8;">${pkt.length}</div>
    <div style="text-align:right;"><span class="badge ${badgeClass}">${badgeLabel}</span></div>
  `;

  // Allow clicking on any row in the terminal to inspect its full metadata in the AI Decision HUD
  rowElem.addEventListener('click', () => {
    updateAiHud(pkt);
  });

  // Prepend row to top of terminal log
  tbody.insertBefore(rowElem, tbody.firstChild);

  // Enforce 30-row maximum by evicting oldest rows from bottom
  if (tbody.children.length > 30) {
    tbody.removeChild(tbody.lastChild);
  }
}

// =========================================================================
// AI DECISION HUD SYNCHRONIZER
// =========================================================================

/**
 * Updates the AI Routing & Threat Mitigation HUD card with the latest packet analysis.
 * 
 * @param {Object} pkt - In-flight packet analysis payload.
 */
function updateAiHud(pkt) {
  const flowIp = document.getElementById('hud-flow-ip');
  const flowProto = document.getElementById('hud-flow-proto');
  const modelScore = document.getElementById('hud-model-score');
  const modelVerdict = document.getElementById('hud-model-verdict');
  const routeDest = document.getElementById('hud-route-dest');
  const routeAction = document.getElementById('hud-route-action');
  const stepModel = document.getElementById('hud-step-model');
  const stepRoute = document.getElementById('hud-step-route');

  // Display IP flow trajectory (highlighting deflected destination if malicious)
  if (flowIp) {
    if (pkt.is_attack) {
      flowIp.innerHTML = `${pkt.source} → <span style="color:#ffaa00;">${pkt.intended_target || 'SERVER'} [DEFLECTED]</span>`;
    } else {
      flowIp.innerText = `${pkt.source} → ${pkt.destination}`;
    }
  }
  
  if (flowProto) {
    flowProto.innerText = `${pkt.protocol.toUpperCase()} | ${pkt.length} Bytes`;
  }

  // Display neural network sigmoid confidence score [0.000 to 1.000]
  const scoreVal = pkt.confidence ? pkt.confidence : (pkt.is_attack ? 0.982 : 0.016);
  if (modelScore) modelScore.innerText = `Score: ${scoreVal.toFixed(3)}`;
  
  if (modelVerdict) {
    modelVerdict.innerText = pkt.is_attack ? `ALERT: ${pkt.verdict}` : 'CLEAN TRAFFIC';
    modelVerdict.style.color = pkt.is_attack ? '#ff3366' : '#00ff88';
  }

  // Display Autonomous Routing Decision (Honeypot Sink vs Forward)
  if (routeDest) {
    if (pkt.is_attack) {
      routeDest.innerHTML = `DIVERT: <span style="color:#ffaa00; font-weight:700;">HONEYPOT SINK</span>`;
    } else {
      routeDest.innerHTML = `FORWARD: <span style="color:#00ff88; font-weight:700;">${pkt.target_node || 'SERVER-01'}</span>`;
    }
  }
  
  // Display Target Shielding Status
  if (routeAction) {
    if (pkt.is_attack) {
      routeAction.innerHTML = `🛡️ <span style="color:#00f0ff; font-weight:700;">${pkt.shielded_node || pkt.intended_target || 'SERVER'} SHIELDED</span>`;
    } else {
      routeAction.innerHTML = `<span style="color:#00ff88;">SECURE NOMINAL ROUTE</span>`;
    }
  }

  // Pulse visual indicator steps in HUD
  if (stepModel && stepRoute) {
    if (pkt.is_attack) {
      stepModel.classList.remove('flash-clean');
      stepModel.classList.add('flash-attack');
      stepRoute.classList.remove('flash-clean');
      stepRoute.classList.add('flash-attack');
    } else {
      stepModel.classList.remove('flash-attack');
      stepModel.classList.add('flash-clean');
      stepRoute.classList.remove('flash-attack');
      stepRoute.classList.add('flash-clean');
    }
  }
}

// =========================================================================
// MODEL REGISTRY CHIPS
// =========================================================================

/**
 * Loads registered machine learning models and displays their operational status and accuracy chips.
 * 
 * @async
 */
async function loadModelChips() {
  const container = document.getElementById('model-chips');
  if (!container) return;

  const data = await api.getModels();
  if (!data.models) return;

  container.innerHTML = data.models
    .map((m) => `
      <div style="background:var(--bg-surface-elevated); border:1px solid ${m.status === 'active' ? 'var(--accent-green)' : 'var(--border-default)'}; border-radius:var(--radius-sm); padding:6px 12px; font-size:0.75rem; display:flex; justify-content:space-between; align-items:center;">
        <div>
          <span style="font-weight:700; color:#f8fafc;">${m.name}</span>
          <span style="font-family:monospace; color:#00f0ff; margin-left:6px;">${m.version}</span>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
          <span style="color:#94a3b8;">Acc: <b>${(m.accuracy * 100).toFixed(1)}%</b></span>
          <span class="badge ${m.status === 'active' ? 'badge-clean' : 'badge-portscan'}">${m.status.toUpperCase()}</span>
        </div>
      </div>
    `)
    .join('');
}

// =========================================================================
// INTERACTIVE SIMULATION & CONTROLS BINDING
// =========================================================================

/**
 * Binds click event handlers to all threat simulation buttons and navigation rails.
 */
function bindSimulationButtons() {
  // DoS Flood Simulation Button
  const btnDos = document.getElementById('btn-sim-dos');
  if (btnDos) {
    btnDos.onclick = async () => {
      btnDos.innerText = '⚡ Injecting...';
      await api.simulateTraffic('DoS', 2);
      btnDos.innerText = '💥 Inject DoS Flood';
    };
  }

  // Port Scan Simulation Button
  const btnScan = document.getElementById('btn-sim-scan');
  if (btnScan) {
    btnScan.onclick = async () => {
      btnScan.innerText = '⚡ Probing...';
      await api.simulateTraffic('Reconnaissance', 2);
      btnScan.innerText = '🔍 Simulate Port Scan';
    };
  }

  // Exploit Payload Simulation Button
  const btnExploit = document.getElementById('btn-sim-exploit');
  if (btnExploit) {
    btnExploit.onclick = async () => {
      btnExploit.innerText = '⚡ Injecting...';
      await api.simulateTraffic('Exploits', 1);
      btnExploit.innerText = '🔓 Inject Exploit Payload';
    };
  }

  // Benign Nominal Traffic Injection Button
  const btnBenign = document.getElementById('btn-sim-benign');
  if (btnBenign) {
    btnBenign.onclick = async () => {
      await api.simulateTraffic('Normal', 2);
    };
  }

  // High-Velocity Stream Acceleration Toggle Button (2x Turbo)
  const btnStream = document.getElementById('btn-sim-stream');
  if (btnStream) {
    btnStream.onclick = () => {
      if (streamInterval) {
        clearInterval(streamInterval);
        streamInterval = null;
        btnStream.innerHTML = '<span>🚀</span> Accelerate Packet Stream (2x)';
        btnStream.classList.remove('danger');
      } else {
        btnStream.innerHTML = '<span>⏹️</span> Return to Normal Stream (1x)';
        btnStream.classList.add('danger');
        streamInterval = setInterval(async () => {
          const types = ['Normal', 'Normal', 'DoS', 'Reconnaissance', 'Exploits'];
          const randType = types[Math.floor(Math.random() * types.length)];
          await api.simulateTraffic(randType, 1);
        }, 550);
      }
    };
  }

  // Left-Hand Navigation Rail Smooth Scrolling
  const navButtons = document.querySelectorAll('.nav-rail .nav-item');
  const sections = [
    document.querySelector('.main-content'),
    document.getElementById('topology-container'),
    document.getElementById('alert-feed'),
    document.querySelector('.bottom-grid')
  ];

  navButtons.forEach((btn, index) => {
    btn.onclick = () => {
      navButtons.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const target = sections[index];
      if (target) {
        target.scrollIntoView({ behavior: 'smooth', block: index === 0 ? 'start' : 'center' });
      }
    };
  });
}

