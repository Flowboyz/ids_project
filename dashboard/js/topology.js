/**
 * Interactive Network Topology Graph & 60-FPS Canvas Particle Renderer.
 * 
 * Module: dashboard/js/topology.js
 * Role & Purpose:
 *   Visualizes the internal enterprise network architecture and live cybersecurity
 *   operations using a hybrid Vis.js graph + custom HTML5 Canvas rendering engine:
 *   
 * Key Features:
 *   1. Rock-Solid Node Stability: Employs Barnes-Hut physics during initial bootstrap,
 *      then permanently freezes the physics engine (`physics: false`) once stabilized.
 *      This completely eliminates node vibration, jitter, or unwanted drift.
 *   2. Collinear 60-FPS Packet Comets: Employs high-performance 2D vector mathematics
 *      to trace traveling packet particles strictly along the centerlines of cables,
 *      complete with gradient glowing tails.
 *   3. Autonomous Threat Deflection & Containment Shockwaves:
 *      Malicious payloads are routed pre-impact away from critical servers directly
 *      into the AI Containment Honeypot, triggering expanding amber containment shockwaves
 *      and emitting a protective cyan shield aura on the shielded server.
 *   4. Zero-Trust Node Quarantine & Edge Severance:
 *      Quarantining an infected node instantly severs all connected links into red dashed
 *      lines and purges all traversing packets in flight.
 *   5. Fullscreen SOC Mode: Supports dynamic DOM expansion and canvas camera auto-fitting.
 */

import * as api from './api.js';

/** @type {vis.Network|null} Underlying Vis.js network graph instance */
let network = null;

/** @type {vis.DataSet|null} Reactive Vis.js nodes dataset */
let nodesDataSet = null;

/** @type {vis.DataSet|null} Reactive Vis.js edges dataset */
let edgesDataSet = null;

/** @type {Map<string, Object>} Fast in-memory lookup table of current node states */
let currentNodesMap = new Map();

// Real-Time Canvas Particle & Shockwave Ring Arrays
/** @type {Array<Object>} In-flight packet particles traversing network edges */
const activeParticles = [];

/** @type {Array<Object>} Expanding circular shockwaves and shield halos */
const activeRipples = [];

/** @type {boolean} Flag indicating whether the 60-FPS requestAnimationFrame loop is active */
let isAnimationRunning = false;

// Direct nominal edge topologies connecting infrastructure nodes
const edgeRoutes = [
  { from: 'NODE', to: 'RAT' },
  { from: 'NODE', to: 'ROS' },
  { from: 'RAT', to: 'SERVER-01' },
  { from: 'ROS', to: 'SERVER-01' },
  { from: 'ROS', to: 'SERVER-02' },
  { from: 'SERVER-01', to: 'SERVER-02' },
  { from: 'SERVER-01', to: 'SERVER-03' },
  { from: 'SERVER-01', to: 'SERVER-05' },
  { from: 'RAT', to: 'SERVER-05' },
  { from: 'ROS', to: 'HONEYPOT' },
  { from: 'RAT', to: 'HONEYPOT' }
];

/**
 * Initializes the interactive Vis-network graph and canvas particle loop.
 * Fetches topology data from the REST API, configures physics stabilization,
 * and attaches canvas rendering hooks.
 * 
 * @async
 */
export async function initTopology() {
  const container = document.getElementById('topology-container');
  if (!container) return;

  // Step 1: Fetch topology nodes and edges from backend
  const data = await api.getTopology();

  // Populate node lookup map and format vis.js data representations
  const formattedNodes = data.nodes.map((n) => {
    currentNodesMap.set(n.id, n);
    return formatVisNode(n);
  });

  const formattedEdges = data.edges.map((e) => formatVisEdge(e));

  nodesDataSet = new vis.DataSet(formattedNodes);
  edgesDataSet = new vis.DataSet(formattedEdges);

  // Step 2: Configure Vis.js network options
  const options = {
    edges: {
      smooth: false, // Strict straight lines ensure packets travel dead-center on the line
      arrows: {
        to: { enabled: true, scaleFactor: 0.7 }
      },
      width: 2
    },
    physics: {
      stabilization: {
        enabled: true,
        iterations: 100, // Pre-calculate layout before initial display
        fit: true
      },
      barnesHut: {
        gravitationalConstant: -2600,
        springLength: 135,
        springConstant: 0.04,
        damping: 0.25
      }
    },
    interaction: {
      hover: true,
      zoomView: true,
      dragView: true,
      dragNodes: true
    }
  };

  network = new vis.Network(container, { nodes: nodesDataSet, edges: edgesDataSet }, options);

  // Step 3: Freeze physics immediately upon stabilization to guarantee zero node vibration
  network.once('stabilizationIterationsDone', () => {
    network.setOptions({ physics: false });
  });
  network.once('stabilized', () => {
    network.setOptions({ physics: false });
  });
  // Failsafe timer: guarantee physics engine is frozen even if event triggers late
  setTimeout(() => {
    if (network) {
      network.setOptions({ physics: false });
    }
  }, 750);

  // Step 4: Hook into Vis.js afterDrawing canvas lifecycle to render particles and shockwaves
  network.on('afterDrawing', (ctx) => {
    drawParticlesAndRipples(ctx);
  });

  // Step 5: Start 60-FPS continuous canvas redraw loop
  startAnimationLoop();

  // Step 6: Ambient background packet emitter (ensures lively network visual even when idle)
  setInterval(() => {
    emitAmbientParticle();
  }, 480);

  // Step 7: Handle node selection inspection
  network.on('click', (params) => {
    if (params.nodes.length > 0) {
      const selectedId = params.nodes[0];
      const node = currentNodesMap.get(selectedId);
      if (node) {
        renderNodeInspector(node);
      }
    }
  });

  // Step 8: Configure fullscreen toggle
  setupFullscreenToggle();

  // Step 9: Render default selected node inspector (SERVER-01)
  const defaultNode = currentNodesMap.get('SERVER-01') || data.nodes[0];
  if (defaultNode) {
    renderNodeInspector(defaultNode);
  }
}

/**
 * Starts continuous 60-FPS requestAnimationFrame render loop.
 * Triggers `network.redraw()` so that particle movements update smoothly every frame.
 */
function startAnimationLoop() {
  if (isAnimationRunning) return;
  isAnimationRunning = true;

  function loop() {
    if (network) {
      network.redraw();
    }
    requestAnimationFrame(loop);
  }
  requestAnimationFrame(loop);
}

/**
 * Emits random ambient benign traffic along active healthy network edges.
 * Skips quarantined nodes to prevent leaking packets to isolated servers.
 */
function emitAmbientParticle() {
  const healthyRoutes = edgeRoutes.filter(r => {
    if (r.to === 'HONEYPOT') return false;
    const fromNode = currentNodesMap.get(r.from);
    const toNode = currentNodesMap.get(r.to);
    if (fromNode && fromNode.status === 'quarantined') return false;
    if (toNode && toNode.status === 'quarantined') return false;
    return true;
  });
  if (healthyRoutes.length === 0) return;
  const route = healthyRoutes[Math.floor(Math.random() * healthyRoutes.length)];
  emitPacketParticle(route.from, route.to, false);
}

/**
 * Multi-hop routing path resolution.
 * Resolves intermediate router hops for packets traveling across the topology.
 * If the packet is an attack, reroutes pre-impact: Ingress -> Router -> HONEYPOT.
 * 
 * @param {string} from - Source node ID (e.g., 'NODE').
 * @param {string} to - Destination node ID.
 * @param {boolean} [isAttack=false] - Whether the payload is malicious.
 * @returns {Array<string>} Ordered list of node hops along the path.
 */
function resolveRouteHops(from, to, isAttack = false) {
  if (isAttack) {
    // Attack detected! Pre-impact AI routing: Ingress -> Router -> HONEYPOT
    const router = Math.random() > 0.5 ? 'ROS' : 'RAT';
    return ['NODE', router, 'HONEYPOT'];
  }

  if (from === to) return [from];

  if (from === 'NODE') {
    if (to === 'RAT' || to === 'ROS') return ['NODE', to];
    if (to === 'HONEYPOT') return ['NODE', Math.random() > 0.5 ? 'ROS' : 'RAT', 'HONEYPOT'];
    if (to === 'SERVER-02') return ['NODE', 'ROS', 'SERVER-02'];
    if (to === 'SERVER-05') return ['NODE', 'RAT', 'SERVER-05'];
    if (to === 'SERVER-03') return ['NODE', Math.random() > 0.5 ? 'ROS' : 'RAT', 'SERVER-01', 'SERVER-03'];
    if (to === 'SERVER-01') return ['NODE', Math.random() > 0.5 ? 'ROS' : 'RAT', 'SERVER-01'];
  }
  if (from === 'RAT') {
    if (to === 'HONEYPOT') return ['RAT', 'HONEYPOT'];
    if (to === 'SERVER-01' || to === 'SERVER-05') return ['RAT', to];
    if (to === 'SERVER-03') return ['RAT', 'SERVER-01', 'SERVER-03'];
    if (to === 'SERVER-02') return ['RAT', 'SERVER-01', 'SERVER-02'];
  }
  if (from === 'ROS') {
    if (to === 'HONEYPOT') return ['ROS', 'HONEYPOT'];
    if (to === 'SERVER-01' || to === 'SERVER-02') return ['ROS', to];
    if (to === 'SERVER-03') return ['ROS', 'SERVER-01', 'SERVER-03'];
    if (to === 'SERVER-05') return ['ROS', 'SERVER-01', 'SERVER-05'];
  }
  return [from, to];
}

/**
 * Spawns an animated packet particle on the canvas.
 * 
 * @param {string} fromNode - Origin node ID.
 * @param {string} toNode - Intended destination node ID.
 * @param {boolean} [isAttack=false] - Whether the packet is malicious.
 * @param {string|null} [shieldedNode=null] - Enterprise server node protected by deflection.
 */
export function emitPacketParticle(fromNode, toNode, isAttack = false, shieldedNode = null) {
  if (!toNode) return;
  const targetNodeObj = currentNodesMap.get(toNode);
  
  // Strictly prevent emitting any packet towards a quarantined node
  if (targetNodeObj && targetNodeObj.status === 'quarantined') {
    return;
  }

  const hops = resolveRouteHops(fromNode, toNode, isAttack);
  if (!hops || hops.length < 2) return;

  // Verify that NO intermediate hop or destination is quarantined
  for (const h of hops) {
    const nodeObj = currentNodesMap.get(h);
    if (nodeObj && nodeObj.status === 'quarantined') {
      return; // Route crosses a quarantined barrier: drop packet!
    }
  }

  // Stage packet particle into animation queue
  activeParticles.push({
    hops: hops,
    hopIndex: 0,
    from: hops[0],
    to: hops[1],
    progress: 0.0,
    speed: isAttack ? 0.028 : 0.018,
    isAttack: isAttack,
    shieldedNode: shieldedNode,
    color: isAttack ? '#ff3366' : (Math.random() > 0.5 ? '#00f0ff' : '#00ff88'),
    size: isAttack ? 5.5 : 4.0
  });
}

/**
 * Renders all active traveling packet particles and expanding shockwave rings on HTML5 Canvas.
 * 
 * 2D Vector Geometry:
 * - Linear Interpolation: \(P(t) = P_{start} + t \times (P_{end} - P_{start})\), \(t \in [0, 1]\).
 * - Unit Vector: \(\hat{u} = \frac{P_{end} - P_{start}}{\|P_{end} - P_{start}\|}\).
 * - Comet Tail: Traces backward along \(-\hat{u}\) by length \(L\) with linear opacity fade.
 * 
 * @param {CanvasRenderingContext2D} ctx - HTML5 2D Canvas context provided by Vis.js.
 */
function drawParticlesAndRipples(ctx) {
  if (!network) return;

  const positions = network.getPositions();

  // -----------------------------------------------------------------
  // 1. DRAW TRAVELING PACKET PARTICLES (COLLINEAR WITH CABLES)
  // -----------------------------------------------------------------
  for (let i = activeParticles.length - 1; i >= 0; i--) {
    const p = activeParticles[i];
    const toNodeObj = currentNodesMap.get(p.to);
    
    // Purge particle if its target was just quarantined
    if (toNodeObj && toNodeObj.status === 'quarantined') {
      activeParticles.splice(i, 1);
      continue;
    }

    const pos1 = positions[p.from];
    const pos2 = positions[p.to];

    if (!pos1 || !pos2) {
      activeParticles.splice(i, 1);
      continue;
    }

    // Exact linear point on the cable segment
    const curX = pos1.x + (pos2.x - pos1.x) * p.progress;
    const curY = pos1.y + (pos2.y - pos1.y) * p.progress;

    const dx = pos2.x - pos1.x;
    const dy = pos2.y - pos1.y;
    const dist = Math.sqrt(dx * dx + dy * dy) || 1;
    const ux = dx / dist;
    const uy = dy / dist;

    // Glowing comet trail aligned precisely with the cable line
    const tailLen = p.isAttack ? 26 : 16;
    const tailX = curX - ux * tailLen;
    const tailY = curY - uy * tailLen;

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(tailX, tailY);
    ctx.lineTo(curX, curY);

    // Gradient fade from transparent to particle core color
    const grad = ctx.createLinearGradient(tailX, tailY, curX, curY);
    grad.addColorStop(0, 'rgba(0, 0, 0, 0)');
    grad.addColorStop(1, p.color);
    ctx.strokeStyle = grad;
    ctx.lineWidth = p.isAttack ? 4 : 2.5;
    ctx.lineCap = 'round';
    ctx.stroke();

    // Particle core dot sitting directly on the line
    ctx.beginPath();
    ctx.arc(curX, curY, p.size, 0, Math.PI * 2);
    ctx.fillStyle = p.color;
    ctx.shadowColor = p.color;
    ctx.shadowBlur = p.isAttack ? 16 : 8;
    ctx.fill();
    ctx.restore();

    // Advance progress along current hop
    p.progress += p.speed;

    // Reached destination of current hop
    if (p.progress >= 1.0) {
      if (p.hopIndex + 2 < p.hops.length) {
        // Advance to next hop along the route
        p.hopIndex++;
        p.from = p.hops[p.hopIndex];
        p.to = p.hops[p.hopIndex + 1];
        p.progress = 0.0;
      } else {
        // Reached final destination
        if (p.isAttack) {
          // Attack trapped in Honeypot! Trigger amber containment shockwave
          activeRipples.push({
            nodeId: p.to, // HONEYPOT
            radius: 14,
            maxRadius: 65,
            opacity: 0.95,
            color: '#ffaa00',
            lineWidth: 3.5
          });

          // Trigger protective energy shield aura on the shielded server node!
          if (p.shieldedNode) {
            activeRipples.push({
              nodeId: p.shieldedNode,
              radius: 18,
              maxRadius: 46,
              opacity: 0.85,
              color: '#00f0ff',
              lineWidth: 2.8
            });
          }
        } else {
          // Subtle green pulse for nominal packet arrival
          activeRipples.push({
            nodeId: p.to,
            radius: 8,
            maxRadius: 28,
            opacity: 0.45,
            color: '#00ff88',
            lineWidth: 1.5
          });
        }
        activeParticles.splice(i, 1);
      }
    }
  }

  // -----------------------------------------------------------------
  // 2. DRAW EXPANDING THREAT SHOCKWAVE RINGS & SHIELD HALOS
  // -----------------------------------------------------------------
  for (let j = activeRipples.length - 1; j >= 0; j--) {
    const r = activeRipples[j];
    const nodePos = positions[r.nodeId];

    if (!nodePos) {
      activeRipples.splice(j, 1);
      continue;
    }

    ctx.save();
    ctx.beginPath();
    ctx.arc(nodePos.x, nodePos.y, r.radius, 0, Math.PI * 2);
    ctx.strokeStyle = r.color;
    ctx.globalAlpha = r.opacity;
    ctx.lineWidth = r.lineWidth;
    ctx.shadowColor = r.color;
    ctx.shadowBlur = 12;
    ctx.stroke();
    ctx.restore();

    // Expand ripple radius and fade opacity
    r.radius += 1.8;
    r.opacity -= 0.024;

    // Remove expired shockwave rings
    if (r.opacity <= 0 || r.radius >= r.maxRadius) {
      activeRipples.splice(j, 1);
    }
  }
}

/**
 * Maps raw backend Node entity attributes into Vis.js node visual styles.
 * 
 * Visual Styling Rules:
 * - Quarantined: Diamond shape, dark maroon background with crimson border.
 * - Honeypot: Hexagon shape, warm amber glow with honey pot emoji prefix.
 * - Gateway / Router: Cyan circular nodes.
 * - Enterprise Servers: Crisp emerald green circular nodes.
 * 
 * @param {Object} node - Node data object from backend.
 * @returns {Object} Vis.js node configuration object.
 */
function formatVisNode(node) {
  let color = {
    background: '#0d1527',
    border: '#00c6ff',
    highlight: { background: '#182744', border: '#00f0ff' }
  };
  let shape = 'dot';
  let size = 26;
  let label = `${node.name}\n[${node.id}]`;

  if (node.status === 'quarantined') {
    color = {
      background: '#33111a',
      border: '#ff3366',
      highlight: { background: '#4d1927', border: '#ff3366' }
    };
    label = `[ISOLATED] ${node.id}`;
    shape = 'diamond';
    size = 28;
  } else if (node.status === 'under_attack') {
    color = {
      background: '#ff1744',
      border: '#ff3366',
      highlight: { background: '#ff3366', border: '#ff80ab' }
    };
    size = 32;
  } else if (node.type === 'honeypot') {
    color = {
      background: '#2b1b04',
      border: '#ffaa00',
      highlight: { background: '#482c07', border: '#ffd000' }
    };
    shape = 'hexagon';
    size = 30;
    label = `🍯 ${node.name}\n[${node.id}]`;
  } else if (node.type === 'gateway' || node.type === 'router') {
    color = {
      background: '#121a29',
      border: '#00f0ff',
      highlight: { background: '#1c2940', border: '#00f0ff' }
    };
    size = 24;
  } else if (node.type === 'server') {
    // Protected Enterprise Servers: Crisp Emerald Green
    color = {
      background: '#072418',
      border: '#00ff88',
      highlight: { background: '#0e422c', border: '#33ff99' }
    };
    size = 28;
  }

  return {
    id: node.id,
    label: label,
    shape: shape,
    size: size,
    color: color,
    font: { color: '#f8fafc', size: 11, face: 'Inter' },
    borderWidth: node.status === 'under_attack' ? 4 : (node.type === 'honeypot' ? 3 : 2),
    x: typeof node.x === 'number' ? node.x : undefined,
    y: typeof node.y === 'number' ? node.y : undefined
  };
}

/**
 * Maps raw backend Edge entity attributes into Vis.js edge visual styles.
 * 
 * Visual Styling Rules:
 * - Blocked / Quarantined: Red dashed lines indicating severed communication.
 * - Honeypot Deflection Channels: Highlighting warm amber lines.
 * - Nominal Links: Semi-transparent cyan lines.
 * 
 * @param {Object} edge - Edge data object from backend.
 * @returns {Object} Vis.js edge configuration object.
 */
function formatVisEdge(edge) {
  const isBlocked = edge.status === 'blocked';
  const isHoneypot = edge.target === 'HONEYPOT';

  let edgeColor = 'rgba(0, 240, 255, 0.35)';
  if (isBlocked) {
    edgeColor = 'rgba(255, 51, 102, 0.45)';
  } else if (isHoneypot) {
    edgeColor = 'rgba(255, 170, 0, 0.45)'; // Amber containment line
  }

  return {
    id: edge.id,
    from: edge.source,
    to: edge.target,
    color: {
      color: edgeColor,
      highlight: isHoneypot ? '#ffaa00' : '#00f0ff'
    },
    dashes: isBlocked,
    width: isBlocked ? 1.5 : (isHoneypot ? 2.5 : 2.0),
    arrows: {
      to: { enabled: true, scaleFactor: 0.75 }
    },
    smooth: false // Strict straight cyber cable
  };
}

/**
 * Updates edges dataset dynamically based on backend events.
 * 
 * @param {Array<Object>} edgesList - List of edge updates.
 */
export function updateEdges(edgesList) {
  if (!edgesDataSet || !edgesList || !Array.isArray(edgesList)) return;
  const formatted = edgesList.map(e => formatVisEdge(e));
  edgesDataSet.update(formatted);
}

/**
 * Updates a node's visual state (health, trust score, quarantine) without disrupting layout coordinates.
 * 
 * @param {Object} nodeData - Updated node record from backend.
 */
export function updateNodeStatus(nodeData) {
  currentNodesMap.set(nodeData.id, nodeData);
  if (nodesDataSet) {
    let existingPos = null;
    if (network) {
      try {
        const positions = network.getPositions([nodeData.id]);
        if (positions && positions[nodeData.id]) {
          existingPos = positions[nodeData.id];
        }
      } catch (e) {}
    }
    const formatted = formatVisNode(nodeData);
    if (existingPos) {
      formatted.x = existingPos.x;
      formatted.y = existingPos.y;
    }
    nodesDataSet.update(formatted);
  }

  // If node is quarantined: immediately purge all in-flight particles targeting or traversing it
  if (nodeData.status === 'quarantined') {
    for (let i = activeParticles.length - 1; i >= 0; i--) {
      const p = activeParticles[i];
      if (p.to === nodeData.id || (p.hops && p.hops.includes(nodeData.id))) {
        activeParticles.splice(i, 1);
      }
    }

    // Visually sever connected edges if not already severed
    if (edgesDataSet) {
      const connectedEdges = edgesDataSet.get({
        filter: (e) => e.from === nodeData.id || e.to === nodeData.id
      });
      if (connectedEdges && connectedEdges.length > 0) {
        const severed = connectedEdges.map(e => ({
          id: e.id,
          color: { color: 'rgba(255, 51, 102, 0.45)', highlight: '#ff3366' },
          dashes: true,
          width: 1.5
        }));
        edgesDataSet.update(severed);
      }
    }
  } else if (nodeData.status === 'healthy') {
    // When restored to healthy, restore connected edges that are not connecting to another quarantined node
    if (edgesDataSet) {
      const connectedEdges = edgesDataSet.get({
        filter: (e) => e.from === nodeData.id || e.to === nodeData.id
      });
      if (connectedEdges && connectedEdges.length > 0) {
        const restored = connectedEdges.map(e => {
          const otherId = e.from === nodeData.id ? e.to : e.from;
          const otherNode = currentNodesMap.get(otherId);
          const otherIsQuarantined = otherNode && otherNode.status === 'quarantined';
          const isHoneypot = e.to === 'HONEYPOT';
          return {
            id: e.id,
            color: {
              color: otherIsQuarantined ? 'rgba(255, 51, 102, 0.45)' : (isHoneypot ? 'rgba(255, 170, 0, 0.45)' : 'rgba(0, 240, 255, 0.35)'),
              highlight: isHoneypot ? '#ffaa00' : (otherIsQuarantined ? '#ff3366' : '#00f0ff')
            },
            dashes: otherIsQuarantined,
            width: otherIsQuarantined ? 1.5 : (isHoneypot ? 2.5 : 2.0)
          };
        });
        edgesDataSet.update(restored);
      }
    }
  }

  // Update node inspector box if currently inspecting this node
  const selectedElem = document.getElementById('inspect-node-id');
  if (selectedElem && selectedElem.innerText === nodeData.id) {
    renderNodeInspector(nodeData);
  }
}

/**
 * Renders the node detail inspection card in the lower right overlay.
 * Provides operator action buttons (Quarantine / Restore).
 * 
 * @param {Object} node - Node data object to inspect.
 */
export function renderNodeInspector(node) {
  const box = document.getElementById('node-inspector-box');
  if (!box) return;

  const isQuarantined = node.status === 'quarantined';
  const isHoneypot = node.type === 'honeypot';
  const isAttack = node.status === 'under_attack';

  let statusBadge = `<span class="badge badge-clean">HEALTHY & SHIELDED</span>`;
  if (isQuarantined) {
    statusBadge = `<span class="badge badge-quarantined">QUARANTINED</span>`;
  } else if (isHoneypot) {
    statusBadge = `<span class="badge badge-portscan">AI CONTAINMENT SINK</span>`;
  } else if (isAttack) {
    statusBadge = `<span class="badge badge-attack">UNDER ATTACK</span>`;
  }

  box.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid #1e2c44; padding-bottom:6px; margin-bottom:8px;">
      <span style="font-weight:700; color:#f8fafc;" id="inspect-node-id">${node.id}</span>
      ${statusBadge}
    </div>
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:6px; font-size:0.78rem; color:#94a3b8;">
      <div>IP: <span style="color:${isHoneypot ? '#ffaa00' : '#00f0ff'};">${node.ip_address}</span></div>
      <div>Type: <span style="color:#f8fafc;">${node.type.toUpperCase()}</span></div>
      <div>Trust: <span style="color:${node.trust_score > 0.6 ? '#00ff88' : '#ff3366'}; font-weight:700;">${(node.trust_score * 100).toFixed(1)}%</span></div>
      <div>Telemetry: <span style="color:#f8fafc;">${isHoneypot ? 'Active Trap' : 'Normal / Shielded'}</span></div>
    </div>
    <div style="margin-top:10px; display:flex; gap:8px;">
      ${
        isHoneypot
          ? `<div style="font-size:0.75rem; color:#ffaa00; display:flex; align-items:center; gap:6px;"><span>🍯</span> AI Trap Active: Absorbs and neutralizes deflected threats in real time</div>`
          : (isQuarantined
              ? `<button class="btn-cyber success" id="btn-restore-node" style="padding:6px 12px; font-size:0.75rem;">🛡️ Restore to Route</button>`
              : `<button class="btn-cyber danger" id="btn-quarantine-node" style="padding:6px 12px; font-size:0.75rem;">🛑 Quarantine Node</button>`)
      }
    </div>
  `;

  // Bind Quarantine Click Handler
  const qBtn = document.getElementById('btn-quarantine-node');
  if (qBtn) {
    qBtn.onclick = async () => {
      const res = await api.quarantineNode(node.id);
      if (res && res.node) {
        updateNodeStatus(res.node);
      }
      if (res && res.edges) {
        updateEdges(res.edges);
      }
    };
  }

  // Bind Restore Click Handler
  const rBtn = document.getElementById('btn-restore-node');
  if (rBtn) {
    rBtn.onclick = async () => {
      const res = await api.restoreNode(node.id);
      if (res && res.node) {
        updateNodeStatus(res.node);
      }
      if (res && res.edges) {
        updateEdges(res.edges);
      }
    };
  }
}

/**
 * Configures the fullscreen expand/collapse toggle for the topology canvas card.
 */
export function setupFullscreenToggle() {
  const btn = document.getElementById('btn-fullscreen-topology');
  const card = document.getElementById('card-topology');
  const iconEnter = document.getElementById('icon-fs-enter');
  const iconExit = document.getElementById('icon-fs-exit');
  const label = document.getElementById('label-fs');

  if (!btn || !card) return;

  let isFullscreen = false;

  function toggle() {
    isFullscreen = !isFullscreen;
    if (isFullscreen) {
      card.classList.add('card-fullscreen');
      if (iconEnter) iconEnter.style.display = 'none';
      if (iconExit) iconExit.style.display = 'block';
      if (label) label.innerText = 'Exit';
      btn.classList.add('danger');
    } else {
      card.classList.remove('card-fullscreen');
      if (iconEnter) iconEnter.style.display = 'block';
      if (iconExit) iconExit.style.display = 'none';
      if (label) label.innerText = 'Fullscreen';
      btn.classList.remove('danger');
    }

    // Resize canvas and fit nodes smoothly
    setTimeout(() => {
      if (network) {
        network.setSize('100%', '100%');
        network.fit({
          animation: {
            duration: 300,
            easingFunction: 'easeInOutQuad'
          }
        });
        network.redraw();
      }
    }, 60);
  }

  btn.onclick = toggle;

  // ESC key exits fullscreen
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && isFullscreen) {
      toggle();
    }
  });
}

