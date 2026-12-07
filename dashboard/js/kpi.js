/**
 * SOC HUD Metric Cards & SVG Sparkline Trend Renderer.
 * 
 * Module: dashboard/js/kpi.js
 * Role & Purpose:
 *   Maintains real-time Key Performance Indicators (KPIs) in the top SOC HUD strip:
 *   - Packets / Second (Throughput ingestion velocity).
 *   - Unique IP Count (Active external/internal endpoints communicating).
 *   - Active Threats (Cumulative uncontained/deflected intrusion attempts).
 *   - Overall Threat Level Index (0.0 - 5.0 severity index).
 *   
 * Visual Features:
 *   Renders lightweight, responsive inline SVG vector sparklines with semi-transparent
 *   gradient fills to provide operators with immediate trend visibility without heavy third-party chart libraries.
 */

import * as api from './api.js';

// Rolling circular buffers maintaining up to 15 historical telemetry observations
let pktsHistory = [11200, 11500, 12100, 12632, 12400, 12800, 12632];
let ipsHistory = [2410, 2450, 2490, 2520, 2510, 2533, 2533];
let alertsHistory = [22, 28, 35, 41, 44, 46, 47];
let threatHistory = [2.1, 2.8, 3.4, 3.8, 4.0, 4.1, 4.2];

/**
 * Initializes KPI metrics on dashboard boot.
 * Queries current KPI values and historical time-series snapshots from the REST API,
 * then triggers the initial SVG sparkline render.
 * 
 * @async
 */
export async function initKPIs() {
  const data = await api.getKPIs();
  if (data.current) {
    updateDisplay(data.current);
  }
  if (data.history && data.history.length > 3) {
    pktsHistory = data.history.map((h) => h.packets_per_sec);
    ipsHistory = data.history.map((h) => h.unique_ips);
    alertsHistory = data.history.map((h) => h.active_threats);
    threatHistory = data.history.map((h) => h.threat_level);
  }
  renderAllSparklines();
}

/**
 * Ingests a new real-time KPI observation broadcast over the WebSocket (`kpi_tick`).
 * Pushes values onto the sliding history buffers and updates the DOM.
 * 
 * @param {Object} kpi - Telemetry object with packets_per_sec, unique_ips, active_threats, threat_level.
 */
export function tickKPI(kpi) {
  // Push latest metric observation into rolling arrays (capped at 15 items to prevent memory bloat)
  pktsHistory.push(kpi.packets_per_sec);
  if (pktsHistory.length > 15) pktsHistory.shift();

  ipsHistory.push(kpi.unique_ips);
  if (ipsHistory.length > 15) ipsHistory.shift();

  alertsHistory.push(kpi.active_threats);
  if (alertsHistory.length > 15) alertsHistory.shift();

  threatHistory.push(kpi.threat_level);
  if (threatHistory.length > 15) threatHistory.shift();

  // Update text numerals and redraw SVG sparklines
  updateDisplay(kpi);
  renderAllSparklines();
}

/**
 * Updates numerical text readouts in the DOM HUD cards.
 * 
 * @param {Object} kpi - Target metrics snapshot.
 */
function updateDisplay(kpi) {
  const pktsElem = document.getElementById('kpi-packets-val');
  const ipsElem = document.getElementById('kpi-ips-val');
  const alertsElem = document.getElementById('kpi-alerts-val');
  const threatElem = document.getElementById('kpi-threat-val');

  if (pktsElem) pktsElem.innerText = kpi.packets_per_sec.toLocaleString();
  if (ipsElem) ipsElem.innerText = kpi.unique_ips.toLocaleString();
  if (alertsElem) alertsElem.innerText = kpi.active_threats.toString();
  if (threatElem) threatElem.innerHTML = `${kpi.threat_level.toFixed(1)} <span style="font-size:0.75rem; color:#ff3366;">HIGH</span>`;
}

/**
 * Triggers SVG redraw for all four metric cards with their respective color palettes.
 */
function renderAllSparklines() {
  drawSparkline('sparkline-pkts', pktsHistory, '#00c6ff');      // Neon Cyan
  drawSparkline('sparkline-ips', ipsHistory, '#00f0ff');        // Electric Teal
  drawSparkline('sparkline-alerts', alertsHistory, '#ffaa00');  // Warning Amber
  drawSparkline('sparkline-threat', threatHistory, '#ff3366');  // Threat Coral / Red
}

/**
 * Dynamically computes and renders an SVG sparkline polyline with gradient area fill.
 * 
 * Geometric Mapping:
 * - Maps index `[0, N-1]` linearly to SVG X coordinates `[0, width]`.
 * - Maps value `[min, max]` inversely to SVG Y coordinates `[height - padding, padding]`.
 * 
 * @param {string} svgId - DOM ID of the target <svg> container.
 * @param {Array<number>} points - Array of numeric data points.
 * @param {string} color - Hex or CSS color string for stroke and gradient stops.
 */
function drawSparkline(svgId, points, color) {
  const svg = document.getElementById(svgId);
  if (!svg || points.length < 2) return;

  const width = 90;
  const height = 36;
  const min = Math.min(...points);
  const max = Math.max(...points) || 1;
  const range = (max - min) || 1;

  // Compute normalized (x, y) coordinate pairs for each data point
  const coords = points.map((val, idx) => {
    const x = (idx / (points.length - 1)) * width;
    const y = height - ((val - min) / range) * (height - 8) - 4;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const polylineStr = coords.join(' ');
  // Close the polygon along the bottom edge (0, height -> width, height) for area fill
  const polygonStr = `0,${height} ${polylineStr} ${width},${height}`;

  // Inject SVG gradient definitions, area polygon, and stroke polyline
  svg.innerHTML = `
    <defs>
      <linearGradient id="grad-${svgId}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${color}" stop-opacity="0.35"/>
        <stop offset="100%" stop-color="${color}" stop-opacity="0.0"/>
      </linearGradient>
    </defs>
    <polygon points="${polygonStr}" fill="url(#grad-${svgId})" />
    <polyline points="${polylineStr}" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" />
  `;
}

