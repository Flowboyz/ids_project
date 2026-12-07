/**
 * REST API Client Layer.
 * 
 * Module: dashboard/js/api.js
 * Role & Purpose:
 *   Encapsulates all asynchronous HTTP communication between the browser dashboard
 *   and the FastAPI backend service. Provides clean promise-based methods for:
 *   - Fetching live network topology nodes and routing edges.
 *   - Querying, filtering, and acknowledging cybersecurity intrusion alerts.
 *   - Fetching real-time system performance Key Performance Indicators (KPIs).
 *   - Querying immutable security compliance audit logs.
 *   - Inspecting registered deep learning model metadata and benchmark scores.
 *   - Executing operational mitigation commands (Quarantine Node, Restore Node).
 *   - Triggering on-demand synthetic cyber attack simulations.
 */

// Dynamically resolve base host URL (works seamlessly in localhost, LAN, or reverse proxy)
const API_BASE = window.location.origin;

/**
 * Retrieves the current infrastructure network topology graph.
 * 
 * @async
 * @returns {Promise<{nodes: Array<Object>, edges: Array<Object>}>} Array of topology nodes and edges.
 */
export async function getTopology() {
  const res = await fetch(`${API_BASE}/topology`);
  return await res.json();
}

/**
 * Queries security intrusion alerts with pagination and filter parameters.
 * 
 * @async
 * @param {number} [limit=20] - Maximum number of alert records to retrieve.
 * @param {number} [offset=0] - Pagination offset.
 * @param {boolean|null} [acknowledged=null] - Filter: true (acknowledged), false (unacknowledged), null (all).
 * @returns {Promise<{alerts: Array<Object>, total: number}>} Alert records and total count.
 */
export async function getAlerts(limit = 20, offset = 0, acknowledged = null) {
  let url = `${API_BASE}/alerts?limit=${limit}&offset=${offset}`;
  if (acknowledged !== null) {
    url += `&acknowledged=${acknowledged}`;
  }
  const res = await fetch(url);
  return await res.json();
}

/**
 * Marks an intrusion alert as acknowledged by the SOC operator.
 * 
 * @async
 * @param {string} alertId - Unique alert identifier (e.g., 'alt-a1b2c3d4').
 * @returns {Promise<Object>} Updated alert entity.
 */
export async function acknowledgeAlert(alertId) {
  const res = await fetch(`${API_BASE}/alerts/${alertId}/acknowledge`, {
    method: 'POST'
  });
  return await res.json();
}

/**
 * Retrieves the latest telemetry KPI metrics for dashboard dials and counters.
 * 
 * @async
 * @returns {Promise<Object>} Real-time KPI measurements (packets/sec, active threats, latency, etc.).
 */
export async function getKPIs() {
  const res = await fetch(`${API_BASE}/kpis`);
  return await res.json();
}

/**
 * Fetches compliance security audit trail records.
 * 
 * @async
 * @param {number} [limit=20] - Maximum log records to return.
 * @param {number} [offset=0] - Offset for pagination.
 * @returns {Promise<{audit_logs: Array<Object>, total: number}>} Historical audit trail.
 */
export async function getAudit(limit = 20, offset = 0) {
  const res = await fetch(`${API_BASE}/audit?limit=${limit}&offset=${offset}`);
  return await res.json();
}

/**
 * Fetches all registered machine learning model versions and evaluation benchmarks.
 * 
 * @async
 * @returns {Promise<{models: Array<Object>}>} Registry models with accuracy, precision, recall, F1.
 */
export async function getModels() {
  const res = await fetch(`${API_BASE}/models`);
  return await res.json();
}

/**
 * Isolates a compromised server node from the network, cutting active routing edges.
 * 
 * @async
 * @param {string} nodeId - Target infrastructure node identifier (e.g., 'SERVER-01').
 * @returns {Promise<Object>} Updated node state and isolated edge count.
 */
export async function quarantineNode(nodeId) {
  const res = await fetch(`${API_BASE}/nodes/${nodeId}/quarantine`, {
    method: 'POST'
  });
  return await res.json();
}

/**
 * Restores a quarantined node back into nominal healthy operational status.
 * 
 * @async
 * @param {string} nodeId - Target infrastructure node identifier.
 * @returns {Promise<Object>} Restored node entity.
 */
export async function restoreNode(nodeId) {
  const res = await fetch(`${API_BASE}/nodes/${nodeId}/restore`, {
    method: 'POST'
  });
  return await res.json();
}

/**
 * Injects on-demand synthetic network traffic frames through the ML classifier.
 * 
 * @async
 * @param {string} [attackType='DoS'] - Attack vector ('DoS', 'Reconnaissance', 'Exploits', 'Normal').
 * @param {number} [count=1] - Number of packet frames to inject.
 * @returns {Promise<Object>} Processing outcome and array of evaluated packet payloads.
 */
export async function simulateTraffic(attackType = 'DoS', count = 1) {
  const res = await fetch(`${API_BASE}/simulate/traffic`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ attack_type: attackType, count: count })
  });
  return await res.json();
}

