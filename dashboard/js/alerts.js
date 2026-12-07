/**
 * Real-Time Intrusion Alert Feed & Incident Management.
 * 
 * Module: dashboard/js/alerts.js
 * Role & Purpose:
 *   Manages the live security incident stream in the SOC dashboard right-hand rail.
 *   - Fetches and displays recent alerts categorized by severity (CRITICAL, HIGH, MEDIUM).
 *   - Automatically prepends newly detected intrusions received via WebSocket (`alert_new`).
 *   - Allows security analysts to acknowledge alerts with immediate visual confirmation.
 *   - Bounds DOM memory usage by capping the in-memory display buffer to 25 items.
 */

import * as api from './api.js';

/** @type {Array<Object>} In-memory list of active alerts */
let alertsList = [];

/**
 * Initializes the alert feed during dashboard bootstrap.
 * Fetches the initial page of alerts from the backend and renders them.
 * 
 * @async
 */
export async function initAlerts() {
  const data = await api.getAlerts(15, 0);
  alertsList = data.alerts || [];
  renderAlerts();
}

/**
 * Inserts a newly detected intrusion alert at the top of the feed.
 * Capped at 25 items to maintain high browser rendering performance.
 * 
 * @param {Object} alert - Alert record from WebSocket payload.
 */
export function addAlert(alert) {
  // Prepend new alert to top of stream
  alertsList.unshift(alert);
  if (alertsList.length > 25) alertsList.pop();
  renderAlerts();
}

/**
 * Updates an existing alert in memory (e.g., when marked acknowledged).
 * 
 * @param {Object} updatedAlert - Alert entity with updated acknowledgment state.
 */
export function updateAlert(updatedAlert) {
  const idx = alertsList.findIndex((a) => a.id === updatedAlert.id);
  if (idx !== -1) {
    alertsList[idx] = updatedAlert;
    renderAlerts();
  }
}

/**
 * Re-renders the alert feed container DOM using semantic HTML templates.
 * Binds click event handlers to all "Acknowledge" buttons.
 */
export function renderAlerts() {
  const container = document.getElementById('alert-feed');
  if (!container) return;

  // Empty state handling
  if (alertsList.length === 0) {
    container.innerHTML = `<div style="color:#64748b; font-size:0.8rem; text-align:center; padding:15px;">No active alerts. All nodes clear.</div>`;
    return;
  }

  // Generate HTML list items
  container.innerHTML = alertsList
    .map((alert) => {
      // Parse ISO timestamp into clean HH:MM:SS format
      const timeStr = alert.timestamp ? alert.timestamp.split('T')[1].slice(0, 8) : '--:--:--';
      const isAcked = alert.acknowledged;

      return `
        <div class="alert-item ${alert.severity}" id="alert-item-${alert.id}" style="${isAcked ? 'opacity: 0.6;' : ''}">
          <div style="display:flex; flex-direction:column; gap:2px; flex:1;">
            <div style="display:flex; align-items:center; gap:8px;">
              <span class="badge ${alert.severity === 'CRITICAL' ? 'badge-attack' : 'badge-exploit'}">${alert.severity}</span>
              <span style="font-weight:700; font-size:0.82rem; color:#f8fafc;">${alert.title}</span>
              <span style="font-size:0.7rem; color:#64748b; font-family:monospace;">${timeStr}</span>
            </div>
            <div style="font-size:0.75rem; color:#94a3b8; margin-top:2px;">
              Target: <b style="color:#00f0ff;">${alert.node_id || 'Network'}</b> | Src: <span style="font-family:monospace;">${alert.source_ip || '185.2.45.19'}</span>
            </div>
          </div>
          <div>
            ${
              isAcked
                ? `<span style="font-size:0.7rem; color:#00ff88; font-weight:600;">✓ ACKED</span>`
                : `<button class="alert-ack-btn" data-id="${alert.id}">Acknowledge</button>`
            }
          </div>
        </div>
      `;
    })
    .join('');

  // Attach asynchronous click event listeners to unacknowledged alert buttons
  container.querySelectorAll('.alert-ack-btn').forEach((btn) => {
    btn.onclick = async (e) => {
      const alertId = e.target.getAttribute('data-id');
      btn.innerText = '...';
      await api.acknowledgeAlert(alertId);
    };
  });
}

