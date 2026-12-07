/**
 * SOC Compliance & Forensic Audit Trail Component.
 * 
 * Module: dashboard/js/audit-table.js
 * Role & Purpose:
 *   Renders the immutable forensic audit log table in the SOC dashboard.
 *   - Displays operator administrative interventions, ML model status changes,
 *     node isolations/quarantines, and alert acknowledgments.
 *   - Formats ISO timestamps and generates color-coded action badges.
 *   - Dynamically prepends live audit events while enforcing a 50-record memory ceiling.
 */

import * as api from './api.js';

/** @type {Array<Object>} In-memory list of recent audit records */
let logs = [];

/**
 * Initializes the audit table on dashboard boot.
 * Fetches recent records from the backend REST API and renders the table body.
 * 
 * @async
 */
export async function initAuditTable() {
  const data = await api.getAudit(20, 0);
  logs = data.logs || [];
  renderAuditTable();
}

/**
 * Inserts a newly generated audit record at the top of the table.
 * Capped at 50 records to prevent DOM table performance degradation.
 * 
 * @param {Object} entry - New audit log entry object.
 */
export function addAuditEntry(entry) {
  logs.unshift(entry);
  if (logs.length > 50) logs.pop();
  renderAuditTable();
}

/**
 * Generates and updates the <tbody> inner HTML for the audit trail table.
 * Assigns semantic CSS badge classes based on the nature of the action:
 * - QUARANTINE: Threat badge (Red)
 * - ACKNOWLEDGE: Warning/Portscan badge (Amber)
 * - MODEL: Deep learning badge (Purple)
 * - Standard: Clean informational badge (Cyan)
 */
export function renderAuditTable() {
  const tbody = document.getElementById('audit-table-body');
  if (!tbody) return;

  // Empty state handling
  if (logs.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#64748b; padding:20px;">No audit records available.</td></tr>`;
    return;
  }

  // Map each log entry to a table row
  tbody.innerHTML = logs
    .map((l) => {
      const timeStr = l.timestamp ? l.timestamp.replace('T', ' ').slice(0, 19) : '--';
      
      // Determine semantic action badge styling
      let actionBadge = `<span class="badge badge-clean">${l.action}</span>`;
      if (l.action.includes('QUARANTINE')) {
        actionBadge = `<span class="badge badge-attack">${l.action}</span>`;
      } else if (l.action.includes('ACKNOWLEDGE')) {
        actionBadge = `<span class="badge badge-portscan">${l.action}</span>`;
      } else if (l.action.includes('MODEL')) {
        actionBadge = `<span class="badge badge-exploit">${l.action}</span>`;
      }

      return `
        <tr>
          <td style="color:#64748b; font-family:monospace;">${l.id}</td>
          <td style="color:#94a3b8; font-family:monospace;">${timeStr}</td>
          <td style="color:#00f0ff; font-weight:600;">${l.actor}</td>
          <td>${actionBadge}</td>
          <td style="color:#f8fafc; font-weight:500;">${l.target}</td>
          <td style="color:#94a3b8; max-width:320px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;" title="${l.details || ''}">${l.details || ''}</td>
        </tr>
      `;
    })
    .join('');
}

