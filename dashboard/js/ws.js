/**
 * Real-Time WebSocket Client & Event Dispatcher.
 * 
 * Module: dashboard/js/ws.js
 * Role & Purpose:
 *   Manages the persistent full-duplex WebSocket connection between the frontend
 *   SOC dashboard and the FastAPI `/live` endpoint.
 *   
 * Architectural Features:
 *   1. Publish/Subscribe Pattern: Components register callbacks for specific backend events.
 *   2. Resilient Exponential Backoff: Automatically recovers from network disconnects
 *      using truncated exponential backoff with randomized jitter to avoid thundering-herd issues.
 *   3. Dynamic Protocol Resolution: Automatically adapts to `ws://` (HTTP) or `wss://` (HTTPS).
 *   4. Visual Connection Telemetry: Reflects connection lifecycle in the top navigation status badge.
 */

class WSClient {
  /**
   * Initializes internal state for connection management and event routing.
   */
  constructor() {
    /** @type {WebSocket|null} Underlying browser WebSocket instance */
    this.ws = null;
    
    /** @type {Map<string, Array<Function>>} Registry mapping event names to subscriber callbacks */
    this.listeners = new Map();
    
    /** @type {number} Consecutive failed reconnection count */
    this.reconnectAttempts = 0;
    
    /** @type {number} Upper cap for reconnection delay in milliseconds (10 seconds) */
    this.maxReconnectDelay = 10000;
    
    /** @type {number} Base delay for first reconnection attempt (1 second) */
    this.baseDelay = 1000;
    
    /** @type {boolean} Live connection status flag */
    this.isConnected = false;
  }

  /**
   * Establishes the WebSocket connection to `/live` on the host origin.
   */
  connect() {
    // Protocol adaptation: Use secure WebSockets (wss) if served over HTTPS
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/live`;
    this.updateStatusBadge('connecting');

    this.ws = new WebSocket(wsUrl);

    // Handshake successful
    this.ws.onopen = () => {
      this.isConnected = true;
      this.reconnectAttempts = 0; // Reset backoff counter on successful handshake
      this.updateStatusBadge('connected');
      console.log('[WS] Connected to live event stream.');
    };

    // Incoming telemetry frame handler
    this.ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        this.dispatch(msg.event, msg.data);
      } catch (err) {
        console.error('[WS] Failed to parse message JSON payload:', err);
      }
    };

    // Connection drop handler
    this.ws.onclose = () => {
      this.isConnected = false;
      this.updateStatusBadge('disconnected');
      this.scheduleReconnect();
    };

    // Socket error handler
    this.ws.onerror = (err) => {
      console.error('[WS] Socket communication error:', err);
      this.ws.close();
    };
  }

  /**
   * Schedules an automatic reconnection attempt using exponential backoff with jitter.
   * 
   * Calculation:
   *   Delay = min(baseDelay * (1.5 ^ attempts) + jitter, maxDelay)
   */
  scheduleReconnect() {
    this.reconnectAttempts++;
    // Add 0-500ms random jitter to desynchronize concurrent reconnections
    const jitter = Math.random() * 500;
    const delay = Math.min(
      this.baseDelay * Math.pow(1.5, this.reconnectAttempts) + jitter,
      this.maxReconnectDelay
    );

    console.warn(`[WS] Reconnecting in ${(delay / 1000).toFixed(1)}s (attempt ${this.reconnectAttempts})...`);
    setTimeout(() => {
      this.connect();
    }, delay);
  }

  /**
   * Subscribes a listener callback to a specific backend event name.
   * 
   * Supported backend events:
   * - 'connected': Initial handshake packet and warm-up buffer.
   * - 'packet_stream': In-flight network telemetry packet frame.
   * - 'alert_new': Newly detected cyber intrusion incident.
   * - 'node_status_change': Node health or quarantine status update.
   * - 'kpi_tick': Real-time SOC dashboard metrics tick.
   * 
   * @param {string} event - Event identifier or '*' for wildcard listener.
   * @param {Function} callback - Function invoked with event data.
   */
  on(event, callback) {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, []);
    }
    this.listeners.get(event).push(callback);
  }

  /**
   * Dispatches an event and its data payload to all registered subscriber callbacks.
   * 
   * @param {string} event - Event name received from the server.
   * @param {*} data - Telemetry payload.
   */
  dispatch(event, data) {
    // Invoke event-specific subscribers
    if (this.listeners.has(event)) {
      this.listeners.get(event).forEach((cb) => cb(data));
    }
    // Invoke wildcard subscribers listening to all events
    if (this.listeners.has('*')) {
      this.listeners.get('*').forEach((cb) => cb(event, data));
    }
  }

  /**
   * Sends a structured JSON command or heartbeat message upstream to the backend server.
   * 
   * @param {string} action - Action identifier (e.g. 'ping').
   * @param {Object} [payload={}] - Additional arguments.
   */
  send(action, payload = {}) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ action, ...payload }));
    }
  }

  /**
   * Updates the visual connection status badge in the dashboard header.
   * 
   * @param {'connected'|'connecting'|'disconnected'} status - Current socket state.
   */
  updateStatusBadge(status) {
    const badge = document.getElementById('ws-status-badge');
    if (!badge) return;

    if (status === 'connected') {
      badge.className = 'badge-live';
      badge.innerHTML = '● LIVE';
    } else if (status === 'connecting') {
      badge.className = 'badge-reconnecting';
      badge.innerHTML = '🟡 CONNECTING...';
    } else {
      badge.className = 'badge-reconnecting';
      badge.innerHTML = '⚠️ DISCONNECTED';
    }
  }
}

// Export singleton instance for application-wide use
export const wsClient = new WSClient();

