(() => {
  'use strict';

  // ==================== Application State ====================
  const state = {
    activeTab: 'send',
    theme: localStorage.getItem('cablebeam_theme') || 'dark',
    info: null,
    doctor: null,
    snippets: null,
    peers: [],
    selectedPeerTarget: '',
    sendQueue: [], // Array<{ path, name, is_dir, is_archive, size }>
    transfers: [],
    speedHistory: new Map(), // transferId -> Array<number> (bytes/sec samples)
    receiver: {
      listening: false,
      port: 47820,
      dest_dir: '',
      pin: ''
    },
    wsConnected: false,
    ws: null,
    wsRetryMs: 1500,
    pollTimer: null,
    peerTimer: null,
    fsModal: {
      open: false,
      mode: 'send', // 'send' | 'receive'
      currentPath: '',
      parent: null,
      roots: [],
      entries: [],
      selectedPaths: new Set()
    }
  };

  // ==================== DOM Helpers ====================
  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const exp = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
    const val = n / Math.pow(1024, exp);
    return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[exp]}`;
  }

  function formatSpeed(bps) {
    const bytesPerSec = Number(bps) || 0;
    const mbps = bytesPerSec / (1024 * 1024);
    const gbps = (bytesPerSec * 8) / 1_000_000_000;
    return {
      mbsText: `${mbps >= 100 ? mbps.toFixed(0) : mbps.toFixed(1)} MB/s`,
      gbpsText: `${gbps >= 10 ? gbps.toFixed(1) : gbps.toFixed(2)} Gbps`,
      mbsValue: mbps
    };
  }

  function formatLinkMbps(mbps) {
    if (!mbps) return '--';
    if (mbps >= 1000) {
      const g = mbps / 1000;
      return `${Number.isInteger(g) ? g : g.toFixed(1)} Gbps`;
    }
    return `${mbps} Mbps`;
  }

  function formatEta(secs) {
    if (secs === null || secs === undefined || !isFinite(secs) || secs < 0) return '--';
    const s = Math.round(secs);
    if (s < 60) return `${s}s`;
    const m = Math.floor(s / 60);
    const remS = s % 60;
    if (m < 60) return `${m}m ${String(remS).padStart(2, '0')}s`;
    const h = Math.floor(m / 60);
    const remM = m % 60;
    return `${h}h ${String(remM).padStart(2, '0')}m`;
  }

  function hexVidPid(vid, pid) {
    const v = Number(vid || 0).toString(16).padStart(4, '0');
    const p = Number(pid || 0).toString(16).padStart(4, '0');
    return `${v}:${p}`;
  }

  function showToast(message, type = 'info') {
    const stack = $('toastStack');
    const el = document.createElement('div');
    el.className = `toast ${type === 'success' ? 'is-success' : type === 'error' ? 'is-error' : ''}`;
    el.textContent = message;
    stack.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 3600);
  }

  async function copyText(text, label = 'Copied to clipboard') {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      showToast(label, 'success');
    } catch {
      showToast('Clipboard copy failed — select text manually.', 'error');
    }
  }

  async function apiJson(url, options = {}) {
    const resp = await fetch(url, {
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {})
      },
      ...options
    });
    const text = await resp.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { error: text };
    }
    if (!resp.ok) {
      const msg = (data && (data.error || data.message || data.reason)) || `HTTP ${resp.status}`;
      throw new Error(msg);
    }
    return data;
  }

  // ==================== Badge & Label Helpers ====================
  function linkBadgeMeta(kind, speedMbps) {
    switch (kind) {
      case 'usb4_thunderbolt':
        return {
          cls: 'link-usb4',
          label: speedMbps ? `USB4 ${formatLinkMbps(speedMbps)}` : 'USB4 40Gbps'
        };
      case 'usb_gadget':
        return {
          cls: 'link-gadget',
          label: speedMbps ? `USB Gadget ${formatLinkMbps(speedMbps)}` : 'USB Gadget'
        };
      case 'usb_bridge':
        return {
          cls: 'link-bridge',
          label: speedMbps ? `USB Bridge ${formatLinkMbps(speedMbps)}` : 'USB Bridge'
        };
      case 'direct_ethernet':
        return {
          cls: 'link-direct',
          label: speedMbps ? `Direct Eth ${formatLinkMbps(speedMbps)}` : 'Direct Ethernet'
        };
      case 'lan_wifi':
        return {
          cls: 'link-lan',
          label: speedMbps ? `LAN ${formatLinkMbps(speedMbps)}` : 'LAN / Wi-Fi'
        };
      default:
        return { cls: 'link-loopback', label: 'Loopback' };
    }
  }

  function readinessMeta(status, maxMbps) {
    const speedStr = maxMbps ? formatLinkMbps(maxMbps) : '';
    switch (status) {
      case 'ready_high_speed_usb':
        return {
          cls: 'status-usb4',
          pillText: speedStr ? `USB4 / Direct ${speedStr} Ready` : 'USB4 High-Speed Ready',
          badge: 'HIGH-SPEED USB READY',
          title: 'High-Speed Direct USB / USB4 Link Active',
          sub: 'Zero-config multi-gigabit direct cable path detected.'
        };
      case 'ready_usb_bridge':
        return {
          cls: 'status-bridge',
          pillText: speedStr ? `USB Bridge ${speedStr} Ready` : 'USB Bridge Ready',
          badge: 'USB BRIDGE READY',
          title: 'USB Bridge or Direct Ethernet Ready',
          sub: 'Direct host-to-host USB bridge or link-local Ethernet connection detected.'
        };
      case 'ready_network_fallback':
        return {
          cls: 'status-network',
          pillText: speedStr ? `Network Ready (${speedStr})` : 'Network Ready',
          badge: 'NETWORK FALLBACK',
          title: 'LAN / Wi-Fi Active (No Direct USB Cable Link)',
          sub: 'Transfers will run over your fastest local network until a direct cable is attached.'
        };
      case 'host_only_usb_warning':
      default:
        return {
          cls: 'status-warning',
          pillText: 'Host-Only USB Warning',
          badge: 'HOST-ONLY USB',
          title: 'Host-Only USB Ports Detected',
          sub: 'A passive USB-A/C cable between two host ports cannot link hosts. See options below.'
        };
    }
  }

  function transferStateMeta(st) {
    const s = (st || 'connecting').toLowerCase();
    const labels = {
      connecting: 'Connecting',
      authenticating: 'Authenticating',
      transferring: 'Transferring',
      verifying: 'Verifying',
      completed: 'Completed',
      cancelled: 'Cancelled',
      failed: 'Failed'
    };
    return {
      key: s,
      label: labels[s] || s,
      isTerminal: s === 'completed' || s === 'cancelled' || s === 'failed',
      isActive: s === 'connecting' || s === 'authenticating' || s === 'transferring' || s === 'verifying'
    };
  }

  // ==================== Navigation & Theme ====================
  function setActiveTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll('.nav-tab').forEach((btn) => {
      const match = btn.dataset.tab === tabName;
      btn.classList.toggle('is-active', match);
      btn.setAttribute('aria-selected', match ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((panel) => {
      panel.classList.toggle('is-active', panel.id === `panel-${tabName}`);
    });
    updateActiveStrip();
    if (tabName === 'transfers') {
      requestAnimationFrame(drawAllSparklines);
    }
  }

  function applyTheme(theme) {
    state.theme = theme;
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('cablebeam_theme', theme);
  }

  // ==================== Header & Info ====================
  async function loadInfo() {
    try {
      const info = await apiJson('/api/info');
      state.info = info;

      $('localDeviceName').textContent = info.device_name || 'localhost';
      $('localOsBadge').textContent = info.os || '--';
      if (info.version) {
        $('appVersion').textContent = `v${info.version}`;
      }

      if (info.receiver) {
        state.receiver = {
          listening: Boolean(info.receiver.listening),
          port: info.receiver.port || info.default_port || 47820,
          dest_dir: info.receiver.dest_dir || info.default_receive_dir || '',
          pin: info.receiver.pin || ''
        };
      } else {
        state.receiver.port = info.default_port || 47820;
        if (!state.receiver.dest_dir && info.default_receive_dir) {
          state.receiver.dest_dir = info.default_receive_dir;
        }
      }

      if (!$('receiveDestInput').value && state.receiver.dest_dir) {
        $('receiveDestInput').value = state.receiver.dest_dir;
      }
      if (!$('receivePortInput').value && state.receiver.port) {
        $('receivePortInput').value = state.receiver.port;
      }
      if (!$('receivePinInput').value) {
        $('receivePinInput').value = state.receiver.pin || generateRandomPin();
      }

      updateReadinessPill(info.readiness, info.theoretical_max_mbps);
      renderReceiveState();
    } catch (err) {
      $('localDeviceName').textContent = 'Offline / API Error';
      console.warn('Failed to load /api/info:', err);
    }
  }

  function updateReadinessPill(readiness, maxMbps) {
    const meta = readinessMeta(readiness, maxMbps);
    const pill = $('readinessPill');
    pill.className = `readiness-pill ${meta.cls}`;
    $('readinessText').textContent = meta.pillText;
  }

  // ==================== Send Panel & Queue ====================
  function addPathToQueue(item) {
    const cleanPath = (item.path || '').trim();
    if (!cleanPath) return;
    if (state.sendQueue.some((q) => q.path === cleanPath)) return;
    const name = item.name || cleanPath.split(/[/\\]/).filter(Boolean).pop() || cleanPath;
    const lower = name.toLowerCase();
    state.sendQueue.push({
      path: cleanPath,
      name,
      is_dir: Boolean(item.is_dir),
      is_archive: Boolean(item.is_archive) || lower.endsWith('.zip') || lower.endsWith('.7z') || lower.endsWith('.tar.zst'),
      size: item.size || 0
    });
    renderSendQueue();
  }

  function renderSendQueue() {
    const list = $('sendQueueList');
    $('sendQueueCount').textContent = String(state.sendQueue.length);
    $('btnClearQueue').classList.toggle('hidden', state.sendQueue.length === 0);

    if (state.sendQueue.length === 0) {
      list.innerHTML = `<div class="empty-state compact">No paths queued yet. Use <strong>Browse Local Path</strong> for zero-copy disk streaming.</div>`;
      return;
    }

    list.innerHTML = state.sendQueue
      .map((item, idx) => {
        const typeCls = item.is_dir ? 'is-folder' : item.is_archive ? 'is-zip' : '';
        const typeText = item.is_dir ? 'Folder' : item.is_archive ? '.zip / Archive' : 'File';
        const sizeText = !item.is_dir && item.size > 0 ? formatBytes(item.size) : '';
        return `
          <div class="queue-item">
            <div class="queue-item-main" title="${escapeHtml(item.path)}">
              <span class="type-badge ${typeCls}">${escapeHtml(typeText)}</span>
              <span class="queue-item-path">${escapeHtml(item.path)}</span>
            </div>
            <div class="queue-item-meta">
              ${sizeText ? `<span class="mono muted small">${escapeHtml(sizeText)}</span>` : ''}
              <button type="button" class="btn btn-xs btn-ghost" data-remove-idx="${idx}" title="Remove from queue">&times;</button>
            </div>
          </div>
        `;
      })
      .join('');

    list.querySelectorAll('[data-remove-idx]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const i = Number(btn.dataset.removeIdx);
        state.sendQueue.splice(i, 1);
        renderSendQueue();
      });
    });
  }

  function handleDropEvent(e) {
    e.preventDefault();
    $('sendDropzone').classList.remove('is-dragover');

    let added = 0;
    const dt = e.dataTransfer;
    if (!dt) return;

    // 1. Native desktop drop (Electron / local webview) may expose File.path
    if (dt.files && dt.files.length > 0) {
      for (const f of dt.files) {
        if (f.path) {
          addPathToQueue({
            path: f.path,
            name: f.name,
            is_dir: f.size === 0 && !f.type,
            size: f.size
          });
          added++;
        }
      }
    }

    // 2. Dropped file:// URI list or plain text path
    if (added === 0) {
      const uriList = dt.getData('text/uri-list') || '';
      const plain = dt.getData('text/plain') || '';
      const raw = uriList || plain;
      if (raw) {
        raw
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter((l) => l && !l.startsWith('#'))
          .forEach((line) => {
            let p = line;
            if (p.startsWith('file://')) {
              p = decodeURIComponent(p.replace(/^file:\/\//, ''));
              if (/^\/[A-Za-z]:/.test(p)) p = p.slice(1);
            }
            if (p.startsWith('/') || /^[A-Za-z]:[\\/]/.test(p)) {
              addPathToQueue({ path: p });
              added++;
            }
          });
      }
    }

    if (added > 0) {
      showToast(`Added ${added} local path${added > 1 ? 's' : ''} to send queue.`, 'success');
    } else if (dt.files && dt.files.length > 0) {
      showToast(
        'Browsers hide full OS paths for dropped files. Click "Browse Local Path" to select multi-GB folders directly from disk.',
        'info'
      );
      openFsModal('send');
    }
  }

  // ==================== Peer Radar ====================
  async function loadPeers() {
    try {
      const data = await apiJson('/api/peers');
      const peers = Array.isArray(data) ? data : data.peers || [];
      state.peers = peers;
      renderPeers();
    } catch (err) {
      console.warn('Failed to load /api/peers:', err);
    }
  }

  function renderPeers() {
    const container = $('peerList');
    if (!state.peers.length) {
      container.innerHTML = `
        <div class="empty-state compact">
          No peers discovered automatically yet. Ensure the receiver is listening or enter <code>IP:Port</code> / <code>usb://VID:PID</code> below.
        </div>
      `;
      return;
    }

    container.innerHTML = state.peers
      .map((p) => {
        const badge = linkBadgeMeta(p.link_kind, p.speed_mbps);
        const isSel = state.selectedPeerTarget === p.target || $('manualTargetInput').value.trim() === p.target;
        const lat = p.latency_ms !== null && p.latency_ms !== undefined ? `${Number(p.latency_ms).toFixed(1)} ms` : '';
        return `
          <button type="button" class="peer-card ${isSel ? 'is-selected' : ''}" data-peer-target="${escapeHtml(p.target)}">
            <div class="peer-info">
              <div class="peer-name-row">
                <span class="peer-name">${escapeHtml(p.device_name || 'CableBeam Peer')}</span>
                ${p.os ? `<span class="os-badge">${escapeHtml(p.os)}</span>` : ''}
                <span class="link-badge ${badge.cls}">${escapeHtml(badge.label)}</span>
              </div>
              <div class="peer-target">${escapeHtml(p.target)}${lat ? ` • ${escapeHtml(lat)}` : ''}</div>
            </div>
            <span class="btn btn-xs ${isSel ? 'btn-primary' : 'btn-ghost'}">${isSel ? 'Selected' : 'Select'}</span>
          </button>
        `;
      })
      .join('');

    container.querySelectorAll('[data-peer-target]').forEach((card) => {
      card.addEventListener('click', () => {
        const target = card.dataset.peerTarget;
        state.selectedPeerTarget = target;
        $('manualTargetInput').value = target;
        renderPeers();
      });
    });
  }

  // ==================== Start Send ====================
  function showFormAlert(elId, msg, isInfo = false) {
    const el = $(elId);
    if (!msg) {
      el.classList.add('hidden');
      el.textContent = '';
      return;
    }
    el.className = `form-alert ${isInfo ? 'is-info' : ''}`;
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  async function startSendTransfer() {
    showFormAlert('sendFormAlert', '');
    const paths = state.sendQueue.map((q) => q.path);
    const target = $('manualTargetInput').value.trim();
    const pin = $('sendPinInput').value.trim();
    const streams = Number($('sendStreamsSelect').value) || 4;
    const compression = $('sendCompressionSelect').value || 'auto';

    if (paths.length === 0) {
      showFormAlert('sendFormAlert', 'Please add at least one file, folder, or .zip path to the Send Queue.');
      return;
    }
    if (!target) {
      showFormAlert('sendFormAlert', 'Select a peer from Peer Radar or enter a Target Address (IP:Port or usb://VID:PID).');
      return;
    }
    if (!/^\d{6}$/.test(pin)) {
      showFormAlert('sendFormAlert', 'Enter the 6-digit numeric Pairing PIN shown on the receiving device.');
      $('sendPinInput').focus();
      return;
    }

    const btn = $('btnStartSend');
    btn.disabled = true;
    try {
      const res = await apiJson('/api/send', {
        method: 'POST',
        body: JSON.stringify({ paths, target, pin, streams, compression })
      });
      showToast(`Transfer started (${res.transfer_id || 'active'})`, 'success');
      await loadTransfers();
      setActiveTab('transfers');
    } catch (err) {
      showFormAlert('sendFormAlert', `Failed to start transfer: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  }

  // ==================== Receive Panel ====================
  function generateRandomPin() {
    const arr = new Uint32Array(1);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
    } else {
      arr[0] = Math.floor(Math.random() * 1_000_000);
    }
    return String(arr[0] % 1_000_000).padStart(6, '0');
  }

  function renderReceiveState() {
    const r = state.receiver;
    const badge = $('receiveStatusBadge');
    const toggleBtn = $('btnToggleReceive');
    const navDot = $('navReceiveDot');

    const activePin = ($('receivePinInput').value || r.pin || '------').trim();
    $('pairingPinDisplay').textContent = activePin || '------';

    if (r.listening) {
      badge.className = 'state-pill state-completed';
      badge.textContent = 'Listening';
      toggleBtn.className = 'btn btn-danger btn-lg';
      toggleBtn.textContent = 'Stop Listening';
      navDot.classList.remove('hidden');
      $('pairingListenEndpoint').textContent = `Listening on 0.0.0.0:${r.port} → ${r.dest_dir || 'default'}`;
    } else {
      badge.className = 'state-pill state-idle';
      badge.textContent = 'Stopped';
      toggleBtn.className = 'btn btn-emerald btn-lg';
      toggleBtn.textContent = 'Start Listening';
      navDot.classList.add('hidden');
      $('pairingListenEndpoint').textContent = 'Listener stopped';
    }

    renderReceiveEndpoints();
  }

  function renderReceiveEndpoints() {
    const list = $('receiveEndpointsList');
    const port = Number($('receivePortInput').value) || state.receiver.port || 47820;
    const endpoints = [];

    if (state.doctor) {
      for (const link of state.doctor.network_links || []) {
        if (link.is_loopback) continue;
        const addr = link.is_ipv4 ? `${link.ip}:${port}` : `[${link.ip}]:${port}`;
        endpoints.push({
          label: link.name,
          kind: link.kind,
          speed_mbps: link.speed_mbps,
          endpoint: addr
        });
      }
      for (const b of state.doctor.usb_bridges || []) {
        endpoints.push({
          label: b.name || b.chipset,
          kind: 'usb_bridge',
          speed_mbps: b.speed_mbps,
          endpoint: `usb://${hexVidPid(b.vendor_id, b.product_id)}`
        });
      }
    } else if (state.info && Array.isArray(state.info.local_ips)) {
      for (const ip of state.info.local_ips) {
        const addr = ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
        endpoints.push({ label: 'Local Interface', kind: 'lan_wifi', speed_mbps: null, endpoint: addr });
      }
    }

    if (endpoints.length === 0) {
      list.innerHTML = `<div class="empty-state compact">No non-loopback endpoints detected yet.</div>`;
      return;
    }

    list.innerHTML = endpoints
      .map((ep) => {
        const badge = linkBadgeMeta(ep.kind, ep.speed_mbps);
        return `
          <div class="endpoint-row">
            <div style="min-width:0">
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                <span class="link-badge ${badge.cls}">${escapeHtml(badge.label)}</span>
                <span class="small muted">${escapeHtml(ep.label)}</span>
              </div>
              <div class="mono" style="margin-top:3px;font-size:12.5px">${escapeHtml(ep.endpoint)}</div>
            </div>
            <button type="button" class="btn btn-xs btn-secondary" data-copy-ep="${escapeHtml(ep.endpoint)}">Copy</button>
          </div>
        `;
      })
      .join('');

    list.querySelectorAll('[data-copy-ep]').forEach((btn) => {
      btn.addEventListener('click', () => copyText(btn.dataset.copyEp, `Copied ${btn.dataset.copyEp}`));
    });
  }

  async function toggleReceiveListener() {
    showFormAlert('receiveFormAlert', '');
    const btn = $('btnToggleReceive');
    btn.disabled = true;

    try {
      if (state.receiver.listening) {
        await apiJson('/api/receive/stop', { method: 'POST', body: '{}' });
        state.receiver.listening = false;
        showToast('Receiver listener stopped.', 'info');
      } else {
        const dest_dir = $('receiveDestInput').value.trim();
        const pin = $('receivePinInput').value.trim();
        const port = Number($('receivePortInput').value) || 47820;

        if (!dest_dir) {
          throw new Error('Please choose a destination folder.');
        }
        if (!/^\d{6}$/.test(pin)) {
          throw new Error('Pairing PIN must be exactly 6 digits.');
        }

        const res = await apiJson('/api/receive/start', {
          method: 'POST',
          body: JSON.stringify({ dest_dir, port, pin })
        });
        state.receiver = {
          listening: res.listening !== false,
          port: res.port || port,
          dest_dir: res.dest_dir || dest_dir,
          pin: res.pin || pin
        };
        showToast(`Listening on port ${state.receiver.port}`, 'success');
      }
      renderReceiveState();
    } catch (err) {
      showFormAlert('receiveFormAlert', err.message);
    } finally {
      btn.disabled = false;
    }
  }

  // ==================== Transfers & Live Telemetry ====================
  function upsertTransfers(list) {
    if (!Array.isArray(list)) return;
    state.transfers = list;
    for (const t of list) {
      recordSpeedSample(t);
    }
    renderTransfers();
    updateActiveStrip();
    renderIncomingSlot();
    $('telemetryLastUpdated').textContent = `Updated ${new Date().toLocaleTimeString()}`;
  }

  function upsertSingleTransfer(t) {
    if (!t || !t.id) return;
    const idx = state.transfers.findIndex((x) => x.id === t.id);
    if (idx >= 0) {
      state.transfers[idx] = t;
    } else {
      state.transfers.unshift(t);
    }
    recordSpeedSample(t);
    renderTransfers();
    updateActiveStrip();
    renderIncomingSlot();
    $('telemetryLastUpdated').textContent = `Updated ${new Date().toLocaleTimeString()}`;
  }

  function recordSpeedSample(t) {
    if (!t || !t.id) return;
    const meta = transferStateMeta(t.state);
    let arr = state.speedHistory.get(t.id);
    if (!arr) {
      arr = [];
      state.speedHistory.set(t.id, arr);
    }
    if (meta.isActive || arr.length === 0) {
      arr.push(Number(t.speed_bps) || 0);
      if (arr.length > 60) arr.shift();
    }
  }

  async function loadTransfers() {
    try {
      const data = await apiJson('/api/transfers');
      const list = Array.isArray(data) ? data : data.transfers || [];
      upsertTransfers(list);
    } catch (err) {
      console.warn('Failed to load /api/transfers:', err);
    }
  }

  async function cancelTransfer(id) {
    try {
      await apiJson(`/api/transfers/${encodeURIComponent(id)}/cancel`, {
        method: 'POST',
        body: '{}'
      });
      showToast('Cancel requested for transfer.', 'info');
      await loadTransfers();
    } catch (err) {
      showToast(`Cancel failed: ${err.message}`, 'error');
    }
  }

  function updateActiveStrip() {
    const active = state.transfers.filter((t) => transferStateMeta(t.state).isActive);
    const badge = $('navTransferCount');
    if (active.length > 0) {
      badge.textContent = String(active.length);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }

    const strip = $('activeStrip');
    if (active.length === 0 || state.activeTab === 'transfers') {
      strip.classList.add('hidden');
      return;
    }

    const top = active[0];
    const meta = transferStateMeta(top.state);
    const total = Number(top.total_bytes) || 0;
    const done = Number(top.transferred_bytes) || 0;
    const pct = total > 0 ? Math.min(100, (done / total) * 100) : 0;
    const spd = formatSpeed(top.speed_bps);

    strip.classList.remove('hidden');
    $('stripState').className = `state-pill state-${meta.key}`;
    $('stripState').textContent = meta.label;
    $('stripTitle').textContent = `${top.direction === 'receive' ? 'Receiving from' : 'Sending to'} ${top.peer_name || top.target || top.id}`;
    $('stripStats').textContent = `${spd.mbsText} (${spd.gbpsText}) • ${formatBytes(done)} / ${formatBytes(total)}`;
    $('stripBar').style.width = `${pct.toFixed(1)}%`;
    $('stripPct').textContent = `${pct.toFixed(1)}%`;
  }

  function renderIncomingSlot() {
    const slot = $('incomingTransferSlot');
    const incoming = state.transfers.find((t) => t.direction === 'receive');
    if (!incoming) {
      slot.innerHTML = `<div class="empty-state compact">Waiting for an incoming sender connection...</div>`;
      return;
    }
    const meta = transferStateMeta(incoming.state);
    const total = Number(incoming.total_bytes) || 0;
    const done = Number(incoming.transferred_bytes) || 0;
    const pct = total > 0 ? Math.min(100, (done / total) * 100) : 0;
    const spd = formatSpeed(incoming.speed_bps);

    slot.innerHTML = `
      <div class="diag-item">
        <div class="diag-item-top">
          <strong>${escapeHtml(incoming.peer_name || incoming.target || 'Sender')}</strong>
          <span class="state-pill state-${meta.key}">${escapeHtml(meta.label)}</span>
        </div>
        <div class="progress-row" style="margin:10px 0 6px">
          <div class="progress-track">
            <div class="progress-fill ${meta.isActive ? 'is-active' : ''}" style="width:${pct.toFixed(1)}%"></div>
          </div>
          <span class="progress-pct">${pct.toFixed(1)}%</span>
        </div>
        <div class="diag-item-meta">
          ${escapeHtml(formatBytes(done))} / ${escapeHtml(formatBytes(total))} • ${escapeHtml(spd.mbsText)} • ${escapeHtml(incoming.current_file || 'Preparing...')}
        </div>
      </div>
    `;
  }

  function renderTransfers() {
    const container = $('transfersContainer');
    if (!state.transfers.length) {
      container.innerHTML = `
        <div class="card empty-state">
          No active or recent transfers yet. Start a transfer in the <strong>Send</strong> tab or open a listener in <strong>Receive</strong>.
        </div>
      `;
      return;
    }

    container.innerHTML = state.transfers
      .map((t) => {
        const meta = transferStateMeta(t.state);
        const linkMeta = linkBadgeMeta(t.link_kind, null);
        const total = Number(t.total_bytes) || 0;
        const done = Number(t.transferred_bytes) || 0;
        const resumed = Number(t.resumed_bytes) || 0;
        const saved = Number(t.compressed_bytes_saved) || 0;
        const pct = total > 0 ? Math.min(100, (done / total) * 100) : meta.key === 'completed' ? 100 : 0;
        const spd = formatSpeed(t.speed_bps);
        const samples = state.speedHistory.get(t.id) || [];
        const peakBps = samples.length ? Math.max(...samples, Number(t.speed_bps) || 0) : Number(t.speed_bps) || 0;
        const peakSpd = formatSpeed(peakBps);

        return `
          <article class="transfer-card ${meta.isActive ? 'is-active-job' : ''}">
            <div class="transfer-top">
              <div>
                <div class="transfer-title-group">
                  <span class="dir-badge ${t.direction === 'receive' ? 'dir-receive' : 'dir-send'}">${escapeHtml(t.direction || 'send')}</span>
                  <strong>${escapeHtml(t.peer_name || t.target || 'Peer')}</strong>
                  <span class="link-badge ${linkMeta.cls}">${escapeHtml(linkMeta.label)}</span>
                  <span class="state-pill state-${meta.key}">${escapeHtml(meta.label)}</span>
                </div>
                <div class="transfer-badges">
                  <span class="telemetry-badge">ID: ${escapeHtml(t.id)}</span>
                  ${t.target ? `<span class="telemetry-badge">${escapeHtml(t.target)}</span>` : ''}
                  ${resumed > 0 ? `<span class="telemetry-badge is-cyan">Resumed / Skipped: ${escapeHtml(formatBytes(resumed))}</span>` : ''}
                  ${saved > 0 ? `<span class="telemetry-badge is-emerald">Compression Saved: ${escapeHtml(formatBytes(saved))}</span>` : ''}
                  ${
                    t.total_chunks > 0
                      ? `<span class="telemetry-badge">Chunks: ${Number(t.verified_chunks || 0).toLocaleString()} / ${Number(t.total_chunks).toLocaleString()}</span>`
                      : ''
                  }
                </div>
              </div>

              <div>
                ${
                  !meta.isTerminal
                    ? `<button type="button" class="btn btn-danger btn-sm" data-cancel-id="${escapeHtml(t.id)}">Cancel</button>`
                    : ''
                }
              </div>
            </div>

            <div class="progress-row">
              <div class="progress-track">
                <div class="progress-fill ${meta.isActive ? 'is-active' : ''}" style="width:${pct.toFixed(1)}%"></div>
              </div>
              <div class="progress-pct">${pct.toFixed(1)}%</div>
            </div>

            <div class="telemetry-body">
              <div>
                <div class="metrics-grid">
                  <div class="metric-box">
                    <div class="metric-label">Throughput</div>
                    <div class="metric-value">${escapeHtml(spd.mbsText)}</div>
                    <div class="metric-sub">${escapeHtml(spd.gbpsText)}</div>
                  </div>
                  <div class="metric-box">
                    <div class="metric-label">Transferred</div>
                    <div class="metric-value">${escapeHtml(formatBytes(done))}</div>
                    <div class="metric-sub">of ${escapeHtml(formatBytes(total))}</div>
                  </div>
                  <div class="metric-box">
                    <div class="metric-label">Files</div>
                    <div class="metric-value">${Number(t.files_completed || 0)} / ${Number(t.total_files || 0)}</div>
                    <div class="metric-sub">BLAKE3 verified</div>
                  </div>
                  <div class="metric-box">
                    <div class="metric-label">ETA</div>
                    <div class="metric-value">${meta.key === 'completed' ? 'Done' : escapeHtml(formatEta(t.eta_secs))}</div>
                    <div class="metric-sub">${meta.isActive ? 'Streaming' : escapeHtml(meta.label)}</div>
                  </div>
                </div>

                <div class="current-file-bar">
                  <span class="mono truncate" title="${escapeHtml(t.current_file || '')}">
                    ${t.error ? `<span style="color:#fca5a5">${escapeHtml(t.error)}</span>` : escapeHtml(t.current_file || (meta.key === 'completed' ? 'All files verified on disk.' : 'Negotiating transfer manifest...'))}
                  </span>
                  <span class="muted small">Peak: <strong class="mono">${escapeHtml(peakSpd.mbsText)}</strong></span>
                </div>
              </div>

              <div class="sparkline-box">
                <div class="sparkline-head">
                  <span class="label-caps">Live Speed Sparkline</span>
                  <span class="mono muted">${escapeHtml(spd.mbsText)}</span>
                </div>
                <canvas class="sparkline-canvas" data-sparkline-id="${escapeHtml(t.id)}" width="260" height="76"></canvas>
              </div>
            </div>
          </article>
        `;
      })
      .join('');

    container.querySelectorAll('[data-cancel-id]').forEach((btn) => {
      btn.addEventListener('click', () => cancelTransfer(btn.dataset.cancelId));
    });

    requestAnimationFrame(drawAllSparklines);
  }

  function drawAllSparklines() {
    document.querySelectorAll('canvas[data-sparkline-id]').forEach((canvas) => {
      const id = canvas.dataset.sparklineId;
      const samples = state.speedHistory.get(id) || [0];
      drawSparkline(canvas, samples);
    });
  }

  function drawSparkline(canvas, samples) {
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const cssW = Math.max(180, Math.round(rect.width || 260));
    const cssH = Math.max(60, Math.round(rect.height || 76));
    if (canvas.width !== cssW * dpr || canvas.height !== cssH * dpr) {
      canvas.width = cssW * dpr;
      canvas.height = cssH * dpr;
    }

    ctx.save();
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, cssW, cssH);

    // Subtle horizontal gridlines
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.14)';
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const y = (cssH / 4) * i;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(cssW, y);
      ctx.stroke();
    }

    const pts = samples.length >= 2 ? samples : [0, samples[0] || 0];
    const maxVal = Math.max(...pts, 1024 * 1024); // at least 1 MB/s scale
    const padY = 6;
    const plotH = cssH - padY * 2;
    const stepX = cssW / Math.max(1, pts.length - 1);

    const coords = pts.map((v, idx) => ({
      x: idx * stepX,
      y: padY + plotH - (v / maxVal) * plotH
    }));

    // Fill gradient
    const grad = ctx.createLinearGradient(0, 0, 0, cssH);
    grad.addColorStop(0, 'rgba(0, 212, 255, 0.34)');
    grad.addColorStop(1, 'rgba(16, 185, 129, 0.02)');

    ctx.beginPath();
    ctx.moveTo(coords[0].x, cssH);
    for (const c of coords) ctx.lineTo(c.x, c.y);
    ctx.lineTo(coords[coords.length - 1].x, cssH);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Stroke line
    ctx.beginPath();
    coords.forEach((c, i) => {
      if (i === 0) ctx.moveTo(c.x, c.y);
      else ctx.lineTo(c.x, c.y);
    });
    ctx.strokeStyle = '#00d4ff';
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';
    ctx.stroke();

    // Latest point dot
    const last = coords[coords.length - 1];
    ctx.beginPath();
    ctx.arc(last.x - 1, last.y, 3, 0, Math.PI * 2);
    ctx.fillStyle = '#10b981';
    ctx.fill();

    ctx.restore();
  }

  // ==================== Cable & Port Doctor ====================
  async function loadDoctor() {
    try {
      const report = await apiJson('/api/doctor');
      state.doctor = report;
      renderDoctor(report);
      updateReadinessPill(report.overall_readiness, report.theoretical_max_mbps);
      renderReceiveEndpoints();
    } catch (err) {
      $('doctorBannerTitle').textContent = 'Doctor Diagnostic Failed';
      $('doctorBannerSub').textContent = err.message;
    }
  }

  async function loadSnippets() {
    try {
      const snippets = await apiJson('/api/setup/snippets');
      state.snippets = snippets;
      renderSnippets(snippets);
    } catch (err) {
      $('setupSnippetsGrid').innerHTML = `<div class="empty-state compact">Failed to load setup snippets: ${escapeHtml(err.message)}</div>`;
    }
  }

  function renderDoctor(r) {
    const meta = readinessMeta(r.overall_readiness, r.theoretical_max_mbps);
    const banner = $('doctorBanner');
    banner.className = `doctor-banner ${meta.cls}`;
    $('doctorReadinessBadge').textContent = meta.badge;
    $('doctorBannerTitle').textContent = meta.title;
    $('doctorBannerSub').textContent = `${meta.sub} (${r.os || '--'} / ${r.arch || '--'})`;
    $('doctorMaxSpeed').textContent = formatLinkMbps(r.theoretical_max_mbps);

    // Recommendations
    const recs = r.recommendations || [];
    $('doctorRecommendations').innerHTML = recs.length
      ? recs.map((line) => `<li>${escapeHtml(line)}</li>`).join('')
      : '<li class="muted">No specific warnings or recommendations.</li>';

    // Thunderbolt / USB4 Domains
    const tbs = r.thunderbolt_domains || [];
    $('tbCount').textContent = String(tbs.length);
    $('doctorThunderboltList').innerHTML = tbs.length
      ? tbs
          .map(
            (d) => `
          <div class="diag-item">
            <div class="diag-item-top">
              <strong>${escapeHtml(d.device_name || d.sysfs_name)}</strong>
              <span class="link-badge ${d.is_p2p_link ? 'link-usb4' : 'link-lan'}">
                ${d.is_p2p_link ? 'Active P2P Link' : d.generation ? `Gen ${d.generation}` : 'Controller'}
              </span>
            </div>
            <div class="diag-item-meta">
              ${escapeHtml(d.sysfs_name)}
              ${d.vendor_name ? ` • ${escapeHtml(d.vendor_name)}` : ''}
              ${d.rx_speed || d.tx_speed ? ` • RX ${escapeHtml(d.rx_speed || '--')} / TX ${escapeHtml(d.tx_speed || '--')}` : ''}
              ${d.security ? ` • Security: ${escapeHtml(d.security)}` : ''}
              ${d.authorized !== null && d.authorized !== undefined ? ` • ${d.authorized ? 'Authorized' : 'Unauthorized'}` : ''}
            </div>
          </div>
        `
          )
          .join('')
      : `<div class="empty-state compact">No Thunderbolt / USB4 domains exposed by this host OS.</div>`;

    // Bridges & UDC Controllers
    const bridges = r.usb_bridges || [];
    const udcs = r.udc_controllers || [];
    $('bridgeCount').textContent = String(bridges.length + udcs.length);

    let bridgeHtml = '';
    for (const b of bridges) {
      bridgeHtml += `
        <div class="diag-item">
          <div class="diag-item-top">
            <strong>${escapeHtml(b.name || b.chipset)}</strong>
            <span class="link-badge link-bridge">${escapeHtml(b.chipset)} • ${escapeHtml(formatLinkMbps(b.speed_mbps))}</span>
          </div>
          <div class="diag-item-meta">
            usb://${escapeHtml(hexVidPid(b.vendor_id, b.product_id))} • Bus ${b.bus_number} Dev ${b.device_address}
            ${b.serial_number ? ` • SN ${escapeHtml(b.serial_number)}` : ''}
          </div>
        </div>
      `;
    }
    for (const u of udcs) {
      bridgeHtml += `
        <div class="diag-item">
          <div class="diag-item-top">
            <strong>Linux UDC: ${escapeHtml(u.name)}</strong>
            <span class="link-badge link-gadget">${escapeHtml(u.state || 'unknown')}</span>
          </div>
          <div class="diag-item-meta">
            Max speed: ${escapeHtml(u.max_speed || '--')} • Current: ${escapeHtml(u.current_speed || '--')}
            ${u.is_a_peripheral ? ' • Peripheral mode active' : ''}
          </div>
        </div>
      `;
    }
    $('doctorBridgesList').innerHTML =
      bridgeHtml || `<div class="empty-state compact">No dedicated USB Host-to-Host bridges or Linux UDCs detected.</div>`;

    // Network Interfaces
    const nets = r.network_links || [];
    $('netCount').textContent = String(nets.length);
    $('doctorNetTable').innerHTML = nets.length
      ? nets
          .map((n) => {
            const lb = linkBadgeMeta(n.kind, n.speed_mbps);
            return `
              <tr>
                <td>
                  <strong>${escapeHtml(n.name)}</strong>
                  ${n.driver ? `<div class="mono muted small">${escapeHtml(n.driver)}</div>` : ''}
                </td>
                <td class="mono">${escapeHtml(n.ip)}/${n.prefix_len}${n.is_ipv4_link_local ? ' <span class="type-badge">Link-Local</span>' : ''}</td>
                <td><span class="link-badge ${lb.cls}">${escapeHtml(lb.label)}</span></td>
                <td class="mono">${escapeHtml(formatLinkMbps(n.speed_mbps))}</td>
                <td class="mono">${escapeHtml(n.oper_state || '--')}</td>
              </tr>
            `;
          })
          .join('')
      : `<tr><td colspan="5" class="muted">No network interfaces reported.</td></tr>`;

    // USB Devices
    const usbs = r.usb_devices || [];
    $('usbCount').textContent = String(usbs.length);
    $('doctorUsbTable').innerHTML = usbs.length
      ? usbs
          .map((d) => {
            let catLabel = 'Peripheral';
            let catCls = '';
            if (d.category === 'host_to_host_bridge') {
              catLabel = d.bridge_chipset || 'USB Bridge';
              catCls = 'is-folder';
            } else if (d.category === 'usb_gadget') {
              catLabel = 'USB Gadget';
              catCls = 'is-folder';
            } else if (d.category === 'usb_ethernet_adapter') {
              catLabel = 'USB Ethernet';
              catCls = 'is-zip';
            } else if (d.category === 'hub') {
              catLabel = 'USB Hub';
            }
            const label = d.product || d.bridge_chipset || d.usb_ethernet_vendor || d.manufacturer || 'USB Device';
            return `
              <tr>
                <td class="mono">${escapeHtml(hexVidPid(d.vendor_id, d.product_id))}</td>
                <td>
                  <div>${escapeHtml(label)}</div>
                  ${d.manufacturer ? `<div class="muted small">${escapeHtml(d.manufacturer)}</div>` : ''}
                </td>
                <td><span class="type-badge ${catCls}">${escapeHtml(catLabel)}</span></td>
                <td class="mono">${escapeHtml(formatLinkMbps(d.speed_mbps))}</td>
              </tr>
            `;
          })
          .join('')
      : `<tr><td colspan="4" class="muted">No USB devices enumerated.</td></tr>`;
  }

  function renderSnippets(s) {
    const cards = [
      {
        title: 'Linux udev Rules (Non-Root USB Bridges)',
        code: s.udev_install_cmd || s.udev_rules || ''
      },
      {
        title: 'Linux USB-C Gadget Script (CDC-NCM)',
        code: s.gadget_script || ''
      },
      {
        title: 'Windows Firewall Rule (TCP 47820)',
        code: s.windows_firewall_cmd || ''
      }
    ].filter((c) => c.code);

    $('setupSnippetsGrid').innerHTML = cards
      .map(
        (c, i) => `
        <div class="snippet-card">
          <div class="snippet-header">
            <span>${escapeHtml(c.title)}</span>
            <button type="button" class="btn btn-xs btn-secondary" data-snippet-idx="${i}">Copy</button>
          </div>
          <pre class="snippet-code mono">${escapeHtml(c.code)}</pre>
        </div>
      `
      )
      .join('');

    $('setupSnippetsGrid')
      .querySelectorAll('[data-snippet-idx]')
      .forEach((btn) => {
        btn.addEventListener('click', () => {
          const idx = Number(btn.dataset.snippetIdx);
          copyText(cards[idx].code, `Copied: ${cards[idx].title}`);
        });
      });
  }

  // ==================== Server-Side Filesystem Browser Modal ====================
  async function openFsModal(mode) {
    state.fsModal.open = true;
    state.fsModal.mode = mode;
    state.fsModal.selectedPaths.clear();
    $('fsFilterInput').value = '';
    $('fsModal').classList.remove('hidden');

    if (mode === 'receive') {
      $('fsModalTitle').textContent = 'Select Destination Folder';
      $('fsModalSubtitle').textContent = 'Choose where incoming transfers will be saved on this machine.';
      $('fsUseCurrentFolderBtn').classList.remove('hidden');
      $('fsConfirmBtn').textContent = 'Select Highlighted Folder';
    } else {
      $('fsModalTitle').textContent = 'Browse Local Files, Folders & .zip';
      $('fsModalSubtitle').textContent = 'Select paths on disk to stream directly without uploading through your browser.';
      $('fsUseCurrentFolderBtn').classList.remove('hidden');
      $('fsConfirmBtn').textContent = 'Add Selected to Queue';
    }

    const startPath =
      mode === 'receive'
        ? $('receiveDestInput').value.trim() || ''
        : state.fsModal.currentPath || '';
    await browseFsPath(startPath);
  }

  function closeFsModal() {
    state.fsModal.open = false;
    $('fsModal').classList.add('hidden');
  }

  async function browseFsPath(path) {
    try {
      const q = path ? `?path=${encodeURIComponent(path)}` : '';
      const data = await apiJson(`/api/fs/list${q}`);
      state.fsModal.currentPath = data.path || '';
      state.fsModal.parent = data.parent || null;
      state.fsModal.roots = data.roots || [];
      state.fsModal.entries = data.entries || [];
      state.fsModal.selectedPaths.clear();

      $('fsPathInput').value = state.fsModal.currentPath;
      $('fsCurrentPathLabel').textContent = state.fsModal.currentPath || '/';
      $('fsUpBtn').disabled = !state.fsModal.parent;

      renderFsRoots();
      renderFsEntries();
    } catch (err) {
      showToast(`Cannot browse path: ${err.message}`, 'error');
    }
  }

  function renderFsRoots() {
    const bar = $('fsRootsBar');
    if (!state.fsModal.roots.length) {
      bar.innerHTML = '';
      return;
    }
    bar.innerHTML = state.fsModal.roots
      .map(
        (r) => `<button type="button" class="btn btn-xs btn-ghost mono" data-fs-root="${escapeHtml(r)}">${escapeHtml(r)}</button>`
      )
      .join('');
    bar.querySelectorAll('[data-fs-root]').forEach((btn) => {
      btn.addEventListener('click', () => browseFsPath(btn.dataset.fsRoot));
    });
  }

  function renderFsEntries() {
    const body = $('fsTableBody');
    const filter = $('fsFilterInput').value.trim().toLowerCase();
    const isReceive = state.fsModal.mode === 'receive';

    const items = (state.fsModal.entries || []).filter((e) => {
      if (isReceive && !e.is_dir) return false;
      if (filter && !e.name.toLowerCase().includes(filter)) return false;
      return true;
    });

    $('fsSelectedCount').textContent = `${state.fsModal.selectedPaths.size} selected`;

    if (items.length === 0) {
      body.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:22px">No matching items in this directory.</td></tr>`;
      return;
    }

    body.innerHTML = items
      .map((entry) => {
        const sel = state.fsModal.selectedPaths.has(entry.path);
        const typeCls = entry.is_dir ? 'is-folder' : entry.is_archive ? 'is-zip' : '';
        const typeText = entry.is_dir ? 'Folder' : entry.is_archive ? '.zip' : 'File';
        const iconSvg = entry.is_dir
          ? `<svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="#00d4ff" stroke-width="1.8"><path d="M3 5a1.5 1.5 0 011.5-1.5h3.4l1.5 1.8H15.5A1.5 1.5 0 0117 6.8v7.7a1.5 1.5 0 01-1.5 1.5h-11A1.5 1.5 0 013 14.5V5z"/></svg>`
          : `<svg viewBox="0 0 20 20" width="15" height="15" fill="none" stroke="#9fb0c8" stroke-width="1.8"><path d="M5 3.5h6.5L15 7v9.5a1 1 0 01-1 1H5a1 1 0 01-1-1v-12a1 1 0 011-1z"/></svg>`;

        return `
          <tr class="fs-row ${sel ? 'is-selected' : ''}" data-entry-path="${escapeHtml(entry.path)}" data-is-dir="${entry.is_dir ? '1' : '0'}">
            <td><input type="checkbox" ${sel ? 'checked' : ''} aria-label="Select ${escapeHtml(entry.name)}" /></td>
            <td>
              <div class="fs-name-cell">
                ${iconSvg}
                <span>${escapeHtml(entry.name)}</span>
              </div>
            </td>
            <td><span class="type-badge ${typeCls}">${escapeHtml(typeText)}</span></td>
            <td class="mono muted">${entry.is_dir ? '--' : escapeHtml(formatBytes(entry.size))}</td>
          </tr>
        `;
      })
      .join('');

    body.querySelectorAll('.fs-row').forEach((row) => {
      const p = row.dataset.entryPath;
      const isDir = row.dataset.isDir === '1';

      row.addEventListener('click', (ev) => {
        if (state.fsModal.mode === 'receive') {
          state.fsModal.selectedPaths.clear();
          state.fsModal.selectedPaths.add(p);
        } else {
          if (state.fsModal.selectedPaths.has(p)) {
            state.fsModal.selectedPaths.delete(p);
          } else {
            state.fsModal.selectedPaths.add(p);
          }
        }
        // Prevent double-toggle if click hit checkbox directly
        if (ev.target && ev.target.tagName === 'INPUT') {
          renderFsEntries();
          return;
        }
        renderFsEntries();
      });

      row.addEventListener('dblclick', () => {
        if (isDir) {
          browseFsPath(p);
        } else if (state.fsModal.mode === 'send') {
          const entry = state.fsModal.entries.find((e) => e.path === p);
          if (entry) addPathToQueue(entry);
          closeFsModal();
        }
      });
    });
  }

  function confirmFsSelection(useCurrentFolder = false) {
    if (state.fsModal.mode === 'receive') {
      const chosen = useCurrentFolder
        ? state.fsModal.currentPath
        : Array.from(state.fsModal.selectedPaths)[0] || state.fsModal.currentPath;
      if (chosen) {
        $('receiveDestInput').value = chosen;
      }
      closeFsModal();
      return;
    }

    if (useCurrentFolder && state.fsModal.currentPath) {
      addPathToQueue({
        path: state.fsModal.currentPath,
        is_dir: true
      });
      closeFsModal();
      return;
    }

    const selected = Array.from(state.fsModal.selectedPaths);
    if (selected.length === 0) {
      showToast('Select one or more items, or click "Use This Folder".', 'info');
      return;
    }

    for (const p of selected) {
      const entry = state.fsModal.entries.find((e) => e.path === p);
      if (entry) addPathToQueue(entry);
      else addPathToQueue({ path: p });
    }
    closeFsModal();
  }

  // ==================== WebSocket Live Telemetry ====================
  function connectWebSocket() {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${proto}//${window.location.host}/ws`;

    let ws;
    try {
      ws = new WebSocket(url);
    } catch {
      setWsStatus(false);
      scheduleWsReconnect();
      return;
    }

    state.ws = ws;

    ws.onopen = () => {
      state.wsRetryMs = 1500;
      setWsStatus(true);
    };

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'transfers_snapshot' && Array.isArray(msg.transfers)) {
          upsertTransfers(msg.transfers);
        } else if (msg.type === 'transfer_update' && msg.transfer) {
          upsertSingleTransfer(msg.transfer);
        } else if (msg.type === 'peers_update' && Array.isArray(msg.peers)) {
          state.peers = msg.peers;
          renderPeers();
        } else if (msg.type === 'receiver_status') {
          state.receiver = {
            listening: Boolean(msg.listening),
            port: msg.port || state.receiver.port,
            dest_dir: msg.dest_dir || state.receiver.dest_dir,
            pin: msg.pin || state.receiver.pin
          };
          renderReceiveState();
        } else if (Array.isArray(msg)) {
          upsertTransfers(msg);
        }
      } catch (err) {
        console.warn('Invalid WS payload:', err);
      }
    };

    ws.onclose = () => {
      setWsStatus(false);
      scheduleWsReconnect();
    };

    ws.onerror = () => {
      setWsStatus(false);
    };
  }

  function setWsStatus(live) {
    state.wsConnected = live;
    const pill = $('wsPill');
    pill.classList.toggle('is-live', live);
    $('wsLabel').textContent = live ? 'WS Live' : 'Polling';
  }

  function scheduleWsReconnect() {
    const delay = state.wsRetryMs;
    state.wsRetryMs = Math.min(8000, Math.round(state.wsRetryMs * 1.5));
    setTimeout(connectWebSocket, delay);
  }

  // ==================== Event Bindings & Init ====================
  function bindEvents() {
    // Tabs
    document.querySelectorAll('.nav-tab').forEach((btn) => {
      btn.addEventListener('click', () => setActiveTab(btn.dataset.tab));
    });

    $('readinessPill').addEventListener('click', () => setActiveTab('doctor'));
    $('stripOpenBtn').addEventListener('click', () => setActiveTab('transfers'));

    // Header actions
    $('btnThemeToggle').addEventListener('click', () => {
      applyTheme(state.theme === 'dark' ? 'oled' : 'dark');
    });

    $('btnRefreshAll').addEventListener('click', async () => {
      await Promise.all([loadInfo(), loadPeers(), loadDoctor(), loadTransfers()]);
      showToast('Refreshed host, peers, and diagnostics.', 'success');
    });

    // Send panel
    $('btnBrowseSend').addEventListener('click', () => openFsModal('send'));
    $('btnDropzoneBrowse').addEventListener('click', (e) => {
      e.stopPropagation();
      openFsModal('send');
    });

    const dz = $('sendDropzone');
    dz.addEventListener('click', () => openFsModal('send'));
    dz.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openFsModal('send');
      }
    });
    dz.addEventListener('dragover', (e) => {
      e.preventDefault();
      dz.classList.add('is-dragover');
    });
    dz.addEventListener('dragleave', () => dz.classList.remove('is-dragover'));
    dz.addEventListener('drop', handleDropEvent);

    $('btnAddManualPath').addEventListener('click', () => {
      const val = $('manualPathInput').value.trim();
      if (!val) return;
      addPathToQueue({ path: val });
      $('manualPathInput').value = '';
    });
    $('manualPathInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        $('btnAddManualPath').click();
      }
    });

    $('btnClearQueue').addEventListener('click', () => {
      state.sendQueue = [];
      renderSendQueue();
    });

    $('btnRefreshPeers').addEventListener('click', loadPeers);
    $('manualTargetInput').addEventListener('input', () => {
      state.selectedPeerTarget = $('manualTargetInput').value.trim();
    });

    $('btnStartSend').addEventListener('click', startSendTransfer);

    // Receive panel
    $('btnBrowseReceive').addEventListener('click', () => openFsModal('receive'));
    $('btnGenPin').addEventListener('click', () => {
      $('receivePinInput').value = generateRandomPin();
      renderReceiveState();
    });
    $('btnCopyPin').addEventListener('click', () => {
      const pin = $('receivePinInput').value.trim();
      if (pin) copyText(pin, `Copied PIN: ${pin}`);
    });
    $('receivePinInput').addEventListener('input', renderReceiveState);
    $('receivePortInput').addEventListener('input', renderReceiveEndpoints);
    $('btnToggleReceive').addEventListener('click', toggleReceiveListener);

    // Doctor
    $('btnRerunDoctor').addEventListener('click', loadDoctor);

    // Modal
    $('fsCloseBtn').addEventListener('click', closeFsModal);
    $('fsCancelBtn').addEventListener('click', closeFsModal);
    $('fsModal').addEventListener('click', (e) => {
      if (e.target === $('fsModal')) closeFsModal();
    });
    $('fsUpBtn').addEventListener('click', () => {
      if (state.fsModal.parent) browseFsPath(state.fsModal.parent);
    });
    $('fsGoBtn').addEventListener('click', () => browseFsPath($('fsPathInput').value.trim()));
    $('fsPathInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        browseFsPath($('fsPathInput').value.trim());
      }
    });
    $('fsFilterInput').addEventListener('input', renderFsEntries);
    $('fsConfirmBtn').addEventListener('click', () => confirmFsSelection(false));
    $('fsUseCurrentFolderBtn').addEventListener('click', () => confirmFsSelection(true));

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && state.fsModal.open) {
        closeFsModal();
      }
    });
  }

  async function init() {
    applyTheme(state.theme);
    bindEvents();
    renderSendQueue();
    connectWebSocket();

    await Promise.all([loadInfo(), loadPeers(), loadDoctor(), loadSnippets(), loadTransfers()]);

    // Polling fallback when WS is disconnected (and periodic sync)
    state.pollTimer = setInterval(() => {
      if (!state.wsConnected) {
        loadTransfers();
      }
    }, 1500);

    state.peerTimer = setInterval(() => {
      if (state.activeTab === 'send') {
        loadPeers();
      }
    }, 5000);
  }

  init();
})();
