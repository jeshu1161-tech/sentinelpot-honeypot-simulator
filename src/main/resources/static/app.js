let timelineChart = null;
let mitreChart = null;
let serviceChart = null;
let simRunning = true;
let refreshTimer = null;
let latestEvents = [];
let blockedIpSet = new Set();
let inspectedIp = null;
let dossierIp = null;

async function fetchDashboard() {
    const res = await fetch('/api/dashboard');
    const data = await res.json();
    renderAll(data);
}

function renderAll(data) {
    blockedIpSet = new Set(data.defense.blockedIps || []);
    latestEvents = data.recentEvents || [];
    renderSimStatus(data.simulation, data.defense);
    renderKpis(data.kpis, data.defense);
    renderAlerts(data.activeAlerts || [], data.kpis.activeAlertCount || 0);
    renderNodes(data.nodes);
    renderFilteredEvents();
    renderSessions(data.topSessions);
    renderGeo(data.countryBreakdown || []);
    renderCharts(data.timeline || [], data.mitreBreakdown || [], data.serviceBreakdown || {});
}

function renderSimStatus(sim, defense) {
    simRunning = sim.running;
    const badge = document.getElementById('simStatusBadge');
    const btn = document.getElementById('btnToggleSim');
    badge.textContent = simRunning ? 'LIVE' : 'PAUSED';
    badge.className = 'badge ' + (simRunning ? 'badge-live' : 'badge-paused');
    btn.textContent = simRunning ? 'Pause' : 'Start';
    document.getElementById('presetSelect').value = sim.preset;
    document.getElementById('intensityRange').value = sim.intensity;
    document.getElementById('intensityVal').textContent = sim.intensity;
    document.getElementById('autoDefenseToggle').checked = Boolean(defense.autoDefenseEnabled);
}

function renderKpis(kpis, defense) {
    document.getElementById('kpiTotal').textContent = kpis.totalEvents;
    document.getElementById('kpiCritical').textContent = kpis.criticalCount;
    document.getElementById('kpiHigh').textContent = kpis.highCount;
    document.getElementById('kpiActors').textContent = kpis.uniqueAttackers;
    document.getElementById('kpiAvgRisk').textContent = kpis.avgRiskScore;
    document.getElementById('kpiBlocked').textContent = defense.blockedCount || 0;
}

function renderAlerts(alerts, totalCount) {
    const panel = document.getElementById('alertsPanel');
    const list = document.getElementById('alertsList');
    document.getElementById('alertCount').textContent = totalCount;
    if (!alerts.length) {
        panel.classList.add('hidden');
        return;
    }
    panel.classList.remove('hidden');
    list.innerHTML = '';
    alerts.forEach(a => {
        const div = document.createElement('div');
        div.className = 'alert-item';
        div.innerHTML = `
            <div>
                <span class="sev sev-${a.severity}">${a.severity}</span>
                <strong>${escapeHtml(a.title)}</strong> &mdash;
                <span class="mono">${escapeHtml(a.sourceIp)}</span>
                <span class="hint">(${escapeHtml(a.mitreTechniqueId)}) ${escapeHtml(a.description)}</span>
            </div>
            <button class="btn btn-sm btn-secondary">Ack</button>
        `;
        div.querySelector('button').addEventListener('click', async () => {
            await fetch(`/api/alerts/${a.id}/ack`, { method: 'POST' });
            fetchDashboard();
        });
        list.appendChild(div);
    });
}

function renderNodes(nodes) {
    const grid = document.getElementById('nodesGrid');
    grid.innerHTML = '';
    nodes.forEach(node => {
        const card = document.createElement('div');
        card.className = 'node-card' + (node.active ? '' : ' inactive');
        card.innerHTML = `
            <div class="node-top">
                <span>${node.nodeCode}</span>
                <span class="sev ${node.active ? 'sev-LOW' : 'sev-MEDIUM'}">${node.active ? 'ONLINE' : 'DISABLED'}</span>
            </div>
            <div class="node-meta">${node.name} (:${node.port})</div>
            <div class="node-hits">${node.totalHits} hits</div>
        `;
        card.addEventListener('click', async () => {
            await fetch(`/api/nodes/${encodeURIComponent(node.nodeCode)}/toggle`, { method: 'POST' });
            fetchDashboard();
        });
        grid.appendChild(card);
    });
}

function renderFilteredEvents() {
    const query = document.getElementById('filterSearch').value.trim().toLowerCase();
    const sev = document.getElementById('filterSeverity').value;
    const node = document.getElementById('filterNode').value;

    const filtered = latestEvents.filter(ev => {
        if (sev !== 'ALL' && ev.severity !== sev) return false;
        if (node !== 'ALL' && ev.nodeCode !== node) return false;
        if (query) {
            const hay = `${ev.sourceIp} ${ev.payload} ${ev.mitreTechniqueId} ${ev.attackCategory}`.toLowerCase();
            if (!hay.includes(query)) return false;
        }
        return true;
    });

    const tbody = document.getElementById('eventsBody');
    tbody.innerHTML = '';
    filtered.forEach(ev => tbody.appendChild(createEventRow(ev)));
}

function createEventRow(ev) {
    const tr = document.createElement('tr');
    const timeStr = new Date(ev.timestamp).toLocaleTimeString();
    const isBlocked = blockedIpSet.has(ev.sourceIp);
    tr.innerHTML = `
        <td class="mono">${timeStr}</td>
        <td class="mono">${escapeHtml(ev.sourceIp)} <span class="hint">(${escapeHtml(ev.countryCode)})</span>${isBlocked ? '<span class="sev sev-BLOCKED">BLOCKED</span>' : ''}</td>
        <td class="mono">${escapeHtml(ev.nodeCode)}</td>
        <td>${escapeHtml(ev.attackCategory)}</td>
        <td class="mono">${escapeHtml(ev.mitreTechniqueId)}</td>
        <td><strong>${ev.riskScore}</strong></td>
        <td><span class="sev sev-${ev.severity}">${ev.severity}</span></td>
        <td class="mono payload-cell">${escapeHtml(ev.payload)}</td>
    `;
    tr.addEventListener('click', () => showInspector(ev));
    return tr;
}

function renderSessions(sessions) {
    const tbody = document.getElementById('sessionsBody');
    tbody.innerHTML = '';
    sessions.forEach(s => {
        const isBlocked = blockedIpSet.has(s.sourceIp);
        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td class="mono">${escapeHtml(s.sourceIp)}${isBlocked ? '<span class="sev sev-BLOCKED">BLOCKED</span>' : ''}</td>
            <td>${escapeHtml(s.countryCode)} &bull; <span class="hint">${escapeHtml(s.asn)}</span></td>
            <td>${escapeHtml(s.primaryProfile)}</td>
            <td><strong>${s.eventCount}</strong></td>
            <td><strong>${s.maxRiskScore}</strong></td>
            <td>${s.avgRiskScore}</td>
            <td><span class="sev sev-${s.highestSeverity}">${s.highestSeverity}</span></td>
            <td class="mono">${escapeHtml(s.observedTechniques)}</td>
            <td><button class="btn btn-sm ${isBlocked ? 'btn-secondary' : 'btn-danger'}">${isBlocked ? 'Unblock' : 'Block IP'}</button></td>
        `;
        tr.querySelector('button').addEventListener('click', async (e) => {
            e.stopPropagation();
            await toggleBlockIp(s.sourceIp, isBlocked);
        });
        tr.addEventListener('click', () => openDossier(s.sourceIp));
        tbody.appendChild(tr);
    });
}

function renderGeo(countries) {
    const el = document.getElementById('geoList');
    el.innerHTML = '';
    countries.slice(0, 6).forEach(c => {
        const pill = document.createElement('span');
        pill.className = 'geo-pill';
        pill.innerHTML = `<strong>${escapeHtml(c.country)}</strong>: ${c.count}`;
        el.appendChild(pill);
    });
}

function renderCharts(timelineData, mitreData, serviceData) {
    if (typeof Chart === 'undefined') return;

    if (timelineChart) timelineChart.destroy();
    timelineChart = new Chart(document.getElementById('timelineChart'), {
        type: 'line',
        data: {
            labels: timelineData.map(t => new Date(t.timestamp).toLocaleTimeString()),
            datasets: [{
                label: 'Risk Score',
                data: timelineData.map(t => t.riskScore),
                borderColor: '#38bdf8',
                backgroundColor: 'rgba(56, 189, 248, 0.15)',
                fill: true,
                tension: 0.3
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: { min: 0, max: 100, ticks: { color: '#94a3b8' }, grid: { color: '#23304d' } },
                x: { ticks: { color: '#94a3b8', maxTicksLimit: 6 }, grid: { display: false } }
            }
        }
    });

    if (mitreChart) mitreChart.destroy();
    mitreChart = new Chart(document.getElementById('mitreChart'), {
        type: 'bar',
        data: {
            labels: mitreData.map(m => `${m.id} (${m.name})`),
            datasets: [{
                label: 'Events',
                data: mitreData.map(m => m.count),
                backgroundColor: '#38bdf8'
            }]
        },
        options: {
            indexAxis: 'y',
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { ticks: { color: '#94a3b8' }, grid: { color: '#23304d' } },
                y: { ticks: { color: '#e2e8f0' }, grid: { display: false } }
            }
        }
    });

    if (serviceChart) serviceChart.destroy();
    serviceChart = new Chart(document.getElementById('serviceChart'), {
        type: 'doughnut',
        data: {
            labels: Object.keys(serviceData),
            datasets: [{
                data: Object.values(serviceData),
                backgroundColor: ['#38bdf8', '#f97316', '#ef4444', '#22c55e']
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'right', labels: { color: '#e2e8f0' } }
            }
        }
    });
}

function showInspector(ev) {
    inspectedIp = ev.sourceIp;
    const isBlocked = blockedIpSet.has(ev.sourceIp);
    const btn = document.getElementById('modalBlockBtn');
    btn.textContent = isBlocked ? 'Unblock IP' : 'Quarantine IP';
    btn.className = 'btn ' + (isBlocked ? 'btn-secondary' : 'btn-danger');

    const details = [
        `Event ID:          ${ev.id}`,
        `Timestamp:         ${ev.timestamp}`,
        `Source IP:         ${ev.sourceIp} (${ev.countryCode} / ${ev.asn})`,
        `Target Decoy:      ${ev.nodeCode} (${ev.serviceType} :${ev.targetPort})`,
        `Adversary Profile: ${ev.adversaryProfile}`,
        `Attack Category:   ${ev.attackCategory}`,
        `MITRE ATT&CK:      ${ev.mitreTechniqueId} - ${ev.mitreTechniqueName} [${ev.mitreTactic}]`,
        `Risk Score:        ${ev.riskScore} / 100 (${ev.severity})`,
        `Extracted IOCs:    ${ev.iocs}`,
        ``,
        `--- Captured Payload ---`,
        `${ev.payload}`,
        ``,
        `--- Emulated Decoy Response ---`,
        `${ev.emulatedResponse}`
    ].join('\n');
    document.getElementById('modalBody').textContent = details;
    document.getElementById('eventModal').classList.remove('hidden');
}

async function openDossier(ip) {
    dossierIp = ip;
    const res = await fetch(`/api/sessions/${encodeURIComponent(ip)}/timeline`);
    const data = await res.json();
    document.getElementById('dossierTitle').textContent = `Threat Actor Kill-Chain Dossier — ${ip}`;
    const btn = document.getElementById('dossierBlockBtn');
    btn.textContent = data.blocked ? 'Unblock IP' : 'Quarantine IP';
    btn.className = 'btn ' + (data.blocked ? 'btn-secondary' : 'btn-danger');

    const container = document.getElementById('dossierTimeline');
    container.innerHTML = '';
    data.events.forEach((ev, idx) => {
        const step = document.createElement('div');
        step.className = `timeline-step step-${ev.severity}`;
        step.innerHTML = `
            <div class="timeline-head">
                <span>#${idx + 1} [${ev.mitreTactic} &bull; ${ev.mitreTechniqueId}] ${escapeHtml(ev.attackCategory)}</span>
                <span class="sev sev-${ev.severity}">${ev.riskScore} (${ev.severity})</span>
            </div>
            <div class="hint">${new Date(ev.timestamp).toLocaleString()} &bull; Target: ${ev.nodeCode} (:${ev.targetPort})</div>
            <div class="mono" style="margin-top:4px">${escapeHtml(ev.payload)}</div>
        `;
        container.appendChild(step);
    });
    document.getElementById('dossierModal').classList.remove('hidden');
}

async function toggleBlockIp(ip, currentlyBlocked) {
    if (currentlyBlocked) {
        await fetch(`/api/defense/block/${encodeURIComponent(ip)}`, { method: 'DELETE' });
    } else {
        await fetch('/api/defense/block', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip, reason: 'Manual SOC quarantine' })
        });
    }
    fetchDashboard();
}

function escapeHtml(str) {
    if (str == null) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}

function connectSse() {
    const sse = new EventSource('/api/stream');
    sse.addEventListener('attack-event', () => {
        if (!refreshTimer) {
            refreshTimer = setTimeout(() => {
                refreshTimer = null;
                fetchDashboard();
            }, 450);
        }
    });
}

document.getElementById('btnToggleSim').addEventListener('click', async () => {
    await fetch(simRunning ? '/api/sim/pause' : '/api/sim/start', { method: 'POST' });
    fetchDashboard();
});

document.getElementById('btnResetSim').addEventListener('click', async () => {
    await fetch('/api/sim/reset', { method: 'POST' });
    fetchDashboard();
});

document.getElementById('autoDefenseToggle').addEventListener('change', async (e) => {
    await fetch('/api/defense/auto', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: e.target.checked })
    });
    fetchDashboard();
});

document.getElementById('btnAckAll').addEventListener('click', async () => {
    await fetch('/api/alerts/ack-all', { method: 'POST' });
    fetchDashboard();
});

document.getElementById('presetSelect').addEventListener('change', async (e) => {
    await fetch('/api/sim/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ preset: e.target.value })
    });
    fetchDashboard();
});

document.getElementById('intensityRange').addEventListener('input', (e) => {
    document.getElementById('intensityVal').textContent = e.target.value;
});

document.getElementById('intensityRange').addEventListener('change', async (e) => {
    await fetch('/api/sim/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intensity: Number(e.target.value) })
    });
});

document.getElementById('filterSearch').addEventListener('input', renderFilteredEvents);
document.getElementById('filterSeverity').addEventListener('change', renderFilteredEvents);
document.getElementById('filterNode').addEventListener('change', renderFilteredEvents);

document.querySelectorAll('.chip').forEach(chip => {
    chip.addEventListener('click', () => {
        document.getElementById('injNode').value = chip.dataset.node;
        document.getElementById('injPayload').value = chip.dataset.payload;
    });
});

document.getElementById('injectForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/sim/inject', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            sourceIp: document.getElementById('injIp').value,
            nodeCode: document.getElementById('injNode').value,
            payload: document.getElementById('injPayload').value
        })
    });
    const ev = await res.json();
    showInspector(ev);
    fetchDashboard();
});

document.getElementById('modalBlockBtn').addEventListener('click', async () => {
    if (!inspectedIp) return;
    await toggleBlockIp(inspectedIp, blockedIpSet.has(inspectedIp));
    document.getElementById('eventModal').classList.add('hidden');
});

document.getElementById('dossierBlockBtn').addEventListener('click', async () => {
    if (!dossierIp) return;
    await toggleBlockIp(dossierIp, blockedIpSet.has(dossierIp));
    openDossier(dossierIp);
});

document.getElementById('closeModal').addEventListener('click', () => {
    document.getElementById('eventModal').classList.add('hidden');
});

document.getElementById('closeDossier').addEventListener('click', () => {
    document.getElementById('dossierModal').classList.add('hidden');
});

fetchDashboard();
connectSse();
