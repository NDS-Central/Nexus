let allJobs = [];
let allRuns = [];
let allCustomers = [];
let allQueues = [];
let allHolidays = [];
let allMaintenanceWindows = [];
let allCredentials = [];
let allVariables = [];

let activeLogRunId = null;
let liveLogTimer = null;
let liveLogSocket = null;
let liveLogGeneration = 0;  // bumped on every viewRunLog call; an older call must not start timers

let selectedCustomerFilter = null; // legacy single-id compatibility
let selectedJobShortCodes = new Set(); // empty = All Short Codes
let selectedRunShortCodes = new Set(); // empty = All Short Codes

let jobSortField = null;
let jobSortDir = 'asc';

let runSortField = 'id';
let runSortDir = 'desc';

let activeTab = 'jobs';
let refreshTimer = null;
let authToken = localStorage.getItem('nexus_auth_token') || '';
let currentUser = { username: 'admin', role: 'admin', permissions: [], strict_auth_mode: false };
let latestSystemStatus = null;

async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (authToken) {
        headers['Authorization'] = `Bearer ${authToken}`;
    }
    if (options.body && !headers['Content-Type']) {
        headers['Content-Type'] = 'application/json';
    }
    const sentToken = authToken;
    const res = await fetch(url, Object.assign({}, options, { headers }));
    if (res.status === 401 && sentToken && sentToken === authToken) {
        // The server no longer accepts this session (signed out elsewhere, expired, password or access
        // changed): forget the token instead of keeping it in the browser, and show the signed-out state.
        clearAuthToken();
        setTimeout(() => { refreshAuthSession(); }, 0);
    }
    return res;
}

function clearAuthToken() {
    authToken = '';
    localStorage.removeItem('nexus_auth_token');
}

// Documentation downloads require sign-in, so plain <a href> links cannot be used (no Authorization header).
async function fetchDocBlob(path) {
    const res = await apiFetch(path);
    if (!res.ok) {
        throw new Error(res.status === 401 || res.status === 403 ? 'Sign in to download documentation.' : `Download failed (HTTP ${res.status}).`);
    }
    return res.blob();
}

async function downloadDoc(event, path, filename) {
    if (event) event.preventDefault();
    try {
        const blob = await fetchDocBlob(path);
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (e) {
        alert(e.message || 'Download failed.');
    }
    return false;
}

let overviewVideoLoaded = false;
async function loadOverviewVideo() {
    const video = document.getElementById('overview-video');
    if (!video || overviewVideoLoaded) return;
    try {
        const blob = await fetchDocBlob('/api/docs/video');
        video.src = URL.createObjectURL(blob);
        overviewVideoLoaded = true;
    } catch (e) {
        video.insertAdjacentHTML('afterend', `<div class="p-4 text-sm text-slate-300">${e.message || 'Video unavailable.'}</div>`);
        video.classList.add('hidden');
    }
}

document.addEventListener('DOMContentLoaded', async () => {
    document.addEventListener('click', (e) => {
        const jobWrap = document.getElementById('job-shortcode-filter-wrap');
        const jobMenu = document.getElementById('job-shortcode-menu');
        if (jobWrap && jobMenu && !jobWrap.contains(e.target)) {
            jobMenu.classList.add('hidden');
        }
        const runWrap = document.getElementById('run-shortcode-filter-wrap');
        const runMenu = document.getElementById('run-shortcode-menu');
        if (runWrap && runMenu && !runWrap.contains(e.target)) {
            runMenu.classList.add('hidden');
        }
    });

    await refreshAuthSession();
    await loadReferenceData();
    await checkStatus();
    initAssistant();
    loadLicense();
    setInterval(loadLicense, 300000);
    await loadJobs();
    await loadRuns();

    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.get('tab') === 'help' || window.location.pathname.includes('/help')) {
        switchTab('help');
    }

    refreshTimer = setInterval(() => {
        checkStatus();
        if (activeTab === 'jobs') {
            loadJobs(false);
        } else if (activeTab === 'runs') {
            loadRuns(false);
        } else if (activeTab === 'orchestration') {
            loadQueuesOnly();
        }
    }, 4000);
});

async function refreshAuthSession() {
    try {
        const res = await apiFetch('/api/auth/me');
        if (res.ok) {
            currentUser = await res.json();
        } else if (res.status === 401) {
            currentUser = { username: 'Sign In Required', role: 'guest', permissions: [], strict_auth_mode: true };
        }
    } catch (e) {
        console.warn('Auth check warning:', e);
    }
    const lbl = document.getElementById('current-user-label');
    if (lbl) {
        lbl.textContent = `${currentUser.username.replace(' (unauthenticated-dev)', '')} [${currentUser.role}]`;
    }
    const strictBtn = document.getElementById('strict-auth-btn');
    if (strictBtn) {
        strictBtn.textContent = currentUser.strict_auth_mode ? 'Strict Auth: ENFORCED' : 'Strict Auth: Optional';
        strictBtn.className = currentUser.strict_auth_mode
            ? 'px-2.5 py-1 rounded-lg bg-emerald-900 text-emerald-300 border border-emerald-700 text-[11px] font-semibold'
            : 'px-2.5 py-1 rounded-lg bg-slate-700 text-slate-300 text-[11px] font-semibold';
    }
    const kpBadge = document.getElementById('vault-key-protection-badge');
    if (kpBadge && currentUser.key_protection) {
        kpBadge.textContent = currentUser.key_protection;
    }
    const dpapiBtn = document.getElementById('btn-dpapi-wrap-env');
    if (dpapiBtn) {
        const canWrap = currentUser.is_windows && currentUser.key_protection && !currentUser.key_protection.includes('DPAPI');
        dpapiBtn.classList.toggle('hidden', !canWrap);
    }
}

async function loadReferenceData() {
    try {
        const [cRes, qRes, hRes, crRes, vRes] = await Promise.all([
            apiFetch('/api/customers'),
            apiFetch('/api/queues'),
            apiFetch('/api/holidays'),
            apiFetch('/api/credentials'),
            apiFetch('/api/variables')
        ]);
        if (cRes.ok) allCustomers = await cRes.json();
        if (qRes.ok) allQueues = await qRes.json();
        if (hRes.ok) allHolidays = await hRes.json();
        if (crRes.ok) allCredentials = await crRes.json();
        if (vRes.ok) allVariables = await vRes.json();

        renderCustomerFolderPills();
        populateQueueFilterDropdown();
        syncShortCodeFilterUI('job');
        syncShortCodeFilterUI('run');
    } catch (e) {
        console.warn('Reference load notice:', e);
    }
}

async function checkStatus() {
    loadChangePolicy();
    try {
        const res = await apiFetch('/api/status');
        if (!res.ok) throw new Error('Status offline');
        const data = await res.json();

        const badge = document.getElementById('system-status-badge');
        if (badge) {
            if (data.scheduler_running) {
                badge.className = 'px-2.5 py-1 rounded-full bg-emerald-950/70 border border-emerald-700/60 text-emerald-300 font-medium hidden md:flex items-center';
                badge.innerHTML = '<span class="w-2 h-2 rounded-full bg-emerald-400 mr-2 animate-pulse"></span> Engine Active';
            } else {
                badge.className = 'px-2.5 py-1 rounded-full bg-rose-950/70 border border-rose-700/60 text-rose-300 font-medium hidden md:flex items-center';
                badge.innerHTML = '<span class="w-2 h-2 rounded-full bg-rose-400 mr-2"></span> Stopped';
            }
        }

        document.getElementById('db-name').textContent = data.database_type;
        document.getElementById('stat-total-jobs').textContent = data.total_jobs_count;
        document.getElementById('stat-active-jobs').textContent = data.active_jobs_count;
        document.getElementById('stat-paused-jobs').textContent = data.paused_jobs_count || 0;
        document.getElementById('stat-customers').textContent = data.customers_count || 1;
        document.getElementById('stat-queues').textContent = data.queues_count || 2;
        document.getElementById('stat-queued-runs').textContent = data.queued_runs_count || 0;
        document.getElementById('stat-total-runs').textContent = data.total_runs_count;
        document.getElementById('stat-missed-runs').textContent = data.missed_or_recovered_count || 0;
        document.getElementById('stat-credentials').textContent = data.credentials_count || 0;
        document.getElementById('stat-platform').textContent = data.platform;
        document.getElementById('jobs-count-tab').textContent = data.total_jobs_count;
        latestSystemStatus = data;
        const transportBox = document.getElementById('transport-notice');
        if (transportBox) {
            document.getElementById('transport-notice-text').textContent = data.transport_notice || '';
            transportBox.classList.toggle('hidden', !data.transport_notice);
        }
        syncVersionBadges(data);
        const retSummary = document.getElementById('runs-retention-summary');
        if (retSummary) {
            const sysDays = data.default_log_retention_days ?? 30;
            const sysRuns = data.default_log_retention_max_runs ?? 200;
            retSummary.innerHTML = `<i aria-hidden="true" class="fa-solid fa-recycle mr-1 text-cyan-400"></i>System Default Retention: <b>${formatRetentionLabel(sysDays, sysRuns)}</b>`;
        }
        const mwBanner = document.getElementById('active-maintenance-banner');
        const mwText = document.getElementById('active-maintenance-text');
        if (mwBanner && mwText) {
            const activeMws = data.active_maintenance_windows || [];
            if (activeMws.length > 0) {
                mwBanner.classList.remove('hidden');
                mwText.innerHTML = `<b>Maintenance / Blackout Active:</b> ${activeMws.map(escapeHtml).join(', ')} — matching scheduled/file jobs are held or skipped without false error alerts.`;
            } else {
                mwBanner.classList.add('hidden');
            }
        }
    } catch (e) {
        const badge = document.getElementById('system-status-badge');
        if (badge) {
            badge.className = 'px-2.5 py-1 rounded-full bg-rose-950/70 border border-rose-700/60 text-rose-300 font-medium hidden md:flex items-center';
            badge.innerHTML = '<span class="w-2 h-2 rounded-full bg-rose-400 mr-2"></span> Disconnected';
        }
    }
}

// =============================================================================
// 1. CUSTOMER FOLDERS, SHORT CODE MULTI-FILTER, SORTING & JOBS TABLE
// =============================================================================
function getJobShortCode(job) {
    if (job && job.customer_code) return String(job.customer_code).toUpperCase();
    const c = allCustomers.find(x => x.id === job?.customer_id);
    return c && c.code ? String(c.code).toUpperCase() : 'GENERIC';
}

function getJobCustomerName(job) {
    if (job && job.customer_name) return job.customer_name;
    const c = allCustomers.find(x => x.id === job?.customer_id);
    return c && c.name ? c.name : 'Generic / Internal Support';
}

function getJobEffectiveStatus(job) {
    const live = job?.latest_run?.status;
    if (live === 'running' || live === 'queued') return live;
    if (job?.last_status === 'running' || job?.last_status === 'queued') return job.last_status;
    if (job?.last_status) return job.last_status.toLowerCase();
    return job?.is_enabled ? 'idle' : 'paused';
}

function getAvailableShortCodes() {
    const map = new Map();
    allCustomers.forEach(c => {
        const code = String(c.code || 'GENERIC').toUpperCase();
        map.set(code, {
            code,
            id: c.id,
            name: c.name || code,
            job_count: c.job_count || 0,
            is_generic: !!c.is_generic,
            is_paused: !!c.is_paused
        });
    });
    allJobs.forEach(j => {
        const code = getJobShortCode(j);
        if (!map.has(code)) {
            map.set(code, {
                code,
                id: j.customer_id || null,
                name: getJobCustomerName(j),
                job_count: 1,
                is_generic: code === 'GENERIC',
                is_paused: false
            });
        }
    });
    return Array.from(map.values());
}

function getShortCodeSet(scope) {
    return scope === 'run' ? selectedRunShortCodes : selectedJobShortCodes;
}

function toggleShortCodeMenu(scope, event) {
    if (event) event.stopPropagation();
    const otherScope = scope === 'job' ? 'run' : 'job';
    document.getElementById(`${otherScope}-shortcode-menu`)?.classList.add('hidden');

    const menu = document.getElementById(`${scope}-shortcode-menu`);
    if (!menu) return;
    const willOpen = menu.classList.contains('hidden');
    menu.classList.toggle('hidden', !willOpen);
    if (willOpen) {
        renderShortCodeMenuItems(scope);
        setTimeout(() => document.getElementById(`${scope}-shortcode-search`)?.focus(), 30);
    }
}

function renderShortCodeMenuItems(scope) {
    const listEl = document.getElementById(`${scope}-shortcode-list`);
    if (!listEl) return;
    const searchVal = (document.getElementById(`${scope}-shortcode-search`)?.value || '').trim().toLowerCase();
    const activeSet = getShortCodeSet(scope);
    const items = getAvailableShortCodes().filter(item =>
        !searchVal ||
        item.code.toLowerCase().includes(searchVal) ||
        item.name.toLowerCase().includes(searchVal)
    );

    if (!items.length) {
        listEl.innerHTML = '<div class="py-3 text-center text-slate-400 text-[11px]">No matching short codes</div>';
        return;
    }

    listEl.innerHTML = items.map(item => {
        const checked = activeSet.has(item.code) ? 'checked' : '';
        return `
            <div class="flex items-center justify-between px-2 py-1.5 rounded-lg hover:bg-slate-800/90 group">
                <label class="flex items-center space-x-2 cursor-pointer flex-1 min-w-0">
                    <input type="checkbox" ${checked} onchange="toggleShortCodeSelection('${scope}', ${jsArg(item.code)})" class="rounded bg-slate-800 border-slate-600 text-cyan-500 focus:ring-0">
                    <span class="font-mono font-bold text-cyan-300 text-[11px] shrink-0">${escapeHtml(item.code)}</span>
                    <span class="text-slate-300 text-[11px] truncate" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</span>
                </label>
                <div class="flex items-center space-x-1.5 shrink-0 ml-2">
                    <button type="button" onclick="selectOnlyShortCode('${scope}', ${jsArg(item.code)})" class="opacity-0 group-hover:opacity-100 text-[10px] text-indigo-400 hover:text-indigo-300 px-1 transition" title="Select only ${escapeHtml(item.code)}">only</button>
                    <span class="text-[10px] px-1.5 py-0.2 rounded bg-slate-800 text-slate-400">${item.job_count}</span>
                </div>
            </div>
        `;
    }).join('');
}

function syncShortCodeFilterUI(scope) {
    const activeSet = getShortCodeSet(scope);
    const btn = document.getElementById(`${scope}-shortcode-btn`);
    const lbl = document.getElementById(`${scope}-shortcode-btn-label`);
    const chips = document.getElementById(`${scope}-active-code-chips`);

    if (lbl) {
        if (activeSet.size === 0) {
            lbl.textContent = 'Short Codes: All';
        } else if (activeSet.size === 1) {
            lbl.textContent = `Short Code: ${Array.from(activeSet)[0]}`;
        } else {
            lbl.textContent = `Short Codes: ${activeSet.size} Selected`;
        }
    }
    if (btn) {
        btn.className = activeSet.size > 0
            ? 'bg-cyan-950/60 border border-cyan-600 rounded-lg px-3 py-1.5 text-xs text-cyan-200 flex items-center transition font-medium'
            : 'bg-slate-800 border border-slate-700 hover:border-cyan-500/70 rounded-lg px-3 py-1.5 text-xs text-slate-200 flex items-center transition';
    }

    if (chips) {
        if (activeSet.size === 0) {
            chips.classList.add('hidden');
            chips.innerHTML = '';
        } else {
            chips.classList.remove('hidden');
            const codes = Array.from(activeSet);
            chips.innerHTML = `<span class="text-slate-400 text-[11px] mr-1">Filtered Short Code${codes.length > 1 ? 's' : ''}:</span>` +
                codes.map(code => `
                    <span class="inline-flex items-center space-x-1.5 px-2 py-0.5 rounded-md bg-cyan-950/80 border border-cyan-700/80 text-cyan-200 font-mono text-[11px]">
                        <span>${escapeHtml(code)}</span>
                        <button type="button" onclick="toggleShortCodeSelection('${scope}', ${jsArg(code)})" class="text-cyan-400 hover:text-white ml-1" title="Remove ${escapeHtml(code)}">&times;</button>
                    </span>
                `).join('') +
                `<button type="button" onclick="clearShortCodeFilter('${scope}')" class="text-[11px] text-slate-400 hover:text-white underline ml-1.5">Show All</button>`;
        }
    }

    const menu = document.getElementById(`${scope}-shortcode-menu`);
    if (menu && !menu.classList.contains('hidden')) {
        renderShortCodeMenuItems(scope);
    }

    if (scope === 'job') {
        if (activeSet.size === 1) {
            const onlyCode = Array.from(activeSet)[0];
            selectedCustomerFilter = allCustomers.find(c => String(c.code).toUpperCase() === onlyCode)?.id || null;
        } else {
            selectedCustomerFilter = null;
        }
        renderCustomerFolderPills();
    }
}

function toggleShortCodeSelection(scope, rawCode) {
    const code = String(rawCode || 'GENERIC').toUpperCase();
    const activeSet = getShortCodeSet(scope);
    if (activeSet.has(code)) {
        activeSet.delete(code);
    } else {
        activeSet.add(code);
    }
    syncShortCodeFilterUI(scope);
    if (scope === 'run') renderRunsTable();
    else filterJobs();
}

function selectOnlyShortCode(scope, rawCode) {
    const code = String(rawCode || 'GENERIC').toUpperCase();
    const activeSet = getShortCodeSet(scope);
    activeSet.clear();
    activeSet.add(code);
    syncShortCodeFilterUI(scope);
    if (scope === 'run') renderRunsTable();
    else filterJobs();
}

function selectAllShortCodes(scope) {
    const activeSet = getShortCodeSet(scope);
    getAvailableShortCodes().forEach(item => activeSet.add(item.code));
    syncShortCodeFilterUI(scope);
    if (scope === 'run') renderRunsTable();
    else filterJobs();
}

function clearShortCodeFilter(scope) {
    const activeSet = getShortCodeSet(scope);
    activeSet.clear();
    syncShortCodeFilterUI(scope);
    if (scope === 'run') renderRunsTable();
    else filterJobs();
}

function renderCustomerFolderPills() {
    const container = document.getElementById('customer-folder-pills');
    if (!container) return;

    const allActive = selectedJobShortCodes.size === 0;
    let html = `
        <button onclick="clearShortCodeFilter('job')" class="px-3 py-1 rounded-lg transition font-medium ${
            allActive ? 'bg-indigo-600 text-white shadow-sm' : 'bg-slate-900 text-slate-300 hover:bg-slate-700 border border-slate-700/70'
        }">
            <i aria-hidden="true" class="fa-solid fa-layer-group mr-1"></i> All Folders
        </button>
    `;

    allCustomers.forEach(c => {
        const code = String(c.code || 'GENERIC').toUpperCase();
        const active = selectedJobShortCodes.has(code);
        const icon = active
            ? 'fa-check text-cyan-200'
            : (c.is_generic ? 'fa-screwdriver-wrench text-amber-400' : 'fa-folder text-cyan-400');
        const pausedTag = c.is_paused ? ' <span class="text-[10px] text-rose-400">(PAUSED)</span>' : '';
        html += `
            <button onclick="toggleShortCodeSelection('job', ${jsArg(code)})" title="${escapeHtml(c.name)} (${escapeHtml(code)}) — click to toggle filter" class="px-2.5 py-1 rounded-lg transition font-medium flex items-center space-x-1.5 ${
                active ? 'bg-cyan-700 text-white border border-cyan-400 shadow-sm' : 'bg-slate-900 text-slate-300 hover:bg-slate-700 border border-slate-700/70'
            }">
                <i aria-hidden="true" class="fa-solid ${icon} text-[11px]"></i>
                <span class="font-mono text-[11px] ${active ? 'text-cyan-100 font-bold' : 'text-cyan-400'}">[${escapeHtml(code)}]</span>
                <span>${escapeHtml(c.name)}</span>
                <span class="text-[10px] px-1.5 py-0.2 rounded bg-black/40 text-slate-300">${c.job_count}</span>
                ${pausedTag}
            </button>
        `;
    });
    container.innerHTML = html;
}

function selectCustomerFilter(custId) {
    selectedJobShortCodes.clear();
    if (custId !== null && custId !== undefined) {
        const c = allCustomers.find(x => x.id === custId);
        if (c && c.code) {
            selectedJobShortCodes.add(String(c.code).toUpperCase());
        }
    }
    syncShortCodeFilterUI('job');
    filterJobs();
}

function populateQueueFilterDropdown() {
    const sel = document.getElementById('job-queue-filter');
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = '<option value="">All Batch Queues</option>' + allQueues.map(q =>
        `<option value="${escapeHtml(q.name)}">${escapeHtml(q.name)} (${q.max_concurrency === 1 ? 'Single-Thread' : q.max_concurrency + ' Threads'})</option>`
    ).join('');
    sel.value = prev;
}

async function loadJobs(showLoading = true) {
    const tbody = document.getElementById('jobs-table-body');
    if (showLoading && allJobs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-8 text-center text-slate-400"><i aria-hidden="true" class="fa-solid fa-spinner fa-spin mr-2"></i> Loading jobs...</td></tr>`;
    }

    try {
        const res = await apiFetch('/api/jobs');
        if (res.status === 401) {
            tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-8 text-center text-amber-400">Authentication required. Click the user shield button in the navbar to sign in.</td></tr>`;
            return;
        }
        if (!res.ok) {
            // Keep the last good list: an error body ({detail: ...}) is not an array and would break every table.
            console.error('Loading jobs failed: HTTP ' + res.status);
            return;
        }
        const jobsPayload = await res.json();
        if (!Array.isArray(jobsPayload)) return;
        allJobs = jobsPayload;
        syncShortCodeFilterUI('job');
        filterJobs();
    } catch (e) {
        console.error('Error loading jobs:', e);
    }
}

function sortJobsBy(field) {
    if (jobSortField === field) {
        jobSortDir = jobSortDir === 'asc' ? 'desc' : 'asc';
    } else {
        jobSortField = field;
        jobSortDir = 'asc';
    }
    updateJobSortIcons();
    filterJobs();
}

function updateJobSortIcons() {
    const fields = ['code', 'name', 'type_target', 'queue', 'schedule', 'next_run', 'status'];
    fields.forEach(f => {
        const icon = document.getElementById(`job-sort-icon-${f}`);
        if (!icon) return;
        if (jobSortField === f) {
            icon.className = `fa-solid ${jobSortDir === 'asc' ? 'fa-sort-up' : 'fa-sort-down'} sort-icon ml-1 text-indigo-400`;
        } else {
            icon.className = 'fa-solid fa-sort sort-icon ml-1 text-slate-400';
        }
        const th = icon.closest('th');
        if (th) th.setAttribute('aria-sort', jobSortField === f ? (jobSortDir === 'asc' ? 'ascending' : 'descending') : 'none');
    });
}

function sortJobsList(jobs) {
    if (!jobSortField) return jobs;
    const dir = jobSortDir === 'asc' ? 1 : -1;
    const statusPriority = {
        running: 1,
        queued: 2,
        failed: 3,
        timeout: 4,
        missed: 5,
        success: 6,
        idle: 7,
        paused: 8
    };

    return [...jobs].sort((a, b) => {
        let cmp = 0;
        if (jobSortField === 'code') {
            cmp = getJobShortCode(a).localeCompare(getJobShortCode(b), undefined, { sensitivity: 'base' });
        } else if (jobSortField === 'name') {
            cmp = (a.name || '').localeCompare(b.name || '', undefined, { sensitivity: 'base' });
        } else if (jobSortField === 'type_target') {
            const ka = `${a.script_type || ''}|${a.effective_server || 'localhost'}`;
            const kb = `${b.script_type || ''}|${b.effective_server || 'localhost'}`;
            cmp = ka.localeCompare(kb, undefined, { sensitivity: 'base' });
        } else if (jobSortField === 'queue') {
            cmp = (a.effective_queue_name || 'Default').localeCompare(b.effective_queue_name || 'Default', undefined, { sensitivity: 'base' });
        } else if (jobSortField === 'schedule') {
            const ka = `${a.schedule_type || ''}|${a.schedule_value || ''}|${a.allowed_days || ''}`;
            const kb = `${b.schedule_type || ''}|${b.schedule_value || ''}|${b.allowed_days || ''}`;
            cmp = ka.localeCompare(kb, undefined, { sensitivity: 'base' });
        } else if (jobSortField === 'next_run') {
            const ta = a.next_run_at ? serverDate(a.next_run_at).getTime() : null;
            const tb = b.next_run_at ? serverDate(b.next_run_at).getTime() : null;
            if (ta === null && tb === null) cmp = 0;
            else if (ta === null) return 1; // keep unscheduled/paused at bottom
            else if (tb === null) return -1;
            else cmp = ta - tb;
        } else if (jobSortField === 'status') {
            const sa = statusPriority[getJobEffectiveStatus(a)] || 99;
            const sb = statusPriority[getJobEffectiveStatus(b)] || 99;
            cmp = sa - sb;
        }
        if (cmp === 0) {
            cmp = (a.name || '').localeCompare(b.name || '', undefined, { sensitivity: 'base' });
        }
        return cmp * dir;
    });
}

function filterJobs() {
    const q = (document.getElementById('job-search')?.value || '').trim().toLowerCase();
    const qFilter = document.getElementById('job-queue-filter')?.value || '';
    const statusFilter = document.getElementById('job-status-filter')?.value || '';

    const filtered = allJobs.filter(j => {
        const shortCode = getJobShortCode(j);
        const custName = getJobCustomerName(j);
        const effStatus = getJobEffectiveStatus(j);

        if (selectedJobShortCodes.size > 0 && !selectedJobShortCodes.has(shortCode)) return false;
        if (qFilter && (j.effective_queue_name || '') !== qFilter) return false;

        if (statusFilter) {
            if (statusFilter === 'enabled' && !j.is_enabled) return false;
            else if (statusFilter === 'paused' && j.is_enabled) return false;
            else if (statusFilter === 'failed' && !['failed', 'timeout', 'missed'].includes(effStatus)) return false;
            else if (['running', 'queued', 'success'].includes(statusFilter) && effStatus !== statusFilter) return false;
        }

        if (!q) return true;
        return (
            j.name.toLowerCase().includes(q) ||
            shortCode.toLowerCase().includes(q) ||
            custName.toLowerCase().includes(q) ||
            (j.description && j.description.toLowerCase().includes(q)) ||
            j.script_type.toLowerCase().includes(q) ||
            (j.effective_server && j.effective_server.toLowerCase().includes(q)) ||
            (j.effective_queue_name && j.effective_queue_name.toLowerCase().includes(q)) ||
            (j.script_path && j.script_path.toLowerCase().includes(q))
        );
    });
    renderJobsTable(sortJobsList(filtered));
}

function parsePromptSchema(raw) {
    if (!raw) return [];
    try {
        const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
        return Array.isArray(parsed) ? parsed : [];
    } catch (e) {
        return [];
    }
}

function parseOptionalNonNegativeInt(rawVal) {
    if (rawVal === null || rawVal === undefined) return null;
    const trimmed = String(rawVal).trim();
    if (trimmed === '') return null;
    const parsed = parseInt(trimmed, 10);
    if (Number.isNaN(parsed) || parsed < 0) return null;
    return parsed;
}

function formatRetentionLabel(days, maxRuns) {
    const dStr = (days === 0) ? 'Unlimited days' : `${days}d`;
    const rStr = (maxRuns === 0) ? 'Unlimited runs' : `${maxRuns} runs`;
    if (days === 0 && maxRuns === 0) return 'Unlimited';
    return `${dStr} / ${rStr}`;
}

function renderJobsTable(jobs) {
    const tbody = document.getElementById('jobs-table-body');
    if (!jobs || jobs.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8" class="px-5 py-8 text-center text-slate-400">No jobs match the current Short Code or filter selection.</td></tr>`;
        return;
    }

    tbody.innerHTML = jobs.map(job => {
        const shortCode = getJobShortCode(job);
        const custName = getJobCustomerName(job);
        const effStatus = getJobEffectiveStatus(job);
        const codeSelected = selectedJobShortCodes.has(shortCode);

        const typeColors = {
            powershell: 'bg-blue-900/60 text-blue-300 border-blue-700',
            batch: 'bg-amber-900/60 text-amber-300 border-amber-700',
            python: 'bg-emerald-900/60 text-emerald-300 border-emerald-700',
            bash: 'bg-cyan-900/60 text-cyan-300 border-cyan-700',
            perl: 'bg-fuchsia-900/60 text-fuchsia-300 border-fuchsia-700',
            shell: 'bg-purple-900/60 text-purple-300 border-purple-700'
        };
        const badgeClass = typeColors[job.script_type.toLowerCase()] || 'bg-slate-700 text-slate-300';

        const statusColors = {
            queued: 'bg-purple-900/60 text-purple-300 border-purple-700',
            running: 'bg-amber-900/60 text-amber-300 border-amber-700 animate-pulse',
            success: 'bg-emerald-900/60 text-emerald-300 border-emerald-700',
            failed: 'bg-rose-900/60 text-rose-300 border-rose-700',
            timeout: 'bg-orange-900/60 text-orange-300 border-orange-700',
            cancelled: 'bg-slate-700 text-rose-300 border-rose-800/80',
            skipped: 'bg-amber-950/70 text-amber-200 border-amber-800/70',
            missed: 'bg-rose-950 text-rose-300 border-rose-800',
            paused: 'bg-slate-800 text-amber-300/90 border-amber-800/70',
            idle: 'bg-slate-800 text-slate-400 border-slate-700'
        };
        const statusLabels = {
            queued: 'WAITING (QUEUED)',
            running: 'RUNNING',
            success: 'SUCCESS',
            failed: 'FAILED',
            timeout: 'TIMEOUT',
            cancelled: 'CANCELLED',
            skipped: 'SKIPPED',
            missed: 'MISSED',
            paused: 'PAUSED',
            idle: 'IDLE'
        };
        const statusClasses = `px-2 py-0.5 rounded border text-[10px] font-semibold whitespace-nowrap ${statusColors[effStatus] || 'bg-slate-700 text-slate-300'}`;
        const statusText = statusLabels[effStatus] || effStatus.toUpperCase();
        // Clicking the status opens the log of the current run (live) or of the most recent run.
        const statusBadge = (job.latest_run && job.latest_run.id)
            ? `<button type="button" onclick="viewRunLog(${job.latest_run.id})" class="${statusClasses} hover:brightness-125 cursor-pointer underline decoration-dotted underline-offset-2" title="Click to view the ${(effStatus === 'running' || effStatus === 'queued') ? 'live log of the current run' : 'log of the last run'} (Run #${job.latest_run.id})" aria-label="${escapeHtml(statusText)} - view log of run ${job.latest_run.id}">${statusText}</button>`
            : `<span class="${statusClasses}">${statusText}</span>`;

        const prompts = parsePromptSchema(job.parameters_schema);
        const promptBadge = prompts.length > 0
            ? `<span class="text-[10px] bg-amber-950 text-amber-300 border border-amber-800 px-1.5 py-0.5 rounded" title="Prompts user for ${prompts.length} parameter(s) when run"><i aria-hidden="true" class="fa-solid fa-sliders mr-0.5"></i>Prompt</span>`
            : '';

        const custObj = allCustomers.find(c => c.id === job.customer_id);
        const effectiveAlertEmail = job.effective_alert_email || job.alert_email || (custObj && custObj.alert_email) || '';
        const alertSource = job.alert_email ? 'Job Override' : (effectiveAlertEmail ? 'Client Fallback' : '');
        const alertBadge = effectiveAlertEmail
            ? `<button type="button" onclick="testJobAlertEmail(${job.id})" class="text-[10px] ${
                job.alert_email ? 'bg-rose-950/80 text-rose-300 border-rose-800' : 'bg-slate-800 text-cyan-300 border-slate-700'
              } hover:border-rose-400 border px-1.5 py-0.5 rounded transition inline-flex items-center" title="Error Alert Email (${escapeHtml(alertSource)}): ${escapeHtml(effectiveAlertEmail)} — click to test"><i aria-hidden="true" class="fa-regular fa-envelope mr-1"></i>${job.alert_email ? 'Job Email' : 'Client Email'}</button>`
            : '';

        const effectiveAlertSms = job.effective_alert_sms || job.alert_sms || (custObj && custObj.alert_sms) || '';
        const smsSource = job.alert_sms ? 'Job Override' : (effectiveAlertSms ? 'Client Fallback' : '');
        const smsBadge = effectiveAlertSms
            ? `<button type="button" onclick="testJobAlertSms(${job.id})" class="text-[10px] ${
                job.alert_sms ? 'bg-emerald-950/80 text-emerald-300 border-emerald-800' : 'bg-slate-800 text-teal-300 border-slate-700'
              } hover:border-emerald-400 border px-1.5 py-0.5 rounded transition inline-flex items-center" title="Error Alert SMS (${escapeHtml(smsSource)}): ${escapeHtml(effectiveAlertSms)} — click to test"><i aria-hidden="true" class="fa-solid fa-comment-sms mr-1"></i>${job.alert_sms ? 'Job SMS' : 'Client SMS'}</button>`
            : '';

        const retentionBadge = job.log_retention_source === 'job'
            ? `<span class="text-[10px] bg-slate-900 text-cyan-300 border border-cyan-900/80 px-1.5 py-0.5 rounded font-mono inline-flex items-center" title="Job-Level Log Retention Override: ${escapeHtml(formatRetentionLabel(job.effective_log_retention_days ?? 30, job.effective_log_retention_max_runs ?? 200))}"><i aria-hidden="true" class="fa-solid fa-recycle mr-1 text-[9px]"></i>${escapeHtml(formatRetentionLabel(job.effective_log_retention_days ?? 30, job.effective_log_retention_max_runs ?? 200))}</span>`
            : '';

        const succNames = job.on_success_job_names || [];
        const failNames = job.on_failure_job_names || [];
        const dagBadge = (succNames.length || failNames.length)
            ? `<span class="text-[10px] bg-indigo-950/80 text-indigo-300 border border-indigo-800 px-1.5 py-0.5 rounded inline-flex items-center" title="Workflow Chain — On Success: ${escapeHtml(succNames.join(', ') || 'None')} | On Failure: ${escapeHtml(failNames.join(', ') || 'None')}"><i aria-hidden="true" class="fa-solid fa-diagram-project mr-1 text-[9px]"></i>+${succNames.length + failNames.length} Chain</span>`
            : '';

        const slaParts = [];
        if (job.sla_max_duration_seconds) slaParts.push(`>${job.sla_max_duration_seconds}s`);
        if (job.sla_deadline_time) slaParts.push(`by ${job.sla_deadline_time}`);
        const slaBadge = slaParts.length
            ? `<span class="text-[10px] bg-amber-950/80 text-amber-300 border border-amber-800/80 px-1.5 py-0.5 rounded font-mono inline-flex items-center" title="SLA Watchdog: ${escapeHtml(slaParts.join(' & '))}"><i aria-hidden="true" class="fa-solid fa-stopwatch mr-1 text-[9px]"></i>SLA ${escapeHtml(slaParts.join(' '))}</span>`
            : '';

        const isActiveExecution = effStatus === 'running' || effStatus === 'queued';

        const qObj = allQueues.find(q => q.name === job.effective_queue_name);
        const isSerial = qObj && qObj.max_concurrency === 1;
        const queueBadge = `
            <span class="px-2 py-0.5 rounded border text-[11px] font-medium inline-flex items-center ${
                isSerial ? 'bg-amber-950/50 text-amber-300 border-amber-800/70' : 'bg-purple-950/50 text-purple-300 border-purple-800/70'
            }">
                <i aria-hidden="true" class="fa-solid ${isSerial ? 'fa-arrow-down-1-9' : 'fa-Timeline fa-arrows-split-up-and-left'} mr-1 text-[10px]"></i>
                ${escapeHtml(job.effective_queue_name || 'Default')}
            </span>
        `;

        // Schedule & Days formatting
        let schedText = '<span class="text-slate-400">Manual</span>';
        if (job.schedule_type === 'file_watch' || job.watch_folder) {
            schedText = `
                <div class="text-cyan-300 font-medium flex items-center">
                    <i aria-hidden="true" class="fa-solid fa-folder-open mr-1.5 text-cyan-400"></i> Watch: ${escapeHtml(job.watch_pattern || '*.*')}
                </div>
                <div class="text-[10px] text-slate-400 font-mono truncate max-w-[160px]" title="${escapeHtml(job.watch_folder || 'Customer Default')}">
                    ${escapeHtml(job.watch_folder || '(Customer Default Watch)')}
                </div>
            `;
        } else if (job.schedule_type === 'daily') {
            schedText = `<span class="text-indigo-300 font-medium"><i aria-hidden="true" class="fa-regular fa-clock mr-1"></i> Daily @ ${escapeHtml(job.schedule_value || '')}</span>`;
        } else if (job.schedule_type === 'cron') {
            schedText = `<span class="text-indigo-300 font-mono">Cron: ${escapeHtml(job.schedule_value || '')}</span>`;
        } else if (job.schedule_type === 'interval') {
            const val = job.schedule_value || '';
            let label = `Every ${val}s`;
            if (val.endsWith('m')) label = `Every ${val.replace('m', '')} mins`;
            else if (val.endsWith('h')) label = `Every ${val.replace('h', '')} hours`;
            else if (val.endsWith('d')) label = `Every ${val.replace('d', '')} days`;
            schedText = `<span class="text-emerald-300 font-medium"><i aria-hidden="true" class="fa-solid fa-repeat mr-1"></i> ${label}</span>`;
        }

        let dayTags = '';
        if (job.allowed_days) {
            const dLabel = job.allowed_days === 'mon,tue,wed,thu,fri' ? 'M–F' : job.allowed_days.toUpperCase();
            dayTags += `<span class="px-1.5 py-0.2 rounded bg-slate-700 text-slate-200 text-[10px] font-mono mr-1">${escapeHtml(dLabel)}</span>`;
        }
        if (job.holiday_calendar_id && job.holiday_behavior !== 'ignore') {
            dayTags += `<span class="px-1.5 py-0.2 rounded bg-rose-950 text-rose-300 border border-rose-800 text-[10px]" title="Holiday Calendar Active (${escapeHtml(job.holiday_behavior)})"><i aria-hidden="true" class="fa-solid fa-calendar-xmark mr-0.5"></i>Hol</span>`;
        }

        const nextRun = job.next_run_at
            ? serverDate(job.next_run_at).toLocaleString([],{ month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
            : (job.schedule_type === 'file_watch' ? '<span class="text-cyan-400 text-[11px]">File Drop</span>' : '-');

        const serverStr = job.effective_server || 'localhost';
        const isRemote = serverStr.toLowerCase() !== 'localhost' && serverStr !== '127.0.0.1';
        const dimCls = job.is_enabled ? '' : 'opacity-65';

        return `
            <tr class="hover:bg-slate-800/70 transition">
                <td class="px-3 py-2.5 whitespace-nowrap ${dimCls}">
                    <button type="button" onclick="toggleShortCodeSelection('job', ${jsArg(shortCode)})" title="${escapeHtml(custName)} — click to filter by ${escapeHtml(shortCode)}" class="px-2.5 py-1 rounded-md border font-mono text-xs font-bold tracking-wide transition inline-flex items-center ${
                        codeSelected ? 'bg-cyan-700 text-white border-cyan-400' : 'bg-cyan-950/60 hover:bg-cyan-900/70 text-cyan-300 border-cyan-800/80'
                    }">
                        ${escapeHtml(shortCode)}
                    </button>
                </td>
                <td class="px-3 py-2.5 ${dimCls}">
                    <div class="font-semibold text-slate-100 flex items-center flex-wrap gap-1.5">
                        <button type="button" onclick="editJob(${job.id})" class="hover:text-indigo-300 hover:underline text-left font-semibold transition max-w-[230px] truncate" title="${escapeHtml(job.name)} — click to view or edit job">${escapeHtml(job.name)}</button>
                        ${!job.is_enabled ? '<span class="text-[10px] bg-amber-950 text-amber-300 border border-amber-700 px-1.5 py-0.5 rounded">PAUSED</span>' : ''}
                        ${promptBadge}
                        ${alertBadge}
                        ${smsBadge}
                        ${retentionBadge}
                        ${dagBadge}
                        ${slaBadge}
                    </div>
                    <div class="text-[11px] text-slate-400 flex items-center space-x-2 mt-0.5">
                        <span class="text-slate-300/90 truncate max-w-[155px]" title="${escapeHtml(custName)}">${escapeHtml(custName)}</span>
                        <span class="text-slate-600">&bull;</span>
                        <span class="truncate max-w-[180px]" title="${escapeHtml(job.script_path ? 'Disk: ' + job.script_path : 'Inline DB Script')}">${escapeHtml(job.script_path ? 'Disk: ' + job.script_path : 'Inline DB Script')}</span>
                    </div>
                </td>
                <td class="px-3 py-2.5 ${dimCls}">
                    <span class="px-2 py-0.5 rounded border text-[10px] font-medium uppercase ${badgeClass}">${escapeHtml(job.script_type)}</span>
                    <div class="text-[11px] mt-1 font-mono truncate max-w-[170px] ${isRemote ? 'text-amber-300' : 'text-slate-400'}" title="${escapeHtml(serverStr)}">
                        <i aria-hidden="true" class="fa-solid ${isRemote ? 'fa-network-wired' : 'fa-desktop'} mr-1 text-[10px]"></i>${escapeHtml(serverStr)}
                    </div>
                </td>
                <td class="px-3 py-2.5 text-xs whitespace-nowrap ${dimCls}">${queueBadge}</td>
                <td class="px-3 py-2.5 text-xs text-slate-300 space-y-1 ${dimCls}">
                    <div>${schedText}</div>
                    ${dayTags ? `<div>${dayTags}</div>` : ''}
                </td>
                <td class="px-3 py-2.5 text-xs text-slate-400 whitespace-nowrap ${dimCls}">${nextRun}</td>
                <td class="px-3 py-2.5 whitespace-nowrap ${dimCls}">${statusBadge}</td>
                <td class="sticky-actions-td px-3 py-2.5 text-right whitespace-nowrap space-x-1">
                    ${isActiveExecution ? `
                    <button onclick="cancelJobFromRow(${job.id})" title="Stop / Cancel Active Run" class="px-2 py-1 rounded-lg bg-rose-700 hover:bg-rose-600 text-white text-xs font-semibold transition">
                        <i aria-hidden="true" class="fa-solid fa-stop"></i> Stop
                    </button>
                    ${job.latest_run ? `<button onclick="viewRunLog(${job.latest_run.id})" title="Open Live Streaming Console" class="px-2 py-1 rounded-lg bg-slate-700 hover:bg-slate-600 text-emerald-300 text-xs transition"><i aria-hidden="true" class="fa-solid fa-terminal"></i> Live</button>` : ''}
                    ` : `
                    <button onclick="onRunButtonClick(${job.id})" title="Run Job" class="px-2 py-1 rounded-lg bg-emerald-700/70 hover:bg-emerald-600 text-emerald-100 text-xs transition">
                        <i aria-hidden="true" class="fa-solid fa-play"></i> Run
                    </button>
                    `}
                    <button onclick="toggleJob(${job.id})" title="${job.is_enabled ? 'Pause Job' : 'Resume Job'}" class="p-1.5 rounded-lg bg-slate-700 hover:bg-slate-600 text-amber-300 text-xs transition">
                        <i aria-hidden="true" class="fa-solid ${job.is_enabled ? 'fa-pause' : 'fa-play'}"></i>
                    </button>
                    <button onclick="editJob(${job.id})" title="Edit Job" class="px-2 py-1 rounded-lg bg-indigo-900/70 hover:bg-indigo-700 text-indigo-200 text-xs transition">
                        <i aria-hidden="true" class="fa-solid fa-pen-to-square mr-1"></i>Edit
                    </button>
                    <button onclick="openJobHistory(${job.id})" title="Version history (v${Number(job.version) || 1})" aria-label="Version history" class="p-1.5 rounded-lg bg-slate-700 hover:bg-slate-600 text-cyan-200 text-xs transition">
                        <i aria-hidden="true" class="fa-solid fa-clock-rotate-left"></i>
                    </button>
                    <button onclick="deleteJob(${job.id}, ${jsArg(job.name)})" title="Delete Job" class="p-1.5 rounded-lg bg-rose-900/60 hover:bg-rose-700 text-rose-200 text-xs transition">
                        <i aria-hidden="true" class="fa-solid fa-trash"></i>
                    </button>
                </td>
            </tr>
        `;
    }).join('');
}

// =============================================================================
// 2. INTERACTIVE RUNTIME PROMPT PARAMETERS & JOB EXECUTION
// =============================================================================
function onRunButtonClick(jobId) {
    const job = allJobs.find(j => j.id === jobId);
    if (!job) return;
    const prompts = parsePromptSchema(job.parameters_schema);
    if (prompts.length > 0) {
        openRunPromptModal(job, prompts);
    } else {
        executeTriggerJob(jobId, null);
    }
}

function openRunPromptModal(job, prompts) {
    document.getElementById('run-prompt-job-id').value = job.id;
    document.getElementById('run-prompt-job-label').innerHTML = `Job <b class="text-white">${escapeHtml(job.name)}</b> requires the following runtime input parameters:`;
    const container = document.getElementById('run-prompt-fields');

    container.innerHTML = prompts.map((p, idx) => {
        const pName = escapeHtml(p.name);
        const pLabel = escapeHtml(p.label || p.name);
        const pDef = escapeHtml(p.default !== undefined && p.default !== null ? String(p.default) : '');
        const reqAttr = p.required ? 'required' : '';
        const reqStar = p.required ? ' *' : '';

        if (p.type === 'select' && Array.isArray(p.options)) {
            const opts = p.options.map(o => `<option value="${escapeHtml(o)}" ${o === p.default ? 'selected' : ''}>${escapeHtml(o)}</option>`).join('');
            return `
                <div>
                    <label class="block text-slate-300 font-medium mb-1">${pLabel}${reqStar} <code class="text-[10px] text-amber-400">({{${pName}}})</code></label>
                    <select data-param-name="${pName}" ${reqAttr} class="prompt-runtime-input w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-slate-200">${opts}</select>
                </div>
            `;
        }
        const inputType = p.type === 'date' ? 'date' : (p.type === 'number' ? 'number' : 'text');
        return `
            <div>
                <label class="block text-slate-300 font-medium mb-1">${pLabel}${reqStar} <code class="text-[10px] text-amber-400">({{${pName}}})</code></label>
                <input type="${inputType}" data-param-name="${pName}" value="${pDef}" ${reqAttr} class="prompt-runtime-input w-full bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-slate-200 font-mono">
            </div>
        `;
    }).join('');

    document.getElementById('run-prompt-modal').classList.remove('hidden');
}

function closeRunPromptModal() {
    document.getElementById('run-prompt-modal').classList.add('hidden');
}

async function submitRunWithPrompts(e) {
    e.preventDefault();
    const jobId = parseInt(document.getElementById('run-prompt-job-id').value);
    const params = {};
    document.querySelectorAll('.prompt-runtime-input').forEach(el => {
        params[el.getAttribute('data-param-name')] = el.value;
    });
    closeRunPromptModal();
    await executeTriggerJob(jobId, params);
}

async function executeTriggerJob(jobId, runtimeParams) {
    try {
        const body = runtimeParams ? JSON.stringify({ runtime_params: runtimeParams }) : JSON.stringify({});
        const res = await apiFetch(`/api/jobs/${jobId}/run`, { method: 'POST', body });
        if (res.ok) {
            loadJobs(false);
            setTimeout(() => { loadJobs(false); loadRuns(false); checkStatus(); }, 900);
        } else {
            const err = await res.json();
            alert('Trigger error: ' + (err.detail || res.statusText));
        }
    } catch (e) {
        alert('Error triggering job: ' + e);
    }
}

async function scanMissedJobs() {
    const res = await apiFetch('/api/jobs/check-misfires', { method: 'POST' });
    if (!res.ok) {
        const err = await res.json();
        alert('Error: ' + (err.detail || res.statusText));
        return;
    }
    const data = await res.json();
    alert(`Downtime Recovery Scan Complete:\n• Catch-up jobs triggered: ${data.recovered}\n• Missed runs logged: ${data.missed_logged}`);
    loadJobs(false);
    loadRuns(false);
    checkStatus();
}

async function toggleJob(jobId) {
    const res = await apiFetch(`/api/jobs/${jobId}/toggle`, { method: 'POST' });
    if (!res.ok) {
        const err = await res.json();
        alert('Action denied: ' + (err.detail || res.statusText));
        return;
    }
    loadJobs(false);
    checkStatus();
}

async function cancelJobFromRow(jobId) {
    const job = allJobs.find(j => j.id === jobId);
    if (!confirm(`Stop / cancel active execution for "${job ? job.name : 'Job #' + jobId}"?`)) return;
    const res = await apiFetch(`/api/jobs/${jobId}/cancel`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) {
        alert('Cancel error: ' + (data.detail || res.statusText));
        return;
    }
    loadJobs(false);
    loadRuns(false);
    checkStatus();
}

async function deleteJob(jobId, name) {
    if (!confirm(`Delete job "${name}" and its execution history?`)) return;
    const res = await apiFetch(`/api/jobs/${jobId}`, { method: 'DELETE' });
    if (!res.ok) {
        const err = await res.json();
        alert('Delete failed: ' + (err.detail || res.statusText));
        return;
    }
    await notifyIfPendingApproval(res);
    loadReferenceData();
    loadJobs();
    checkStatus();
}

// =============================================================================
// 2b. JOB VERSION HISTORY & CHANGE APPROVAL
// =============================================================================
let changePolicy = { approval_required: false, can_approve: false, pending_count: 0, pending_for_me_to_review: 0 };

// When "changes need approval" is on, the server answers 202 and saves the change as a request instead.
async function notifyIfPendingApproval(res) {
    if (res.status !== 202) return false;
    let body = {};
    try { body = await res.json(); } catch (e) {}
    alert(`Saved as change request #${body.change_request_id || '?'}.\n\nNothing has changed yet: it takes effect when a different person with approval rights approves it.`);
    loadChangePolicy();
    return true;
}

async function loadChangePolicy() {
    const banner = document.getElementById('job-approval-banner');
    if (!banner) return;
    try {
        const res = await apiFetch('/api/job-changes/policy');
        if (!res.ok) { banner.classList.add('hidden'); return; }
        changePolicy = await res.json();
    } catch (e) { return; }
    const n = changePolicy.pending_count || 0;
    if (!n) { banner.classList.add('hidden'); return; }
    const mine = changePolicy.pending_for_me_to_review || 0;
    document.getElementById('job-approval-banner-text').textContent =
        `${n} job change${n === 1 ? '' : 's'} waiting for approval` +
        (changePolicy.can_approve ? ` (${mine} you can review)` : '') + '.';
    banner.classList.remove('hidden');
}

function openJobChangesModal(title) {
    document.getElementById('job-changes-title').textContent = title;
    document.getElementById('job-changes-body').innerHTML = '<div class="py-6 text-center text-slate-400">Loading...</div>';
    document.getElementById('job-changes-modal').classList.remove('hidden');
}

function closeJobChangesModal() {
    document.getElementById('job-changes-modal').classList.add('hidden');
}

function changeValueText(value) {
    if (value === null || value === undefined || value === '') return '(empty)';
    return typeof value === 'string' ? value : JSON.stringify(value);
}

function renderFieldChanges(changes) {
    if (!changes || !changes.length) return '<div class="text-slate-400">No differences to show.</div>';
    return changes.map(c => {
        let body;
        if (c.line_diff && c.line_diff.length) {
            body = '<pre tabindex="0" class="bg-black/70 rounded p-2 overflow-x-auto font-mono text-[11px] leading-snug">' + c.line_diff.map(line => {
                const cls = line.startsWith('+') && !line.startsWith('+++') ? 'text-emerald-300'
                    : line.startsWith('-') && !line.startsWith('---') ? 'text-rose-300'
                    : line.startsWith('@@') ? 'text-cyan-400' : 'text-slate-400';
                return `<span class="${cls}">${escapeHtml(line) || ' '}</span>`;
            }).join('\n') + '</pre>';
        } else {
            body = `<div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <div><div class="text-[10px] uppercase text-slate-400">Before</div><pre class="bg-black/60 rounded p-2 whitespace-pre-wrap break-all font-mono text-[11px] text-rose-200 max-h-40 overflow-y-auto">${escapeHtml(changeValueText(c.before))}</pre></div>
                <div><div class="text-[10px] uppercase text-slate-400">After</div><pre class="bg-black/60 rounded p-2 whitespace-pre-wrap break-all font-mono text-[11px] text-emerald-200 max-h-40 overflow-y-auto">${escapeHtml(changeValueText(c.after))}</pre></div>
            </div>`;
        }
        return `<div class="border border-slate-700 rounded-lg p-2 space-y-1"><div class="font-semibold text-indigo-300 font-mono">${escapeHtml(c.field)}</div>${body}</div>`;
    }).join('');
}

function changeWhen(value) {
    return value ? escapeHtml(serverDate(value).toLocaleString()) : '';
}

async function changeErrorText(res) {
    try {
        const err = await res.json();
        return typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail || err);
    } catch (e) { return `HTTP ${res.status}`; }
}

// ---- Version history ------------------------------------------------------------
async function openJobHistory(jobId) {
    openJobChangesModal('Version history');
    const body = document.getElementById('job-changes-body');
    const res = await apiFetch(`/api/job-changes/jobs/${jobId}/versions`);
    if (!res.ok) { body.innerHTML = `<div class="text-rose-300">${escapeHtml(await changeErrorText(res))}</div>`; return; }
    const data = await res.json();
    document.getElementById('job-changes-title').textContent = `Version history: ${data.job_name}`;
    body.innerHTML = `
        <div class="text-slate-400">Every change to this job is kept here with who made it${changePolicy.approval_required ? ' and who approved it' : ''}. Each run records the version it used.</div>
        <table class="w-full text-left">
            <thead class="text-[10px] uppercase text-slate-400 border-b border-slate-700"><tr>
                <th scope="col" class="py-1.5 pr-2">Version</th><th scope="col" class="pr-2">When</th><th scope="col" class="pr-2">Change</th>
                <th scope="col" class="pr-2">By</th><th scope="col" class="pr-2">Approved by</th><th scope="col" class="pr-2">Runs</th><th scope="col"></th>
            </tr></thead>
            <tbody class="divide-y divide-slate-700/60">
            ${data.versions.map(v => `
                <tr>
                    <td class="py-1.5 pr-2 font-semibold text-white">v${v.version}${v.version === data.current_version ? ' <span class="text-[10px] text-emerald-300">(current)</span>' : ''}</td>
                    <td class="pr-2 whitespace-nowrap">${changeWhen(v.created_at)}</td>
                    <td class="pr-2">${escapeHtml(v.action)}${v.action === 'updated' || v.action === 'restored' ? `<div class="text-[10px] text-slate-400 font-mono">${escapeHtml((v.changed_fields || []).join(', '))}</div>` : ''}${v.note ? `<div class="text-[10px] text-slate-400">${escapeHtml(v.note)}</div>` : ''}</td>
                    <td class="pr-2">${escapeHtml(v.author || '')}</td>
                    <td class="pr-2">${escapeHtml(v.approved_by || '')}</td>
                    <td class="pr-2">${v.runs || 0}</td>
                    <td class="text-right whitespace-nowrap">
                        <button type="button" onclick="viewJobVersion(${data.job_id}, ${v.version})" class="px-2 py-0.5 rounded bg-slate-700 hover:bg-slate-600 text-slate-200">View</button>
                        ${data.exists && v.version !== data.current_version && v.action !== 'deleted' ? `<button type="button" onclick="restoreJobVersion(${data.job_id}, ${v.version})" class="px-2 py-0.5 rounded bg-indigo-800 hover:bg-indigo-700 text-indigo-100 ml-1">Restore</button>` : ''}
                    </td>
                </tr>`).join('')}
            </tbody>
        </table>
        <div id="job-version-detail"></div>`;
}

async function viewJobVersion(jobId, version) {
    const box = document.getElementById('job-version-detail');
    if (!box) return;
    box.innerHTML = '<div class="py-3 text-slate-400">Loading...</div>';
    const res = await apiFetch(`/api/job-changes/jobs/${jobId}/versions/${version}`);
    if (!res.ok) { box.innerHTML = `<div class="text-rose-300">${escapeHtml(await changeErrorText(res))}</div>`; return; }
    const v = await res.json();
    box.innerHTML = `
        <div class="border-t border-slate-700 pt-3 space-y-2">
            <div class="font-semibold text-white">Version ${v.version}: what changed</div>
            <div class="text-[10px] text-slate-400 font-mono break-all">Script fingerprint (SHA-256): ${escapeHtml(v.definition_sha256 || '')}</div>
            ${v.action === 'deleted' ? '<div class="text-rose-300">The job was deleted. Its definition at that moment is below.</div>' : renderFieldChanges(v.changes)}
            <details class="border border-slate-700 rounded-lg p-2"><summary class="cursor-pointer text-slate-300">Complete definition at this version</summary>
                <pre tabindex="0" class="mt-2 bg-black/60 rounded p-2 whitespace-pre-wrap break-all font-mono text-[11px] text-slate-300 max-h-72 overflow-y-auto">${escapeHtml(JSON.stringify(v.snapshot, null, 2))}</pre>
            </details>
        </div>`;
    box.scrollIntoView({ block: 'nearest' });
}

async function restoreJobVersion(jobId, version) {
    if (!confirm(`Make version ${version} the current version of this job again?\n\nThis is recorded as a new version; nothing is removed from the history.`)) return;
    const res = await apiFetch(`/api/job-changes/jobs/${jobId}/versions/${version}/restore`, { method: 'POST' });
    if (!res.ok) { alert('Restore failed: ' + await changeErrorText(res)); return; }
    await notifyIfPendingApproval(res);
    await loadJobs();
    openJobHistory(jobId);
}

// ---- Change requests (approval) -------------------------------------------------
async function openChangeRequests() {
    openJobChangesModal('Job changes waiting for approval');
    const body = document.getElementById('job-changes-body');
    const res = await apiFetch('/api/job-changes/requests?limit=100');
    if (!res.ok) { body.innerHTML = `<div class="text-rose-300">${escapeHtml(await changeErrorText(res))}</div>`; return; }
    const rows = await res.json();
    const pending = rows.filter(r => r.status === 'pending');
    const decided = rows.filter(r => r.status !== 'pending').slice(0, 25);
    const row = r => `
        <tr>
            <td class="py-1.5 pr-2 font-semibold text-white">#${r.id}</td>
            <td class="pr-2">${escapeHtml(r.kind)}</td>
            <td class="pr-2">${escapeHtml(r.job_name || '')}${r.fields && r.fields.length ? `<div class="text-[10px] text-slate-400 font-mono">${escapeHtml(r.fields.join(', '))}</div>` : ''}</td>
            <td class="pr-2">${escapeHtml(r.requested_by)}<div class="text-[10px] text-slate-400">${changeWhen(r.requested_at)}</div></td>
            <td class="pr-2">${escapeHtml(r.status)}${r.decided_by ? `<div class="text-[10px] text-slate-400">${escapeHtml(r.decided_by)} ${changeWhen(r.decided_at)}</div>` : ''}</td>
            <td class="text-right"><button type="button" onclick="viewChangeRequest(${r.id})" class="px-2 py-0.5 rounded bg-slate-700 hover:bg-slate-600 text-slate-200">Review</button></td>
        </tr>`;
    const table = list => `<table class="w-full text-left"><thead class="text-[10px] uppercase text-slate-400 border-b border-slate-700"><tr>
        <th scope="col" class="py-1.5 pr-2">Request</th><th scope="col" class="pr-2">Kind</th><th scope="col" class="pr-2">Job</th><th scope="col" class="pr-2">Requested by</th><th scope="col" class="pr-2">Status</th><th scope="col"></th>
        </tr></thead><tbody class="divide-y divide-slate-700/60">${list.map(row).join('')}</tbody></table>`;
    body.innerHTML = `
        <div class="text-slate-400">${changePolicy.approval_required
            ? 'Job changes take effect only after a different person with approval rights approves them. Nobody can approve their own change.'
            : 'Approval of job changes is currently switched off; changes apply directly. Earlier requests are listed below.'}</div>
        ${pending.length ? table(pending) : '<div class="py-3 text-slate-400">Nothing is waiting for approval.</div>'}
        <div id="change-request-detail"></div>
        ${decided.length ? `<details class="border border-slate-700 rounded-lg p-2"><summary class="cursor-pointer text-slate-300">Recently decided (${decided.length})</summary><div class="mt-2">${table(decided)}</div></details>` : ''}`;
}

async function viewChangeRequest(reqId) {
    const box = document.getElementById('change-request-detail');
    if (!box) return;
    box.innerHTML = '<div class="py-3 text-slate-400">Loading...</div>';
    const res = await apiFetch(`/api/job-changes/requests/${reqId}`);
    if (!res.ok) { box.innerHTML = `<div class="text-rose-300">${escapeHtml(await changeErrorText(res))}</div>`; return; }
    const r = await res.json();
    const pending = r.status === 'pending';
    const canApprove = pending && changePolicy.can_approve && !r.is_mine && !r.stale;
    const canReject = pending && (changePolicy.can_approve || r.is_mine);
    const what = r.kind === 'create' ? `create the new job "${r.job_name}"` : r.kind === 'delete' ? `delete the job "${r.job_name}"` : `change the job "${r.job_name}"`;
    box.innerHTML = `
        <div class="border-t border-slate-700 pt-3 space-y-2">
            <div class="font-semibold text-white">Request #${r.id}: ${escapeHtml(r.requested_by)} asks to ${escapeHtml(what)}</div>
            ${r.note ? `<div class="text-slate-400">${escapeHtml(r.note)}</div>` : ''}
            ${r.stale ? '<div class="text-amber-300">The job has changed since this request was made, so it can no longer be approved. Reject it and ask for it to be submitted again.</div>' : ''}
            ${pending && r.is_mine ? '<div class="text-amber-300">This is your own request. A different person must approve it; you can withdraw it.</div>' : ''}
            ${r.decision_note ? `<div class="text-slate-400">Decision note: ${escapeHtml(r.decision_note)}</div>` : ''}
            ${r.kind === 'delete' && pending ? '<div class="text-rose-300">Approving removes the job and its run logs. The definition being removed:</div>' : ''}
            ${renderFieldChanges(r.changes)}
            ${canApprove || canReject ? `
            <div class="flex items-center gap-2 flex-wrap pt-1">
                <label class="sr-only" for="change-decision-note">Note for the record (optional)</label>
                <input id="change-decision-note" type="text" maxlength="500" placeholder="Note for the record (optional)" class="flex-1 min-w-[12rem] bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-200">
                ${canApprove ? `<button type="button" onclick="decideChangeRequest(${r.id}, true)" class="px-3 py-1.5 rounded-lg bg-emerald-700 hover:bg-emerald-600 text-white font-medium">Approve and apply</button>` : ''}
                ${canReject ? `<button type="button" onclick="decideChangeRequest(${r.id}, false)" class="px-3 py-1.5 rounded-lg bg-rose-800 hover:bg-rose-700 text-white font-medium">${r.is_mine ? 'Withdraw' : 'Reject'}</button>` : ''}
            </div>` : ''}
        </div>`;
    box.scrollIntoView({ block: 'nearest' });
}

async function decideChangeRequest(reqId, approve) {
    const noteEl = document.getElementById('change-decision-note');
    const note = noteEl ? noteEl.value.trim() : '';
    if (approve && !confirm('Approve this change and apply it to the live job now?')) return;
    const res = await apiFetch(`/api/job-changes/requests/${reqId}/${approve ? 'approve' : 'reject'}`, {
        method: 'POST', body: JSON.stringify({ note: note || null })
    });
    if (!res.ok) { alert((approve ? 'Approval' : 'Rejection') + ' failed: ' + await changeErrorText(res)); return; }
    await loadChangePolicy();
    await loadReferenceData();
    await loadJobs();
    openChangeRequests();
}

// =============================================================================
// 3. EXECUTION HISTORY & LOG CONSOLE
// =============================================================================
function getRunShortCode(run) {
    const jobObj = allJobs.find(j => j.id === run.job_id);
    return jobObj ? getJobShortCode(jobObj) : 'GENERIC';
}

function getRunCustomerName(run) {
    const jobObj = allJobs.find(j => j.id === run.job_id);
    return jobObj ? getJobCustomerName(jobObj) : 'Generic / Internal Support';
}

function sortRunsBy(field) {
    if (runSortField === field) {
        runSortDir = runSortDir === 'asc' ? 'desc' : 'asc';
    } else {
        runSortField = field;
        runSortDir = field === 'id' || field === 'started' ? 'desc' : 'asc';
    }
    updateRunSortIcons();
    renderRunsTable();
}

function updateRunSortIcons() {
    const fields = ['id', 'code', 'job', 'trigger', 'queue', 'status', 'started', 'duration', 'exit_code'];
    fields.forEach(f => {
        const icon = document.getElementById(`run-sort-icon-${f}`);
        if (!icon) return;
        if (runSortField === f) {
            icon.className = `fa-solid ${runSortDir === 'asc' ? 'fa-sort-up' : 'fa-sort-down'} sort-icon ml-1 text-indigo-400`;
        } else {
            icon.className = 'fa-solid fa-sort sort-icon ml-1 text-slate-400';
        }
        const th = icon.closest('th');
        if (th) th.setAttribute('aria-sort', runSortField === f ? (runSortDir === 'asc' ? 'ascending' : 'descending') : 'none');
    });
}

async function loadRuns(showLoading = true) {
    const tbody = document.getElementById('runs-table-body');
    if (!tbody) return;
    const statusFilter = document.getElementById('run-status-filter')?.value || '';
    let url = '/api/runs?limit=100';
    if (statusFilter) url += `&status=${statusFilter}`;

    try {
        const res = await apiFetch(url);
        if (!res.ok) return;
        allRuns = await res.json();
        syncShortCodeFilterUI('run');
        renderRunsTable();
    } catch (e) {
        console.error('Error loading runs:', e);
    }
}

function renderRunsTable() {
    const tbody = document.getElementById('runs-table-body');
    if (!tbody) return;

    const filtered = (allRuns || []).filter(run => {
        const code = getRunShortCode(run);
        if (selectedRunShortCodes.size > 0 && !selectedRunShortCodes.has(code)) return false;
        return true;
    });

    if (!filtered.length) {
        tbody.innerHTML = `<tr><td colspan="10" class="px-5 py-8 text-center text-slate-400">No execution logs match the current Short Code or status filter.</td></tr>`;
        return;
    }

    const dir = runSortDir === 'asc' ? 1 : -1;
    const statusPriority = { running: 1, queued: 2, failed: 3, timeout: 4, missed: 5, success: 6 };
    const sorted = [...filtered].sort((a, b) => {
        let cmp = 0;
        if (runSortField === 'id') cmp = (a.id || 0) - (b.id || 0);
        else if (runSortField === 'code') cmp = getRunShortCode(a).localeCompare(getRunShortCode(b));
        else if (runSortField === 'job') {
            const ja = allJobs.find(j => j.id === a.job_id)?.name || `Job #${a.job_id}`;
            const jb = allJobs.find(j => j.id === b.job_id)?.name || `Job #${b.job_id}`;
            cmp = ja.localeCompare(jb, undefined, { sensitivity: 'base' });
        } else if (runSortField === 'trigger') cmp = (a.trigger_type || '').localeCompare(b.trigger_type || '');
        else if (runSortField === 'queue') cmp = `${a.queue_name || ''}|${a.executed_on_server || ''}`.localeCompare(`${b.queue_name || ''}|${b.executed_on_server || ''}`);
        else if (runSortField === 'status') cmp = (statusPriority[a.status] || 99) - (statusPriority[b.status] || 99);
        else if (runSortField === 'started') {
            const ta = serverDate(a.started_at || a.queued_at || 0).getTime();
            const tb = serverDate(b.started_at || b.queued_at || 0).getTime();
            cmp = ta - tb;
        } else if (runSortField === 'duration') {
            cmp = (a.duration_seconds ?? -1) - (b.duration_seconds ?? -1);
        } else if (runSortField === 'exit_code') {
            cmp = (a.exit_code ?? 9999) - (b.exit_code ?? 9999);
        }
        if (cmp === 0) cmp = (b.id || 0) - (a.id || 0);
        return cmp * dir;
    });

    tbody.innerHTML = sorted.map(run => {
        const statusColors = {
            queued: 'bg-purple-900/60 text-purple-300 border-purple-700',
            running: 'bg-amber-900/60 text-amber-300 border-amber-700 animate-pulse',
            success: 'bg-emerald-900/60 text-emerald-300 border-emerald-700',
            failed: 'bg-rose-900/60 text-rose-300 border-rose-700',
            timeout: 'bg-orange-900/60 text-orange-300 border-orange-700',
            cancelled: 'bg-slate-700 text-rose-300 border-rose-800/80',
            skipped: 'bg-amber-950/70 text-amber-200 border-amber-800/70',
            missed: 'bg-rose-950 text-rose-300 border-rose-800'
        };
        const started = run.started_at ? serverDate(run.started_at).toLocaleTimeString() : (run.queued_at ? 'Queued' : '-');
        const duration = run.duration_seconds !== null ? `${run.duration_seconds}s` : (run.status === 'queued' ? 'Waiting...' : 'Running...');
        const exitCode = run.exit_code !== null ? run.exit_code : '-';

        let triggerDisplay = `<span class="uppercase text-[10px] text-slate-400">${escapeHtml(run.trigger_type)}</span>`;
        if (run.trigger_type === 'file_watch' && run.triggered_file) {
            const fname = run.triggered_file.split(/[\\/]/).pop();
            triggerDisplay = `<span class="px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 text-[10px]" title="${escapeHtml(run.triggered_file)}"><i aria-hidden="true" class="fa-solid fa-file-arrow-up mr-1"></i>${escapeHtml(fname)}</span>`;
        } else if (run.trigger_type === 'dependency_success') {
            triggerDisplay = `<span class="px-1.5 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-800 text-[10px]" title="Triggered by upstream job #${run.parent_run_id || ''}"><i aria-hidden="true" class="fa-solid fa-diagram-project mr-1"></i>Chain: Success</span>`;
        } else if (run.trigger_type === 'dependency_failure') {
            triggerDisplay = `<span class="px-1.5 py-0.5 rounded bg-rose-950 text-rose-300 border border-rose-800 text-[10px]" title="Triggered on failure of upstream run #${run.parent_run_id || ''}"><i aria-hidden="true" class="fa-solid fa-triangle-exclamation mr-1"></i>Chain: Failover</span>`;
        } else if (run.trigger_type === 'blackout_skipped') {
            triggerDisplay = `<span class="px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800 text-[10px]"><i aria-hidden="true" class="fa-solid fa-ban mr-1"></i>Blackout Window</span>`;
        } else if (run.trigger_type === 'misfire_recovery') {
            triggerDisplay = `<span class="px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800 text-[10px]"><i aria-hidden="true" class="fa-solid fa-clock-rotate-left mr-1"></i>Downtime Catch-Up</span>`;
        } else if (run.trigger_type === 'missed_downtime') {
            triggerDisplay = `<span class="px-1.5 py-0.5 rounded bg-rose-950 text-rose-300 border border-rose-800 text-[10px]">Missed Window</span>`;
        }

        const jobObj = allJobs.find(j => j.id === run.job_id);
        const jobLabel = jobObj ? jobObj.name : `Job #${run.job_id}`;
        const shortCode = getRunShortCode(run);
        const custName = getRunCustomerName(run);
        const codeSelected = selectedRunShortCodes.has(shortCode);

        return `
            <tr class="hover:bg-slate-800/70 transition text-xs">
                <td class="px-4 py-2.5 font-mono text-slate-400">#${run.id}</td>
                <td class="px-4 py-2.5 whitespace-nowrap">
                    <button type="button" onclick="toggleShortCodeSelection('run', ${jsArg(shortCode)})" title="${escapeHtml(custName)}" class="px-2 py-0.5 rounded border font-mono text-[11px] font-bold transition ${
                        codeSelected ? 'bg-cyan-700 text-white border-cyan-400' : 'bg-cyan-950/60 hover:bg-cyan-900/70 text-cyan-300 border-cyan-800/80'
                    }">
                        ${escapeHtml(shortCode)}
                    </button>
                </td>
                <td class="px-4 py-2.5 font-semibold text-slate-200">${escapeHtml(jobLabel)}</td>
                <td class="px-4 py-2.5">${triggerDisplay}</td>
                <td class="px-4 py-2.5 text-[11px]">
                    <div class="text-purple-300">${escapeHtml(run.queue_name || '-')}</div>
                    <div class="text-slate-400 font-mono">${escapeHtml(run.executed_on_server || 'localhost')}</div>
                </td>
                <td class="px-4 py-2.5">
                    <span class="px-2 py-0.5 rounded border text-[10px] font-semibold ${statusColors[run.status] || 'bg-slate-700 text-slate-300'}">${run.status.toUpperCase()}</span>
                </td>
                <td class="px-4 py-2.5 text-slate-400">${started}</td>
                <td class="px-4 py-2.5 text-slate-300 font-mono">${duration}</td>
                <td class="px-3 py-2.5 font-mono ${run.exit_code === 0 ? 'text-emerald-400' : 'text-rose-400'}">${exitCode}</td>
                <td class="sticky-actions-td px-3 py-2.5 text-right whitespace-nowrap space-x-1">
                    ${(run.status === 'running' || run.status === 'queued') ? `
                    <button onclick="cancelRunById(${run.id})" title="Stop / Kill Process" class="px-2 py-1 rounded bg-rose-700 hover:bg-rose-600 text-white text-xs font-semibold transition">
                        <i aria-hidden="true" class="fa-solid fa-stop mr-0.5"></i> Stop
                    </button>` : ''}
                    <button onclick="viewRunLog(${run.id})" class="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 text-indigo-300 text-xs transition">
                        <i aria-hidden="true" class="fa-solid fa-terminal mr-1"></i> ${run.status === 'running' ? 'Live Tail' : 'Log'}
                    </button>
                </td>
            </tr>
        `;
    }).join('');
}

async function pruneRunsNow() {
    try {
        const res = await apiFetch('/api/runs/prune', { method: 'POST' });
        const data = await res.json();
        if (!res.ok) {
            alert('Retention cleanup error: ' + (data.detail || res.statusText));
            return;
        }
        alert(
            `Log Retention Policy Enforced Across ${data.jobs_evaluated || 0} Job(s):\n\n` +
            `• Total Pruned Logs: ${data.deleted_total || 0}\n` +
            `• Removed by Max Iterations Cap: ${data.deleted_by_count || 0}\n` +
            `• Removed by Max Days Age Cap: ${data.deleted_by_age || 0}`
        );
        loadRuns();
        checkStatus();
    } catch (e) {
        alert('Error enforcing log retention: ' + e);
    }
}

async function clearHistory() {
    if (!confirm('Delete the stored logs of ALL finished runs?\n\nThis is recorded in the audit trail. The run ledger keeps the record that each run happened.')) return;
    const res = await apiFetch('/api/runs/clear', { method: 'DELETE' });
    if (res.ok) {
        loadRuns();
        checkStatus();
    } else if (res.status === 403) {
        alert('Only an administrator can clear run history. Log retention removes old logs automatically.');
    } else {
        alert(`Could not clear run history (HTTP ${res.status}).`);
    }
}

function stopLiveLogStreams() {
    if (liveLogTimer) {
        clearInterval(liveLogTimer);
        liveLogTimer = null;
    }
    if (liveLogSocket) {
        try { liveLogSocket.close(); } catch (e) {}
        liveLogSocket = null;
    }
}

function applyRunModalPayload(run, isStreaming = false) {
    const statusBadge = document.getElementById('log-modal-status');
    const st = (run.status || 'unknown').toLowerCase();
    statusBadge.textContent = st.toUpperCase();
    statusBadge.className = `px-2 py-0.5 rounded text-xs font-semibold ${
        st === 'success' ? 'bg-emerald-900 text-emerald-300'
        : (st === 'running' || st === 'queued') ? 'bg-amber-900 text-amber-200'
        : 'bg-rose-900 text-rose-300'
    }`;

    const liveInd = document.getElementById('log-live-indicator');
    const cancelBtn = document.getElementById('btn-log-cancel-run');
    const active = st === 'running' || st === 'queued' || !!run.is_live;
    if (liveInd) {
        liveInd.classList.toggle('hidden', !active);
        liveInd.classList.toggle('inline-flex', active);
    }
    const askBtn = document.getElementById('btn-log-ask-assistant');
    if (askBtn) {
        const showAsk = assistantRunLogsEnabled && !active && st !== 'success';
        askBtn.classList.toggle('hidden', !showAsk);
        askBtn.classList.toggle('inline-flex', showAsk);
    }
    if (cancelBtn) {
        cancelBtn.classList.toggle('hidden', !active);
        cancelBtn.classList.toggle('inline-flex', active);
    }

    const durVal = run.elapsed_seconds !== undefined && run.elapsed_seconds !== null
        ? run.elapsed_seconds
        : run.duration_seconds;
    if (run.started_at) {
        document.getElementById('log-started').textContent = serverDate(run.started_at).toLocaleString();
    }
    document.getElementById('log-duration').textContent = durVal !== null && durVal !== undefined ? `${durVal}s` : (active ? 'Streaming...' : '-');
    document.getElementById('log-exit-code').textContent = run.exit_code !== null && run.exit_code !== undefined ? run.exit_code : '-';
    if (run.queue_name !== undefined) document.getElementById('log-queue').textContent = run.queue_name || '-';
    if (run.executed_on_server !== undefined) document.getElementById('log-server').textContent = run.executed_on_server || 'localhost';
    if (run.executed_as_user !== undefined) document.getElementById('log-runas').textContent = run.executed_as_user || '-';
    if (run.runtime_params !== undefined) document.getElementById('log-params').textContent = run.runtime_params || 'None';

    document.getElementById('log-stdout').textContent = run.stdout || (active ? '(Waiting for live standard output...)' : '(No standard output)');

    const errContainer = document.getElementById('log-stderr-container');
    const errBlock = document.getElementById('log-stderr');
    let extraErrors = '';
    if (run.triggered_file) extraErrors += `[Triggered File]: ${run.triggered_file}\n`;
    if (run.error_message) extraErrors += `[Diagnostic]: ${run.error_message}\n`;

    if (run.stderr || extraErrors) {
        errContainer.classList.remove('hidden');
        errBlock.textContent = extraErrors + (run.stderr || '');
    } else {
        errContainer.classList.add('hidden');
    }

    if (isStreaming) {
        const scroller = document.getElementById('log-console-scroll');
        if (scroller) scroller.scrollTop = scroller.scrollHeight;
    }
}

async function viewRunLog(runId) {
    stopLiveLogStreams();
    activeLogRunId = runId;
    const generation = ++liveLogGeneration;

    const res = await apiFetch(`/api/runs/${runId}`);
    if (!res.ok) return;
    const run = await res.json();
    // Another log was opened (or this one was clicked twice) while we waited: that newer call owns the streams.
    if (generation !== liveLogGeneration) return;
    stopLiveLogStreams();

    document.getElementById('log-modal-title').textContent = `Run #${run.id} (Job #${run.job_id})`;
    applyRunModalPayload(run, false);
    document.getElementById('log-modal').classList.remove('hidden');

    if (run.status === 'running' || run.status === 'queued') {
        // Connect native WebSocket when available + HTTP /live fallback for IIS ARR proxies
        try {
            const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
            // The session token never goes in the address: a one-time ticket opens the stream instead.
            let wsTicket = '';
            if (authToken) {
                const tRes = await apiFetch('/api/auth/ws-ticket', { method: 'POST' });
                if (tRes.ok) wsTicket = (await tRes.json()).ticket || '';
                if (generation !== liveLogGeneration) return;
            }
            liveLogSocket = new WebSocket(`${wsProto}//${window.location.host}/ws/runs/${runId}` + (wsTicket ? `?ticket=${encodeURIComponent(wsTicket)}` : ''));
            liveLogSocket.onmessage = (evt) => {
                try {
                    const snap = JSON.parse(evt.data);
                    if (activeLogRunId === runId && !snap.error) {
                        applyRunModalPayload(snap, true);
                        if (!snap.is_live) {
                            stopLiveLogStreams();
                            loadRuns(false);
                            loadJobs(false);
                        }
                    }
                } catch (e) {}
            };
        } catch (wsErr) {}

        liveLogTimer = setInterval(async () => {
            if (activeLogRunId !== runId) {
                stopLiveLogStreams();
                return;
            }
            try {
                const lRes = await apiFetch(`/api/runs/${runId}/live`);
                if (!lRes.ok) return;
                const snap = await lRes.json();
                applyRunModalPayload(snap, true);
                if (!snap.is_live && snap.status !== 'running' && snap.status !== 'queued') {
                    stopLiveLogStreams();
                    loadRuns(false);
                    loadJobs(false);
                }
            } catch (e) {}
        }, 850);
    }
}

async function cancelRunById(runId) {
    if (!confirm(`Stop / kill active execution Run #${runId}?`)) return;
    const res = await apiFetch(`/api/runs/${runId}/cancel`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) {
        alert('Stop/Cancel failed: ' + (data.detail || res.statusText));
        return;
    }
    loadRuns(false);
    loadJobs(false);
    checkStatus();
    if (activeLogRunId === runId) {
        setTimeout(() => viewRunLog(runId), 300);
    }
}

async function cancelActiveModalRun() {
    if (activeLogRunId) {
        await cancelRunById(activeLogRunId);
    }
}

function closeLogModal() {
    stopLiveLogStreams();
    activeLogRunId = null;
    document.getElementById('log-modal').classList.add('hidden');
}

// =============================================================================
// 4. TABS NAVIGATION
// =============================================================================
function switchTab(tab) {
    activeTab = tab;
    announce('Showing ' + tab + ' view');
    const views = ['jobs', 'runs', 'customers', 'orchestration', 'security', 'help'];
    views.forEach(v => {
        const sec = document.getElementById(`view-${v}`);
        const btn = document.getElementById(`tab-${v}-btn`);
        if (sec) sec.classList.toggle('hidden', v !== tab);
        if (btn) {
            if (v === tab) btn.setAttribute('aria-current', 'page'); else btn.removeAttribute('aria-current');
            btn.className = v === tab
                ? 'pb-3 border-b-2 border-indigo-500 text-indigo-400 flex items-center'
                : 'pb-3 border-b-2 border-transparent text-slate-400 hover:text-slate-200 flex items-center';
        }
    });

    if (tab === 'jobs') { loadReferenceData(); loadJobs(); }
    else if (tab === 'runs') { loadRuns(); }
    else if (tab === 'customers') { loadCustomersTab(); }
    else if (tab === 'orchestration') { loadOrchestrationTab(); }
    else if (tab === 'security') { loadSecurityTab(); }
    else if (tab === 'help') {
        if (!currentVideoTutorial) loadVideoTutorial('ps1_quickstart');
        loadOverviewVideo();
        renderFaqList();
        renderAboutContent();
    }
}

// =============================================================================
// 5. CUSTOMERS & DEFAULTS MANAGEMENT
// =============================================================================
async function loadCustomersTab() {
    await loadReferenceData();
    const grid = document.getElementById('customers-grid');
    if (!grid) return;

    grid.innerHTML = allCustomers.map(c => {
        const qName = allQueues.find(q => q.id === c.default_queue_id)?.name || 'Default-MultiThread';
        const credName = allCredentials.find(cr => cr.id === c.default_run_as_credential_id)?.name || 'Service Default';
        const holName = allHolidays.find(h => h.id === c.default_holiday_calendar_id)?.name || 'None (Ignore Holidays)';

        return `
            <div class="bg-slate-800 border ${c.is_generic ? 'border-amber-500/40' : 'border-slate-700'} rounded-2xl p-5 space-y-3 text-xs">
                <div class="flex items-start justify-between">
                    <div>
                        <div class="flex items-center space-x-2">
                            <span class="font-bold text-sm text-white">${escapeHtml(c.name)}</span>
                            <span class="px-2 py-0.5 rounded bg-slate-900 font-mono text-cyan-300 text-[10px]">${escapeHtml(c.code)}</span>
                            ${c.is_paused ? '<span class="px-2 py-0.5 rounded bg-rose-950 text-rose-300 text-[10px]">PAUSED</span>' : ''}
                        </div>
                        <p class="text-slate-400 text-[11px] mt-0.5">${escapeHtml(c.description || 'Customer job folder')}</p>
                    </div>
                    <span class="px-2.5 py-1 rounded-lg bg-slate-900 text-slate-300 font-semibold">${c.job_count} Jobs</span>
                </div>

                <div class="grid grid-cols-2 gap-2 bg-slate-900/70 rounded-xl p-3 border border-slate-700/60 text-[11px]">
                    <div><span class="text-slate-400">Default Server:</span> <span class="text-slate-200 font-mono">${escapeHtml(c.default_target_server || 'localhost')}</span></div>
                    <div><span class="text-slate-400">Default Mode:</span> <span class="text-slate-200">${escapeHtml(c.default_execution_mode)}</span></div>
                    <div><span class="text-slate-400">Domain Account:</span> <span class="text-emerald-300">${escapeHtml(credName)}</span></div>
                    <div><span class="text-slate-400">Default Queue:</span> <span class="text-purple-300">${escapeHtml(qName)}</span></div>
                    <div><span class="text-slate-400">Holidays:</span> <span class="text-rose-300">${escapeHtml(holName)}</span></div>
                    <div class="truncate"><span class="text-slate-400">Script Folder:</span> <span class="text-slate-300 font-mono">${escapeHtml(c.default_script_folder || 'scripts/')}</span></div>
                    <div class="col-span-2 truncate">
                        <span class="text-slate-400"><i aria-hidden="true" class="fa-regular fa-envelope mr-1 text-rose-400"></i>Error Alert Email:</span>
                        <span class="font-mono ${c.alert_email ? 'text-rose-300' : 'text-slate-400'}">${escapeHtml(c.alert_email || 'Not configured')}</span>
                    </div>
                    <div class="col-span-2 truncate">
                        <span class="text-slate-400"><i aria-hidden="true" class="fa-solid fa-comment-sms mr-1 text-emerald-400"></i>Error Alert SMS:</span>
                        <span class="font-mono ${c.alert_sms ? 'text-emerald-300' : 'text-slate-400'}">${escapeHtml(c.alert_sms || 'Not configured')}</span>
                    </div>
                    <div class="col-span-2 truncate">
                        <span class="text-slate-400"><i aria-hidden="true" class="fa-solid fa-recycle mr-1 text-cyan-400"></i>Log Retention:</span>
                        <span class="font-mono ${(c.default_log_retention_days !== null && c.default_log_retention_days !== undefined) || (c.default_log_retention_max_runs !== null && c.default_log_retention_max_runs !== undefined) ? 'text-cyan-300' : 'text-slate-400'}">${
                            escapeHtml(
                                formatRetentionLabel(
                                    (c.default_log_retention_days !== null && c.default_log_retention_days !== undefined) ? c.default_log_retention_days : (latestSystemStatus?.default_log_retention_days ?? 30),
                                    (c.default_log_retention_max_runs !== null && c.default_log_retention_max_runs !== undefined) ? c.default_log_retention_max_runs : (latestSystemStatus?.default_log_retention_max_runs ?? 200)
                                ) + ((c.default_log_retention_days !== null && c.default_log_retention_days !== undefined) || (c.default_log_retention_max_runs !== null && c.default_log_retention_max_runs !== undefined) ? ' (Client Default)' : ' (System Default)')
                            )
                        }</span>
                    </div>
                </div>

                <div class="flex justify-end space-x-2 pt-1">
                    <button onclick="selectCustomerFilter(${c.id}); switchTab('jobs');" class="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 text-cyan-300">View Jobs</button>
                    <button onclick="toggleCustomerPause(${c.id})" class="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 text-amber-300">${c.is_paused ? 'Resume Folder' : 'Pause Folder'}</button>
                    <button onclick="openCustomerModal(${c.id})" class="px-2.5 py-1 rounded bg-indigo-600/80 hover:bg-indigo-500 text-white">Edit Defaults</button>
                    ${!c.is_generic ? `<button onclick="deleteCustomer(${c.id}, ${jsArg(c.name)})" class="px-2.5 py-1 rounded bg-rose-900/70 hover:bg-rose-700 text-rose-200"><i aria-hidden="true" class="fa-solid fa-trash"></i></button>` : ''}
                </div>
            </div>
        `;
    }).join('');
}

async function openCustomerModal(custId = null) {
    await loadReferenceData();
    document.getElementById('customer-form').reset();
    document.getElementById('cust-form-id').value = custId || '';

    document.getElementById('cust-form-cred').innerHTML = '<option value="">None (Process Default)</option>' +
        allCredentials.filter(cr => cr.credential_type === 'domain_account').map(cr => `<option value="${cr.id}">${escapeHtml(cr.name)} (${escapeHtml(cr.domain || '')}\\${escapeHtml(cr.username || '')})</option>`).join('');
    document.getElementById('cust-form-queue').innerHTML = '<option value="">Default-MultiThread</option>' +
        allQueues.map(q => `<option value="${q.id}">${escapeHtml(q.name)} (${q.max_concurrency})</option>`).join('');
    document.getElementById('cust-form-holiday').innerHTML = '<option value="">None (Ignore Holidays)</option>' +
        allHolidays.map(h => `<option value="${h.id}">${escapeHtml(h.name)}</option>`).join('');

    if (custId) {
        const c = allCustomers.find(x => x.id === custId);
        if (c) {
            document.getElementById('cust-form-name').value = c.name;
            document.getElementById('cust-form-code').value = c.code;
            document.getElementById('cust-form-desc').value = c.description || '';
            document.getElementById('cust-form-alert-email').value = c.alert_email || '';
            document.getElementById('cust-form-alert-sms').value = c.alert_sms || '';
            document.getElementById('cust-form-script-dir').value = c.default_script_folder || '';
            document.getElementById('cust-form-work-dir').value = c.default_working_dir || '';
            document.getElementById('cust-form-watch-dir').value = c.default_watch_folder || '';
            document.getElementById('cust-form-arch-dir').value = c.default_archive_folder || '';
            document.getElementById('cust-form-server').value = c.default_target_server || '';
            document.getElementById('cust-form-exec-mode').value = c.default_execution_mode || 'local';
            document.getElementById('cust-form-cred').value = c.default_run_as_credential_id || '';
            document.getElementById('cust-form-queue').value = c.default_queue_id || '';
            document.getElementById('cust-form-holiday').value = c.default_holiday_calendar_id || '';
            document.getElementById('cust-form-log-days').value = (c.default_log_retention_days !== null && c.default_log_retention_days !== undefined) ? c.default_log_retention_days : '';
            document.getElementById('cust-form-log-max-runs').value = (c.default_log_retention_max_runs !== null && c.default_log_retention_max_runs !== undefined) ? c.default_log_retention_max_runs : '';
            document.getElementById('cust-form-vars').value = c.default_variables || '';
        }
    }
    document.getElementById('customer-modal').classList.remove('hidden');
}

function closeCustomerModal() {
    document.getElementById('customer-modal').classList.add('hidden');
}

async function handleSaveCustomer(e) {
    e.preventDefault();
    const id = document.getElementById('cust-form-id').value;
    const payload = {
        name: document.getElementById('cust-form-name').value.trim(),
        code: document.getElementById('cust-form-code').value.trim().toUpperCase(),
        description: document.getElementById('cust-form-desc').value.trim() || null,
        alert_email: document.getElementById('cust-form-alert-email').value.trim() || null,
        alert_sms: document.getElementById('cust-form-alert-sms').value.trim() || null,
        default_script_folder: document.getElementById('cust-form-script-dir').value.trim() || null,
        default_working_dir: document.getElementById('cust-form-work-dir').value.trim() || null,
        default_watch_folder: document.getElementById('cust-form-watch-dir').value.trim() || null,
        default_archive_folder: document.getElementById('cust-form-arch-dir').value.trim() || null,
        default_target_server: document.getElementById('cust-form-server').value.trim() || null,
        default_execution_mode: document.getElementById('cust-form-exec-mode').value,
        default_run_as_credential_id: parseInt(document.getElementById('cust-form-cred').value) || null,
        default_queue_id: parseInt(document.getElementById('cust-form-queue').value) || null,
        default_holiday_calendar_id: parseInt(document.getElementById('cust-form-holiday').value) || null,
        default_log_retention_days: parseOptionalNonNegativeInt(document.getElementById('cust-form-log-days').value),
        default_log_retention_max_runs: parseOptionalNonNegativeInt(document.getElementById('cust-form-log-max-runs').value),
        default_variables: document.getElementById('cust-form-vars').value.trim() || null
    };

    const res = await apiFetch(id ? `/api/customers/${id}` : '/api/customers', {
        method: id ? 'PUT' : 'POST',
        body: JSON.stringify(payload)
    });
    if (!res.ok) {
        const err = await res.json();
        alert('Error saving customer: ' + (err.detail || JSON.stringify(err)));
        return;
    }
    closeCustomerModal();
    await loadCustomersTab();
    checkStatus();
}

async function toggleCustomerPause(id) {
    await apiFetch(`/api/customers/${id}/toggle-pause`, { method: 'POST' });
    await loadCustomersTab();
}

async function deleteCustomer(id, name) {
    if (!confirm(`Delete customer folder "${name}"? Its jobs will move safely to GENERIC.`)) return;
    await apiFetch(`/api/customers/${id}`, { method: 'DELETE' });
    await loadCustomersTab();
    checkStatus();
}

// =============================================================================
// 6. BATCH QUEUES, HOLIDAY CALENDARS & PRE-SETUP VARIABLES
// =============================================================================
async function loadOrchestrationTab() {
    await loadReferenceData();
    renderQueuesPanel();
    populateHolidayCalendarSelector();
    await loadMaintenanceWindows();
    renderVariablesPanel();
}

async function loadQueuesOnly() {
    const res = await apiFetch('/api/queues');
    if (res.ok) {
        allQueues = await res.json();
        renderQueuesPanel();
    }
}

function renderQueuesPanel() {
    const container = document.getElementById('queues-list-container');
    if (!container) return;

    container.innerHTML = allQueues.map(q => {
        const isSerial = q.max_concurrency === 1;
        return `
            <div class="flex items-center justify-between bg-slate-900/70 border border-slate-700/70 rounded-xl p-3">
                <div>
                    <div class="font-semibold text-white flex items-center space-x-2">
                        <span>${escapeHtml(q.name)}</span>
                        <span class="px-2 py-0.5 rounded text-[10px] ${isSerial ? 'bg-amber-950 text-amber-300 border border-amber-800' : 'bg-purple-950 text-purple-300 border border-purple-800'}">
                            ${isSerial ? 'Single-Thread (FIFO)' : `Multi-Thread (Max ${q.max_concurrency})`}
                        </span>
                        ${q.is_paused ? '<span class="px-1.5 py-0.5 rounded bg-rose-950 text-rose-300 text-[10px]">PAUSED</span>' : ''}
                    </div>
                    <div class="text-[11px] text-slate-400 mt-0.5">
                        Running: <b class="text-emerald-400">${q.active_running_count}</b> • Waiting in Queue: <b class="text-amber-300">${q.waiting_queued_count}</b>
                    </div>
                </div>
                <div class="space-x-1">
                    <button onclick="toggleQueuePause(${q.id})" class="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 text-amber-300">${q.is_paused ? 'Resume' : 'Pause'}</button>
                    ${!['Single-Thread-Serial', 'Default-MultiThread'].includes(q.name) ? `<button onclick="deleteQueue(${q.id})" class="px-2 py-1 rounded bg-rose-900/60 text-rose-200"><i aria-hidden="true" class="fa-solid fa-trash"></i></button>` : ''}
                </div>
            </div>
        `;
    }).join('');
}

async function handleCreateQueue(e) {
    e.preventDefault();
    const name = document.getElementById('q-form-name').value.trim();
    const max_concurrency = parseInt(document.getElementById('q-form-conc').value) || 1;
    const res = await apiFetch('/api/queues', {
        method: 'POST',
        body: JSON.stringify({ name, max_concurrency, description: max_concurrency === 1 ? 'Single-thread serial queue' : 'Multi-thread concurrent queue' })
    });
    if (!res.ok) {
        const err = await res.json();
        alert('Queue error: ' + (err.detail || res.statusText));
        return;
    }
    document.getElementById('q-form-name').value = '';
    await loadOrchestrationTab();
    checkStatus();
}

async function toggleQueuePause(id) {
    await apiFetch(`/api/queues/${id}/toggle-pause`, { method: 'POST' });
    await loadQueuesOnly();
}

async function deleteQueue(id) {
    await apiFetch(`/api/queues/${id}`, { method: 'DELETE' });
    await loadOrchestrationTab();
}

function populateHolidayCalendarSelector() {
    const sel = document.getElementById('holiday-cal-select');
    if (!sel) return;
    sel.innerHTML = allHolidays.map(h => `<option value="${h.id}">${escapeHtml(h.name)} (${h.dates.length} dates)</option>`).join('');
    renderSelectedHolidayCalendar();
}

function renderSelectedHolidayCalendar() {
    const sel = document.getElementById('holiday-cal-select');
    const list = document.getElementById('holiday-dates-list');
    if (!sel || !list) return;
    const cal = allHolidays.find(h => h.id === parseInt(sel.value));
    if (!cal || !cal.dates.length) {
        list.innerHTML = '<div class="py-3 text-slate-400 text-center">No holiday dates configured.</div>';
        return;
    }
    list.innerHTML = cal.dates.map(d => `
        <div class="flex items-center justify-between py-2 px-2">
            <div><code class="text-rose-300 font-bold mr-2">${escapeHtml(d.date_str)}</code> <span class="text-slate-200">${escapeHtml(d.name)}</span></div>
            <button onclick="deleteHolidayDate(${cal.id}, ${d.id})" aria-label="Delete holiday ${escapeHtml(d.name)}" class="text-slate-400 hover:text-rose-400"><i aria-hidden="true" class="fa-solid fa-xmark"></i></button>
        </div>
    `).join('');
}

async function promptNewHolidayCalendar() {
    const name = prompt('Enter new Holiday Calendar name (e.g. Corporate Bank Holidays):');
    if (!name) return;
    const res = await apiFetch('/api/holidays', { method: 'POST', body: JSON.stringify({ name }) });
    if (res.ok) await loadOrchestrationTab();
}

async function handleAddHolidayDate(e) {
    e.preventDefault();
    const calId = parseInt(document.getElementById('holiday-cal-select').value);
    if (!calId) return;
    const date_str = document.getElementById('hol-date-str').value.trim();
    const name = document.getElementById('hol-date-name').value.trim();
    const res = await apiFetch(`/api/holidays/${calId}/dates`, { method: 'POST', body: JSON.stringify({ date_str, name }) });
    if (res.ok) {
        document.getElementById('hol-date-str').value = '';
        document.getElementById('hol-date-name').value = '';
        await loadOrchestrationTab();
    }
}

async function deleteHolidayDate(calId, dateId) {
    await apiFetch(`/api/holidays/${calId}/dates/${dateId}`, { method: 'DELETE' });
    await loadOrchestrationTab();
}

function toggleMaintenanceWindowFields() {
    const wtype = document.getElementById('mw-form-type')?.value || 'weekly';
    document.getElementById('mw-weekly-fields')?.classList.toggle('hidden', wtype !== 'weekly');
    document.getElementById('mw-onetime-fields')?.classList.toggle('hidden', wtype !== 'one_time');
}

async function loadMaintenanceWindows() {
    const custSel = document.getElementById('mw-form-customer');
    if (custSel) {
        const prev = custSel.value;
        custSel.innerHTML = '<option value="">All Client Folders</option>' +
            allCustomers.map(c => `<option value="${c.id}">${escapeHtml(c.name)} (${escapeHtml(c.code)})</option>`).join('');
        custSel.value = prev;
    }
    const res = await apiFetch('/api/maintenance');
    if (res.ok) {
        allMaintenanceWindows = await res.json();
        renderMaintenanceWindows();
    }
}

function renderMaintenanceWindows() {
    const container = document.getElementById('maintenance-list-container');
    if (!container) return;
    if (!allMaintenanceWindows.length) {
        container.innerHTML = '<div class="py-3 text-slate-400 text-center">No Maintenance / Blackout Windows configured yet.</div>';
        return;
    }
    container.innerHTML = allMaintenanceWindows.map(mw => {
        const schedSummary = mw.window_type === 'one_time'
            ? `${mw.start_at ? serverDate(mw.start_at).toLocaleString() : '?'} &rarr; ${mw.end_at ? serverDate(mw.end_at).toLocaleString() : '?'}`
            : `Weekly (${escapeHtml((mw.days_of_week || 'all').toUpperCase())}) ${escapeHtml(mw.start_time || '')}&ndash;${escapeHtml(mw.end_time || '')}`;
        const scopeLabel = [
            mw.customer_code ? `Client: ${mw.customer_code}` : 'All Clients',
            mw.target_server_pattern ? `Server: ${mw.target_server_pattern}` : 'All Servers'
        ].join(' • ');
        return `
            <div class="flex items-center justify-between flex-wrap gap-2 bg-slate-900/70 border ${mw.is_currently_active ? 'border-amber-500/80' : 'border-slate-700/70'} rounded-xl p-3">
                <div>
                    <div class="font-semibold text-white flex items-center flex-wrap gap-2">
                        <span>${escapeHtml(mw.name)}</span>
                        <span class="px-2 py-0.5 rounded text-[10px] ${mw.behavior === 'hold' ? 'bg-indigo-950 text-indigo-300 border border-indigo-800' : 'bg-amber-950 text-amber-300 border border-amber-800'}">
                            ${mw.behavior === 'hold' ? 'Hold & Release' : 'Skip & Log'}
                        </span>
                        ${mw.is_currently_active ? '<span class="px-2 py-0.5 rounded bg-amber-700 text-white text-[10px] font-bold animate-pulse">ACTIVE NOW</span>' : ''}
                        ${!mw.is_active ? '<span class="px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 text-[10px]">DISABLED</span>' : ''}
                    </div>
                    <div class="text-[11px] text-slate-400 mt-0.5 font-mono">${schedSummary} • <span class="text-cyan-300">${escapeHtml(scopeLabel)}</span></div>
                </div>
                <div class="space-x-1">
                    <button onclick="toggleMaintenanceWindow(${mw.id})" class="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 text-amber-300">${mw.is_active ? 'Disable' : 'Enable'}</button>
                    <button onclick="deleteMaintenanceWindow(${mw.id})" class="px-2 py-1 rounded bg-rose-900/60 hover:bg-rose-700 text-rose-200"><i aria-hidden="true" class="fa-solid fa-trash"></i></button>
                </div>
            </div>
        `;
    }).join('');
}

async function handleCreateMaintenanceWindow(e) {
    e.preventDefault();
    const wtype = document.getElementById('mw-form-type').value;
    const payload = {
        name: document.getElementById('mw-form-name').value.trim(),
        window_type: wtype,
        behavior: document.getElementById('mw-form-behavior').value,
        customer_id: parseInt(document.getElementById('mw-form-customer').value) || null,
        target_server_pattern: document.getElementById('mw-form-server').value.trim() || null,
        is_active: true
    };
    if (wtype === 'weekly') {
        payload.days_of_week = document.getElementById('mw-form-days').value.trim() || 'sun';
        payload.start_time = document.getElementById('mw-form-start-time').value.trim();
        payload.end_time = document.getElementById('mw-form-end-time').value.trim();
    } else {
        const stRaw = document.getElementById('mw-form-start-at').value;
        const enRaw = document.getElementById('mw-form-end-at').value;
        if (!stRaw || !enRaw) {
            alert('Please pick both Start and End timestamps for a one-time blackout window.');
            return;
        }
        payload.start_at = new Date(stRaw).toISOString();
        payload.end_at = new Date(enRaw).toISOString();
    }
    const res = await apiFetch('/api/maintenance', { method: 'POST', body: JSON.stringify(payload) });
    if (!res.ok) {
        const err = await res.json();
        alert('Blackout window error: ' + (err.detail || JSON.stringify(err)));
        return;
    }
    document.getElementById('mw-form-name').value = '';
    await loadMaintenanceWindows();
    checkStatus();
}

async function toggleMaintenanceWindow(id) {
    await apiFetch(`/api/maintenance/${id}/toggle`, { method: 'POST' });
    await loadMaintenanceWindows();
    checkStatus();
}

async function deleteMaintenanceWindow(id) {
    await apiFetch(`/api/maintenance/${id}`, { method: 'DELETE' });
    await loadMaintenanceWindows();
    checkStatus();
}

function renderVariablesPanel() {
    const container = document.getElementById('variables-list-container');
    if (!container) return;
    container.innerHTML = allVariables.map(v => `
        <div class="bg-slate-900/70 border border-slate-700/70 rounded-xl p-3 flex items-start justify-between gap-2">
            <div class="min-w-0">
                <div class="font-mono text-amber-300 font-semibold truncate">{{${escapeHtml(v.key)}}}</div>
                <div class="font-mono text-slate-200 truncate">${escapeHtml(v.value)}</div>
                ${v.description ? `<div class="text-[10px] text-slate-400 truncate">${escapeHtml(v.description)}</div>` : ''}
            </div>
            <button onclick="deleteVariable(${v.id})" aria-label="Delete variable ${escapeHtml(v.key)}" class="text-slate-400 hover:text-rose-400"><i aria-hidden="true" class="fa-solid fa-trash"></i></button>
        </div>
    `).join('');
}

async function handleSaveVariable(e) {
    e.preventDefault();
    const key = document.getElementById('var-form-key').value.trim();
    const value = document.getElementById('var-form-val').value.trim();
    const description = document.getElementById('var-form-desc').value.trim() || null;
    const res = await apiFetch('/api/variables', { method: 'POST', body: JSON.stringify({ key, value, description }) });
    if (res.ok) {
        document.getElementById('var-form-key').value = '';
        document.getElementById('var-form-val').value = '';
        document.getElementById('var-form-desc').value = '';
        await loadOrchestrationTab();
    }
}

async function deleteVariable(id) {
    await apiFetch(`/api/variables/${id}`, { method: 'DELETE' });
    await loadOrchestrationTab();
}

// =============================================================================
// 7. ENCRYPTED CREDENTIAL VAULT & RBAC ACCESS CONTROL
// =============================================================================
async function loadSecurityTab() {
    await refreshAuthSession();
    loadLicense();
    await loadReferenceData();
    renderCredentialsTable();
    await loadUsersAndKeys();
    await loadAuditLogs();
    loadIsolationReport();
}

// Job isolation report (administrators): what on this server still lets a job reach the server's own secrets.
async function loadIsolationReport() {
    const card = document.getElementById('isolation-card');
    if (!card) return;
    let report;
    try {
        const res = await apiFetch('/api/auth/isolation-report');
        if (!res.ok) { card.classList.add('hidden'); return; }   // not an administrator
        report = await res.json();
    } catch (e) { card.classList.add('hidden'); return; }
    const look = {
        critical: ['bg-rose-950/60 border-rose-700/70', 'text-rose-300', 'fa-triangle-exclamation', 'Needs attention'],
        warning: ['bg-amber-950/50 border-amber-700/60', 'text-amber-300', 'fa-circle-exclamation', 'Could be tighter'],
        ok: ['bg-emerald-950/40 border-emerald-800/60', 'text-emerald-300', 'fa-circle-check', 'In place'],
    };
    const overall = document.getElementById('isolation-overall');
    overall.textContent = (look[report.overall] || look.ok)[3];
    overall.className = 'ml-2 px-2 py-0.5 rounded text-[10px] font-semibold border ' + (look[report.overall] || look.ok)[0] + ' ' + (look[report.overall] || look.ok)[1];
    document.getElementById('isolation-account').textContent = `The scheduler runs as "${report.server_account}" on ${report.platform}.`;
    document.getElementById('isolation-items').innerHTML = (report.items || []).map(item => {
        const style = look[item.level] || look.ok;
        return `<div class="border rounded-lg p-2.5 ${style[0]}">
            <div class="font-semibold ${style[1]}"><i aria-hidden="true" class="fa-solid ${style[2]} mr-1.5"></i>${escapeHtml(item.title)}</div>
            <div class="text-slate-300 mt-1">${escapeHtml(item.detail)}</div>
            ${item.fix ? `<div class="text-slate-400 mt-1"><b>What to do:</b> ${escapeHtml(item.fix)}</div>` : ''}
        </div>`;
    }).join('');
    card.classList.remove('hidden');
}

function renderCredentialsTable() {
    const container = document.getElementById('credentials-table-container');
    if (!container) return;
    if (!allCredentials.length) {
        container.innerHTML = '<div class="py-6 text-center text-xs text-slate-400">No encrypted credentials stored yet. Click "+ Store New Credential" above.</div>';
        return;
    }

    container.innerHTML = `
        <table class="w-full text-left text-xs">
            <thead class="bg-slate-900/70 text-slate-400 uppercase border-b border-slate-700">
                <tr>
                    <th class="px-4 py-2.5">Vault Name</th>
                    <th class="px-4 py-2.5">Type</th>
                    <th class="px-4 py-2.5">Identity / Host</th>
                    <th class="px-4 py-2.5">Encryption</th>
                    <th class="px-4 py-2.5">Last Password Rotation</th>
                    <th class="px-4 py-2.5 text-right">Vault Actions</th>
                </tr>
            </thead>
            <tbody class="divide-y divide-slate-700/60 text-slate-300">
                ${allCredentials.map(c => `
                    <tr>
                        <td class="px-4 py-2.5 font-mono font-bold text-emerald-300">${escapeHtml(c.name)}</td>
                        <td class="px-4 py-2.5"><span class="px-2 py-0.5 rounded bg-slate-900 border border-slate-700">${escapeHtml(c.credential_type)}</span></td>
                        <td class="px-4 py-2.5 font-mono text-slate-300">
                            ${c.domain ? escapeHtml(c.domain) + '\\' : ''}${escapeHtml(c.username || '-')}
                            ${c.host ? ` @ ${escapeHtml(c.host)}${c.port ? ':' + c.port : ''}` : ''}
                        </td>
                        <td class="px-4 py-2.5"><span class="text-emerald-400 font-mono text-[11px]"><i aria-hidden="true" class="fa-solid fa-lock mr-1"></i>AES-256-GCM</span></td>
                        <td class="px-4 py-2.5 text-slate-400">
                            ${serverDate(c.password_updated_at).toLocaleString()}
                            ${c.rotated_by ? `<span class="text-[10px] text-indigo-300 block">by ${escapeHtml(c.rotated_by)}</span>` : ''}
                        </td>
                        <td class="px-4 py-2.5 text-right space-x-1 whitespace-nowrap">
                            <button type="button" onclick="openCredentialModal(${c.id})" class="px-2 py-1 rounded bg-sky-900/70 hover:bg-sky-700 text-sky-200" title="Edit this credential (host, port, username, settings, password)">
                                <i aria-hidden="true" class="fa-solid fa-pen-to-square mr-1"></i>Edit
                            </button>
                            <button onclick="rotateCredentialPrompt(${c.id}, ${jsArg(c.name)})" class="px-2 py-1 rounded bg-indigo-900/70 hover:bg-indigo-700 text-indigo-200" title="Rotate Password">
                                <i aria-hidden="true" class="fa-solid fa-arrows-rotate mr-1"></i>Rotate
                            </button>
                            <button onclick="revealCredentialSecret(${c.id})" class="px-2 py-1 rounded bg-amber-900/70 hover:bg-amber-700 text-amber-200" title="Admin-Only Audited Reveal">
                                <i aria-hidden="true" class="fa-solid fa-eye mr-1"></i>Pull Secret
                            </button>
                            <button onclick="deleteCredential(${c.id}, ${jsArg(c.name)})" class="px-2 py-1 rounded bg-rose-900/70 hover:bg-rose-700 text-rose-200">
                                <i aria-hidden="true" class="fa-solid fa-trash"></i>
                            </button>
                        </td>
                    </tr>
                `).join('')}
            </tbody>
        </table>
    `;
}

async function wrapEnvKeyWithDpapi() {
    if (!confirm('Bind ENCRYPTION_MASTER_KEY in .env to this Windows Server using Windows DPAPI (Crypt32)?\n\nExisting credentials remain 100% decryptable on this server, while the .env key becomes undecryptable if copied to another machine.')) return;
    const res = await apiFetch('/api/auth/dpapi-wrap-key', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) {
        alert('DPAPI wrap error: ' + (data.detail || res.statusText));
        return;
    }
    alert(data.message);
    await loadSecurityTab();
}

function onCredTypeChange() {
    const isSmtp = document.getElementById('cred-form-type').value === 'smtp_relay';
    document.getElementById('cred-smtp-block').classList.toggle('hidden', !isSmtp);
}

// openCredentialModal()      -> add a new credential
// openCredentialModal(id)    -> edit an existing one (blank password = keep the current password)
function openCredentialModal(credId) {
    const form = document.getElementById('credential-form');
    form.reset();
    const idField = document.getElementById('cred-form-id');
    const nameEl = document.getElementById('cred-form-name');
    const secretEl = document.getElementById('cred-form-secret');
    const c = credId ? allCredentials.find(x => x.id === credId) : null;
    idField.value = c ? String(c.id) : '';
    nameEl.readOnly = !!c;
    secretEl.required = !c;
    secretEl.placeholder = c ? 'Leave blank to keep the current password' : 'Enter secret value';
    document.getElementById('cred-modal-title-text').textContent = c ? `Edit Credential: ${c.name}` : 'Store Encrypted Credential';
    if (c) {
        const st = c.settings || {};
        nameEl.value = c.name;
        document.getElementById('cred-form-type').value = c.credential_type;
        document.getElementById('cred-form-domain').value = c.domain || '';
        document.getElementById('cred-form-user').value = c.username || '';
        document.getElementById('cred-form-host').value = c.host || '';
        document.getElementById('cred-form-port').value = c.port || '';
        document.getElementById('cred-form-desc').value = c.description || '';
        document.getElementById('cred-form-ssh-fp').value = st.ssh_fingerprint || '';
        document.getElementById('cred-form-smtp-from').value = st.from_addr || '';
        document.getElementById('cred-form-smtp-tls').checked = !!st.use_tls;
        document.getElementById('cred-form-smtp-ssl').checked = !!st.use_ssl;
    }
    onCredTypeChange();
    document.getElementById('credential-modal').classList.remove('hidden');
}

function closeCredentialModal() {
    document.getElementById('credential-modal').classList.add('hidden');
}

async function handleSaveCredential(e) {
    e.preventDefault();
    const editId = document.getElementById('cred-form-id').value;
    const type = document.getElementById('cred-form-type').value;
    const sshFp = document.getElementById('cred-form-ssh-fp').value.trim();
    const payload = {
        name: document.getElementById('cred-form-name').value.trim(),
        credential_type: type,
        domain: document.getElementById('cred-form-domain').value.trim() || null,
        username: document.getElementById('cred-form-user').value.trim() || null,
        host: document.getElementById('cred-form-host').value.trim() || null,
        port: parseInt(document.getElementById('cred-form-port').value) || null,
        description: document.getElementById('cred-form-desc').value.trim() || null,
    };
    const secret = document.getElementById('cred-form-secret').value;
    if (secret || !editId) payload.secret = secret;   // editing: blank = keep the current password
    let extra = null;
    if (type === 'smtp_relay') {
        extra = {
            from_addr: document.getElementById('cred-form-smtp-from').value.trim() || null,
            use_tls: document.getElementById('cred-form-smtp-tls').checked,
            use_ssl: document.getElementById('cred-form-smtp-ssl').checked,
        };
    } else if (sshFp) {
        extra = { ssh_fingerprint: sshFp };
    }
    if (extra) payload.extra = extra;
    else if (!editId) payload.extra = null;
    const res = editId
        ? await apiFetch(`/api/credentials/${encodeURIComponent(editId)}`, { method: 'PUT', body: JSON.stringify(payload) })
        : await apiFetch('/api/credentials', { method: 'POST', body: JSON.stringify(payload) });
    if (!res.ok) {
        const err = await readJsonOrText(res);
        alert('Vault error: ' + (typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail || res.statusText)));
        return;
    }
    closeCredentialModal();
    await loadSecurityTab();
    checkStatus();
}

async function rotateCredentialPrompt(credId, credName) {
    const newPw = prompt(`Enter new password/secret to encrypt and rotate for "${credName}":`);
    if (!newPw) return;
    const res = await apiFetch(`/api/credentials/${credId}/rotate-password`, {
        method: 'POST',
        body: JSON.stringify({ new_password: newPw })
    });
    if (!res.ok) {
        const err = await res.json();
        alert('Rotation denied: ' + (err.detail || res.statusText));
        return;
    }
    await loadSecurityTab();
}

async function revealCredentialSecret(credId) {
    const res = await apiFetch(`/api/credentials/${credId}/reveal`, { method: 'POST' });
    if (!res.ok) {
        const err = await res.json();
        alert('Access Denied (RBAC): ' + (err.detail || res.statusText));
        return;
    }
    const data = await res.json();
    alert(`Decrypted Secret for "${data.name}" (Access Recorded in Security Audit Log):\n\nUsername: ${data.domain ? data.domain + '\\' : ''}${data.username || '-'}\nSecret: ${data.secret}`);
    await loadAuditLogs();
}

async function deleteCredential(id, name) {
    if (!confirm(`Delete encrypted credential "${name}" from the vault?`)) return;
    const res = await apiFetch(`/api/credentials/${id}`, { method: 'DELETE' });
    if (res.ok) {
        await loadSecurityTab();
        checkStatus();
    }
}

function onUserProviderChange() {
    const prov = document.getElementById('u-form-provider')?.value || 'local';
    const pwInput = document.getElementById('u-form-password');
    if (!pwInput) return;
    if (prov === 'local') {
        pwInput.required = true;
        pwInput.disabled = false;
        pwInput.placeholder = 'Password (min 12)';
    } else {
        pwInput.required = false;
        pwInput.value = '';
        pwInput.disabled = true;
        pwInput.placeholder = 'Verified via AD / OIDC';
    }
}

function formatDateTime(value) {
    return value ? serverDate(value).toLocaleString() : '';
}

function formatScopeBadge(rawScopeJson) {
    if (!rawScopeJson) return '<span class="text-[10px] text-slate-400 ml-1">[All Clients]</span>';
    try {
        const ids = typeof rawScopeJson === 'string' ? JSON.parse(rawScopeJson) : rawScopeJson;
        if (!Array.isArray(ids) || !ids.length) return '<span class="text-[10px] text-slate-400 ml-1">[All Clients]</span>';
        const codes = ids.map(cid => allCustomers.find(c => c.id === cid)?.code || `#${cid}`);
        return `<span class="px-1.5 py-0.2 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 text-[10px] font-mono ml-1">[Scope: ${escapeHtml(codes.join(','))}]</span>`;
    } catch (e) {
        return '';
    }
}

async function loadUsersAndKeys() {
    const uContainer = document.getElementById('users-list-container');
    const kContainer = document.getElementById('apikeys-list-container');
    const ssoContainer = document.getElementById('sso-mappings-list-container');
    if (!uContainer || !kContainer) return;

    // Populate Client Folder Scope selectors
    renderScopePicker('u-form-scope', null);
    renderScopePicker('sso-map-scope', null);

    const uRes = await apiFetch('/api/auth/users');
    if (!uRes.ok) {
        uContainer.innerHTML = '<div class="text-slate-400 py-2">Sign in with an <b>admin</b> role to manage users, SSO mappings &amp; API keys.</div>';
        kContainer.innerHTML = '';
        if (ssoContainer) ssoContainer.innerHTML = '';
        return;
    }
    const users = await uRes.json();
    uContainer.innerHTML = users.map(u => {
        const provBadge = u.auth_provider && u.auth_provider !== 'local'
            ? `<span class="px-1.5 py-0.2 rounded bg-emerald-950 text-emerald-300 text-[10px] ml-1">${escapeHtml(u.auth_provider === 'active_directory' ? 'AD' : u.auth_provider.toUpperCase())}</span>`
            : '';
        return `
            <div class="flex items-center justify-between bg-slate-900/60 border border-slate-700/60 rounded-lg px-3 py-1.5">
                <div>
                    <span class="font-semibold text-white">${escapeHtml(u.username)}</span>
                    <span class="px-1.5 py-0.2 rounded bg-indigo-950 text-indigo-300 text-[10px] ml-1">${escapeHtml(u.role)}</span>
                    ${provBadge}
                    ${formatScopeBadge(u.allowed_customer_ids)}
                </div>
                <div class="whitespace-nowrap">${u.is_active === false ? '<span class="text-[10px] text-amber-300 mr-2">disabled</span>' : ''}${u.must_change_password ? '<span class="text-[10px] text-slate-400 mr-2" title="Must choose a new password at next sign-in">new password due</span>' : ''}<button onclick="openUserEditModal(${u.id})" aria-label="Edit access for ${escapeHtml(u.username)}" class="text-slate-400 hover:text-cyan-300 mr-2"><i aria-hidden="true" class="fa-solid fa-pen"></i></button><button onclick="deleteUser(${u.id})" aria-label="Delete ${escapeHtml(u.username)}" class="text-slate-400 hover:text-rose-400"><i aria-hidden="true" class="fa-solid fa-trash"></i></button></div>
            </div>
        `;
    }).join('');

    const kRes = await apiFetch('/api/auth/api-keys');
    if (kRes.ok) {
        const keys = await kRes.json();
        kContainer.innerHTML = keys.map(k => {
            const expired = k.expires_at && new Date(k.expires_at) < new Date();
            const state = !k.is_active
                ? `<span class="text-[10px] text-rose-300 ml-1">revoked ${k.revoked_at ? escapeHtml(formatDateTime(k.revoked_at)) : ''}${k.revoked_by ? ' by ' + escapeHtml(k.revoked_by) : ''}</span>`
                : expired
                    ? `<span class="text-[10px] text-amber-300 ml-1">expired ${escapeHtml(formatDateTime(k.expires_at))}</span>`
                    : `<span class="text-[10px] text-slate-400 ml-1">${k.expires_at ? 'expires ' + escapeHtml(formatDateTime(k.expires_at)) : 'never expires'}</span>`;
            return `
            <div class="flex items-center justify-between bg-slate-900/60 border border-slate-700/60 rounded-lg px-3 py-1.5 ${k.is_active ? '' : 'opacity-60'}">
                <div><span class="font-semibold text-emerald-300">${escapeHtml(k.name)}</span> <code class="text-slate-400 ml-1">${escapeHtml(k.key_prefix)}...</code> <span class="text-[10px] text-indigo-300 ml-1">[${escapeHtml(k.role)}]</span>${formatScopeBadge(k.allowed_customer_ids)}${state}${k.created_by ? `<span class="text-[10px] text-slate-500 ml-1">made by ${escapeHtml(k.created_by)}</span>` : ''}</div>
                ${k.is_active ? `<div class="whitespace-nowrap"><button onclick="rotateApiKey(${k.id})" class="text-cyan-300 hover:text-cyan-200 text-[11px] mr-2">Rotate</button><button onclick="revokeApiKey(${k.id})" class="text-rose-400 hover:text-rose-300 text-[11px]">Revoke</button></div>` : ''}
            </div>`;
        }).join('');
    }

    if (ssoContainer) {
        const mRes = await apiFetch('/api/auth/sso/mappings');
        if (mRes.ok) {
            const mappings = await mRes.json();
            ssoContainer.innerHTML = mappings.length ? mappings.map(m => `
                <div class="flex items-center justify-between bg-slate-900/60 border border-slate-700/60 rounded-lg px-3 py-1.5">
                    <div>
                        <span class="text-[10px] uppercase text-slate-400 mr-1">${escapeHtml(m.match_type)}:</span>
                        <code class="text-cyan-300 font-semibold">${escapeHtml(m.match_value)}</code>
                        <span class="px-1.5 py-0.2 rounded bg-indigo-950 text-indigo-300 text-[10px] ml-1">&rarr; ${escapeHtml(m.role)}</span>
                        ${formatScopeBadge(m.allowed_customer_ids)}
                    </div>
                    <button onclick="deleteSsoMapping(${m.id})" class="text-slate-400 hover:text-rose-400"><i aria-hidden="true" class="fa-solid fa-trash"></i></button>
                </div>
            `).join('') : '<div class="text-slate-400 text-[11px] py-1">No AD / OIDC group mappings yet. Add an AD Security Group or DOMAIN\\user above to grant SSO access.</div>';
        }
    }
}

async function handleCreateUser(e) {
    e.preventDefault();
    const username = document.getElementById('u-form-username').value.trim();
    const auth_provider = document.getElementById('u-form-provider')?.value || 'local';
    const password = document.getElementById('u-form-password').value || null;
    const role = document.getElementById('u-form-role').value;
    const allowed_customer_ids = getScopeIds('u-form-scope');

    const res = await apiFetch('/api/auth/users', {
        method: 'POST',
        body: JSON.stringify({ username, password, role, auth_provider, allowed_customer_ids })
    });
    if (!res.ok) {
        const err = await res.json();
        alert('Error creating user: ' + (err.detail || res.statusText));
        return;
    }
    document.getElementById('u-form-username').value = '';
    document.getElementById('u-form-password').value = '';
    await loadSecurityTab();
}

async function handleCreateSsoMapping(e) {
    e.preventDefault();
    const match_type = document.getElementById('sso-map-type').value;
    const match_value = document.getElementById('sso-map-val').value.trim();
    const role = document.getElementById('sso-map-role').value;
    const scopeIds = getScopeIds('sso-map-scope');
    const res = await apiFetch('/api/auth/sso/mappings', {
        method: 'POST',
        body: JSON.stringify({
            provider: 'active_directory',
            match_type,
            match_value,
            role,
            allowed_customer_ids: scopeIds
        })
    });
    if (!res.ok) {
        const err = await res.json();
        alert('SSO mapping error: ' + (err.detail || res.statusText));
        return;
    }
    document.getElementById('sso-map-val').value = '';
    await loadSecurityTab();
}

async function deleteSsoMapping(id) {
    await apiFetch(`/api/auth/sso/mappings/${id}`, { method: 'DELETE' });
    await loadSecurityTab();
}

async function deleteUser(id) {
    if (!confirm('Delete this user account?')) return;
    const res = await apiFetch(`/api/auth/users/${id}`, { method: 'DELETE' });
    if (!res.ok) {
        const err = await readJsonOrText(res);
        alert('Could not delete the user: ' + (err.detail || err.text || res.statusText));
    }
    await loadSecurityTab();
}

async function handleCreateApiKey(e) {
    e.preventDefault();
    const name = document.getElementById('ak-form-name').value.trim();
    const role = document.getElementById('ak-form-role').value;
    const body = { name, role };
    const days = (document.getElementById('ak-form-days')?.value || '').trim();
    if (days !== '') body.expires_in_days = parseInt(days, 10);
    const res = await apiFetch('/api/auth/api-keys', { method: 'POST', body: JSON.stringify(body) });
    if (!res.ok) {
        const err = await readJsonOrText(res);
        alert('Error: ' + (typeof err.detail === 'string' ? err.detail : (err.text || res.statusText)));
        return;
    }
    document.getElementById('ak-form-name').value = '';
    showNewApiKey(await res.json(), 'Copy your new API Key now (shown once)');
    await loadSecurityTab();
}

function showNewApiKey(data, heading) {
    const banner = document.getElementById('new-apikey-banner');
    banner.classList.remove('hidden');
    banner.innerHTML = `<b>${escapeHtml(heading)}:</b><br/>${escapeHtml(data.raw_api_key)}<br/><span class="text-emerald-300/80">${data.expires_at ? 'Stops working ' + escapeHtml(formatDateTime(data.expires_at)) + '. Rotate it before then.' : 'This key never expires.'}</span>`;
}

async function rotateApiKey(id) {
    if (!confirm('Rotate this API key? The current secret stops working immediately; whatever uses it needs the new one.')) return;
    const res = await apiFetch(`/api/auth/api-keys/${id}/rotate`, { method: 'POST', body: JSON.stringify({}) });
    if (!res.ok) {
        const err = await readJsonOrText(res);
        alert('Could not rotate the key: ' + (err.detail || err.text || res.statusText));
        return;
    }
    showNewApiKey(await res.json(), 'Copy the new secret for this API Key now (shown once)');
    await loadSecurityTab();
}

async function revokeApiKey(id) {
    if (!confirm('Revoke this API key? It stops working immediately and cannot be restored.')) return;
    await apiFetch(`/api/auth/api-keys/${id}`, { method: 'DELETE' });
    await loadSecurityTab();
}

async function toggleStrictAuthMode() {
    const nextVal = !currentUser.strict_auth_mode;
    if (nextVal && !authToken) {
        alert('Please sign in first (click the user shield button in the top navbar) before enabling Strict Auth Enforcement so your browser has an active Bearer token.');
        openAuthModal();
        return;
    }
    const res = await apiFetch('/api/auth/strict-mode', { method: 'POST', body: JSON.stringify({ enabled: nextVal }) });
    if (res.ok) {
        await refreshAuthSession();
        await loadAuditLogs();
    }
}

const AUDIT_PAGE_SIZE = 60;
let auditOffset = 0;
let auditTotal = 0;

// The audit filters as a query string, shared by the list and the CSV export so both show the same rows.
function auditFilterQuery() {
    const params = new URLSearchParams();
    const actor = (document.getElementById('audit-filter-actor')?.value || '').trim();
    const action = (document.getElementById('audit-filter-action')?.value || '').trim();
    const from = document.getElementById('audit-filter-from')?.value || '';
    const to = document.getElementById('audit-filter-to')?.value || '';
    if (actor) params.set('actor', actor);
    if (action) params.set('action', action);
    // The date boxes are in the browser's time zone; the server compares in UTC.
    if (from) params.set('from', new Date(`${from}T00:00:00`).toISOString());
    if (to) params.set('to', new Date(`${to}T23:59:59.999`).toISOString());
    return params;
}

function pageAuditLogs(direction) {
    const next = auditOffset + direction * AUDIT_PAGE_SIZE;
    if (next < 0 || next >= auditTotal) return;
    loadAuditLogs(next);
}

async function downloadCsv(url, filename, what) {
    try {
        const res = await apiFetch(url);
        if (!res.ok) {
            alert(res.status === 403 ? `You do not have permission to export ${what}.` : `Could not export ${what} (HTTP ${res.status}).`);
            return;
        }
        const link = document.createElement('a');
        link.href = URL.createObjectURL(await res.blob());
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(link.href), 10000);
    } catch (e) {
        alert(`Could not export ${what}: ${e}`);
    }
}

function exportAuditCsv() {
    const params = auditFilterQuery();
    params.set('format', 'csv');
    downloadCsv(`/api/auth/audit-logs?${params}`, 'nexus_audit_log.csv', 'the audit log');
}

function exportRunLedgerCsv() {
    downloadCsv('/api/runs/ledger?format=csv', 'nexus_run_ledger.csv', 'the run ledger');
}

async function verifyAuditChain() {
    const res = await apiFetch('/api/auth/audit-logs/verify');
    if (!res.ok) {
        alert(res.status === 403 ? 'You do not have permission to verify the audit log.' : `Verification failed to run (HTTP ${res.status}).`);
        return;
    }
    const r = await res.json();
    if (r.status === 'ok') {
        alert(`Audit trail intact.\n\n${r.rows_checked} entries checked; none was edited or removed.` +
              (r.unsealed_rows ? `\n${r.unsealed_rows} recent entries are not yet sealed.` : ''));
    } else {
        alert(`AUDIT TRAIL PROBLEM\n\nEntry #${r.problem.audit_id}: ${r.problem.reason}.\n\n` +
              `${r.rows_checked} earlier entries are intact. Compare with the copy held by your log collector.`);
    }
}

async function loadAuditLogs(offset = 0) {
    const container = document.getElementById('audit-logs-container');
    if (!container) return;
    const params = auditFilterQuery();
    params.set('limit', AUDIT_PAGE_SIZE);
    params.set('offset', offset);
    const res = await apiFetch(`/api/auth/audit-logs?${params}`);
    if (res.status === 403) {
        container.innerHTML = '<div class="py-6 text-center text-slate-400">The security audit log is visible to administrators and auditors only.</div>';
        return;
    }
    if (!res.ok) return;
    const logs = await res.json();
    auditOffset = offset;
    auditTotal = parseInt(res.headers.get('X-Total-Count') || `${logs.length}`, 10);
    const info = document.getElementById('audit-page-info');
    if (info) info.textContent = auditTotal ? `Entries ${offset + 1} to ${offset + logs.length} of ${auditTotal}` : '';
    const newer = document.getElementById('audit-page-newer');
    const older = document.getElementById('audit-page-older');
    if (newer) newer.disabled = offset <= 0;
    if (older) older.disabled = offset + logs.length >= auditTotal;
    if (!logs.length) {
        container.innerHTML = '<div class="py-6 text-center text-slate-400">No audit events match.</div>';
        return;
    }
    container.innerHTML = logs.map(l => `
        <div class="py-2 space-y-0.5">
            <div class="flex items-center justify-between">
                <span class="font-mono font-semibold text-amber-300 text-[11px]">${escapeHtml(l.action)}</span>
                <span class="text-[10px] text-slate-400">${serverDate(l.timestamp).toLocaleString()}</span>
            </div>
            <div class="text-[11px] text-slate-300">
                <b>${escapeHtml(l.actor)}</b> (${escapeHtml(l.actor_role)}) &rarr; <span class="text-cyan-300">${escapeHtml(l.target_name || l.target_type)}</span>
            </div>
            ${l.details ? `<div class="text-[10px] text-slate-400 break-words">${escapeHtml(l.details)}</div>` : ''}
            ${l.ip_address ? `<div class="text-[10px] text-slate-500">from ${escapeHtml(l.ip_address)}</div>` : ''}
        </div>
    `).join('');
}

function onLoginProviderChange() {
    const prov = document.getElementById('login-provider')?.value || 'local';
    document.getElementById('login-domain-wrap')?.classList.toggle('hidden', prov !== 'active_directory');
}

function openAuthModal() {
    const scopeDesc = (currentUser.allowed_customer_ids && currentUser.allowed_customer_ids.length)
        ? `Scoped (${currentUser.allowed_customer_ids.length} folder(s))`
        : 'All Client Folders';
    document.getElementById('auth-session-info').innerHTML = `
        <div>Active Principal: <b class="text-emerald-400">${escapeHtml(currentUser.username)}</b></div>
        <div>Active Role: <b class="text-indigo-300">${escapeHtml(currentUser.role)}</b> &bull; <span class="text-cyan-300">${escapeHtml(scopeDesc)}</span></div>
    `;
    const oidcWrap = document.getElementById('oidc-login-wrap');
    if (oidcWrap) {
        oidcWrap.classList.toggle('hidden', !(latestSystemStatus?.oidc_enabled || currentUser.oidc_enabled));
    }
    if (currentUser.ad_default_domain && document.getElementById('login-domain') && !document.getElementById('login-domain').value) {
        document.getElementById('login-domain').value = currentUser.ad_default_domain;
    }
    onLoginProviderChange();
    // A signed-in local account can change its own password here; it must, when an administrator set it.
    const canChange = !!authToken && currentUser.auth_method === 'bearer' && currentUser.auth_provider === 'local';
    document.getElementById('change-password-form')?.classList.toggle('hidden', !canChange);
    document.getElementById('login-form')?.classList.toggle('hidden', !!currentUser.must_change_password);
    document.getElementById('change-password-signout')?.classList.toggle('hidden', !currentUser.must_change_password);
    const note = document.getElementById('change-password-note');
    if (note) {
        note.textContent = currentUser.must_change_password
            ? `Your password was set by an administrator. Choose your own (at least ${currentUser.password_min_length || 12} characters) to continue.`
            : `At least ${currentUser.password_min_length || 12} characters. Your other sessions are signed out.`;
    }
    const cpErr = document.getElementById('change-password-error');
    if (cpErr) cpErr.textContent = '';
    document.getElementById('auth-modal').classList.remove('hidden');
}

async function handleChangePassword(e) {
    e.preventDefault();
    const errBox = document.getElementById('change-password-error');
    const current_password = document.getElementById('cp-current').value;
    const new_password = document.getElementById('cp-new').value;
    if (new_password !== document.getElementById('cp-confirm').value) {
        errBox.textContent = 'The two new passwords do not match.';
        return;
    }
    const res = await apiFetch('/api/auth/change-password', { method: 'POST', body: JSON.stringify({ current_password, new_password }) });
    if (!res.ok) {
        const err = await readJsonOrText(res);
        errBox.textContent = typeof err.detail === 'string' ? err.detail : (err.text || 'Could not change the password.');
        return;
    }
    authToken = (await res.json()).access_token;
    localStorage.setItem('nexus_auth_token', authToken);
    ['cp-current', 'cp-new', 'cp-confirm'].forEach(id => { document.getElementById(id).value = ''; });
    closeAuthModal();
    await refreshAuthSession();
    await loadReferenceData();
    await loadJobs();
    alert('Your password has been changed.');
}

function closeAuthModal() {
    document.getElementById('auth-modal').classList.add('hidden');
}

async function handleLogin(e) {
    e.preventDefault();
    const username = document.getElementById('login-username').value.trim();
    const password = document.getElementById('login-password').value;
    const auth_provider = document.getElementById('login-provider')?.value || 'local';
    const domain = document.getElementById('login-domain')?.value?.trim() || null;
    const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, auth_provider, domain })
    });
    if (!res.ok) {
        const err = await res.json();
        alert('Sign-in failed: ' + (err.detail || res.statusText));
        return;
    }
    const data = await res.json();
    authToken = data.access_token;
    localStorage.setItem('nexus_auth_token', authToken);
    document.getElementById('login-password').value = '';
    closeAuthModal();
    await refreshAuthSession();
    if (data.must_change_password) {
        openAuthModal();
        return;
    }
    await loadReferenceData();
    await loadJobs();
}

async function handleLogout() {
    if (authToken) {
        // End the session on the server too, so a copy of the token is useless afterwards.
        try { await apiFetch('/api/auth/logout', { method: 'POST' }); } catch (e) { /* offline: still clear it here */ }
    }
    clearAuthToken();
    closeAuthModal();
    await refreshAuthSession();
    await loadJobs();
}

// =============================================================================
// 8. JOB MODAL FORM & DYNAMIC PROMPT BUILDER
// =============================================================================
function populateJobModalSelectors(selectedAttachedIds = [], editingJobId = null, selectedOnSuccess = [], selectedOnFailure = []) {
    const custSel = document.getElementById('form-customer-id');
    custSel.innerHTML = allCustomers.map(c => `<option value="${c.id}">${escapeHtml(c.name)} (${escapeHtml(c.code)})</option>`).join('');

    const qSel = document.getElementById('form-queue-id');
    qSel.innerHTML = '<option value="">Inherit Customer Default Queue</option>' +
        allQueues.map(q => `<option value="${q.id}">${escapeHtml(q.name)} (${q.max_concurrency === 1 ? 'Single-Thread Serial' : 'Multi-Thread ' + q.max_concurrency})</option>`).join('');

    const runasSel = document.getElementById('form-runas-cred');
    runasSel.innerHTML = '<option value="">Inherit Customer Default Domain Account</option>' +
        allCredentials.filter(c => c.credential_type === 'domain_account').map(c =>
            `<option value="${c.id}">${escapeHtml(c.name)} (${escapeHtml(c.domain || '')}\\${escapeHtml(c.username || '')})</option>`
        ).join('');

    const holSel = document.getElementById('form-holiday-cal');
    holSel.innerHTML = '<option value="">None / Inherit Customer (Ignore if unset)</option>' +
        allHolidays.map(h => `<option value="${h.id}">${escapeHtml(h.name)}</option>`).join('');

    const credsContainer = document.getElementById('form-attached-creds-list');
    if (!allCredentials.length) {
        credsContainer.innerHTML = '<span class="text-slate-400 text-[11px]">No credentials in Vault yet (create FTP/Domain/Encryption secrets in the Vault tab).</span>';
    } else {
        credsContainer.innerHTML = allCredentials.map(c => {
            const checked = selectedAttachedIds.includes(c.id) ? 'checked' : '';
            return `
                <label class="inline-flex items-center space-x-1.5 px-2 py-1 rounded bg-slate-800 border border-slate-700 cursor-pointer">
                    <input type="checkbox" value="${c.id}" ${checked} class="attached-cred-cb rounded bg-slate-900">
                    <span class="font-mono text-[11px] text-emerald-300">${escapeHtml(c.name)}</span>
                    <span class="text-[10px] text-slate-400">(${escapeHtml(c.credential_type)})</span>
                </label>
            `;
        }).join('');
    }

    const candidateJobs = allJobs.filter(j => j.id !== editingJobId);
    const succBox = document.getElementById('form-on-success-jobs');
    const failBox = document.getElementById('form-on-failure-jobs');
    if (succBox && failBox) {
        if (!candidateJobs.length) {
            const emptyMsg = '<span class="text-slate-400 text-[11px]">Create another job first to chain downstream workflows.</span>';
            succBox.innerHTML = emptyMsg;
            failBox.innerHTML = emptyMsg;
        } else {
            succBox.innerHTML = candidateJobs.map(j => `
                <label class="inline-flex items-center space-x-1.5 px-2 py-0.5 rounded bg-slate-800 border border-slate-700 cursor-pointer">
                    <input type="checkbox" value="${j.id}" ${selectedOnSuccess.includes(j.id) ? 'checked' : ''} class="dag-succ-cb rounded bg-slate-900 text-emerald-500">
                    <span class="font-mono text-[10px] text-cyan-400">[${escapeHtml(getJobShortCode(j))}]</span>
                    <span class="text-[11px] text-slate-200">${escapeHtml(j.name)}</span>
                </label>
            `).join('');
            failBox.innerHTML = candidateJobs.map(j => `
                <label class="inline-flex items-center space-x-1.5 px-2 py-0.5 rounded bg-slate-800 border border-slate-700 cursor-pointer">
                    <input type="checkbox" value="${j.id}" ${selectedOnFailure.includes(j.id) ? 'checked' : ''} class="dag-fail-cb rounded bg-slate-900 text-rose-500">
                    <span class="font-mono text-[10px] text-cyan-400">[${escapeHtml(getJobShortCode(j))}]</span>
                    <span class="text-[11px] text-slate-200">${escapeHtml(j.name)}</span>
                </label>
            `).join('');
        }
    }
}

function onJobCustomerChange() {
    const custId = parseInt(document.getElementById('form-customer-id')?.value) || null;
    const cust = allCustomers.find(c => c.id === custId);
    const emailInput = document.getElementById('form-alert-email');
    const emailHint = document.getElementById('form-alert-email-hint');
    if (emailInput && emailHint) {
        if (cust && cust.alert_email) {
            emailInput.placeholder = `Blank = Email Client Fallback (${cust.alert_email})`;
            emailHint.innerHTML = `Client fallback: <code class="text-cyan-300">${escapeHtml(cust.alert_email)}</code>`;
        } else {
            emailInput.placeholder = 'Blank = Inherit Client Error Alert Email (e.g. job-owner@company.com)';
            emailHint.textContent = 'Blank = Inherit Client Email (unset on client)';
        }
    }

    const smsInput = document.getElementById('form-alert-sms');
    const smsHint = document.getElementById('form-alert-sms-hint');
    if (smsInput && smsHint) {
        if (cust && cust.alert_sms) {
            smsInput.placeholder = `Blank = Text Client Fallback (${cust.alert_sms})`;
            smsHint.innerHTML = `Client fallback: <code class="text-emerald-300">${escapeHtml(cust.alert_sms)}</code>`;
        } else {
            smsInput.placeholder = 'Blank = Inherit Client SMS (e.g. +14025550199)';
            smsHint.textContent = 'Blank = Inherit Client SMS (unset on client)';
        }
    }

    const sysDays = latestSystemStatus?.default_log_retention_days ?? 30;
    const sysRuns = latestSystemStatus?.default_log_retention_max_runs ?? 200;
    const inhDays = (cust && cust.default_log_retention_days !== null && cust.default_log_retention_days !== undefined) ? cust.default_log_retention_days : sysDays;
    const inhRuns = (cust && cust.default_log_retention_max_runs !== null && cust.default_log_retention_max_runs !== undefined) ? cust.default_log_retention_max_runs : sysRuns;
    const inhSrc = (cust && ((cust.default_log_retention_days !== null && cust.default_log_retention_days !== undefined) || (cust.default_log_retention_max_runs !== null && cust.default_log_retention_max_runs !== undefined)))
        ? 'Client Folder'
        : 'System Default';
    const logDaysInput = document.getElementById('form-log-days');
    const logRunsInput = document.getElementById('form-log-max-runs');
    const logHint = document.getElementById('form-log-retention-hint');
    if (logDaysInput) logDaysInput.placeholder = `Inherit (${inhDays === 0 ? 'Unlimited' : inhDays + 'd'})`;
    if (logRunsInput) logRunsInput.placeholder = `Inherit (${inhRuns === 0 ? 'Unlimited' : inhRuns + ' runs'})`;
    if (logHint) {
        logHint.innerHTML = `<i aria-hidden="true" class="fa-solid fa-recycle mr-1 text-cyan-400"></i>Blank log retention fields inherit from <b>${inhSrc}</b> (<code class="text-cyan-300">${escapeHtml(formatRetentionLabel(inhDays, inhRuns))}</code>). Set a lower run limit (e.g. <code>50</code>) on frequent file-mover jobs, or <code>0</code> for unlimited.`;
    }
}

// Server errors can come back as plain text (e.g. "Internal Server Error"); never let that surface as a JSON SyntaxError.
async function readJsonOrText(res) {
    const text = await res.text();
    try { return JSON.parse(text); } catch (e) { return { detail: text ? text.slice(0, 300) : res.statusText }; }
}

async function testJobAlertEmail(jobId) {
    const job = allJobs.find(j => j.id === jobId);
    if (!job) return;
    if (!confirm(`Verify error email routing (and send a test alert if SMTP is configured) for job "${job.name}"?`)) return;
    try {
        const res = await apiFetch(`/api/jobs/${jobId}/test-alert-email`, { method: 'POST' });
        const data = await readJsonOrText(res);
        if (!res.ok) {
            alert('Test email error: ' + (data.detail || res.statusText));
            return;
        }
        alert(
            `Error Alert Email Check — ${job.name}\n\n` +
            `• Resolved Recipient(s): ${(data.recipients || []).join(', ') || 'None'}\n` +
            `• Routing Source: ${data.source === 'job' ? 'Job-Level Email (Override)' : (data.source === 'client' ? 'Client-Level Fallback Email' : (data.source || 'None'))}\n` +
            `• SMTP Delivered: ${data.sent ? 'YES' : (data.reason === 'smtp_error' ? 'NO — the mail server could not be reached or refused the message' : 'Skipped (SMTP_HOST not set yet)')}\n\n` +
            `${data.detail || ''}`
        );
    } catch (e) {
        alert('Error testing alert email: ' + e);
    }
}

async function testJobAlertSms(jobId) {
    const job = allJobs.find(j => j.id === jobId);
    if (!job) return;
    if (!confirm(`Verify error SMS text routing (and send a test SMS if SMS provider is configured) for job "${job.name}"?`)) return;
    try {
        const res = await apiFetch(`/api/jobs/${jobId}/test-alert-sms`, { method: 'POST' });
        const data = await readJsonOrText(res);
        if (!res.ok) {
            alert('Test SMS error: ' + (data.detail || res.statusText));
            return;
        }
        alert(
            `Error Alert SMS Check — ${job.name}\n\n` +
            `• Resolved Phone Number(s): ${(data.recipients || []).join(', ') || 'None'}\n` +
            `• Routing Source: ${data.source === 'job' ? 'Job-Level SMS (Override)' : (data.source === 'client' ? 'Client-Level Fallback SMS' : (data.source || 'None'))}\n` +
            `• Provider: ${data.provider || 'Not configured'}\n` +
            `• SMS Delivered: ${data.sent ? 'YES' : 'Skipped (SMS gateway not set yet)'}\n\n` +
            `${data.detail || ''}`
        );
    } catch (e) {
        alert('Error testing alert SMS: ' + e);
    }
}

function setWeekdayPreset(mode) {
    document.querySelectorAll('.day-cb').forEach(cb => {
        if (mode === 'all') cb.checked = true;
        else if (mode === 'mf') cb.checked = ['mon', 'tue', 'wed', 'thu', 'fri'].includes(cb.value);
    });
}

function getSelectedAllowedDaysString() {
    const checked = Array.from(document.querySelectorAll('.day-cb:checked')).map(cb => cb.value);
    if (checked.length === 0 || checked.length === 7) return null;
    return checked.join(',');
}

function setAllowedDaysCheckboxes(allowedStr) {
    if (!allowedStr) {
        setWeekdayPreset('all');
        return;
    }
    const parts = allowedStr.toLowerCase().split(',').map(s => s.trim());
    document.querySelectorAll('.day-cb').forEach(cb => {
        cb.checked = parts.includes(cb.value);
    });
}

function addPromptParamRow(param = { name: '', label: '', default: '', required: true, type: 'text' }) {
    const container = document.getElementById('prompt-params-rows');
    const row = document.createElement('div');
    row.className = 'prompt-param-row grid grid-cols-1 sm:grid-cols-12 gap-2 items-center bg-slate-900/70 p-2 rounded-lg border border-slate-800';
    row.innerHTML = `
        <input type="text" placeholder="VarName (e.g. RunDate)" value="${escapeHtml(param.name || '')}" class="pp-name sm:col-span-3 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 font-mono" required>
        <input type="text" placeholder="Question prompt shown to user" value="${escapeHtml(param.label || '')}" class="pp-label sm:col-span-4 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200">
        <input type="text" placeholder="Default value" value="${escapeHtml(param.default || '')}" class="pp-default sm:col-span-3 bg-slate-900 border border-slate-700 rounded px-2 py-1 text-slate-200 font-mono">
        <label class="sm:col-span-1 inline-flex items-center text-[10px] text-slate-400"><input type="checkbox" class="pp-req mr-1" ${param.required !== false ? 'checked' : ''}>Req</label>
        <button type="button" onclick="this.parentElement.remove()" class="sm:col-span-1 text-rose-400 hover:text-rose-300 text-right"><i aria-hidden="true" class="fa-solid fa-trash"></i></button>
    `;
    // The editor has no fields for these, so carry them on the row and write them back unchanged on save.
    row.dataset.ppType = param.type || 'text';
    if (Array.isArray(param.options)) row.dataset.ppOptions = JSON.stringify(param.options);
    container.appendChild(row);
}

function collectPromptParamsSchema() {
    const rows = Array.from(document.querySelectorAll('.prompt-param-row'));
    const schema = [];
    rows.forEach(r => {
        const name = r.querySelector('.pp-name').value.trim();
        if (!name) return;
        const entry = {
            name,
            label: r.querySelector('.pp-label').value.trim() || name,
            default: r.querySelector('.pp-default').value,
            required: r.querySelector('.pp-req').checked,
            type: r.dataset.ppType || 'text'
        };
        if (r.dataset.ppOptions) {
            try { entry.options = JSON.parse(r.dataset.ppOptions); } catch (e) {}
        }
        schema.push(entry);
    });
    return schema.length > 0 ? schema : null;
}

function fillWinScpTemplate() {
    document.getElementById('form-script-type').value = 'powershell';
    document.querySelector('input[name="script_source"][value="file"]').checked = true;
    toggleScriptSource();
    document.getElementById('form-script-path').value = 'sample_winscp_ftp_poll.ps1';
    document.getElementById('form-arguments').value = '-CredPrefix FTP_PARTNER -RemoteDirectory /incoming -FileMask *.csv -DryRun';
    document.getElementById('form-schedule-type').value = 'interval_mins';
    document.getElementById('form-schedule-value').value = '15';
    setWeekdayPreset('mf');
    updateSchedulePlaceholder();
}

async function openCreateModal() {
    await loadReferenceData();
    document.getElementById('form-job-id').value = '';
    document.getElementById('modal-title').innerHTML = '<i aria-hidden="true" class="fa-solid fa-circle-plus text-indigo-400 mr-2"></i> Create New Scheduled Job';
    document.getElementById('job-form').reset();
    populateJobModalSelectors([], null, [], []);

    if (selectedCustomerFilter) {
        document.getElementById('form-customer-id').value = selectedCustomerFilter;
    }

    document.getElementById('prompt-params-rows').innerHTML = '';
    setWeekdayPreset('all');
    document.getElementById('form-is-enabled').checked = true;
    document.getElementById('form-timeout').value = '3600';
    document.getElementById('form-retries').value = '0';
    document.getElementById('form-retry-delay').value = '10';
    document.getElementById('form-log-days').value = '';
    document.getElementById('form-log-max-runs').value = '';
    document.getElementById('form-sla-max-duration').value = '';
    document.getElementById('form-sla-deadline').value = '';
    document.getElementById('form-alert-email').value = '';
    document.getElementById('form-alert-sms').value = '';
    document.getElementById('form-watch-pattern').value = '*.*';
    document.getElementById('form-misfire-policy').value = 'run_once_immediately';

    onJobCustomerChange();
    toggleScriptSource();
    toggleArchiveAction();
    updateSchedulePlaceholder();
    document.getElementById('job-modal').classList.remove('hidden');
}

async function editJob(jobId) {
    await loadReferenceData();
    const job = allJobs.find(j => j.id === jobId);
    if (!job) return;

    let attachedIds = [];
    let succIds = [];
    let failIds = [];
    try { attachedIds = job.credential_ids ? JSON.parse(job.credential_ids) : []; } catch (e) { attachedIds = []; }
    try { succIds = job.on_success_job_ids ? JSON.parse(job.on_success_job_ids) : []; } catch (e) { succIds = []; }
    try { failIds = job.on_failure_job_ids ? JSON.parse(job.on_failure_job_ids) : []; } catch (e) { failIds = []; }

    populateJobModalSelectors(attachedIds, job.id, succIds, failIds);

    document.getElementById('form-job-id').value = job.id;
    document.getElementById('modal-title').innerHTML = `<i aria-hidden="true" class="fa-solid fa-pen-to-square text-indigo-400 mr-2"></i> Edit Job: ${escapeHtml(job.name)}`;
    document.getElementById('form-name').value = job.name;
    document.getElementById('form-customer-id').value = job.customer_id || '';
    document.getElementById('form-queue-id').value = job.queue_id || '';
    document.getElementById('form-description').value = job.description || '';
    document.getElementById('form-script-type').value = job.script_type;

    if (job.script_content) {
        document.querySelector('input[name="script_source"][value="inline"]').checked = true;
        document.getElementById('form-script-content').value = job.script_content;
        document.getElementById('form-script-path').value = '';
    } else {
        document.querySelector('input[name="script_source"][value="file"]').checked = true;
        document.getElementById('form-script-path').value = job.script_path || '';
        document.getElementById('form-script-content').value = '';
    }
    toggleScriptSource();

    document.getElementById('form-arguments').value = job.arguments || '';
    document.getElementById('form-working-dir').value = job.working_dir || '';
    document.getElementById('form-exec-mode').value = job.execution_mode || '';
    document.getElementById('form-target-server').value = job.target_server || '';
    document.getElementById('form-runas-cred').value = job.run_as_credential_id || '';

    const val = job.schedule_value || '';
    if (job.schedule_type === 'file_watch') {
        document.getElementById('form-schedule-type').value = 'file_watch';
        document.getElementById('form-schedule-value').value = '';
    } else if (job.schedule_type === 'interval') {
        if (val.endsWith('m')) {
            document.getElementById('form-schedule-type').value = 'interval_mins';
            document.getElementById('form-schedule-value').value = val.replace('m', '');
        } else if (val.endsWith('h')) {
            document.getElementById('form-schedule-type').value = 'interval_hours';
            document.getElementById('form-schedule-value').value = val.replace('h', '');
        } else {
            document.getElementById('form-schedule-type').value = 'interval';
            document.getElementById('form-schedule-value').value = val;
        }
    } else {
        document.getElementById('form-schedule-type').value = job.schedule_type;
        document.getElementById('form-schedule-value').value = val;
    }

    setAllowedDaysCheckboxes(job.allowed_days);
    document.getElementById('form-holiday-cal').value = job.holiday_calendar_id || '';
    document.getElementById('form-holiday-behavior').value = job.holiday_behavior || 'skip';
    document.getElementById('form-misfire-policy').value = job.misfire_policy || 'run_once_immediately';

    document.getElementById('form-watch-folder').value = job.watch_folder || '';
    document.getElementById('form-watch-pattern').value = job.watch_pattern || '*.*';
    document.getElementById('form-watch-action').value = job.watch_action || 'none';
    document.getElementById('form-archive-folder').value = job.archive_folder || '';

    document.getElementById('prompt-params-rows').innerHTML = '';
    parsePromptSchema(job.parameters_schema).forEach(p => addPromptParamRow(p));

    document.getElementById('form-timeout').value = job.timeout_seconds;
    document.getElementById('form-retries').value = job.max_retries;
    document.getElementById('form-retry-delay').value = job.retry_delay_seconds;
    document.getElementById('form-log-days').value = (job.log_retention_days !== null && job.log_retention_days !== undefined) ? job.log_retention_days : '';
    document.getElementById('form-log-max-runs').value = (job.log_retention_max_runs !== null && job.log_retention_max_runs !== undefined) ? job.log_retention_max_runs : '';
    document.getElementById('form-sla-max-duration').value = job.sla_max_duration_seconds || '';
    document.getElementById('form-sla-deadline').value = job.sla_deadline_time || '';
    document.getElementById('form-alert-email').value = job.alert_email || '';
    document.getElementById('form-alert-sms').value = job.alert_sms || '';
    document.getElementById('form-is-enabled').checked = job.is_enabled;

    onJobCustomerChange();
    toggleArchiveAction();
    updateSchedulePlaceholder();
    document.getElementById('job-modal').classList.remove('hidden');
}

function closeModal() {
    document.getElementById('job-modal').classList.add('hidden');
}

// ---- Script syntax check (inline scripts) ----------------------------------
async function requestSyntaxCheck() {
    const res = await apiFetch('/api/jobs/check-syntax', {
        method: 'POST',
        body: JSON.stringify({
            script_type: document.getElementById('form-script-type').value,
            script_content: document.getElementById('form-script-content').value
        })
    });
    if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try { const e = await res.json(); detail = typeof e.detail === 'string' ? e.detail : detail; } catch (e) {}
        throw new Error(detail);
    }
    return res.json();
}

function syntaxIssueText(issue) {
    const where = issue.line ? `Line ${issue.line}${issue.column ? ', col ' + issue.column : ''}: ` : '';
    return where + issue.message;
}

function clearSyntaxCheckResult() {
    const box = document.getElementById('syntax-check-result');
    if (!box) return;
    box.classList.add('hidden');
    box.innerHTML = '';
}

function renderSyntaxCheckResult(result) {
    const box = document.getElementById('syntax-check-result');
    if (!box) return;
    const looks = {
        ok: ['border-emerald-700 bg-emerald-950/40 text-emerald-200', 'fa-circle-check', 'No syntax errors found'],
        errors: ['border-rose-700 bg-rose-950/40 text-rose-200', 'fa-circle-xmark', 'Syntax errors found'],
        warnings: ['border-amber-700 bg-amber-950/40 text-amber-200', 'fa-triangle-exclamation', 'Possible problems found'],
        unavailable: ['border-slate-600 bg-slate-900 text-slate-300', 'fa-circle-info', 'Not checked']
    };
    const [classes, icon, title] = looks[result.status] || looks.unavailable;
    const remote = (document.getElementById('form-exec-mode')?.value || '').startsWith('remote')
        ? ['This job runs on a remote server, which may have a different interpreter version than the one used for this check.'] : [];
    const issues = (result.issues || []).map(i =>
        `<li><button type="button" class="text-left underline decoration-dotted hover:brightness-125" onclick="goToScriptLine(${Number(i.line) || 0}, ${Number(i.column) || 0})">${escapeHtml(syntaxIssueText(i))}</button></li>`).join('');
    const notes = [...(result.notes || []), ...remote].map(n => `<div class="mt-1 opacity-80">${escapeHtml(n)}</div>`).join('');
    box.className = `mt-2 rounded-lg border px-3 py-2 text-xs ${classes}`;
    box.innerHTML = `<div class="font-semibold"><i aria-hidden="true" class="fa-solid ${icon} mr-1"></i>${title}</div>`
        + (issues ? `<ul class="mt-1 space-y-0.5 font-mono">${issues}</ul>` : '')
        + (result.checker && result.checker !== 'none' ? `<div class="mt-1 opacity-70">Checked with: ${escapeHtml(result.checker)}</div>` : '')
        + notes;
}

// Puts the cursor on the reported line (and column) in the script box.
function goToScriptLine(line, column) {
    const area = document.getElementById('form-script-content');
    if (!area || !line) return;
    const lines = area.value.split('\n');
    let pos = 0;
    for (let i = 0; i < Math.min(line - 1, lines.length); i++) pos += lines[i].length + 1;
    const lineLen = (lines[line - 1] || '').length;
    const start = pos + Math.min(Math.max((column || 1) - 1, 0), lineLen);
    area.focus();
    area.setSelectionRange(column ? start : pos, pos + lineLen);
    const lineHeight = parseFloat(getComputedStyle(area).lineHeight) || 18;
    area.scrollTop = Math.max(0, (line - 3) * lineHeight);
}

async function checkScriptSyntax() {
    const btn = document.getElementById('btn-check-syntax');
    if (!document.getElementById('form-script-content').value.trim()) {
        renderSyntaxCheckResult({ status: 'errors', checker: 'none', issues: [{ message: 'The script is empty.' }], notes: [] });
        return;
    }
    btn.disabled = true;
    btn.classList.add('opacity-60');
    try {
        const result = await requestSyntaxCheck();
        renderSyntaxCheckResult(result);
        if (typeof announce === 'function') {
            announce(result.status === 'ok' ? 'No syntax errors found.' : `Syntax check: ${(result.issues || []).length} item(s) to review.`);
        }
    } catch (e) {
        renderSyntaxCheckResult({ status: 'unavailable', checker: 'none', issues: [], notes: ['The syntax check could not be run: ' + e.message] });
    } finally {
        btn.disabled = false;
        btn.classList.remove('opacity-60');
    }
}

function toggleScriptSource() {
    clearSyntaxCheckResult();  // also runs whenever the job form is opened or loaded
    const source = document.querySelector('input[name="script_source"]:checked').value;
    document.getElementById('source-file-block').classList.toggle('hidden', source !== 'file');
    document.getElementById('source-inline-block').classList.toggle('hidden', source === 'file');
}

function toggleArchiveAction() {
    const action = document.getElementById('form-watch-action').value;
    document.getElementById('archive-folder-container').classList.toggle('hidden', action !== 'archive');
}

function updateScriptSourceLabels() {
    clearSyntaxCheckResult();  // a result for the previous script type no longer applies
    const type = document.getElementById('form-script-type').value;
    const pathInput = document.getElementById('form-script-path');
    if (type === 'powershell') pathInput.placeholder = 'e.g. sample_winscp_ftp_poll.ps1 or D:\\Jobs\\sync.ps1';
    else if (type === 'batch') pathInput.placeholder = 'e.g. sample_batch.bat';
    else if (type === 'python') pathInput.placeholder = 'e.g. sample_python.py';
    else if (type === 'bash') pathInput.placeholder = 'e.g. sample_bash.sh or /opt/jobs/etl.sh';
    else if (type === 'perl') pathInput.placeholder = 'e.g. sample_perl.pl or D:\\Scripts\\report.pl';
    else pathInput.placeholder = 'e.g. sample_bash.sh';
}

function updateSchedulePlaceholder() {
    const type = document.getElementById('form-schedule-type').value;
    const valContainer = document.getElementById('schedule-value-container');
    const valInput = document.getElementById('form-schedule-value');
    const label = document.getElementById('schedule-value-label');
    const help = document.getElementById('schedule-help-text');
    const fileWatchBlock = document.getElementById('file-watch-block');

    if (type === 'interval_mins') {
        valContainer.classList.remove('hidden');
        label.textContent = 'Repeat Every (Minutes) *';
        valInput.placeholder = 'e.g. 15';
        help.innerHTML = 'Polls/runs automatically every <span class="text-indigo-400">X minutes</span> on checked weekdays.';
        fileWatchBlock.classList.add('hidden');
    } else if (type === 'interval_hours') {
        valContainer.classList.remove('hidden');
        label.textContent = 'Repeat Every (Hours) *';
        valInput.placeholder = 'e.g. 2';
        help.innerHTML = 'Runs automatically every <span class="text-indigo-400">X hours</span> on checked weekdays.';
        fileWatchBlock.classList.add('hidden');
    } else if (type === 'daily') {
        valContainer.classList.remove('hidden');
        label.textContent = 'Time of Day (24h HH:MM) *';
        valInput.placeholder = 'e.g. 08:30 or 17:15';
        help.innerHTML = 'Runs once per allowed day at <span class="text-indigo-400">HH:MM</span> (respecting M–F &amp; Holiday Calendar).';
        fileWatchBlock.classList.add('hidden');
    } else if (type === 'cron') {
        valContainer.classList.remove('hidden');
        label.textContent = 'Cron Expression *';
        valInput.placeholder = 'e.g. 0 8 * * 1-5';
        help.innerHTML = 'Standard 5-part cron (<span class="text-indigo-400">min hour day month weekday</span>).';
        fileWatchBlock.classList.add('hidden');
    } else if (type === 'interval') {
        valContainer.classList.remove('hidden');
        label.textContent = 'Interval (Seconds) *';
        valInput.placeholder = 'e.g. 300';
        help.innerHTML = 'Runs every <span class="text-indigo-400">N seconds</span>.';
        fileWatchBlock.classList.add('hidden');
    } else if (type === 'file_watch') {
        valContainer.classList.add('hidden');
        help.innerHTML = 'Triggers when a matching file lands in the Watch Folder (or inherited Customer Watch Folder).';
        fileWatchBlock.classList.remove('hidden');
    } else {
        valContainer.classList.add('hidden');
        help.innerHTML = 'Manual / API trigger only.';
        fileWatchBlock.classList.add('hidden');
    }
}

async function handleFormSubmit(e) {
    e.preventDefault();
    const jobId = document.getElementById('form-job-id').value;
    const source = document.querySelector('input[name="script_source"]:checked').value;
    const uiType = document.getElementById('form-schedule-type').value;
    const rawVal = document.getElementById('form-schedule-value').value.trim();

    let backendSchedType = uiType;
    let backendSchedVal = rawVal;
    if (uiType === 'interval_mins') {
        backendSchedType = 'interval';
        backendSchedVal = rawVal ? `${rawVal}m` : null;
    } else if (uiType === 'interval_hours') {
        backendSchedType = 'interval';
        backendSchedVal = rawVal ? `${rawVal}h` : null;
    } else if (uiType === 'file_watch') {
        backendSchedType = 'file_watch';
        backendSchedVal = null;
    }

    const selectedCredIds = Array.from(document.querySelectorAll('.attached-cred-cb:checked')).map(cb => parseInt(cb.value));
    const selectedOnSuccIds = Array.from(document.querySelectorAll('.dag-succ-cb:checked')).map(cb => parseInt(cb.value));
    const selectedOnFailIds = Array.from(document.querySelectorAll('.dag-fail-cb:checked')).map(cb => parseInt(cb.value));
    const rawSlaDur = parseInt(document.getElementById('form-sla-max-duration').value, 10);

    const payload = {
        name: document.getElementById('form-name').value.trim(),
        customer_id: parseInt(document.getElementById('form-customer-id').value) || null,
        queue_id: parseInt(document.getElementById('form-queue-id').value) || null,
        description: document.getElementById('form-description').value.trim() || null,
        script_type: document.getElementById('form-script-type').value,
        script_path: source === 'file' ? document.getElementById('form-script-path').value.trim() || null : null,
        script_content: source === 'inline' ? document.getElementById('form-script-content').value : null,
        arguments: document.getElementById('form-arguments').value.trim() || null,
        working_dir: document.getElementById('form-working-dir').value.trim() || null,
        execution_mode: document.getElementById('form-exec-mode').value || null,
        target_server: document.getElementById('form-target-server').value.trim() || null,
        run_as_credential_id: parseInt(document.getElementById('form-runas-cred').value) || null,
        credential_ids: selectedCredIds,
        parameters_schema: collectPromptParamsSchema(),
        schedule_type: backendSchedType,
        schedule_value: backendSchedVal || null,
        allowed_days: getSelectedAllowedDaysString(),
        holiday_calendar_id: parseInt(document.getElementById('form-holiday-cal').value) || null,
        holiday_behavior: document.getElementById('form-holiday-behavior').value || 'skip',
        misfire_policy: document.getElementById('form-misfire-policy').value || 'run_once_immediately',
        watch_folder: document.getElementById('form-watch-folder').value.trim() || null,
        watch_pattern: document.getElementById('form-watch-pattern').value.trim() || '*.*',
        watch_action: document.getElementById('form-watch-action').value || 'none',
        archive_folder: document.getElementById('form-archive-folder').value.trim() || null,
        timeout_seconds: parseInt(document.getElementById('form-timeout').value) || 3600,
        max_retries: parseInt(document.getElementById('form-retries').value) || 0,
        retry_delay_seconds: parseInt(document.getElementById('form-retry-delay').value) || 10,
        log_retention_days: parseOptionalNonNegativeInt(document.getElementById('form-log-days').value),
        log_retention_max_runs: parseOptionalNonNegativeInt(document.getElementById('form-log-max-runs').value),
        on_success_job_ids: selectedOnSuccIds,
        on_failure_job_ids: selectedOnFailIds,
        sla_max_duration_seconds: (!Number.isNaN(rawSlaDur) && rawSlaDur > 0) ? rawSlaDur : null,
        sla_deadline_time: document.getElementById('form-sla-deadline').value.trim() || null,
        alert_email: document.getElementById('form-alert-email').value.trim() || null,
        alert_sms: document.getElementById('form-alert-sms').value.trim() || null,
        is_enabled: document.getElementById('form-is-enabled').checked
    };

    if (source === 'file' && !payload.script_path) {
        alert('Please specify a script file path on disk.');
        return;
    }
    if (source === 'inline' && !payload.script_content) {
        alert('Please enter inline script code.');
        return;
    }

    // Parse the inline script before saving. Only definite syntax errors interrupt the save,
    // and the user may still save anyway; a check that cannot run never blocks saving.
    if (source === 'inline') {
        try {
            const check = await requestSyntaxCheck();
            renderSyntaxCheckResult(check);
            if (check.status === 'errors') {
                const shown = (check.issues || []).slice(0, 8).map(i => '  • ' + syntaxIssueText(i)).join('\n');
                const more = (check.issues || []).length > 8 ? `\n  (and ${(check.issues || []).length - 8} more)` : '';
                if (!confirm(`The script has syntax errors and will fail when it runs:\n\n${shown}${more}\n\nSave it anyway?`)) return;
            }
        } catch (e) { /* check unavailable: save as before */ }
    }

    const res = await apiFetch(jobId ? `/api/jobs/${jobId}` : '/api/jobs', {
        method: jobId ? 'PUT' : 'POST',
        body: JSON.stringify(payload)
    });

    if (!res.ok) {
        let detail = `HTTP ${res.status}`;
        try {
            const err = await res.json();
            // Validation errors arrive as a list of {msg}; show the messages, not "[object Object]".
            detail = Array.isArray(err.detail) ? err.detail.map(d => d.msg || JSON.stringify(d)).join('; ')
                : (typeof err.detail === 'string' ? err.detail : JSON.stringify(err));
        } catch (e) {}
        alert('Error saving job: ' + detail);
        return;
    }

    closeModal();
    await notifyIfPendingApproval(res);
    await loadReferenceData();
    await loadJobs();
    checkStatus();
}

// The API returns UTC timestamps that SQLite strips of their timezone marker (no trailing "Z"),
// which browsers then misread as local time. Treat any timezone-less ISO string as UTC.
function serverDate(value) {
    if (value instanceof Date) return value;
    if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(value) && !/(Z|[+-]\d{2}:?\d{2})$/i.test(value)) {
        return new Date(value.replace(' ', 'T') + 'Z');
    }
    return new Date(value);
}

// A value as a JavaScript string literal that is safe inside an inline handler attribute, e.g.
//   onclick="deleteJob(${job.id}, ${jsArg(job.name)})"
// escapeHtml alone is NOT enough there: the browser turns &#039; back into ' before running the handler, so a
// name containing a quote could break out of the string and run script. JSON.stringify makes the literal,
// escapeHtml then protects the attribute.
function jsArg(value) {
    return escapeHtml(JSON.stringify(value === null || value === undefined ? '' : String(value)));
}

function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    const map = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;' };
    return text.toString().replace(/[&<>"']/g, m => map[m]);
}

// =============================================================================
// 9. INTERACTIVE HOW-TO VIDEO WALKTHROUGHS ENGINE (WITH VOICE NARRATION)
// =============================================================================
let currentVideoTutorial = null;
let isVideoPlaying = false;
let videoCurrentTime = 0;
let videoPlaybackSpeed = 1.0;
let videoTimerInterval = null;
let isVideoSoundEnabled = true;
let lastAnnouncedStep = null;

function playStepTransitionSound() {
    if (!isVideoSoundEnabled) return;
    try {
        const AudioContext = window.AudioContext || window.webkitAudioContext;
        if (!AudioContext) return;
        const ctx = new AudioContext();
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(587.33, ctx.currentTime);
        osc.frequency.exponentialRampToValueAtTime(880, ctx.currentTime + 0.15);
        gain.gain.setValueAtTime(0.08, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.25);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start();
        osc.stop(ctx.currentTime + 0.25);
    } catch (e) {}
}

function speakNarration(text) {
    if (!isVideoSoundEnabled || !('speechSynthesis' in window)) return;
    try {
        window.speechSynthesis.cancel();
        const utterance = new SpeechSynthesisUtterance(text);
        utterance.rate = Math.max(0.85, Math.min(1.4, videoPlaybackSpeed * 0.95));
        utterance.pitch = 1.0;
        const voices = window.speechSynthesis.getVoices();
        const preferredVoice = voices.find(v => v.lang.startsWith('en') && (v.name.includes('Natural') || v.name.includes('Google') || v.name.includes('David') || v.name.includes('Zira') || v.name.includes('Samantha')));
        if (preferredVoice) utterance.voice = preferredVoice;
        window.speechSynthesis.speak(utterance);
    } catch (e) {}
}

function toggleVideoSound() {
    isVideoSoundEnabled = !isVideoSoundEnabled;
    const btn = document.getElementById('vid-sound-btn');
    const status = document.getElementById('video-sound-status');
    if (btn) {
        btn.innerHTML = isVideoSoundEnabled ? '<i aria-hidden="true" class="fa-solid fa-volume-high"></i>' : '<i aria-hidden="true" class="fa-solid fa-volume-xmark"></i>';
        btn.className = isVideoSoundEnabled
            ? 'p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-emerald-400 w-8 h-8 flex items-center justify-center transition'
            : 'p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-400 w-8 h-8 flex items-center justify-center transition';
    }
    if (status) {
        status.innerHTML = isVideoSoundEnabled
            ? '<i aria-hidden="true" class="fa-solid fa-headphones mr-1"></i>Voice Narration ON'
            : '<i aria-hidden="true" class="fa-solid fa-volume-xmark mr-1"></i>Voice Narration MUTED';
        status.className = isVideoSoundEnabled ? 'text-[11px] text-emerald-400 hidden sm:inline' : 'text-[11px] text-slate-400 hidden sm:inline';
    }
    if (!isVideoSoundEnabled && ('speechSynthesis' in window)) {
        window.speechSynthesis.cancel();
    } else if (isVideoSoundEnabled && isVideoPlaying && currentVideoTutorial) {
        const activeStep = currentVideoTutorial.steps.find(
            s => videoCurrentTime >= s.timeRange[0] && videoCurrentTime <= s.timeRange[1]
        ) || currentVideoTutorial.steps[0];
        speakNarration(`${activeStep.heading}. ${activeStep.description}`);
    }
}

const videoTutorials = {
    ps1_quickstart: {
        id: 'ps1_quickstart',
        title: 'Video 1: 6 Native Script Engines (PowerShell, Batch, Python, Bash, Perl) & FTP Polling',
        duration: 90,
        badgeColor: 'bg-indigo-900 text-indigo-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 22],
                heading: 'Step 1: Choose Script Language & Keep Script on Hard Drive',
                description: 'Click New Job, choose a Customer Folder, pick PowerShell, Batch, Python, Bash, Perl, or Shell, and select Hard Drive File Path so scripts stay on disk rather than inside the database.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-indigo-500/80 rounded-xl p-4 text-left shadow-2xl space-y-2 text-xs">
                    <div class="text-indigo-400 font-semibold border-b border-slate-800 pb-1">Multi-Runtime Disk Script Configuration</div>
                    <div>Engines: <code class="text-cyan-300">.ps1 • .bat/.cmd • .py • .sh/.bash • .pl</code></div>
                    <div>Script Path on Disk: <code class="text-emerald-400">sample_winscp_ftp_poll.ps1</code></div>
                </div>`
            },
            {
                step: 2,
                timeRange: [22, 45],
                heading: 'Step 2: Attach AES-256-GCM Encrypted FTP/SFTP Credentials',
                description: 'Attach your FTP or SFTP credential from the Encrypted Vault. WinSCP and scripts receive credentials securely in memory without involving an external MFT team.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-emerald-500/70 rounded-xl p-4 text-left shadow-2xl space-y-2 text-xs">
                    <div class="text-emerald-400 font-semibold border-b border-slate-800 pb-1">Vault Secret Injection</div>
                    <div>Attached Credential: <code class="text-emerald-300">FTP_PARTNER (AES-256-GCM + DPAPI)</code></div>
                    <div>Arguments: <code class="text-amber-300">-CredPrefix FTP_PARTNER -RemoteDirectory /incoming -FileMask *.csv</code></div>
                </div>`
            },
            {
                step: 3,
                timeRange: [45, 68],
                heading: 'Step 3: Poll Every 15 Minutes Monday Through Friday',
                description: 'Select Repeat Every 15 Minutes and click M-F Weekdays so the FTP polling job runs automatically during business days.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-slate-700 rounded-xl p-4 text-left shadow-2xl space-y-2 text-xs">
                    <div class="text-cyan-400 font-semibold">Schedule: Every 15m | Allowed Days: MON, TUE, WED, THU, FRI</div>
                    <div class="text-slate-300">WinSCP / PowerShell polls remote SFTP and drops files into incoming folder.</div>
                </div>`
            },
            {
                step: 4,
                timeRange: [68, 90],
                heading: 'Step 4: Inspect Auto-Redacted Console Output',
                description: 'View stdout, stderr, duration, server name, and exit code 0 in Execution History with automatic secret masking.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-emerald-600 rounded-xl p-3 text-left font-mono text-[11px] space-y-1">
                    <div class="text-emerald-400">✓ Run #101 Finished | Server: localhost | Exit Code: 0</div>
                    <div class="text-slate-300">Connected via WinSCP SFTP to sftp.partner.com:22</div>
                    <div class="text-emerald-300">Downloaded 3 CSV files cleanly.</div>
                </div>`
            }
        ]
    },
    interval_scheduling: {
        id: 'interval_scheduling',
        title: 'Video 2: M–F Weekdays, Intervals, Daily Times & Holiday Logic',
        duration: 105,
        badgeColor: 'bg-emerald-900 text-emerald-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 26],
                heading: 'Step 1: Every X Minutes or Hours with Weekday Filtering',
                description: 'Configure sub-hourly or hourly intervals and check specific days of the week such as Monday through Friday or Tuesday and Thursday.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-emerald-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-emerald-400 font-semibold">Interval + Day-of-Week Filter</div>
                    <div>Interval: <code class="text-amber-300">Every 30 Minutes</code> • Days: <code class="text-indigo-300">Mon, Tue, Wed, Thu, Fri</code></div>
                </div>`
            },
            {
                step: 2,
                timeRange: [26, 52],
                heading: 'Step 2: Daily Runs at Specific Wall-Clock Time',
                description: 'Select Daily at HH:MM to run once per business day at an exact local time such as 08:30 AM without writing raw cron expressions.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-indigo-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-indigo-300 font-semibold">Daily Schedule Mode</div>
                    <div>Time: <code class="text-emerald-400">08:30</code> • Allowed Days: <code class="text-white">M–F Weekdays</code></div>
                </div>`
            },
            {
                step: 3,
                timeRange: [52, 78],
                heading: 'Step 3: Optional Holiday Logic (Software 1 vs Software 2)',
                description: 'Software 1 jobs leave Holiday Calendar set to None, while Software 2 jobs attach the US Federal & Business Holiday Calendar to skip or defer runs to the next business day.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-rose-500/80 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-rose-300 font-semibold">Holiday Calendar Behavior</div>
                    <div>Calendar: <code>US Federal & Business Holidays</code></div>
                    <div>On Holiday: <span class="text-emerald-300">Defer to Next Business Day</span></div>
                </div>`
            },
            {
                step: 4,
                timeRange: [78, 105],
                heading: 'Step 4: Pausing Individual Jobs or Entire Customer Folders',
                description: 'Click the Pause icon on any job, batch queue, or customer folder to temporarily suspend scheduling without deleting configurations.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-amber-500/80 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-amber-300 font-semibold">Instant Pause / Resume Controls</div>
                    <div class="text-slate-300">Pause single jobs, pause a Batch Queue, or pause an entire Customer Folder during maintenance windows.</div>
                </div>`
            }
        ]
    },
    file_triggers: {
        id: 'file_triggers',
        title: 'Video 3: File Arrival Triggers & Customer Default Folders',
        duration: 120,
        badgeColor: 'bg-amber-900 text-amber-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 30],
                heading: 'Step 1: Watch Folder & Inherited Customer Paths',
                description: 'Configure a dedicated Watch Folder or leave it blank to inherit the Customer Folder default incoming and archive directories.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-amber-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-amber-400 font-semibold">Watch Folder Configuration</div>
                    <div>Watch Path: <code>D:\\Jobs\\Software1\\Incoming</code> • Filter: <code class="text-amber-300">*.csv</code></div>
                </div>`
            },
            {
                step: 2,
                timeRange: [30, 60],
                heading: 'Step 2: Safe File Copy Lock Detection',
                description: 'NexusOrchestrator verifies file size stability and read/write lock release before enqueueing the job so half-copied files never crash scripts.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-cyan-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-cyan-300 font-semibold">Lock Check Passed &rarr; Enqueued</div>
                    <div>Injected: <code>$env:TRIGGER_FILE_PATH</code> and <code>{file}</code> token</div>
                </div>`
            },
            {
                step: 3,
                timeRange: [60, 90],
                heading: 'Step 3: Routed Through Single-Thread or Multi-Thread Queue',
                description: 'If 20 files drop simultaneously, assigning the Single-Thread-Serial queue processes them cleanly one-by-one without overloading the database.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-purple-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-purple-300 font-semibold">Batch Queue Protection</div>
                    <div>Queue: <code>Single-Thread-Serial (1 Running, 19 Queued FIFO)</code></div>
                </div>`
            },
            {
                step: 4,
                timeRange: [90, 120],
                heading: 'Step 4: Auto-Archive on Exit Code 0',
                description: 'Processed files are automatically moved to the Archive folder with timestamp collision protection.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-emerald-500 rounded-xl p-3 text-left font-mono text-[11px] space-y-1">
                    <div class="text-emerald-400">✓ Archived processed file to D:\\Jobs\\Software1\\Archive</div>
                </div>`
            }
        ]
    },
    enterprise_ops: {
        id: 'enterprise_ops',
        title: 'Video 4: Batch Queues, Encrypted Vault, Password Rotation & Prompts',
        duration: 120,
        badgeColor: 'bg-purple-900 text-purple-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 30],
                heading: 'Step 1: Single-Thread vs Multi-Thread Batch Queues',
                description: 'Use Single-Thread-Serial queues to prevent heavy jobs from colliding or overloading servers, and Multi-Thread queues for parallel tasks.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-purple-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-purple-300 font-semibold">Queue Concurrency Control</div>
                    <div>• <b>Single-Thread-Serial:</b> Max Concurrency = 1 (Strict FIFO)</div>
                    <div>• <b>Default-MultiThread:</b> Max Concurrency = 10 (Parallel)</div>
                </div>`
            },
            {
                step: 2,
                timeRange: [30, 60],
                heading: 'Step 2: AES-256-GCM + Windows DPAPI Vault & Password Rotation',
                description: 'Domain accounts, FTP logins, and encryption passphrases use per-secret AES-256-GCM Envelope Encryption with Windows DPAPI master key binding. External systems rotate domain passwords via REST API.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-emerald-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-emerald-400 font-semibold">PUT /api/credentials/by-name/CORP_SVC/rotate-password</div>
                    <div class="font-mono text-[11px] text-slate-300">Cipher: AES-256-GCM + DPAPI • Role: credential_rotator</div>
                </div>`
            },
            {
                step: 3,
                timeRange: [60, 90],
                heading: 'Step 3: Pre-Setup Variables & Interactive Runtime Prompts',
                description: 'Reference global or customer variables via {{SERVER_NAME}}, and add Runtime Prompt Questions that ask the operator for values when clicking Run.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-amber-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-amber-300 font-semibold">Interactive Run Prompt Dialog</div>
                    <div>Enter Processing Date: <code class="bg-black px-2 py-0.5 rounded text-white">2026-12-02</code> &rarr; Injected as <code>{{RunDate}}</code></div>
                </div>`
            },
            {
                step: 4,
                timeRange: [90, 120],
                heading: 'Step 4: Role-Based Access Control (RBAC) & Audit Trail',
                description: 'Control who can view, run, edit, or reveal secrets inside NexusOrchestrator with Admin, Operator, Credential Rotator, and Viewer roles.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-indigo-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-indigo-300 font-semibold">RBAC Enforced + Immutable Audit Trail</div>
                    <div class="text-slate-300">Every login, job change, secret reveal, and password rotation is logged.</div>
                </div>`
            }
        ]
    },
    log_diagnostics: {
        id: 'log_diagnostics',
        title: 'Video 5: Server Downtime Missed-Job Recovery & Diagnostics',
        duration: 80,
        badgeColor: 'bg-cyan-900 text-cyan-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 20],
                heading: 'Step 1: Persistent Heartbeat & Server Downtime Detection',
                description: 'NexusOrchestrator records continuous heartbeats. When recovering from downtime, it immediately identifies daily or scheduled jobs that missed their window.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-amber-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-amber-400 font-semibold">Downtime Recovery Check</div>
                    <div class="text-slate-300">Daily job missed 02:00 AM window while server rebooted &rarr; Catch-up triggered!</div>
                </div>`
            },
            {
                step: 2,
                timeRange: [20, 40],
                heading: 'Step 2: Configurable Per-Job Misfire Policies',
                description: 'Choose Catch Up Immediately for critical once-per-day jobs, Grace Window, or Skip and Log Missed Run for frequent polling jobs.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-cyan-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-cyan-300 font-semibold">Trigger Badge: DOWNTIME CATCH-UP</div>
                    <div class="text-slate-300">Runs once cleanly and schedules tomorrow's regular execution.</div>
                </div>`
            },
            {
                step: 3,
                timeRange: [40, 60],
                heading: 'Step 3: Remote Execution & Process Timeout Protection',
                description: 'Inspect target server, domain Run-As identity, stdout, and stderr. Hung scripts exceeding timeout_seconds have their entire process tree terminated.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-rose-500 rounded-xl p-3 text-left font-mono text-[11px] space-y-1">
                    <div class="text-rose-400">Status: TIMEOUT | Process tree terminated cleanly</div>
                </div>`
            },
            {
                step: 4,
                timeRange: [60, 80],
                heading: 'Step 4: Edit & Instant Re-Run Verification',
                description: 'Fix parameters or scripts, use Check syntax on inline scripts to catch typos before saving, and click Run to verify resolution immediately.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-emerald-500 rounded-xl p-4 text-left text-xs">
                    <div class="text-emerald-400 font-semibold">✓ Re-Run Verified | Exit Code: 0</div>
                </div>`
            }
        ]
    },
    workflows_slas_live: {
        id: 'workflows_slas_live',
        title: 'Video 6: Multi-Step DAG Workflows, SLA Watchdogs, Live Tail/Stop & Blackout Windows',
        duration: 120,
        badgeColor: 'bg-rose-900 text-rose-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 30],
                heading: 'Step 1: Multi-Step DAG Job Workflows (On-Success & On-Failure Chains)',
                description: 'Chain downstream jobs automatically on success (SFTP Poll -> Validate -> SQL Import -> Archive) or on failure/timeout for rollback, with built-in circular dependency protection.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-indigo-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-indigo-300 font-semibold">DAG Downstream Orchestration</div>
                    <div>On Success &rarr; <code class="text-emerald-300">software1-sql-import</code> &rarr; <code class="text-cyan-300">software1-archive</code></div>
                    <div>Injected Context: <code class="text-amber-300">$env:PARAM_UPSTREAM_JOB_NAME</code>, <code class="text-amber-300">$env:PARAM_UPSTREAM_RUN_ID</code></div>
                </div>`
            },
            {
                step: 2,
                timeRange: [30, 60],
                heading: 'Step 2: Non-Destructive SLA Duration & Daily Deadline Watchdogs',
                description: 'Alert via Email and SMS when a job runs longer than expected without killing the process, or if a critical job has not completed a SUCCESS run by its daily HH:MM deadline.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-amber-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-amber-300 font-semibold">SLA Breach Watchdogs</div>
                    <div>• Long-Running Warning: <code>900s</code> (Alerts Ops without terminating job)</div>
                    <div>• Daily Completion Deadline: <code>06:30</code> (M–F Business Days)</div>
                </div>`
            },
            {
                step: 3,
                timeRange: [60, 90],
                heading: 'Step 3: Live Streaming Console Output & 1-Click Stop / Kill',
                description: 'Open Live Tail on any running job to watch real-time stdout and stderr over WebSocket/SSE/HTTP, or click Stop to terminate a stuck OS process tree immediately.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-rose-500 rounded-xl p-3 text-left font-mono text-[11px] space-y-1">
                    <div class="text-emerald-400">● LIVE STREAMING | Run #412 | [STDOUT] Importing batch 4 of 10...</div>
                    <div class="text-rose-400">[STOP] Operator cancelled run -> Process tree terminated cleanly</div>
                </div>`
            },
            {
                step: 4,
                timeRange: [90, 120],
                heading: 'Step 4: Maintenance & Server Patching Blackout Windows',
                description: 'Schedule weekly or one-time blackout windows globally, per Client Folder, or per Server wildcard to hold due jobs during maintenance and auto-release them afterward.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-amber-500/80 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-amber-300 font-semibold">Active Blackout Window: Sunday 01:00–04:00 Patching</div>
                    <div class="text-slate-300">Mode: <b class="text-emerald-300">Hold &amp; Auto-Release</b> • Zero false failure alerts</div>
                </div>`
            }
        ]
    },
    alerts_retention_sso: {
        id: 'alerts_retention_sso',
        title: 'Video 7: Email & SMS Error Notifications, Log Retention & Active Directory SSO',
        duration: 120,
        badgeColor: 'bg-teal-900 text-teal-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 30],
                heading: 'Step 1: Email & SMS Text Alerts with Job -> Client Fallback',
                description: 'Send failure, timeout, and SLA breach alerts via Email and SMS text message (Twilio, REST Webhook, or Carrier Email-to-SMS) using Job Override first and Client Folder fallback second.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-teal-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-teal-300 font-semibold">Automatic Dual-Channel Routing</div>
                    <div>Email: <code>Job Alert Email</code> &rarr; fallback <code>Client Error Email</code></div>
                    <div>SMS: <code>+14025550199</code> (Twilio / Webhook / Carrier SMS Gateway)</div>
                </div>`
            },
            {
                step: 2,
                timeRange: [30, 60],
                heading: 'Step 2: Execution Log Retention for High-Frequency File Movers',
                description: 'Prevent frequent 1-minute or 5-minute file-mover jobs from piling up thousands of logs by capping Max Days Kept and Max Run Iterations Kept per Job or Client Folder.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-cyan-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-cyan-300 font-semibold">Auto-Pruned After Every Execution</div>
                    <div>Policy: <code>Keep Last 50 Runs</code> &amp; <code>Keep 7 Days</code> (Active runs never touched)</div>
                </div>`
            },
            {
                step: 3,
                timeRange: [60, 90],
                heading: 'Step 3: Active Directory (LogonUserW / LDAP) & OIDC Single Sign-On',
                description: 'Sign in directly with corporate Windows Active Directory credentials or Enterprise OIDC / Microsoft Entra ID, mapping AD security groups to NexusOrchestrator roles.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-indigo-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-indigo-300 font-semibold">Enterprise SSO &amp; AD Group Mapping</div>
                    <div>Group <code>SG-Batch-Operators</code> &rarr; Role: <code class="text-emerald-300">operator</code></div>
                </div>`
            },
            {
                step: 4,
                timeRange: [90, 120],
                heading: 'Step 4: Client Folder-Scoped RBAC & Sticky Actions Toolbar',
                description: 'Restrict specific users or AD groups to designated Client Folders so teams only view or run their own jobs, with a pinned right-hand Actions column that never scrolls off-screen.',
                screenContent: `<div class="w-full max-w-lg bg-slate-900 border border-emerald-500 rounded-xl p-4 text-left text-xs space-y-2">
                    <div class="text-emerald-300 font-semibold">Scoped Folder Visibility + Pinned Controls</div>
                    <div class="text-slate-300">Allowed Folders: <code>[SOFTWARE1, GENERIC]</code> • Sticky Run / Pause / Edit / Stop</div>
                </div>`
            }
        ]
    },
    gcp_deploy: {
        id: 'gcp_deploy',
        title: 'Video 8: Deploying to Google Cloud (Cloud Run, GCE & Cloud SQL)',
        duration: 120,
        badgeColor: 'bg-blue-900 text-blue-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 30],
                heading: 'Step 1: Verify GCP Prerequisites & Enable APIs',
                description: 'Ensure an active GCP Billing Project and gcloud CLI authentication, then enable Cloud Run, Cloud SQL, and Artifact Registry APIs.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-blue-500 rounded-xl p-3 text-left font-mono text-[11px] text-emerald-400">gcloud services enable run.googleapis.com sqladmin.googleapis.com artifactregistry.googleapis.com</div>`
            },
            {
                step: 2,
                timeRange: [30, 60],
                heading: 'Step 2: Provision Cloud SQL PostgreSQL 16',
                description: 'Create your managed PostgreSQL 16 instance and scheduler_db database.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-slate-700 rounded-xl p-3 text-left font-mono text-[11px] text-cyan-300">gcloud sql instances create nexus-db --database-version=POSTGRES_16 --region=us-central1</div>`
            },
            {
                step: 3,
                timeRange: [60, 90],
                heading: 'Step 3: Build Multi-Language Container Image',
                description: 'Submit container build with Python 3.13, PowerShell Core pwsh, Cryptography, and ReportLab.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-indigo-500 rounded-xl p-3 text-left font-mono text-[11px] text-indigo-300">gcloud builds submit --tag us-central1-docker.pkg.dev/PROJ/repo/nexus:latest -f gcp/Dockerfile .</div>`
            },
            {
                step: 4,
                timeRange: [90, 120],
                heading: 'Step 4: Deploy One Always-On Instance with Secrets in Secret Manager',
                description: 'Run the bundled deploy-cloud-run script. It deploys exactly one always-on Cloud Run instance with sign-in required, and keeps the master key, signing key, database URL, and first admin password in Secret Manager. A GCE Windows VM is the alternative.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-emerald-500 rounded-xl p-3 text-left font-mono text-[11px] text-emerald-400">✓ NexusOrchestrator Live on GCP with Cloud SQL Persistence</div>`
            }
        ]
    },
    aws_deploy: {
        id: 'aws_deploy',
        title: 'Video 9: Deploying to Amazon Web Services (ECS Fargate, EC2 & RDS)',
        duration: 120,
        badgeColor: 'bg-amber-900 text-amber-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 30],
                heading: 'Step 1: Verify AWS CLI, IAM Roles & ECR Repository',
                description: 'Authenticate AWS CLI v2 and create your private Amazon ECR repository.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-amber-500 rounded-xl p-3 text-left font-mono text-[11px] text-amber-300">aws ecr create-repository --repository-name nexus-orchestrator --region us-east-1</div>`
            },
            {
                step: 2,
                timeRange: [30, 60],
                heading: 'Step 2: Provision Amazon RDS PostgreSQL 16',
                description: 'Create an RDS PostgreSQL instance in private subnets with security group access on port 5432.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-slate-700 rounded-xl p-3 text-left font-mono text-[11px] text-cyan-300">aws rds create-db-instance --db-instance-identifier nexus-rds --engine postgres --db-instance-class db.t4g.small</div>`
            },
            {
                step: 3,
                timeRange: [60, 90],
                heading: 'Step 3: Build & Push Docker Image to ECR',
                description: 'Build the NexusOrchestrator container image and push to AWS ECR, or deploy directly onto an EC2 Windows Server 2022 instance.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-indigo-500 rounded-xl p-3 text-left font-mono text-[11px] text-amber-300">docker build -t nexus:latest -f gcp/Dockerfile . && docker push &lt;ECR_URI&gt;:latest</div>`
            },
            {
                step: 4,
                timeRange: [90, 120],
                heading: 'Step 4: Launch ECS Fargate Service or Windows EC2 Service',
                description: 'Start ECS Fargate with desired-count 1 and inject ENCRYPTION_MASTER_KEY from AWS Secrets Manager.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-emerald-500 rounded-xl p-3 text-left font-mono text-[11px] text-emerald-400">✓ AWS ECS Fargate / EC2 Windows Service Active &amp; Connected to RDS</div>`
            }
        ]
    },
    windows_server_deploy: {
        id: 'windows_server_deploy',
        title: 'Video 10: Installing & Upgrading on Windows Server (2016–2025 + IIS HTTPS)',
        duration: 120,
        badgeColor: 'bg-sky-900 text-sky-300',
        steps: [
            {
                step: 1,
                timeRange: [0, 30],
                heading: 'Step 1: Verify Windows Server Prerequisites & AD Service Account',
                description: 'Install 64-bit Python 3.11+, WinSCP, and optional Git Bash / Perl / NSSM on Windows Server 2016, 2019, 2022, or 2025. Grant your AD Service Account Log on as a service and UNC share permissions.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-sky-500 rounded-xl p-3 text-left font-mono text-[11px] text-sky-300 space-y-1">
                    <div>• Host OS: Windows Server 2016 / 2019 / 2022 / 2025 (64-bit)</div>
                    <div>• Runtimes: Python 3.13 + PowerShell + WinSCP + Bash/Perl</div>
                    <div>• AD Rights: CORP\\svc_nexus_orch (SeServiceLogonRight)</div>
                </div>`
            },
            {
                step: 2,
                timeRange: [30, 60],
                heading: 'Step 2: Clone or Package Clean Server Update Bundle',
                description: 'Clone from GitLab or run prepare_server_copy.ps1 to build a clean upgrade bundle excluding local .env, .master.key, and scheduler.db so server secrets are never overwritten.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-slate-700 rounded-xl p-3 text-left font-mono text-[11px] text-slate-300 space-y-1">
                    <div class="text-sky-300">.\\prepare_server_copy.ps1  # Builds dist\\NexusOrchestrator_Update</div>
                    <div>python -m venv D:\\NexusOrchestrator\\.venv</div>
                    <div>D:\\NexusOrchestrator\\.venv\\Scripts\\pip.exe install -r requirements.txt</div>
                </div>`
            },
            {
                step: 3,
                timeRange: [60, 90],
                heading: 'Step 3: Configure .env, PostgreSQL & DPAPI Master Key Protection',
                description: 'Set DATABASE_URL to PostgreSQL 16 (or SQLite), enable AUTH_REQUIRED=true, and protect Vault secrets with AES-256-GCM Envelope Encryption and Windows DPAPI master key binding.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-indigo-500 rounded-xl p-3 text-left font-mono text-[11px] text-emerald-400 space-y-1">
                    <div>DATABASE_URL=postgresql+psycopg2://scheduler_app:***@pg-prod:5432/scheduler_db</div>
                    <div>Cipher: AES-256-GCM Envelope + Windows Crypt32 DPAPI (.master.key)</div>
                    <div>AUTH_REQUIRED=true  •  AD_AUTH_ENABLED=true</div>
                </div>`
            },
            {
                step: 4,
                timeRange: [90, 120],
                heading: 'Step 4: Run Turnkey Installer & IIS HTTPS Reverse Proxy',
                description: 'Execute install_windows_server.ps1 to register the boot service while preserving existing custom PORT settings, and optionally front Uvicorn with IIS 10.0 HTTPS + ARR.',
                screenContent: `<div class="w-full max-w-lg bg-black/90 border border-emerald-500 rounded-xl p-3 text-left font-mono text-[11px] text-emerald-400 space-y-1">
                    <div class="text-sky-300">.\\install_windows_server.ps1</div>
                    <div>✓ Boot Service Active (Local Uvicorn HTTP -> IIS HTTPS Proxy)</div>
                    <div>✓ Health Check OK -> https://server.corp.internal:8090/health</div>
                </div>`
            }
        ]
    }
};

const ALL_VIDEO_IDS = ['ps1_quickstart', 'interval_scheduling', 'file_triggers', 'enterprise_ops', 'log_diagnostics', 'workflows_slas_live', 'alerts_retention_sso', 'gcp_deploy', 'aws_deploy', 'windows_server_deploy'];

// Build Master Combined Video concatenating all 10 chapters sequentially
(function buildMasterCombinedTutorial() {
    let cursor = 0;
    let stepCounter = 1;
    const combinedSteps = [];
    ALL_VIDEO_IDS.forEach((vidId, chIdx) => {
        const tut = videoTutorials[vidId];
        if (!tut) return;
        tut.steps.forEach(s => {
            const segLen = Math.max(10, s.timeRange[1] - s.timeRange[0]);
            combinedSteps.push({
                step: stepCounter++,
                timeRange: [cursor, cursor + segLen],
                heading: `[Chapter ${chIdx + 1}] ${s.heading}`,
                description: s.description,
                screenContent: s.screenContent
            });
            cursor += segLen;
        });
    });
    videoTutorials.master_all = {
        id: 'master_all',
        title: 'Complete Executive Overview: All 10 Chapters Combined',
        duration: cursor,
        badgeColor: 'bg-rose-900 text-rose-200',
        steps: combinedSteps
    };
})();

function loadVideoTutorial(id) {
    if (!videoTutorials[id]) return;
    currentVideoTutorial = videoTutorials[id];
    videoCurrentTime = 0;
    isVideoPlaying = false;
    lastAnnouncedStep = null;
    if ('speechSynthesis' in window) window.speechSynthesis.cancel();

    ALL_VIDEO_IDS.forEach(vidId => {
        const btn = document.getElementById(`vid-btn-${vidId}`);
        if (!btn) return;
        btn.className = vidId === id
            ? 'p-2.5 rounded-xl border border-indigo-500 bg-indigo-950/40 text-left transition space-y-1'
            : 'p-2.5 rounded-xl border border-slate-700 bg-slate-900/40 text-left hover:border-slate-600 transition space-y-1';
    });

    document.getElementById('video-header-title').textContent = currentVideoTutorial.title;
    updateVideoPlayButton();
    renderVideoFrame();
}

function toggleVideoPlay() {
    if (!currentVideoTutorial) loadVideoTutorial('ps1_quickstart');
    isVideoPlaying = !isVideoPlaying;
    updateVideoPlayButton();

    if (isVideoPlaying) {
        const activeStep = currentVideoTutorial.steps.find(
            s => videoCurrentTime >= s.timeRange[0] && videoCurrentTime <= s.timeRange[1]
        ) || currentVideoTutorial.steps[0];
        lastAnnouncedStep = activeStep.step;
        playStepTransitionSound();
        speakNarration(`${activeStep.heading}. ${activeStep.description}`);

        if (videoTimerInterval) clearInterval(videoTimerInterval);
        videoTimerInterval = setInterval(() => {
            if (!isVideoPlaying || !currentVideoTutorial) return;
            videoCurrentTime += 1 * videoPlaybackSpeed;
            if (videoCurrentTime >= currentVideoTutorial.duration) {
                videoCurrentTime = currentVideoTutorial.duration;
                isVideoPlaying = false;
                updateVideoPlayButton();
                clearInterval(videoTimerInterval);
                if ('speechSynthesis' in window) window.speechSynthesis.cancel();
            }
            renderVideoFrame();
        }, 1000);
    } else {
        if (videoTimerInterval) clearInterval(videoTimerInterval);
        if ('speechSynthesis' in window) window.speechSynthesis.cancel();
    }
}

function restartVideo() {
    videoCurrentTime = 0;
    lastAnnouncedStep = null;
    if ('speechSynthesis' in window) window.speechSynthesis.cancel();
    renderVideoFrame();
    if (!isVideoPlaying) toggleVideoPlay();
    else {
        const activeStep = currentVideoTutorial.steps[0];
        lastAnnouncedStep = activeStep.step;
        playStepTransitionSound();
        speakNarration(`${activeStep.heading}. ${activeStep.description}`);
    }
}

function updateVideoPlayButton() {
    const btn = document.getElementById('vid-play-btn');
    if (btn) btn.innerHTML = isVideoPlaying ? '<i aria-hidden="true" class="fa-solid fa-pause"></i>' : '<i aria-hidden="true" class="fa-solid fa-play"></i>';
    if (btn) btn.setAttribute('aria-label', isVideoPlaying ? 'Pause narrated video' : 'Play narrated video');
}

function setVideoSpeed(spd) {
    videoPlaybackSpeed = spd;
    ['1x', '15x', '2x'].forEach(s => {
        const b = document.getElementById(`spd-${s}`);
        if (b) b.className = 'px-2 py-0.5 rounded bg-slate-700 text-slate-300 hover:bg-slate-600';
    });
    const activeBtn = document.getElementById(`spd-${spd === 1 ? '1x' : spd === 1.5 ? '15x' : '2x'}`);
    if (activeBtn) activeBtn.className = 'px-2 py-0.5 rounded bg-indigo-600 text-white font-semibold';
}

function seekVideo(event) {
    if (!currentVideoTutorial) return;
    const rect = event.currentTarget.getBoundingClientRect();
    const pct = Math.max(0, Math.min(1, (event.clientX - rect.left) / rect.width));
    videoCurrentTime = pct * currentVideoTutorial.duration;
    lastAnnouncedStep = null;
    if ('speechSynthesis' in window) window.speechSynthesis.cancel();
    renderVideoFrame();
    if (isVideoPlaying) {
        const activeStep = currentVideoTutorial.steps.find(
            s => videoCurrentTime >= s.timeRange[0] && videoCurrentTime <= s.timeRange[1]
        ) || currentVideoTutorial.steps[0];
        lastAnnouncedStep = activeStep.step;
        playStepTransitionSound();
        speakNarration(`${activeStep.heading}. ${activeStep.description}`);
    }
}

function jumpToStep(stepNum) {
    if (!currentVideoTutorial) return;
    const targetStep = currentVideoTutorial.steps.find(s => s.step === stepNum);
    if (targetStep) {
        videoCurrentTime = targetStep.timeRange[0];
        lastAnnouncedStep = null;
        if ('speechSynthesis' in window) window.speechSynthesis.cancel();
        renderVideoFrame();
        if (isVideoPlaying) {
            lastAnnouncedStep = targetStep.step;
            playStepTransitionSound();
            speakNarration(`${targetStep.heading}. ${targetStep.description}`);
        }
    }
}

function renderVideoFrame() {
    if (!currentVideoTutorial) return;
    const totalDur = currentVideoTutorial.duration;
    const pct = Math.min(100, (videoCurrentTime / totalDur) * 100);
    const fill = document.getElementById('video-progress-fill');
    if (fill) fill.style.width = `${pct}%`;

    const formatTime = t => {
        const m = Math.floor(t / 60);
        const s = Math.floor(t % 60);
        return `${m}:${s < 10 ? '0' : ''}${s}`;
    };
    const timeDisp = document.getElementById('video-time-display');
    if (timeDisp) timeDisp.textContent = `${formatTime(videoCurrentTime)} / ${formatTime(totalDur)}`;

    const activeStep = currentVideoTutorial.steps.find(
        s => videoCurrentTime >= s.timeRange[0] && videoCurrentTime <= s.timeRange[1]
    ) || currentVideoTutorial.steps[currentVideoTutorial.steps.length - 1];

    if (isVideoPlaying && activeStep && activeStep.step !== lastAnnouncedStep) {
        lastAnnouncedStep = activeStep.step;
        playStepTransitionSound();
        speakNarration(`${activeStep.heading}. ${activeStep.description}`);
    }

    const badge = document.getElementById('video-step-badge');
    if (badge) {
        badge.textContent = `STEP ${activeStep.step} OF ${currentVideoTutorial.steps.length}`;
        badge.className = `px-2 py-0.5 rounded text-[10px] font-semibold ${currentVideoTutorial.badgeColor}`;
    }

    const stage = document.getElementById('video-stage');
    if (stage) {
        stage.innerHTML = `
            <div class="space-y-1 max-w-xl">
                <div class="text-xs uppercase font-bold tracking-wider text-indigo-400">${activeStep.heading}</div>
                <p class="text-xs text-slate-300 leading-relaxed">${activeStep.description}</p>
            </div>
            ${activeStep.screenContent}
        `;
    }
}

// =============================================================================
// 10. INTERACTIVE FREQUENTLY ASKED QUESTIONS (FAQ)
// =============================================================================
const FAQ_CATEGORIES = [
    { id: 'all', label: 'All Topics', icon: 'fa-layer-group' },
    { id: 'operations', label: 'Jobs, Filters & Alerts', icon: 'fa-bell' },
    { id: 'remote_scripts', label: 'Remote Servers & Scripts', icon: 'fa-server' },
    { id: 'scheduling', label: 'Queues, M–F & Holidays', icon: 'fa-calendar-check' },
    { id: 'security', label: 'Encryption & Vault', icon: 'fa-shield-halved' },
    { id: 'deployment', label: 'Windows Server, HTTPS & Cloud', icon: 'fa-cloud' }
];

const FAQ_ITEMS = [
    {
        id: 'faq-paused-dimmed',
        category: 'operations',
        question: 'Why do some job rows appear dimmed/dark with a PAUSED tag?',
        answer: `Jobs whose schedule is paused (<code>is_enabled = false</code>) render at reduced brightness so operators can immediately distinguish paused jobs from active schedules. You can still click the job name or the <b>Edit (<i aria-hidden="true" class="fa-solid fa-pen-to-square"></i>)</b> button to inspect/modify settings, click <b>Run</b> to trigger a one-off manual run while keeping the schedule paused, or click the amber <b>Resume (<i aria-hidden="true" class="fa-solid fa-play"></i>)</b> icon under Actions to activate the schedule at full brightness.`
    },
    {
        id: 'faq-shortcode-filter-sort',
        category: 'operations',
        question: 'How do I filter by one or multiple Client Short Codes, and can I sort the table columns?',
        answer: `Yes! Every job displays its Client <b>Short Code</b> in the first column. To filter:<br/>
        &bull; <b>Pick 1 or Multiple Short Codes:</b> Open the <b>Short Codes</b> dropdown in the toolbar to check one or several client codes (or click one or multiple Client Folder pills along the top bar; click <b>All Folders</b> to reset).<br/>
        &bull; <b>Sort Any Column:</b> Click any column header (<i>Short Code</i>, <i>Job</i>, <i>Type &amp; Target</i>, <i>Batch Queue</i>, <i>Schedule &amp; Days</i>, <i>Next Run</i>, or <i>Status</i>) to toggle ascending/descending sort. Sorting by <b>Status</b> places <code>RUNNING</code> and <code>WAITING (QUEUED)</code> jobs right at the top.`
    },
    {
        id: 'faq-error-alert-emails',
        category: 'operations',
        question: 'How do Error Alert Emails and SMS Text Messages work when both a Client Folder and a Job have recipients?',
        answer: `NexusOrchestrator uses automatic <b>Job &rarr; Client Fallback</b> routing independently for both <b>Email</b> and <b>SMS Text Messages</b> whenever a job fails or times out (after any configured retries):<br/>
        1. <b>Job-Level Override First:</b> If the job itself has an <i>Error Alert Email</i> or <i>Error Alert SMS Number</i> configured (comma-separated for multiple), that channel notifies the job's recipient(s).<br/>
        2. <b>Client-Level Fallback Second:</b> If either field is left blank on the job, that channel automatically falls back to the <b>Client Folder's Error Alert Email / SMS Number(s)</b>.<br/>
        Configure Email via <code>SMTP_HOST</code> in <code>.env</code> or Vault credential <code>SMTP_RELAY</code>. Configure SMS via <code>SMS_PROVIDER</code> (<code>twilio</code>, <code>webhook</code>, or <code>smtp_gateway</code> carrier Email-to-SMS) in <code>.env</code> or Vault credential <code>SMS_GATEWAY</code>. Click the Email or SMS badge on any job row to test routing and delivery.`
    },
    {
        id: 'faq-log-retention',
        category: 'operations',
        question: 'How do I prevent frequent file-mover or FTP-polling jobs from piling up thousands of execution logs?',
        answer: `Every job enforces automatic <b>Execution Log Retention</b> across two dimensions—<b>Keep Logs (Days)</b> and <b>Max Log Runs Kept (Iterations)</b>—using <b>Job Override &rarr; Client Folder Default &rarr; System Default</b> (<code>30 days / 200 runs</code> in <code>.env</code>):<br/>
        &bull; <b>High-Frequency File Movers:</b> Edit the job and set <i>Max Log Runs Kept</i> to e.g. <code>50</code> (and/or <i>Keep Logs (Days)</i> to <code>3</code>). Immediately after each run finishes, any finished logs beyond the newest 50 iterations are pruned automatically—never touching active <code>RUNNING</code> or <code>WAITING (QUEUED)</code> runs.<br/>
        &bull; <b>Client-Wide or Unlimited:</b> Set defaults for an entire Client Folder in <i>Customers &amp; Defaults</i>, click <b>Enforce Retention</b> in <i>Execution History</i> at any time, or enter <code>0</code> for unlimited retention.`
    },
    {
        id: 'faq-dag-workflows-sla',
        category: 'scheduling',
        question: 'How do Multi-Step Job Workflows (DAG Chains) and SLA Watchdog Alerts work?',
        answer: `&bull; <b>Multi-Step Workflows (DAG):</b> In any job's modal, select downstream jobs under <b>On Success</b> (e.g. <i>SFTP Poll &rarr; Import &rarr; Archive</i>) or <b>On Failure/Timeout</b> (e.g. rollback/cleanup). Downstream jobs receive <code>$env:PARAM_UPSTREAM_JOB_NAME</code>, <code>$env:PARAM_UPSTREAM_RUN_ID</code>, and <code>$env:PARAM_UPSTREAM_FILE</code> automatically, and saving a job validates against circular loops.<br/>
        &bull; <b>SLA Watchdogs:</b> Set <i>Long-Running SLA Warning (Sec)</i> to receive an Email/SMS alert when a job runs longer than expected <b>without killing it</b>, and/or set <i>Daily SLA Completion Deadline (HH:MM)</i> (e.g. <code>06:30</code>) to alert if no <code>SUCCESS</code> run has finished by that time on an allowed business day.`
    },
    {
        id: 'faq-job-flow-chaining',
        category: 'scheduling',
        question: 'Can I build a job flow, so one job runs after another finishes (job chaining / dependencies)?',
        answer: `Yes. NexusOrchestrator supports <b>job flows</b> (also called job chains, dependencies or workflows) with <b>On Success</b> and <b>On Failure</b> links:<br/>
        1. Open the <b>upstream</b> job (the one that runs first) and click <b>Edit</b>.<br/>
        2. Find the <b>Multi-Step Workflow Chains (DAG) &amp; SLA Watchdog Alerts</b> section.<br/>
        3. Under <b>On-Success Workflow Chain</b>, check the jobs to start automatically when this job exits with code <code>0</code> (e.g. <i>SFTP Poll &rarr; Import &rarr; Archive</i>).<br/>
        4. Under <b>On-Failure Workflow Chain</b>, check the cleanup or recovery jobs to start if this job fails or times out (after its retries are used up).<br/>
        5. Save. Repeat on the next job to extend the flow (A &rarr; B &rarr; C). Downstream jobs can also have their own schedule, or be set to manual so they run only as part of the flow.<br/>
        <b>What downstream jobs receive:</b> the upstream job's id, name, run id and final status (<code>success</code>, <code>failed</code> or <code>timeout</code>), plus the triggering file if there was one, as <code>PARAM_UPSTREAM_JOB_ID</code>, <code>PARAM_UPSTREAM_JOB_NAME</code>, <code>PARAM_UPSTREAM_RUN_ID</code>, <code>PARAM_UPSTREAM_STATUS</code> and <code>PARAM_UPSTREAM_FILE</code> (PowerShell: <code>$env:PARAM_UPSTREAM_JOB_NAME</code>).<br/>
        <b>Good to know:</b> saving a job is rejected if the chain would loop back on itself (A &rarr; B &rarr; A) or points to a job that does not exist. Each job lists its own downstream jobs; there is no single screen that draws the whole flow, so keep a note of your chains. A downstream job is skipped if it is paused/disabled or its Client Folder is paused, a run you cancel by hand triggers nothing, and each downstream job still goes through its own Batch Queue.`
    },
    {
        id: 'faq-live-stream-blackout-sso',
        category: 'operations',
        question: 'Can I watch live console output, kill a stuck job, schedule Maintenance Blackouts, or sign in with Active Directory?',
        answer: `Yes—all four are built into v2.3.0:<br/>
        &bull; <b>Live Tail &amp; 1-Click Stop:</b> Click <b>Live</b> / <b>Live Tail</b> on any running job to stream real-time <code>stdout</code>/<code>stderr</code> (via WebSocket + HTTP fallback compatible with IIS Reverse Proxy), or click the red <b>Stop</b> button to terminate the entire OS process tree immediately. While a job is still running the console shows the most recent 200,000 characters; the full stored log appears when it finishes.<br/>
        &bull; <b>Maintenance Blackout Windows:</b> Add Weekly or One-Time blackout windows in <i>Queues, Holidays, Blackouts &amp; Vars</i> to hold due jobs during server patching and release them automatically when maintenance ends.<br/>
        &bull; <b>Active Directory / OIDC SSO &amp; Client Scopes:</b> Map AD groups/users in <i>Vault &amp; Access Control</i> to roles and optional <b>Client Folder Scopes</b> so teams only access their own client folders.`
    },
    {
        id: 'faq-remote-server2',
        category: 'remote_scripts',
        question: 'If NexusOrchestrator is installed on "Server 1", can it run jobs on "Server 2"? How does that work?',
        answer: `Yes—only <b>Server 1</b> needs the database, web dashboard, and scheduler service. Set <b>Target Server = Server2</b> (either as the Client Folder's default server or per job) and pick one of three built-in execution modes:<br/>
        &bull; <b>Remote WinRM (Agentless Windows-to-Windows):</b> Uses native PowerShell Remoting (<code>Invoke-Command -ComputerName Server2</code> over Kerberos/HTTPS). Nothing needs to be installed on Server 2—just standard Windows Remoting enabled.<br/>
        &bull; <b>Remote Nexus Agent (HTTP/HTTPS Worker):</b> Runs PowerShell, Batch, Python, Bash, or Perl on Server 2 via an authenticated <code>X-Agent-Secret</code> worker call—ideal across non-domain subnets or firewalls. <b>Disabled by default:</b> on Server 2 set <code>AGENT_MODE_ENABLED=true</code> and a strong <code>AGENT_SHARED_SECRET</code> (16+ characters, not a placeholder) in <code>.env</code>, and put the <i>same</i> secret in Server 1's <code>.env</code>. Generate one with <code>python -c "import secrets; print(secrets.token_urlsafe(32))"</code>.<br/>
        &bull; <b>Remote OpenSSH:</b> Runs Bash, Perl, Python, or shell scripts over SSH (<code>TCP 22</code>) on remote Linux/Unix or OpenSSH-enabled Windows hosts.`
    },
    {
        id: 'faq-script-languages',
        category: 'remote_scripts',
        question: 'Which scripting languages and file transfer tools are supported?',
        answer: `Six native script types are supported out of the box:<br/>
        &bull; <b>PowerShell (<code>.ps1</code>)</b> — Windows PowerShell 5.1 &amp; PowerShell 7 (<code>pwsh</code>), including internal <b>WinSCP</b> FTP/FTPS/SFTP polling (<code>scripts/sample_winscp_ftp_poll.ps1</code>).<br/>
        &bull; <b>Windows Batch (<code>.bat / .cmd</code>)</b> — Native <code>cmd.exe</code> batch processing. Arguments containing spaces or symbols are quoted for you; read them in the script as <code>"%~1"</code>, <code>"%~2"</code>.<br/>
        &bull; <b>Python (<code>.py</code>)</b> — Unbuffered Python 3 execution.<br/>
        &bull; <b>Bash (<code>.sh / .bash</code>)</b> — Auto-detects Git Bash / MSYS2 on Windows and <code>/bin/bash</code> on Linux, with automatic CRLF-to-LF line-ending normalization.<br/>
        &bull; <b>Perl (<code>.pl</code>)</b> — Auto-detects Strawberry Perl, ActivePerl, Git/MSYS2 Perl, or <code>/usr/bin/perl</code>.<br/>
        &bull; <b>POSIX Shell (<code>.sh</code>)</b> — Standard Bourne/POSIX shell scripts.`
    },
    {
        id: 'faq-disk-vs-inline',
        category: 'remote_scripts',
        question: 'Do scripts have to be stored inside the database, or can they stay on the hard drive / network share?',
        answer: `Your choice per job! Selecting <b>Hard Drive File Path</b> stores <i>zero</i> script code in the database—the scheduler executes your <code>.ps1</code>, <code>.bat</code>, <code>.py</code>, <code>.sh</code>, or <code>.pl</code> file directly from the Client's default script folder, local drive (e.g. <code>D:\\Jobs\\ClientA\\sync.ps1</code>), or corporate UNC share (<code>\\\\fileserver\\scripts\\import.ps1</code>). Selecting <b>Inline Code</b> stores the script body inside the database for self-contained portable jobs.`
    },
    {
        id: 'faq-encryption-spec',
        category: 'security',
        question: 'What level of encryption is used to protect Domain Account passwords, FTP logins, and keys?',
        answer: `The Credential Vault uses federal/enterprise-grade cryptography:<br/>
        &bull; <b>Vault Cipher:</b> <b>AES-256-GCM Envelope Encryption</b> (NIST SP 800-38D). Every stored secret generates its own unique random <b>256-bit Data Encryption Key (DEK)</b> + 96-bit nonce, and each DEK is wrapped with AES-256-GCM under a 256-bit <code>HKDF-SHA512</code> Key-Encryption-Key.<br/>
        &bull; <b>OS Master Key Protection (Windows DPAPI):</b> On Windows Server, the Master Key is wrapped using <code>Crypt32.dll</code> Machine-Bound <b>Windows DPAPI</b> (<code>dpapi:...</code>), so even if both the database and key file were copied off the server, secrets cannot be decrypted on another machine.<br/>
        &bull; <b>User Passwords &amp; Tokens:</b> <code>600,000</code>-iteration <code>PBKDF2-HMAC-SHA256</code> password hashes, <code>SHA-256</code> hashed API keys, <code>HMAC-SHA512</code> session tokens, and automatic <code>***REDACTED***</code> scrubbing of secrets from job console logs.`
    },
    {
        id: 'faq-password-rotation',
        category: 'security',
        question: 'How do we update Windows Domain Account passwords automatically when Active Directory or CyberArk rotates them?',
        answer: `Generate a least-privilege <code>credential_rotator</code> API Key in <b>Vault &amp; Access Control</b> (which can <i>only</i> rotate passwords and cannot view jobs or reveal secrets), then call:<br/>
        <code>PUT /api/credentials/by-name/{CredentialName}/rotate-password</code> or run <code>.\\scripts\\rotate_domain_password.ps1</code>. Every customer folder and job referencing that Vault credential immediately uses the new password on its very next run without editing a single job.`
    },
    {
        id: 'faq-create-users-roles',
        category: 'security',
        question: 'How do I create authorized users, and what can each role do?',
        answer: `An <b>admin</b> creates users in <b>Vault &amp; Access Control</b> (Scheduler Access Control &amp; API Keys): enter a username, password (6+ characters; use a long passphrase), a role, and optionally limit the user to one <b>Client Folder</b>. Via API: <code>POST /api/auth/users</code> with <code>{"username": "jsmith", "password": "...", "role": "operator", "allowed_customer_ids": [3]}</code>.<br/>
        &bull; <b>admin:</b> everything, including users, credentials (reveal/manage) and the audit log.<br/>
        &bull; <b>operator:</b> run, create and edit jobs, queues, customers, holidays and variables, and use credentials&mdash;but cannot reveal or manage them.<br/>
        &bull; <b>viewer:</b> read-only (also required to open the PDF manual and overview video, which need sign-in).<br/>
        &bull; <b>auditor:</b> read-only like a viewer, plus the audit log: can filter it, export it as CSV, export the run ledger and verify that no entry was edited or removed. Cannot change anything.<br/>
        &bull; <b>credential_rotator:</b> only the password-rotation API; meant for automation.<br/>
        &bull; <b>job_author:</b> creates and edits jobs, queues, customers, holidays and variables, but cannot run jobs.<br/>
        &bull; <b>job_runner:</b> runs, pauses and stops existing jobs, but cannot change them.<br/>
        &bull; <b>job_approver:</b> reviews and approves or rejects other people's job changes; cannot write or run jobs.<br/>
        The last three split what <b>operator</b> combines, so writing, approving and running a job can be given to different people (see &ldquo;How do I see who changed a job, and require a second person to approve changes?&rdquo;).<br/>
        <b>Domain users:</b> choose provider <code>active_directory</code> with no password; they sign in as <code>DOMAIN\\user</code>. You can also map AD groups to roles under SSO mappings. <b>Automation:</b> create an API key on the same screen and send it as an <code>X-API-Key</code> header. <br/><br/>
        <b>Is sign-in on?</b> Yes by default on a production install: the Windows installer and the cloud deploy scripts set <code>AUTH_REQUIRED=true</code>, and it is also the default whenever <code>APP_ENV=production</code>. If <code>.env</code> says <code>AUTH_REQUIRED=false</code>, anyone who can reach the server is treated as an administrator, and the server logs a warning at startup. Only admins can open the audit log.`
    },
    {
        id: 'faq-job-isolation',
        category: 'security',
        question: 'Can a job read the server\'s own passwords and keys, and how do I stop it?',
        answer: `A job is code written by whoever may edit jobs. If it runs under the scheduler's own Windows account, or the install folder is readable by ordinary users, it can read <code>.env</code>, the vault master key, the sign-in signing key and the database. Administrators see the current state under <b>Vault &amp; Access Control &rarr; Job isolation</b> (each item says what to do), and the same findings are logged at every start.<br/><br/>
        <b>On a Windows server, in this order:</b><br/>
        1. <b>Service account:</b> run the scheduler under its own account, not SYSTEM (<code>.\\setup_windows_startup.ps1 -ServiceAccount "CORP\\svc_nexus_orch" -ServicePassword "..."</code>).<br/>
        2. <b>Folder permissions:</b> as Administrator run <code>.\\scripts\\lock_down_install_folder.ps1 -ServiceAccount "CORP\\svc_nexus_orch" -JobAccount "CORP\\svc_nexus_jobs"</code>. Only Administrators, SYSTEM and the service account can then read the folder; the program files become read-only for the service; the job account gets only <code>scripts</code>, <code>temp</code> and the Python interpreter. Add <code>-WhatIf</code> to preview.<br/>
        3. <b>Job account:</b> store a low-privilege account in the Vault and set <code>JOB_DEFAULT_RUN_AS_CREDENTIAL=&lt;its name&gt;</code>. Local jobs that name no Run-As account then run as it.<br/>
        4. <b>Enforce:</b> <code>JOB_RUN_AS_REQUIRED=true</code> refuses any local job that would still run as the service (the run fails with the reason and the script is not started). <code>JOB_ENV_MODE=allowlist</code> passes jobs only standard system variables. <code>JOB_SCRIPT_ROOTS=D:\\Jobs;E:\\Scripts</code> limits script files to those folders.<br/><br/>
        All four settings are off by default so that an upgrade changes nothing until you choose to. <b>Limits:</b> running a job as another account exists only on Windows; on Linux or in a container, local jobs share the server's account, so run them on a separate worker (remote agent, SSH or WinRM). A job can always use the credentials attached to it, so attach only what it needs.`
    },
    {
        id: 'faq-sign-in-rules',
        category: 'security',
        question: 'How do passwords, sign-out, sessions and API keys behave?',
        answer: `<b>Passwords (local accounts):</b> at least 12 characters (<code>PASSWORD_MIN_LENGTH</code>), the same rule when an account is created, reset or changed. When an administrator sets or resets a password, the person must choose their own at the next sign-in; until then nothing else works. Anyone signed in with a local account can change their password from the user button in the top bar (<b>Change my password</b>). Directory (AD / OIDC) accounts change theirs in the directory.<br/><br/>
        <b>Sessions:</b> a sign-in lasts 12 hours (<code>SESSION_LIFETIME_HOURS</code>). <b>Sign Out</b> ends the session on the server, not just in the browser, and ends that account's sessions in other browsers too. Changing an account's password, role, Client Folder restriction or active status also ends its sessions at once.<br/><br/>
        <b>The last administrator:</b> the last active administrator who can see every Client Folder cannot be deleted, disabled, demoted or restricted, so the console can always be managed. The built-in <code>admin</code> account can be disabled or removed once another full administrator exists.<br/><br/>
        <b>API keys:</b> a new key expires after 90 days unless you enter another number of days (at most 365; <code>API_KEY_DEFAULT_DAYS</code>, <code>API_KEY_MAX_DAYS</code>). <b>Rotate</b> gives a key a new secret and a fresh lifetime while keeping its name, role and restriction; the old secret stops working immediately. <b>Revoke</b> stops a key for good; it stays in the list, greyed out, as a record, and its name cannot be reused. Keys cannot carry the admin role unless <code>API_KEY_ALLOW_ADMIN_ROLE=true</code>. Send a key in the <code>X-API-Key</code> header only; keys and session tokens are not accepted in a web address. Keys created before this version keep working and have no expiry until rotated.<br/><br/>
        <b>Client Folder restrictions:</b> people limited to particular Client Folders cannot manage users, API keys, directory mappings or read the audit trail, and can only reach the credentials their own folders' jobs use. With directory mappings, the folders come from the rules that grant the person's highest role; a lower role's wider reach does not widen it.`
    },
    {
        id: 'faq-https-required',
        category: 'security',
        question: 'Why can I only open the console on the server itself (localhost), and how do I turn on HTTPS?',
        answer: `The console carries passwords, session tokens and revealed vault secrets, so it is offered to other machines <b>only over HTTPS</b>. If the server has no certificate and no HTTPS proxy is declared, it listens on <code>127.0.0.1</code> only: it still runs every scheduled job and you can open it on the server itself at <code>http://localhost:8080</code>, where a red <b>Connection security</b> banner explains this. The same message is written to <code>logs/nexus_server.log</code> at startup.<br/><br/>
        <b>To let other machines connect, do one of these, then restart the service:</b><br/>
        1. <b>Turn on HTTPS in the app (simplest on Windows):</b> run <code>.\enable_https_windows.ps1</code> as Administrator. It uses a trusted certificate from the server's certificate store if one can be exported, otherwise it creates a self-signed one valid for about 13 months (run the script again to renew), and sets <code>SSL_CERTFILE</code> / <code>SSL_KEYFILE</code> in <code>.env</code>. Restart the service afterwards (<code>.\\restart_nexus.ps1</code>). Users then browse to <code>https://SERVER:8080</code>.<br/>
        2. <b>Put an HTTPS proxy in front</b> (IIS with ARR, a load balancer, Cloud Run): keep the app on <code>HOST=127.0.0.1</code> where the proxy is on the same server, and set <code>TLS_TERMINATED_BY_PROXY=true</code> so the app knows browsers arrive over HTTPS.<br/>
        3. <b>Accept plain HTTP (not for production):</b> set <code>ALLOW_INSECURE_HTTP=true</code>. The banner stays as a warning.<br/><br/>
        <b>Remote worker agents</b> follow the same rule: an agent target with no scheme is contacted over <code>https://</code> and its certificate is verified (set <code>AGENT_CA_BUNDLE</code> to your internal CA's PEM file if needed). An <code>http://</code> target fails with a clear error unless <code>AGENT_ALLOW_INSECURE_HTTP=true</code>. Requests to agents are signed, so the agent secret itself is never sent, and you can give each agent its own secret with <code>AGENT_SECRETS=host1=secretA;host2=secretB</code> on the primary (each agent keeps its own value in <code>AGENT_SHARED_SECRET</code>). Upgrade agents before the primary: a new agent still accepts an older primary, but an older agent does not understand signed requests. Every execution and every rejected request is written to the agent's own audit log.<br/><br/>
        <b>PostgreSQL:</b> add <code>?sslmode=require</code> (or <code>verify-full</code> with a CA file) to <code>DATABASE_URL</code> when the database is on another server.`
    },
    {
        id: 'faq-job-versions-approval',
        category: 'security',
        question: 'How do I see who changed a job, and require a second person to approve changes?',
        answer: `<b>Version history (always on).</b> Every create, edit, restore and delete of a job is kept as a numbered version with the complete definition, who made the change, when, and a SHA-256 fingerprint of the script. On the <b>Jobs</b> tab click the <b>history</b> button (clock icon) on a job to list its versions, view exactly what changed (scripts are shown line by line) and <b>Restore</b> an earlier version. A restore is itself a new version; nothing is ever removed, and the history of a deleted job is kept. Every run records the version it used. Via API: <code>GET /api/job-changes/jobs/{id}/versions</code>.<br/><br/>
        <b>Approval by a second person (optional).</b> Set <code>JOB_CHANGE_APPROVAL_REQUIRED=true</code> in <code>.env</code> and restart. From then on creating, editing, restoring or deleting a job does <b>not</b> take effect: it is saved as a <b>change request</b>, and a banner on the Jobs tab shows how many are waiting. A <i>different</i> person with the <code>approve_jobs</code> permission (roles <b>admin</b> and <b>job_approver</b>) opens <b>Review changes</b>, sees the before and after, and clicks <b>Approve and apply</b> or <b>Reject</b>. Nobody can approve their own request, administrators included, and the attempt is audited. The person who made a request can withdraw it. If the job changes while a request is waiting, the request is set aside and must be submitted again. The version history then shows both the author and the approver.<br/><br/>
        <b>Separating duties.</b> Give authors the <b>job_author</b> role (change, not run), operators-on-shift the <b>job_runner</b> role (run, not change) and reviewers <b>job_approver</b>. The existing <b>operator</b> role still does both writing and running; it cannot approve.<br/><br/>
        <b>Limits to know.</b> The setting is in <code>.env</code> on purpose so it cannot be switched off from the console. Approval covers the job definition; pausing and resuming a job, and changes to Client Folders, variables, queues and script files on disk, are not held for approval (they are audited). You need at least two people who can sign in, one of them able to approve; with sign-in switched off everyone is the same user and nothing can be approved.`
    },
    {
        id: 'faq-signin-security',
        category: 'security',
        question: 'What is the first-run admin password, and what happens after repeated failed sign-ins?',
        answer: `<b>First run:</b> a brand-new install creates only the <code>admin</code> account with a <b>random password</b>, saved to <code>.initial_admin_password.txt</code> in the install folder (delete that file after signing in). It is also shown on screen when the server is started by hand in a console window, but it is never written to service or container logs. On Google Cloud Run the deploy script keeps it in the <code>scheduler-admin-password</code> secret. Set <code>DEFAULT_ADMIN_PASSWORD</code> in <code>.env</code> to choose your own; well-known values such as <code>Admin123!</code> are ignored. No operator or viewer accounts are created for you.<br/>
        <b>Lockout:</b> 5 failed sign-ins for the same IP address and username lock that pair out for 15 minutes (HTTP 429), even with the correct password. Tune with <code>LOGIN_MAX_FAILURES</code> and <code>LOGIN_LOCKOUT_SECONDS</code>. Other users are not affected.<br/>
        <b>Other protections:</b> <code>AUTH_SECRET_KEY</code> is generated automatically if unset; the live-log WebSocket requires sign-in; browsers on other websites are blocked unless listed in <code>CORS_ALLOWED_ORIGINS</code>.<br/>
        <b>Upgrading an existing server?</b> Its old database keeps the old accounts. Run <code>.\\scripts\\upgrade_server_security.ps1 -DryRun</code> on the server first (it backs up, rotates default passwords and fixes <code>.env</code>), then run it without <code>-DryRun</code>.`
    },
    {
        id: 'faq-schedule-validation',
        category: 'operations',
        question: 'Why was my schedule rejected, and how can I find jobs that never run?',
        answer: `Schedules are checked when a job is created or edited, and invalid ones are rejected with a message instead of silently never firing:<br/>
        &bull; <b>Cron:</b> a valid 5-field expression, e.g. <code>0 8 * * 1-5</code> (<code>61 * * * *</code> is rejected).<br/>
        &bull; <b>Interval:</b> a positive duration such as <code>30s</code>, <code>15m</code>, <code>2h</code>, <code>1d</code>, or plain seconds (<code>0m</code> and <code>-5m</code> are rejected).<br/>
        &bull; <b>Daily:</b> 24-hour <code>HH:MM</code> from <code>00:00</code> to <code>23:59</code> (<code>25:99</code> is rejected).<br/>
        &bull; A value is required for cron, interval and daily jobs; manual and file-watch jobs need none.<br/>
        To audit an existing database for jobs that were saved before this check, run <code>python scripts/check_job_schedules.py path/to/scheduler.db</code> (read-only).`
    },
    {
        id: 'faq-queues-serial-vs-parallel',
        category: 'scheduling',
        question: 'How do Single-Thread vs. Multi-Thread Batch Queues prevent jobs from overloading a server?',
        answer: `Assigning resource-heavy jobs to <b>Single-Thread-Serial</b> (<code>max_concurrency = 1</code>) enforces strict First-In-First-Out (FIFO) execution—if 5 jobs trigger at once, 1 runs and 4 wait cleanly as <code>WAITING (QUEUED)</code> without overloading CPU/database locks. Fast polling or independent jobs assigned to <b>Default-MultiThread</b> run concurrently in parallel without waiting behind long batch jobs. You can also create custom queues per target server or per client.`
    },
    {
        id: 'faq-holidays-weekdays',
        category: 'scheduling',
        question: 'Can Software 1 jobs run on holidays while Software 2 jobs skip holidays or move to the next business day?',
        answer: `Yes—Holiday Calendars are opt-in per Client Folder or per Job:<br/>
        &bull; <b>Software 1 workflows:</b> Set Holiday Calendar to <b>None (Ignore Holidays)</b> so jobs continue running on holidays.<br/>
        &bull; <b>Software 2 workflows:</b> Attach <b>US Federal &amp; Business Holidays</b> (or a custom calendar) and choose either <b>Skip Run on Holiday</b> or <b>Defer to Next Business Day</b>.<br/>
        Combine this with the <b>M–F Weekdays</b> preset (or specific day checkboxes like <code>Mon, Wed, Fri</code>) for exact business-day scheduling.`
    },
    {
        id: 'faq-downtime-misfire',
        category: 'scheduling',
        question: 'What happens to a once-a-day job if the Windows Server is rebooting or offline at its scheduled run time?',
        answer: `NexusOrchestrator records a persistent engine heartbeat in the database. As soon as the service starts back up, it detects the offline window and applies each overdue job's <b>Server Downtime / Missed Policy</b>:<br/>
        &bull; <b>Catch Up: Run Once Immediately</b> (default — ideal for critical daily extracts/imports so a missed run executes once right on recovery).<br/>
        &bull; <b>Catch Up Only Within 4h Grace</b> (runs if recovery is within the grace window; skips if stale).<br/>
        &bull; <b>Skip &amp; Log as 'Missed' Run</b> (records an audited <code>MISSED</code> entry without executing late).<br/><br/>
        <b>Planned stop or restart:</b> stopping the service ends any job that is still running and records that run as <b>Cancelled</b> (server shutdown). It is not re-run automatically, so restart the service when nothing important is in flight.`
    },
    {
        id: 'faq-variables-prompts',
        category: 'scheduling',
        question: 'How do Customer Default Inheritance, {{VARIABLES}}, and Interactive Runtime Prompts work together?',
        answer: `Define default server names, script/watch/archive folders, domain accounts, queues, error emails, and JSON variables once on the <b>Client Folder</b>—any job in that folder inherits them automatically when left blank. Use <code>{{VAR_NAME}}</code> tokens in script paths, arguments, or inline code. If you also add <b>Interactive Runtime Prompt Parameters</b> on a job, clicking <b>Run</b> pops up an input modal asking the operator for values (such as <code>RunDate</code> or <code>BatchMode</code>), while scheduled runs use the parameter's default value.`
    },
    {
        id: 'faq-https-windows-server',
        category: 'deployment',
        question: 'How do I run over HTTPS on Windows Server (including Windows Server 2016 or servers with HSTS)?',
        answer: `Two supported options:<br/>
        1. <b>IIS Reverse Proxy (Recommended when sharing a Windows Server with existing IIS/HSTS sites):</b> Keep NexusOrchestrator listening locally on HTTP (e.g. <code>127.0.0.1:8091</code>) and add an IIS HTTPS site binding (e.g. port <code>443</code> or custom port <code>8090</code>) using your server's domain certificate with IIS URL Rewrite + Application Request Routing (ARR) forwarding to <code>http://127.0.0.1:8091</code>. <i>Tip:</i> When using a non-443 HTTPS port like <code>8090</code>, always include <code>https://</code> explicitly in the browser URL.<br/>
        2. <b>Direct Native TLS:</b> Set <code>SSL_CERTFILE</code> and <code>SSL_KEYFILE</code> in <code>.env</code> (helper script: <code>enable_https_windows.ps1</code>).`
    },
    {
        id: 'faq-postgres-cloud',
        category: 'deployment',
        question: 'Can we switch from SQLite to PostgreSQL or move between Windows Server, GCP, and AWS?',
        answer: `Yes! Local SQLite works out of the box for pilots and single-server deployments, and switching to enterprise <b>PostgreSQL 15/16</b> (on-prem Windows/Linux, Google Cloud SQL, or AWS RDS) only requires updating <code>DATABASE_URL=postgresql+psycopg2://...</code> in <code>.env</code>—startup creates and migrates all tables automatically.<br/><br/>
        <b>Backing up SQLite:</b> while the service runs, the database is three files (<code>scheduler.db</code>, <code>scheduler.db-wal</code>, <code>scheduler.db-shm</code>). Stop the service before copying it, or copy all three together. If the file must live on a network share, set <code>SQLITE_WAL=false</code>.`
    },
    {
        id: 'faq-run-bat-remote',
        category: 'remote_scripts',
        question: 'How do I run a .bat file on another server, step by step?',
        answer: `Use <b>Remote WinRM</b> (nothing to install on the other server). Example: run <code>D:\\Scripts\\nightly.bat</code> on <code>Server2</code>.
        1. <b>Prepare Server2 once:</b> in an administrator PowerShell run <code>Enable-PSRemoting -Force</code>. Make sure the account that will run the job is a local administrator there, or a member of <b>Remote Management Users</b>. Confirm the batch file exists on Server2.
        2. <b>Check the connection from the scheduler server:</b> run <code>Test-WSMan Server2</code>. If it returns details, the path works (ports 5985/5986 must be open). Use the full server name (FQDN) if the short name fails.
        3. <b>Add the account to the Vault:</b> Vault &amp; Access Control, add a credential of type <b>Domain Account</b> (domain, username, password). This is the "Run As" account.
        4. <b>Create the job:</b> Script type <b>Batch</b>, Execution mode <b>Remote WinRM</b>, Target server <b>Server2</b>, Run-as credential = the account from step 3. Choose a Client Folder that has no conflicting defaults (see below).
        5. <b>Script:</b> either give the <b>path as it is on Server2</b> (<code>D:\\Scripts\\nightly.bat</code>, not a <code>\\\\Server2\\d$\\...</code> share path), or paste the batch text into the job. Pasted text is copied to a temporary file on Server2, run with <code>cmd</code>, and deleted afterwards. Exit codes and output come back, so a failing batch file shows as Failed.
        6. <b>Test:</b> click the job's run button. The Execution Log shows which server it ran on. A handy test batch file: <code>@echo off</code> then <code>echo Running on %COMPUTERNAME% at %DATE% %TIME%</code>.
        <b>Gotchas:</b> (a) A job inherits the Client Folder's default execution mode, target server and Run-As account unless you set its own. If a run fails with a message about the wrong server or an account, check the Client Folder defaults. (b) Without a Run-As account the job runs as the scheduler's service account, which usually is not allowed on the other server. (c) Set the script type to <b>Batch</b> for .bat files, not PowerShell.`
    },
    {
        id: 'faq-user-folder-access',
        category: 'security',
        question: 'How do I limit a user to certain Client Folders?',
        answer: `Open <b>Vault &amp; Access Control &rarr; Users</b>. When adding a user, open <b>Client folders</b> and tick each client they may work with (tick none for all clients). For an existing user click the pencil icon to change their role, turn the account off, or change their folders. The same picker is on the Active Directory / OIDC mappings, so AD groups get the folders automatically at sign-in.
        A folder-limited user can do everything in their own folders: create, edit, run and pause jobs, view logs. Items shared by every client (batch queues, holiday calendars, global variables) are use-only: they can pick them for their jobs but cannot change them. They only see credentials already used by their folders' jobs, and cannot pick any other credential. In job chains they can only pick downstream jobs from their own folders. These limits only apply once sign-in is required (strict authentication).`
    },
    {
        id: 'faq-vault-edit-smtp',
        category: 'security',
        question: 'How do I edit a credential in the Vault, and how do I set up the email (SMTP) relay?',
        answer: `In <b>Vault &amp; Access Control</b>, each credential has an <b>Edit</b> (pencil) button. Leave the password blank to keep the current one. To configure email alerts, add a credential of type <b>SMTP Mail Relay</b>: host, port (587 with "Use STARTTLS" ticked is typical), login, password, and the From address. The From address must be one the login is allowed to send as. Use <b>Test email</b> on a job's email badge to verify. A credential that is still used by a job or a Client Folder cannot be deleted; the message lists what uses it.`
    },
    {
        id: 'faq-job-run-log',
        category: 'operations',
        question: 'How do I see the log of a job\'s current or last run?',
        answer: `On the Jobs page, click the job's <b>status badge</b> (Success, Failed, Running, ...). The Execution Log opens for the latest run.<br/><br/>
        <b>Very large output is trimmed.</b> Each run keeps up to 2,000,000 characters of standard output and the same of error output: the start and the end are kept, with a note where the middle was dropped. Raise <code>MAX_JOB_OUTPUT_CHARS</code> in <code>.env</code> to keep more (0 = no limit).`
    },
    {
        id: 'faq-check-syntax',
        category: 'remote_scripts',
        question: 'Can I check a script for syntax errors before it runs?',
        answer: `Yes, for scripts typed into the job (<b>Inline Code</b>). Click <b>Check syntax</b> under the script box. The script is only read, never run. Problems are listed with their line number; click one to jump to that line. The same check runs when you save, and if it finds errors you are asked whether to save anyway.<br/><br/>
        &bull; <b>PowerShell, Python, Bash / Shell:</b> a real syntax check by the language itself.<br/>
        &bull; <b>Windows Batch:</b> warnings only (unclosed brackets, unbalanced quotes, <code>goto</code> or <code>call</code> to a label that does not exist), because <code>cmd.exe</code> cannot check a file without running it.<br/>
        &bull; <b>Perl:</b> not checked.<br/><br/>
        <b>Good to know:</b> a pass means the script is well-formed, not that its paths, modules or credentials are right, so still do a test run. The check uses the interpreter on the scheduler server; a job that runs on another server may meet a different version there. Scripts kept as files on disk are not checked.`
    },
    {
        id: 'faq-licensing',
        category: 'security',
        question: 'How does licensing work and how do I apply a license key?',
        answer: `Open <b>Vault &amp; Access Control &rarr; License</b> and click <b>Apply / Replace key</b>, then paste the key from your vendor. The key contains the licensee, the last valid date (or "never expires" for a perpetual license) and the edition, and is digitally signed, so it cannot be altered. A mistyped character is reported by block number. A banner appears 30 days before expiry. After the expiry date there is a 14-day grace period; if enforcement is switched on, scheduled runs then stop until a new key is applied (manual runs still work).`
    }
];

let activeFaqCategory = 'all';
let openFaqIds = new Set(['faq-paused-dimmed', 'faq-remote-server2', 'faq-encryption-spec', 'faq-error-alert-emails']);

function scrollToFaqSection() {
    renderFaqList();
    document.getElementById('help-faq-section')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function setFaqCategory(catId) {
    activeFaqCategory = catId;
    renderFaqList();
}

function toggleFaqItem(faqId) {
    if (openFaqIds.has(faqId)) {
        openFaqIds.delete(faqId);
    } else {
        openFaqIds.add(faqId);
    }
    renderFaqList();
    const again = document.querySelector(`button[aria-controls="faq-answer-${faqId}"]`);
    if (again) again.focus();
}

function expandAllFaqs(expand) {
    if (expand) {
        FAQ_ITEMS.forEach(item => openFaqIds.add(item.id));
    } else {
        openFaqIds.clear();
    }
    renderFaqList();
}

function renderFaqList() {
    const pillsEl = document.getElementById('faq-category-pills');
    const containerEl = document.getElementById('faq-items-container');
    if (!pillsEl || !containerEl) return;

    const query = (document.getElementById('faq-search-input')?.value || '').trim().toLowerCase();

    pillsEl.innerHTML = FAQ_CATEGORIES.map(cat => {
        const isActive = activeFaqCategory === cat.id;
        return `
            <button type="button" onclick="setFaqCategory('${cat.id}')" class="px-3 py-1 rounded-lg font-medium transition flex items-center space-x-1.5 ${
                isActive ? 'bg-cyan-700 text-white border border-cyan-400 shadow-sm' : 'bg-slate-900 text-slate-300 hover:bg-slate-700 border border-slate-700/70'
            }">
                <i aria-hidden="true" class="fa-solid ${cat.icon} text-[11px]"></i>
                <span>${escapeHtml(cat.label)}</span>
            </button>
        `;
    }).join('');

    const filtered = FAQ_ITEMS.filter(item => {
        if (activeFaqCategory !== 'all' && item.category !== activeFaqCategory) return false;
        if (!query) return true;
        return item.question.toLowerCase().includes(query) || item.answer.toLowerCase().includes(query);
    });

    if (!filtered.length) {
        containerEl.innerHTML = '<div class="py-6 text-center text-slate-400">No FAQ entries match your search.</div>';
        return;
    }

    const catLabelMap = Object.fromEntries(FAQ_CATEGORIES.map(c => [c.id, c.label]));
    containerEl.innerHTML = filtered.map(item => {
        const isOpen = openFaqIds.has(item.id) || !!query;
        return `
            <div class="border ${isOpen ? 'border-cyan-700/60 bg-slate-900/80' : 'border-slate-700/80 bg-slate-900/40'} rounded-xl overflow-hidden transition">
                <button type="button" onclick="toggleFaqItem('${item.id}')" aria-expanded="${isOpen}" aria-controls="faq-answer-${item.id}" class="w-full px-4 py-3 text-left flex items-center justify-between gap-3 hover:bg-slate-800/60 transition">
                    <div class="flex items-center gap-2.5 min-w-0">
                        <span class="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[10px] font-semibold text-cyan-300 shrink-0">${escapeHtml(catLabelMap[item.category] || 'FAQ')}</span>
                        <span class="font-semibold text-slate-100 text-xs sm:text-sm">${escapeHtml(item.question)}</span>
                    </div>
                    <i aria-hidden="true" class="fa-solid fa-chevron-${isOpen ? 'up text-cyan-400' : 'down text-slate-400'} text-xs shrink-0"></i>
                </button>
                <div id="faq-answer-${item.id}" class="faq-answer ${isOpen ? '' : 'hidden'} px-4 pb-3.5 pt-1 text-xs text-slate-300 leading-relaxed border-t border-slate-800/80">
                    ${item.answer}
                </div>
            </div>
        `;
    }).join('');
}

// =============================================================================
// 11. ABOUT & CENTRALIZED VERSION TRACKING
// =============================================================================
const FALLBACK_VERSION_HISTORY = [
    {
        version: '2.4.0',
        date: '2026-12-04',
        highlights: [
            'Security hardening: worker-agent endpoint off by default, auto-generated signing key, no seeded operator/viewer accounts, random first-run admin password, sign-in lockout, authenticated live-log WebSocket, opt-in CORS',
            'Job schedules are validated on create/update; sign-in now required for /api/status and the PDF/video downloads',
            'Upgrade tooling for existing servers, updated PDF manual and FAQ, isolated self-cleaning test scripts'
        ]
    },
    {
        version: '2.3.1',
        date: '2026-12-04',
        highlights: [
            'Updated downloadable PDF User Manual, 10-Chapter Interactive Video Walkthrough Simulator, and 1080p HD Voice-Narrated MP4 Video to cover all v2.1–v2.3 enterprise features',
            'Updated Windows Server Installation Guide & README with IIS custom-port HTTPS guidance, AD/OIDC SSO setup, SMS/Email alerting, Log Retention, DAGs, SLAs, Live Tail/Stop, and Blackout Windows'
        ]
    },
    {
        version: '2.3.0',
        date: '2026-12-04',
        highlights: [
            'Added Multi-Step DAG Job Workflows (On-Success & On-Failure downstream job chains with cycle validation and upstream context variables)',
            'Added SLA Watchdog Alerts (Long-Running Duration Warnings without killing the job + Daily HH:MM Completion Deadline Watchdogs via Email & SMS)',
            'Added Active Directory (Windows LogonUserW / LDAP) & OIDC Single Sign-On + AD Group/User Role Mappings + Client Folder-Scoped RBAC',
            'Added Live Streaming Console Output (WebSocket + SSE + IIS-compatible live tail) and 1-click Stop / Cancel Running or Queued Job button',
            'Added Maintenance / Blackout Windows (Weekly & One-Time windows per Client or Server that hold or skip due jobs without false error alerts)'
        ]
    },
    {
        version: '2.2.0',
        date: '2026-12-04',
        highlights: [
            'Added SMS / Text Message Error Notifications with Job-level override -> Client-level fallback across Twilio, REST Webhook, and Carrier Email-to-SMS Gateways',
            'Added automatic Execution Log Retention by Days and Max Run Iterations (Job Override -> Client Default -> System Default) to prevent frequent file-mover log buildup',
            'Pinned right-hand Actions column (sticky right-0) and widened dashboard layout so Run / Pause / Edit / Delete buttons never scroll off-screen'
        ]
    },
    {
        version: '2.1.0',
        date: '2026-12-03',
        highlights: [
            'Upgraded Credential Vault to AES-256-GCM per-secret Envelope Encryption + Windows DPAPI Master Key binding + 600k PBKDF2 / HMAC-SHA512',
            'Added native Bash (.sh / .bash) and Perl (.pl) script execution engines alongside PowerShell, Batch, and Python',
            'Added Job-level override and Client-level fallback Error Alert Email notifications via SMTP / Vault relay',
            'Added dedicated Client Short Code column, single/multi-select Short Code filtering, and clickable sortable column headers',
            'Added searchable categorized Enterprise FAQ and centralized About / Version tracking'
        ]
    },
    {
        version: '2.0.0',
        date: '2026-12-02',
        highlights: [
            'Enterprise Customer Job Folders with inherited server, path, queue, holiday, and domain-permission defaults',
            'Single-Thread FIFO and Multi-Thread Batch Queues, M-F weekday filters, Holiday Calendars, and Downtime Misfire Recovery',
            'Remote Server Execution (WinRM PowerShell, Nexus Remote Agent, OpenSSH), RBAC + Audit Logs, and Multi-Cloud / Windows Server installers'
        ]
    }
];

function syncVersionBadges(statusData) {
    const ver = (statusData && statusData.app_version) || '2.4.0';
    const relDate = (statusData && statusData.release_date) || '2026-12-04';
    ['nav-version-badge', 'help-manual-version', 'help-about-version-pill', 'about-modal-version-pill'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.textContent = `v${ver}`;
    });
    const relEl = document.getElementById('help-about-release-date');
    if (relEl) relEl.textContent = `Released: ${relDate}`;
    if (activeTab === 'help') {
        renderAboutContent();
    }
}

function buildAboutHtml() {
    const s = latestSystemStatus || {};
    const ver = s.app_version || '2.4.0';
    const relDate = s.release_date || '2026-12-04';
    const history = (Array.isArray(s.version_history) && s.version_history.length) ? s.version_history : FALLBACK_VERSION_HISTORY;

    const engines = [
        { label: 'PowerShell', ok: s.powershell_detected !== false },
        { label: 'Batch', ok: !!s.batch_supported },
        { label: 'Python ' + (s.python_version || '3.x'), ok: true },
        { label: 'Bash', ok: !!s.bash_detected },
        { label: 'Perl', ok: !!s.perl_detected },
        { label: 'SMTP Alerts', ok: !!s.smtp_configured },
        { label: 'SMS Alerts', ok: !!s.sms_configured },
        { label: 'AD / Domain Auth', ok: s.ad_auth_enabled !== false }
    ];

    const enginePills = engines.map(e => `
        <span class="px-2 py-0.5 rounded border text-[11px] font-medium ${
            e.ok ? 'bg-emerald-950/70 text-emerald-300 border-emerald-800/80' : 'bg-slate-800 text-slate-400 border-slate-700'
        }">
            <i aria-hidden="true" class="fa-solid ${e.ok ? 'fa-check text-emerald-400' : 'fa-minus text-slate-400'} mr-1 text-[10px]"></i>${escapeHtml(e.label)}
        </span>
    `).join('');

    const historyHtml = history.map((entry, idx) => `
        <div class="bg-slate-900/70 border ${idx === 0 ? 'border-indigo-500/40' : 'border-slate-700/70'} rounded-xl p-3.5 space-y-1.5">
            <div class="flex items-center justify-between">
                <div class="flex items-center gap-2">
                    <span class="px-2 py-0.5 rounded bg-indigo-950 border border-indigo-700 text-indigo-300 font-mono font-bold text-[11px]">v${escapeHtml(entry.version)}</span>
                    ${idx === 0 ? '<span class="px-1.5 py-0.2 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 text-[10px] font-semibold">CURRENT</span>' : ''}
                </div>
                <span class="text-[11px] font-mono text-slate-400">${escapeHtml(entry.date || '')}</span>
            </div>
            <ul class="list-disc list-inside text-[11px] text-slate-300 space-y-1 pt-0.5">
                ${(entry.highlights || []).map(h => `<li>${escapeHtml(h)}</li>`).join('')}
            </ul>
        </div>
    `).join('');

    return `
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5 bg-slate-900/80 border border-slate-700/80 rounded-xl p-3.5 text-[11px]">
            <div><span class="text-slate-400">Version:</span> <span class="font-mono font-bold text-indigo-300">v${escapeHtml(ver)}</span> <span class="text-slate-400">(${escapeHtml(relDate)})</span></div>
            <div><span class="text-slate-400">Environment &amp; DB:</span> <span class="text-slate-200 font-medium">${escapeHtml(s.app_env || 'production')} &bull; ${escapeHtml(s.database_type || 'SQLite')}</span></div>
            <div><span class="text-slate-400">Vault Cipher:</span> <span class="text-emerald-300 font-mono">${escapeHtml(s.encryption_cipher || 'AES-256-GCM Envelope')}</span></div>
            <div><span class="text-slate-400">Key Protection:</span> <span class="text-cyan-300 font-mono">${escapeHtml(s.key_protection || '256-bit Master Key')}</span></div>
            <div class="sm:col-span-2"><span class="text-slate-400">Host Platform:</span> <span class="text-slate-300 font-mono">${escapeHtml(s.platform || 'Server Host')}</span></div>
            <div class="sm:col-span-2 flex items-center flex-wrap gap-1.5 pt-1">
                <span class="text-slate-400 mr-1">Detected Runtimes:</span>
                ${enginePills}
            </div>
        </div>
        <div class="space-y-2">
            <div class="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Version Release Log</div>
            ${historyHtml}
        </div>
    `;
}

function renderAboutContent() {
    const html = buildAboutHtml();
    const helpBody = document.getElementById('help-about-body');
    if (helpBody) helpBody.innerHTML = html;
    const modalBody = document.getElementById('about-modal-body');
    if (modalBody) modalBody.innerHTML = html;
}

async function openAboutModal() {
    if (!latestSystemStatus) {
        await checkStatus();
    }
    renderAboutContent();
    document.getElementById('about-modal')?.classList.remove('hidden');
}

function closeAboutModal() {
    document.getElementById('about-modal')?.classList.add('hidden');
}


// Accessibility safety net: any icon-only button/select/input that has a tooltip but no accessible name
// borrows the tooltip text as its aria-label (covers controls rendered dynamically).
function nameUnlabelledControls(root) {
    (root || document).querySelectorAll('button:not([aria-label]):not([aria-labelledby]), select:not([aria-label]):not([aria-labelledby]), textarea:not([aria-label]):not([aria-labelledby]), input:not([aria-label]):not([aria-labelledby]):not([type=hidden])').forEach(el => {
        const text = (el.textContent || '').trim();
        if (el.tagName === 'BUTTON' && text) return;
        if (el.labels && el.labels.length) return;
        // Link a visible <label> that sits just before the control but isn't wired to it
        let lab = el.previousElementSibling && el.previousElementSibling.tagName === 'LABEL' ? el.previousElementSibling : null;
        if (!lab && el.parentElement) lab = [...el.parentElement.children].find(c => c.tagName === 'LABEL' && !c.htmlFor && !c.querySelector('input,select,textarea'));
        if (lab && !lab.htmlFor && (lab.textContent || '').trim()) {
            if (!el.id) el.id = 'ctl-' + (++nameUnlabelledControls.n);
            lab.htmlFor = el.id;
            return;
        }
        const name = el.getAttribute('title') || el.getAttribute('placeholder');
        if (name) el.setAttribute('aria-label', name);
    });
}
nameUnlabelledControls.n = 0;
document.addEventListener('DOMContentLoaded', () => {
    nameUnlabelledControls();
    let pending = false;
    new MutationObserver(() => {
        if (pending) return;
        pending = true;
        setTimeout(() => { pending = false; nameUnlabelledControls(); }, 150);
    }).observe(document.body, { childList: true, subtree: true });
});


// ---------------------------------------------------------------------------------------------
// Accessibility: keyboard activation, dialog semantics + focus management, announcements
// ---------------------------------------------------------------------------------------------
function announce(message) {
    const el = document.getElementById('a11y-status');
    if (!el) return;
    el.textContent = '';
    setTimeout(() => { el.textContent = message; }, 50);
}

function seekVideoByKey(event) {
    if (!currentVideoTutorial) return;
    const step = currentVideoTutorial.duration / 20;
    let t = videoCurrentTime;
    if (event.key === 'ArrowRight' || event.key === 'ArrowUp') t += step;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowDown') t -= step;
    else if (event.key === 'Home') t = 0;
    else if (event.key === 'End') t = currentVideoTutorial.duration;
    else return;
    event.preventDefault();
    videoCurrentTime = Math.max(0, Math.min(currentVideoTutorial.duration, t));
    lastAnnouncedStep = null;
    renderVideoFrame();
    event.currentTarget.setAttribute('aria-valuenow', Math.round(100 * videoCurrentTime / currentVideoTutorial.duration));
}

// Enter / Space activates custom clickable elements (role=button cards, sortable table headers)
document.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const t = e.target;
    if (!(t instanceof HTMLElement)) return;
    if (t.matches('[role="button"][onclick]:not(button), th.sortable-th[onclick]')) {
        e.preventDefault();
        t.click();
    }
});

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
const dialogReturnFocus = new Map();

function setupDialogs() {
    document.querySelectorAll('[id$="-modal"]').forEach(modal => {
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('tabindex', '-1');
        const heading = modal.querySelector('h1, h2, h3');
        if (heading) {
            if (!heading.id) heading.id = modal.id + '-heading';
            modal.setAttribute('aria-labelledby', heading.id);
        }
        new MutationObserver(() => onDialogToggle(modal)).observe(modal, { attributes: true, attributeFilter: ['class'] });
    });
}

function onDialogToggle(modal) {
    const open = !modal.classList.contains('hidden');
    if (open && !dialogReturnFocus.has(modal)) {
        dialogReturnFocus.set(modal, document.activeElement);
        // Everything behind the dialog is inert for keyboard and screen-reader users
        document.querySelectorAll('body > header, body > main').forEach(el => el.setAttribute('inert', ''));
        setTimeout(() => {
            const visible = el => el.offsetParent !== null;
            const first = [...modal.querySelectorAll('input:not([type=hidden]), select, textarea')].find(visible)
                || [...modal.querySelectorAll(FOCUSABLE)].find(visible);
            (first || modal).focus();
        }, 30);
    } else if (!open && dialogReturnFocus.has(modal)) {
        const back = dialogReturnFocus.get(modal);
        dialogReturnFocus.delete(modal);
        if (!dialogReturnFocus.size) document.querySelectorAll('body > header, body > main').forEach(el => el.removeAttribute('inert'));
        if (back && back.isConnected && typeof back.focus === 'function') back.focus();
    }
}

document.addEventListener('keydown', (e) => {
    const modal = [...document.querySelectorAll('[id$="-modal"]')].reverse().find(m => !m.classList.contains('hidden'));
    if (!modal) return;
    if (e.key === 'Escape') {
        const closer = modal.querySelector('[onclick*="lose"]');
        if (closer) { e.preventDefault(); closer.click(); }
    } else if (e.key === 'Tab') {
        const items = [...modal.querySelectorAll(FOCUSABLE)].filter(el => el.offsetParent !== null);
        if (!items.length) return;
        const first = items[0], last = items[items.length - 1];
        if (e.shiftKey && (document.activeElement === first || !modal.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && (document.activeElement === last || !modal.contains(document.activeElement))) { e.preventDefault(); first.focus(); }
    }
});

document.addEventListener('DOMContentLoaded', setupDialogs);


// ---------------------------------------------------------------------------------------------------------
// Help Assistant (server enforces scope; see app/assistant.py). Replies are rendered with DOM APIs only
// (never innerHTML), so model output cannot inject markup.
// ---------------------------------------------------------------------------------------------------------
let assistantConversationId = null;
let assistantBusy = false;
let assistantRunLogsEnabled = false;

async function initAssistant() {
    try {
        const res = await apiFetch('/api/assistant/status');
        if (!res.ok) return;
        const data = await res.json();
        assistantRunLogsEnabled = !!data.run_logs_enabled;
        if (data.enabled) document.getElementById('assistant-launcher')?.classList.remove('hidden');
    } catch (e) { /* assistant simply stays hidden */ }
}

function openAssistant() {
    document.getElementById('assistant-modal')?.classList.remove('hidden');
    const log = document.getElementById('assistant-log');
    if (log && !log.children.length) {
        appendAssistantMessage('assistant', 'Hi! Ask me how to do something in NexusOrchestrator, why a job failed, or for help with a PowerShell, Python, batch, bash or Perl script.');
    }
}

function closeAssistant() {
    document.getElementById('assistant-modal')?.classList.add('hidden');
}

function newAssistantChat() {
    if (assistantConversationId) {
        apiFetch('/api/assistant/conversations/' + encodeURIComponent(assistantConversationId), { method: 'DELETE' }).catch(() => {});
    }
    assistantConversationId = null;
    const log = document.getElementById('assistant-log');
    if (log) log.replaceChildren();
    openAssistant();
    document.getElementById('assistant-input')?.focus();
}

function renderAssistantInline(parent, text) {
    text.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/g).forEach(part => {
        if (!part) return;
        if (part.length > 2 && part.startsWith('`') && part.endsWith('`')) {
            const c = document.createElement('code');
            c.className = 'px-1 rounded bg-slate-900 text-indigo-200';
            c.textContent = part.slice(1, -1);
            parent.appendChild(c);
        } else if (part.length > 4 && part.startsWith('**') && part.endsWith('**')) {
            const b = document.createElement('strong');
            b.textContent = part.slice(2, -2);
            parent.appendChild(b);
        } else {
            parent.appendChild(document.createTextNode(part));
        }
    });
}

function renderAssistantText(container, text) {
    text.split(/```/).forEach((chunk, i) => {
        if (i % 2 === 1) {
            const pre = document.createElement('pre');
            pre.className = 'bg-slate-900 border border-slate-700 rounded-lg p-2 overflow-x-auto text-[11px] text-slate-100 whitespace-pre';
            pre.tabIndex = 0;
            pre.setAttribute('aria-label', 'Code sample');
            pre.textContent = chunk.replace(/^[A-Za-z0-9_+-]*\n/, '').replace(/\n$/, '');
            container.appendChild(pre);
        } else {
            chunk.split(/\n{2,}/).forEach(par => {
                if (!par.trim()) return;
                const p = document.createElement('p');
                p.className = 'whitespace-pre-wrap';
                renderAssistantInline(p, par.trim());
                container.appendChild(p);
            });
        }
    });
}

function appendAssistantMessage(role, text) {
    const log = document.getElementById('assistant-log');
    const wrap = document.createElement('div');
    const mine = role === 'user';
    wrap.className = 'flex ' + (mine ? 'justify-end' : 'justify-start');
    const bubble = document.createElement('div');
    bubble.className = 'max-w-[90%] rounded-xl px-3 py-2 space-y-2 ' + (mine ? 'bg-indigo-600 text-white' : 'bg-slate-700 text-slate-100');
    const who = document.createElement('span');
    who.className = 'sr-only';
    who.textContent = mine ? 'You said: ' : 'Assistant said: ';
    bubble.appendChild(who);
    if (mine) { const p = document.createElement('p'); p.className = 'whitespace-pre-wrap'; p.textContent = text; bubble.appendChild(p); }
    else renderAssistantText(bubble, text);
    wrap.appendChild(bubble);
    log.appendChild(wrap);
    log.scrollTop = log.scrollHeight;
    return wrap;
}

async function assistantRequest(url, payload, userText) {
    const input = document.getElementById('assistant-input');
    const sendBtn = document.getElementById('assistant-send');
    assistantBusy = true;
    sendBtn.disabled = true;
    appendAssistantMessage('user', userText);
    const pending = appendAssistantMessage('assistant', 'Thinking…');
    try {
        const res = await apiFetch(url, { method: 'POST', body: payload ? JSON.stringify(payload) : undefined });
        let data = {};
        try { data = await res.json(); } catch (e) { /* non-JSON error body */ }
        pending.remove();
        if (res.ok) {
            assistantConversationId = data.conversation_id;
            appendAssistantMessage('assistant', data.reply);
        } else if (res.status === 401) {
            appendAssistantMessage('assistant', 'Please sign in to use the help assistant.');
        } else {
            appendAssistantMessage('assistant', typeof data.detail === 'string' ? data.detail : 'Sorry, something went wrong. Please try again.');
        }
    } catch (e) {
        pending.remove();
        appendAssistantMessage('assistant', 'Could not reach the server. Please try again.');
    } finally {
        assistantBusy = false;
        sendBtn.disabled = false;
        input.focus();
    }
}

async function sendAssistantMessage(event) {
    if (event) event.preventDefault();
    if (assistantBusy) return false;
    const input = document.getElementById('assistant-input');
    const text = input.value.trim();
    if (!text) return false;
    input.value = '';
    await assistantRequest('/api/assistant/chat', { message: text, conversation_id: assistantConversationId }, text);
    return false;
}

// "Ask about this run": only the run id is sent. The server reads the log from the database (applying the same
// Client Folder access check as viewing it), masks secrets/PII, and starts a fresh conversation.
async function askAssistantAboutRun() {
    const runId = activeLogRunId;
    if (!runId || assistantBusy) return;
    closeLogModal();
    setTimeout(async () => {
        newAssistantChat();
        await assistantRequest('/api/assistant/explain-run/' + encodeURIComponent(runId), null,
            `Why did run #${runId} fail? (Its output, with secrets and personal data masked, was shared with the assistant.)`);
    }, 80);
}

document.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && e.target && e.target.id === 'assistant-input') {
        e.preventDefault();
        sendAssistantMessage();
    }
});


// ---------------------------------------------------------------------------------------------------------
// License: status card (Vault & Access Control), top-of-page banner, and the apply-key dialog.
// The server verifies the key (signature, date, typos); the browser never decides validity.
// ---------------------------------------------------------------------------------------------------------
const LICENSE_PILLS = {
    valid: ['Valid', 'bg-emerald-950 text-emerald-300 border-emerald-700'],
    expiring: ['Expiring soon', 'bg-amber-950 text-amber-300 border-amber-700'],
    grace: ['Expired - grace period', 'bg-rose-950 text-rose-300 border-rose-700'],
    expired: ['Expired', 'bg-rose-950 text-rose-300 border-rose-700'],
    none: ['No license', 'bg-slate-900 text-slate-300 border-slate-600'],
};

async function loadLicense() {
    try {
        const res = await apiFetch('/api/license');
        if (!res.ok) return;
        renderLicense(await res.json());
    } catch (e) { /* status stays as is */ }
}

function renderLicense(lic) {
    const pill = document.getElementById('license-state-pill');
    if (pill) {
        const [label, cls] = LICENSE_PILLS[lic.state] || LICENSE_PILLS.none;
        pill.textContent = label;
        pill.className = 'px-2 py-0.5 rounded-full border text-[11px] font-mono ' + cls;
        document.getElementById('license-message').textContent = lic.message;
        const details = document.getElementById('license-details');
        details.classList.toggle('hidden', !lic.licensee);
        if (lic.licensee) {
            document.getElementById('license-licensee').textContent = lic.licensee;
            document.getElementById('license-edition').textContent = lic.edition || '-';
            document.getElementById('license-expires').textContent = lic.perpetual ? 'Never expires' : (lic.expires_on || '-');
            document.getElementById('license-days').textContent = lic.perpetual ? '-' : lic.days_left >= 0 ? lic.days_left + ' day(s)' : 'Expired ' + Math.abs(lic.days_left) + ' day(s) ago';
        }
        const canApply = (currentUser.permissions || []).includes('manage_credentials');
        const btn = document.getElementById('btn-license-apply');
        btn.classList.toggle('hidden', !canApply);
        btn.classList.toggle('inline-flex', canApply);
    }
    const banner = document.getElementById('license-banner');
    if (!banner) return;
    const show = ['expiring', 'grace', 'expired'].includes(lic.state) || (lic.state === 'none' && lic.enforced);
    banner.classList.toggle('hidden', !show);
    if (show) {
        banner.textContent = lic.message + (lic.automatic_runs_stopped ? ' Scheduled runs are currently stopped.' : '');
        banner.className = 'px-4 py-2 text-xs font-semibold text-center ' + (lic.state === 'expiring' ? 'bg-amber-900 text-amber-100' : 'bg-rose-900 text-rose-100');
    }
}

function openLicenseModal() {
    document.getElementById('license-form').reset();
    document.getElementById('license-error').classList.add('hidden');
    document.getElementById('license-modal').classList.remove('hidden');
}

function closeLicenseModal() {
    document.getElementById('license-modal').classList.add('hidden');
}

async function handleApplyLicense(e) {
    e.preventDefault();
    const err = document.getElementById('license-error');
    const btn = document.getElementById('license-submit');
    err.classList.add('hidden');
    btn.disabled = true;
    try {
        const res = await apiFetch('/api/license', { method: 'PUT', body: JSON.stringify({ key: document.getElementById('license-key-input').value }) });
        const data = await readJsonOrText(res);
        if (!res.ok) {
            err.textContent = typeof data.detail === 'string' ? data.detail : 'The key was not accepted.';
            err.classList.remove('hidden');
            return;
        }
        closeLicenseModal();
        renderLicense(data);
    } finally {
        btn.disabled = false;
    }
}


// ---- Client-folder picker (multi-select checkboxes) and per-user access editor ----
function renderScopePicker(containerId, selectedIds) {
    const el = document.getElementById(containerId);
    if (!el) return;
    const sel = new Set(selectedIds || []);
    const boxes = allCustomers.map(c => `
        <label class="flex items-center gap-2 px-2 py-1 hover:bg-slate-800 rounded cursor-pointer">
            <input type="checkbox" value="${c.id}" ${sel.has(c.id) ? 'checked' : ''} onchange="updateScopeSummary('${containerId}')">
            <span class="font-mono text-cyan-300">${escapeHtml(c.code)}</span> <span class="text-slate-400 truncate">${escapeHtml(c.name)}</span>
        </label>`).join('');
    el.innerHTML = `<details class="bg-slate-900 border border-slate-700 rounded-lg text-slate-200">
        <summary class="px-2.5 py-1.5 cursor-pointer select-none" id="${containerId}-summary"></summary>
        <div class="max-h-40 overflow-y-auto p-1 border-t border-slate-700 text-xs">${boxes || '<div class="p-2 text-slate-400">No client folders yet.</div>'}</div>
    </details>`;
    updateScopeSummary(containerId);
}

function getScopeIds(containerId) {
    const ids = [...document.querySelectorAll(`#${containerId} input[type=checkbox]:checked`)].map(i => parseInt(i.value));
    return ids.length ? ids : null;  // none ticked = all client folders
}

function updateScopeSummary(containerId) {
    const sum = document.getElementById(containerId + '-summary');
    if (!sum) return;
    const ids = getScopeIds(containerId);
    if (!ids) { sum.textContent = 'Client folders: ALL (unrestricted) — tick to limit'; return; }
    const codes = ids.map(i => allCustomers.find(c => c.id === i)?.code || '#' + i);
    sum.textContent = 'Client folders: only ' + codes.join(', ');
}

let _userEditCache = [];
async function openUserEditModal(id) {
    const res = await apiFetch('/api/auth/users');
    if (!res.ok) return;
    _userEditCache = await res.json();
    const u = _userEditCache.find(x => x.id === id);
    if (!u) return;
    let ids = null;
    try { ids = u.allowed_customer_ids ? (typeof u.allowed_customer_ids === 'string' ? JSON.parse(u.allowed_customer_ids) : u.allowed_customer_ids) : null; } catch (e) { ids = null; }
    document.getElementById('user-edit-id').value = u.id;
    document.getElementById('user-edit-name').textContent = u.username;
    document.getElementById('user-edit-role').value = u.role;
    document.getElementById('user-edit-active').checked = u.is_active !== false;
    document.getElementById('user-edit-error').textContent = '';
    renderScopePicker('user-edit-scope', ids);
    document.getElementById('user-edit-modal').classList.remove('hidden');
    document.getElementById('user-edit-role').focus();
}

function closeUserEditModal() {
    document.getElementById('user-edit-modal').classList.add('hidden');
}

async function saveUserEdit() {
    const id = document.getElementById('user-edit-id').value;
    const body = {
        role: document.getElementById('user-edit-role').value,
        is_active: document.getElementById('user-edit-active').checked,
        allowed_customer_ids: getScopeIds('user-edit-scope') || [],
    };
    const res = await apiFetch(`/api/auth/users/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    if (!res.ok) {
        const err = await readJsonOrText(res);
        document.getElementById('user-edit-error').textContent = 'Could not save: ' + (err.detail || err.text || res.statusText);
        return;
    }
    closeUserEditModal();
    await loadSecurityTab();
}
