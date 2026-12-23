(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const views = {
    devices: ['Devices', 'A clear view of your connected infrastructure.', '/api/devices'],
    jobs: ['Jobs', 'Follow each operation from request to recorded result.', '/api/jobs'],
    audit: ['Audit', 'Review the activity recorded for your workspace.', '/api/audit']
  };
  const state = {
    me: null, view: 'devices', data: { devices: null, jobs: null, audit: null },
    loading: { devices: false, jobs: false, audit: false },
    error: { devices: false, jobs: false, audit: false },
    timer: null, controller: null, refreshId: 0, jobId: null, job: null,
    jobBusy: false, commandBusy: false, draft: null, output: '', noticeKind: '',
    focus: new Map(), layout: 'list', labelDeviceId: null, labelBusy: false, inlineLabel: null
  };
  const labelStates = {
    queued: 'Queued', accepted: 'Accepted', dispatching: 'Dispatching', dispatched: 'Dispatched',
    running: 'Running', completed: 'Completed', succeeded: 'Succeeded', failed: 'Failed', timed_out: 'Timed out', rejected: 'Rejected', cancelled: 'Cancelled',
    cancel_requested: 'Cancellation requested', expired: 'Expired', outcome_unknown: 'Needs verification',
    unknown: 'Needs verification', reconciliation_required: 'Needs verification'
  };
  const colorStates = new Set(['online', 'running', 'queued', 'accepted', 'dispatched', 'completed', 'succeeded', 'failed', 'timed_out', 'rejected', 'cancelled', 'expired', 'unknown', 'outcome_unknown', 'cancel_requested', 'reconciliation_required']);
  const plain = (value, fallback = '') => typeof value === 'string' ? value : typeof value === 'number' || typeof value === 'boolean' ? String(value) : fallback;
  const text = (node, value, fallback = '') => { node.textContent = plain(value, fallback); };
  const shorten = value => { const s = plain(value); return s.length > 31 ? s.slice(0, 17) + '…' + s.slice(-10) : s; };
  const titleCase = value => plain(value).replace(/[_-]+/g, ' ').replace(/\b[a-z]/g, letter => letter.toUpperCase());
  const storage = {
    get(key) { try { return localStorage.getItem('abitRemote.' + key); } catch { return null; } },
    set(key, value) { try { localStorage.setItem('abitRemote.' + key, value); } catch {} }
  };
  function formatTime(value) {
    if (value === null || value === undefined || value === '') return 'Not reported';
    const timestamp = typeof value === 'number' && value > 0 && value < 1e12 ? value * 1000 : value;
    const date = new Date(timestamp);
    if (!Number.isFinite(date.getTime())) return 'Not reported';
    return new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }).format(date);
  }
  function badge(node, value, custom) {
    node.className = 'badge';
    if (colorStates.has(value)) node.classList.add(value);
    text(node, custom || labelStates[value] || titleCase(value) || 'Not reported');
  }
  function announce(message) { text($('screenReaderStatus'), message); }
  function notice(message, type = 'error', kind = 'action') {
    state.noticeKind = kind;
    $('globalNotice').className = 'notice ' + type;
    text($('noticeText'), message);
    $('globalNotice').hidden = false;
    $('noticeLink').hidden = kind !== 'auth';
    $('noticeDismiss').hidden = kind === 'auth';
  }
  function clearNotice(kind) {
    if (!kind || state.noticeKind === kind) { $('globalNotice').hidden = true; state.noticeKind = ''; }
  }
  function safeMessage(error) { return plain(error?.message, 'The request could not be completed.').slice(0, 1000); }
  function expireSession() {
    if (state.me === null && state.noticeKind === 'auth') return;
    state.me = null; state.inlineLabel = null; clearTimeout(state.timer);
    state.data = { devices: null, jobs: null, audit: null };
    for (const name of ['commandDialog', 'jobDialog', 'deviceLabelDialog']) if ($(name).open) $(name).close();
    $('signoutButton').disabled = true;
    text($('accountName'), 'Sign-in required'); text($('accountEmail'), 'Session unavailable');
    text($('updateStatus'), 'Sign-in required');
    notice('Your session is unavailable or has expired. Sign in again to continue.', 'error', 'auth');
  }
  async function api(path, { method = 'GET', json, signal } = {}) {
    const headers = { Accept: 'application/json' };
    if (state.me?.sessionId) headers['X-Abit-Session'] = state.me.sessionId;
    if (method !== 'GET') {
      if (!state.me?.csrf) throw Object.assign(new Error('Sign in before making changes.'), { status: 401 });
      headers['X-CSRF-Token'] = state.me.csrf;
      headers['Content-Type'] = 'application/json';
    }
    let response;
    try {
      response = await fetch(path, { method, headers, credentials: 'same-origin', cache: 'no-store', body: json === undefined ? undefined : JSON.stringify(json), signal });
    } catch (error) {
      if (error.name === 'AbortError') throw error;
      throw new Error('The server could not be reached. Check the connection and refresh.');
    }
    const isJson = response.headers.get('content-type')?.includes('application/json');
    let body;
    try { body = isJson ? await response.json() : null; } catch { throw new Error('The server returned an incomplete response. Refresh to verify the result.'); }
    if (!response.ok) {
      if (response.status === 401) expireSession();
      const message = plain(body?.error?.message) || plain(body?.message) || plain(body?.error) || ('Request failed (HTTP ' + response.status + ').');
      throw Object.assign(new Error(message.slice(0, 1000)), { status: response.status });
    }
    if (!isJson) throw new Error('An unexpected response was received. Try signing in again.');
    return body;
  }
  function setEmpty(view, show, heading, description) {
    const root = $(view + 'Empty');
    root.hidden = !show;
    if (heading) text(root.querySelector('[data-empty-title]'), heading);
    if (description) text(root.querySelector('[data-empty-description]'), description);
  }
  function online(device) { return device.online === true; }
  function canCommand(device) {
    const capabilities = device?.capabilities;
    return Boolean(device && online(device) && capabilities && (capabilities.commands === true || capabilities.shell === true));
  }
  function deviceById(id) { return state.data.devices?.find(device => device.deviceId === id); }
  function deviceName(id) { return plain(deviceById(id)?.name) || plain(id, 'Not reported'); }
  function capabilityChips(node, device) {
    node.replaceChildren();
    const values = [];
    if (device.capabilities?.commands === true || device.capabilities?.shell === true) values.push('Commands');
    if (device.capabilities?.files === true) values.push('Files');
    if (!values.length) values.push('No active capabilities reported');
    for (const value of values) { const chip = document.createElement('span'); chip.className = 'capability'; text(chip, value); node.append(chip); }
  }
  function fillDevice(node, device, card) {
    text(node.querySelector('[data-field="name"]'), device.agentName || device.name, 'Unnamed device');
    text(node.querySelector('[data-field="friendly-name"]'), card ? 'Friendly name: ' + plain(device.displayName, '—') : plain(device.displayName, '—'));
    if (!card) fillFriendlyEditor(node, device);
    const id = node.querySelector('[data-field="id"]');
    text(id, shorten(device.deviceId)); id.title = plain(device.deviceId);
    text(node.querySelector('[data-field="os"]'), device.os, 'Operating system not reported');
    badge(node.querySelector('[data-field="status"]'), online(device) ? 'online' : 'offline', online(device) ? 'Online' : 'Offline');
    text(node.querySelector('[data-field="seen"]'), card ? 'Last seen: ' + formatTime(device.lastSeen) : formatTime(device.lastSeen));
    const alias = node.querySelector('[data-field="endpoint-alias"]');
    const references = [device.endpointAlias, ...(Array.isArray(device.lookupReferences) ? device.lookupReferences : [])].filter(Boolean);
    alias.hidden = !references.length;
    text(alias, references.length > 1 ? references[0] + ' (+' + (references.length - 1) + ')' : references[0]);
    alias.title = references.join(', ');
    const labelButton = node.querySelector('[data-action="device-label"]');
    labelButton.dataset.deviceId = plain(device.deviceId);
    labelButton.disabled = !state.me || state.labelBusy;
    labelButton.setAttribute('aria-label', 'Edit label for ' + plain(device.name, 'this device'));
    const command = node.querySelector('[data-action="command"]');
    command.dataset.deviceId = plain(device.deviceId);
    command.disabled = !state.me || !canCommand(device);
    command.title = !online(device) ? 'Device is offline' : canCommand(device) ? 'Run a command on ' + plain(device.name, 'this device') : 'Command capability is not reported';
    node.querySelector('a[href="/console/"]').title = 'Open the console to check session availability for ' + plain(device.name, 'this device');
    if (card) capabilityChips(node.querySelector('[data-field="capabilities"]'), device);
  }
  function friendlyControl(id, selector) {
    const row = [...$('deviceRows').querySelectorAll('tr')].find(item => item.querySelector('[data-friendly-form]')?.dataset.deviceId === id);
    return row?.querySelector(selector);
  }
  function fillFriendlyEditor(node, device) {
    const id = plain(device.deviceId);
    const form = node.querySelector('[data-friendly-form]');
    const display = node.querySelector('[data-friendly-display]');
    const edit = display.querySelector('[data-action="friendly-edit"]');
    const input = form.querySelector('[data-field="friendly-input"]');
    const error = form.querySelector('[data-field="friendly-error"]');
    const draft = state.inlineLabel?.deviceId === id ? state.inlineLabel : null;
    form.dataset.deviceId = edit.dataset.deviceId = id;
    const hostname = plain(device.agentName || device.name, 'this device');
    edit.setAttribute('aria-label', 'Edit friendly name for ' + hostname);
    input.setAttribute('aria-label', 'Friendly name for ' + hostname);
    edit.disabled = !state.me || state.labelBusy;
    display.hidden = Boolean(draft);
    form.hidden = !draft;
    if (!draft) return;
    input.value = draft.value;
    input.disabled = state.labelBusy || draft.uncertain;
    input.setAttribute('aria-invalid', String(Boolean(draft.error && !draft.uncertain)));
    form.querySelector('[data-action="friendly-save"]').disabled = state.labelBusy || draft.uncertain;
    form.querySelector('[data-action="friendly-cancel"]').disabled = state.labelBusy;
    text(error, draft.error);
    error.hidden = !draft.error;
  }
  function renderDevices() {
    // Inventory refreshes replace rows. Preserve the focused editor and caret.
    const focused = document.activeElement;
    const focusedForm = focused?.closest?.('[data-friendly-form]');
    const focusedId = focusedForm?.dataset.deviceId;
    const focusedSelector = focused?.dataset.field === 'friendly-input' ? '[data-field="friendly-input"]' :
      focused?.dataset.action === 'friendly-save' ? '[data-action="friendly-save"]' :
      focused?.dataset.action === 'friendly-cancel' ? '[data-action="friendly-cancel"]' : null;
    const caret = focused?.dataset.field === 'friendly-input' ? [focused.selectionStart, focused.selectionEnd] : null;
    const all = state.data.devices;
    $('devicesLoading').hidden = !state.loading.devices || all !== null;
    $('deviceTablePanel').hidden = true; $('deviceCards').hidden = true;
    if (all === null) {
      for (const id of ['metricTotal', 'metricOnline', 'metricOffline', 'deviceCount']) text($(id), '—');
      setEmpty('devices', !state.loading.devices, 'Device inventory unavailable', 'Refresh to load the devices available to your account.');
      $('emptyAddDevice').hidden = true;
      return;
    }
    const query = $('deviceSearch').value.trim().toLowerCase(), filter = $('deviceFilter').value;
    const selected = all.filter(device => {
      const matchesText = [device.name, device.agentName, device.displayName, device.endpointAlias, ...(device.lookupReferences || []), device.deviceId, device.os].some(value => plain(value).toLowerCase().includes(query));
      return matchesText && (filter === 'all' || (filter === 'online') === online(device));
    });
    text($('metricTotal'), all.length);
    text($('metricOnline'), all.filter(online).length);
    text($('metricOffline'), all.filter(device => !online(device)).length);
    text($('deviceCount'), all.length);
    text($('deviceListNote'), selected.length + ' of ' + all.length + ' devices');
    $('listLayout').setAttribute('aria-pressed', String(state.layout === 'list'));
    $('cardLayout').setAttribute('aria-pressed', String(state.layout === 'cards'));
    const rows = document.createDocumentFragment(), cards = document.createDocumentFragment();
    for (const device of selected) {
      const row = $('deviceRowTemplate').content.cloneNode(true), card = $('deviceCardTemplate').content.cloneNode(true);
      fillDevice(row, device, false); fillDevice(card, device, true);
      rows.append(row); cards.append(card);
    }
    $('deviceRows').replaceChildren(rows); $('deviceCards').replaceChildren(cards);
    $('deviceTablePanel').hidden = !selected.length || state.layout !== 'list';
    $('deviceCards').hidden = !selected.length || state.layout !== 'cards';
    setEmpty('devices', !selected.length, all.length ? 'No matching devices' : 'No devices yet', all.length ? 'Try another name, operating system or connection filter.' : 'Add a server to your ABiT account.');
    $('emptyAddDevice').hidden = all.length > 0;
    if (focusedId && focusedSelector && state.inlineLabel?.deviceId === focusedId && state.layout === 'list') {
      const replacement = friendlyControl(focusedId, focusedSelector);
      if (replacement && !replacement.disabled && !replacement.closest('[hidden]')) {
        replacement.focus({ preventScroll: true });
        if (caret) replacement.setSelectionRange(...caret);
      }
    }
  }
  function renderJobs() {
    const all = state.data.jobs;
    $('jobsLoading').hidden = !state.loading.jobs || all !== null;
    $('jobsPanel').hidden = true;
    if (all === null) { text($('jobCount'), '—'); setEmpty('jobs', !state.loading.jobs, 'Job history unavailable', 'Refresh to load recorded jobs.'); return; }
    const query = $('jobSearch').value.trim().toLowerCase(), filter = $('jobFilter').value;
    const jobs = all.filter(job => {
      const matches = [job.label, job.jobId, job.deviceId, job.state, job.requestId].some(value => plain(value).toLowerCase().includes(query));
      const stateMatch = filter === 'all' || (filter === 'active' && job.terminal !== true && !job.reconciliationRequired) || (filter === 'review' && job.reconciliationRequired === true) || filter === job.state;
      return matches && stateMatch;
    });
    const rows = document.createDocumentFragment();
    for (const job of jobs) {
      const row = $('jobRowTemplate').content.cloneNode(true);
      text(row.querySelector('[data-field="label"]'), job.label || titleCase(job.kind) || 'Job');
      text(row.querySelector('[data-field="id"]'), shorten(job.jobId));
      badge(row.querySelector('[data-field="state"]'), job.reconciliationRequired ? 'outcome_unknown' : plain(job.state));
      text(row.querySelector('[data-field="device"]'), deviceName(job.deviceId));
      text(row.querySelector('[data-field="created"]'), formatTime(job.createdAt ?? job.timestamps?.createdAt));
      for (const button of row.querySelectorAll('[data-action="job"]')) button.dataset.jobId = plain(job.jobId);
      rows.append(row);
    }
    $('jobRows').replaceChildren(rows); text($('jobCount'), all.length); $('jobsPanel').hidden = !jobs.length;
    setEmpty('jobs', !jobs.length, all.length ? 'No matching jobs' : 'No jobs yet', all.length ? 'Try a different search or status filter.' : 'Run a command from an available device to see its progress here.');
  }
  function auditDetail(event) {
    if (typeof event.detail === 'string') return event.detail.slice(0, 1000);
    const detail = event.detail;
    if (!detail || typeof detail !== 'object') return '—';
    return ['label', 'state', 'reason', 'message', 'kind', 'from', 'to'].map(key => plain(detail[key])).filter(Boolean).join(' · ').slice(0, 1000) || 'Recorded';
  }
  function renderAudit() {
    const all = state.data.audit;
    $('auditLoading').hidden = !state.loading.audit || all !== null;
    $('auditPanel').hidden = true;
    if (all === null) { text($('auditCount'), '—'); setEmpty('audit', !state.loading.audit, 'Audit history unavailable', 'Refresh to load the workspace activity record.'); return; }
    const query = $('auditSearch').value.trim().toLowerCase();
    const events = all.filter(event => [event.event, event.deviceId, event.jobId, auditDetail(event)].some(value => plain(value).toLowerCase().includes(query)));
    const rows = document.createDocumentFragment();
    for (const event of events) {
      const row = $('auditRowTemplate').content.cloneNode(true);
      text(row.querySelector('[data-field="event"]'), titleCase(event.event) || 'Event');
      text(row.querySelector('[data-field="sequence"]'), event.seq === undefined ? '' : 'Event ' + plain(event.seq));
      text(row.querySelector('[data-field="detail"]'), auditDetail(event));
      const target = [event.deviceId && deviceName(event.deviceId), event.jobId && ('Job ' + shorten(event.jobId))].filter(Boolean).join(' · ');
      text(row.querySelector('[data-field="target"]'), target || '—');
      text(row.querySelector('[data-field="at"]'), formatTime(event.at)); rows.append(row);
    }
    $('auditRows').replaceChildren(rows); text($('auditCount'), all.length); $('auditPanel').hidden = !events.length;
    text($('auditLatest'), all[0]?.at ? 'Most recent: ' + formatTime(all[0].at) : '');
    setEmpty('audit', !events.length, all.length ? 'No matching activity' : 'No events yet', all.length ? 'Try another event, device or job reference.' : 'Recorded operations will appear here when available.');
  }
  const render = { devices: renderDevices, jobs: renderJobs, audit: renderAudit };
  function schedulePoll() {
    clearTimeout(state.timer);
    if (state.me && !document.hidden) state.timer = setTimeout(() => refreshActive(), 15000);
  }
  async function refreshActive({ manual = false } = {}) {
    clearTimeout(state.timer);
    if (!state.me || document.hidden) return;
    state.controller?.abort();
    const controller = new AbortController(), view = state.view, requestId = ++state.refreshId;
    state.controller = controller; state.loading[view] = true;
    $(view + 'View').setAttribute('aria-busy', 'true'); $('refreshButton').disabled = true;
    render[view]();
    try {
      const data = await api(views[view][2], { signal: controller.signal });
      if (requestId !== state.refreshId || view !== state.view) return;
      if (!Array.isArray(data)) throw new Error('The server returned an unexpected list. Refresh to try again.');
      state.data[view] = data.filter(row => row && typeof row === 'object');
      if (view === 'devices' && state.inlineLabel?.uncertain) {
        const draft = state.inlineLabel;
        const latest = deviceById(draft.deviceId);
        if (latest && plain(latest.displayName) === draft.value.trim().normalize('NFC')) {
          state.inlineLabel = null;
          notice('Friendly name confirmed for your account.', 'success');
        } else if (latest) {
          draft.uncertain = false;
          draft.error = 'The refreshed device has a different friendly name. Review and save again if needed.';
        }
      }
      state.error[view] = false; state.loading[view] = false;
      render[view]();
      text($('updateStatus'), 'Updated ' + new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' }).format(new Date()));
      clearNotice('load');
      if (view === 'jobs' && $('jobDialog').open && state.jobId && !state.jobBusy) await loadJob(state.jobId);
      if (manual) announce(views[view][0] + ' refreshed.');
    } catch (error) {
      if (error.name !== 'AbortError' && requestId === state.refreshId) {
        state.error[view] = true;
        if (state.me) notice(safeMessage(error) + (state.data[view] ? ' Showing the last loaded information.' : ''), 'error', 'load');
        text($('updateStatus'), state.me ? 'Update unavailable' : 'Sign-in required');
      }
    } finally {
      if (requestId === state.refreshId) {
        state.loading[view] = false; $(view + 'View').removeAttribute('aria-busy');
        $('refreshButton').disabled = !state.me; state.controller = null;
        render[view](); schedulePoll();
      }
    }
  }
  function setView(view, { refresh = true } = {}) {
    if (!views[view]) return;
    clearTimeout(state.timer); state.controller?.abort(); state.refreshId += 1;
    state.view = view;
    for (const name of Object.keys(views)) $(name + 'View').hidden = name !== view;
    for (const button of document.querySelectorAll('.nav [data-view]')) {
      if (button.dataset.view === view) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    }
    text($('viewTitle'), views[view][0]); text($('viewSubtitle'), views[view][1]);
    document.title = views[view][0] + ' · ABiT Remote';
    history.replaceState(null, '', '#' + view);
    render[view]();
    if (refresh) refreshActive(); else schedulePoll();
  }
  function openDialog(id, focusId) {
    const dialog = $(id);
    if (!dialog.open) { state.focus.set(id, document.activeElement); dialog.showModal(); }
    queueMicrotask(() => (focusId ? $(focusId) : dialog.querySelector('button'))?.focus());
  }
  function deviceLabelError(message) { text($('deviceLabelError'), message); $('deviceLabelError').hidden = !message; }
  function editFriendlyName(id) {
    const device = deviceById(id);
    if (!device || !state.me || state.labelBusy) return;
    state.inlineLabel = { deviceId: id, value: plain(device.displayName), error: '', uncertain: false };
    renderDevices();
    friendlyControl(id, '[data-field="friendly-input"]')?.focus();
  }
  function cancelFriendlyName(id) {
    if (state.labelBusy || state.inlineLabel?.deviceId !== id) return;
    state.inlineLabel = null;
    renderDevices();
    friendlyControl(id, '[data-action="friendly-edit"]')?.focus();
  }
  async function submitFriendlyName(event, form) {
    event.preventDefault();
    const draft = state.inlineLabel;
    const id = form.dataset.deviceId;
    if (!state.me || !deviceById(id) || !draft || draft.deviceId !== id || state.labelBusy || draft.uncertain) return;
    draft.value = form.querySelector('[data-field="friendly-input"]').value;
    const expected = draft.value.trim().normalize('NFC');
    draft.error = '';
    state.labelBusy = true;
    renderDevices();
    try {
      // Omitting alias fields preserves their server-side values in the owner-scoped record.
      const device = await api('/api/devices/label', { method: 'PUT', json: { device_id: id, display_name: draft.value } });
      if (device?.deviceId !== id || plain(device.displayName) !== expected) throw new Error('Friendly name could not be confirmed.');
      if (!state.me) return;
      state.data.devices = state.data.devices?.map(item => item.deviceId === id ? device : item) || null;
      state.inlineLabel = null;
      notice('Friendly name saved for your account.', 'success');
      await refreshActive();
    } catch (error) {
      if (state.me && state.inlineLabel === draft) {
        draft.uncertain = !error.status || error.status >= 500;
        draft.error = safeMessage(error) + (draft.uncertain ? ' Refresh to verify the saved value before trying again.' : '');
      }
    } finally {
      state.labelBusy = false;
      if (state.me && state.view === 'devices') {
        renderDevices();
        friendlyControl(id, state.inlineLabel === draft ? (draft.uncertain ? '[data-action="friendly-cancel"]' : '[data-field="friendly-input"]') : '[data-action="friendly-edit"]')?.focus();
      }
    }
  }
  function editDeviceLabel(id) {
    const device = deviceById(id);
    if (!device || !state.me || state.labelBusy) return;
    if (state.inlineLabel) { state.inlineLabel = null; renderDevices(); }
    state.labelDeviceId = device.deviceId;
    text($('deviceLabelTarget'), 'Device: ' + plain(device.agentName || device.name) + ' (' + device.deviceId + ')');
    $('deviceDisplayName').value = device.displayName || '';
    $('deviceEndpointAlias').value = device.endpointAlias || '';
    $('deviceLookupReferences').value = (device.lookupReferences || []).join('\n');
    deviceLabelError('');
    openDialog('deviceLabelDialog', 'deviceDisplayName');
  }
  async function submitDeviceLabel(event) {
    event.preventDefault();
    const id = state.labelDeviceId;
    if (!state.me || !deviceById(id) || state.labelBusy) return;
    state.labelBusy = true;
    $('saveDeviceLabel').disabled = true;
    deviceLabelError('');
    try {
      const device = await api('/api/devices/label', { method: 'PUT', json: {
        device_id: id, display_name: $('deviceDisplayName').value, endpoint_alias: $('deviceEndpointAlias').value,
        lookup_references: $('deviceLookupReferences').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean)
      } });
      if (device?.deviceId !== id) throw new Error('Device label could not be confirmed. Refresh before trying again.');
      $('deviceLabelDialog').close();
      notice('Device label saved for your account.', 'success');
      await refreshActive();
    } catch (error) {
      if ($('deviceLabelDialog').open) deviceLabelError(safeMessage(error));
      else if (state.me) notice(safeMessage(error));
    } finally { state.labelBusy = false; $('saveDeviceLabel').disabled = false; if (state.me && state.view === 'devices') renderDevices(); }
  }
  function commandError(message) { text($('commandError'), message); $('commandError').hidden = !message; }
  function setCommandBusy(busy) {
    state.commandBusy = busy;
    $('runCommandButton').disabled = busy || Boolean(state.draft?.uncertain);
    $('commandInput').disabled = busy || Boolean(state.draft?.uncertain);
    $('commandLabel').disabled = busy || Boolean(state.draft?.uncertain);
    text($('runCommandButton'), busy ? 'Submitting…' : 'Run command');
  }
  function openCommand(id) {
    if (state.commandBusy) return notice('A previous command request is still being confirmed.', 'error');
    if (state.draft?.uncertain) {
      openDialog('commandDialog', 'checkJobsButton');
      return;
    }
    const device = deviceById(id);
    if (!state.me || !canCommand(device)) return notice('This device does not currently report an available command connection.', 'error');
    if (!crypto.randomUUID) return notice('A secure browser connection is required to submit a job.', 'error');
    state.draft = { deviceId: device.deviceId, deviceName: device.name || device.deviceId, requestId: crypto.randomUUID(), signature: null, uncertain: false };
    $('commandForm').reset(); commandError(''); $('checkJobsButton').hidden = true;
    text($('commandDeviceName'), state.draft.deviceName); text($('commandDeviceId'), device.deviceId);
    badge($('commandDeviceStatus'), 'online', 'Agent online');
    text($('commandOs'), device.os ? 'Operating system: ' + device.os : 'Operating system was not reported by the device.');
    setCommandBusy(false); openDialog('commandDialog', 'commandInput');
  }
  async function showAcceptedJob(job, device) {
    state.draft = null;
    if ($('commandDialog').open) $('commandDialog').close();
    notice('Command request recorded for ' + plain(device, 'the selected device') + '.', 'success', 'submitted');
    setView('jobs', { refresh: false });
    await refreshActive();
    await openJob(job.jobId);
  }
  async function submitCommand(event) {
    event.preventDefault();
    if (state.commandBusy || !state.draft || state.draft.uncertain) return;
    const command = $('commandInput').value.trim(), label = $('commandLabel').value.trim() || 'Command request';
    if (!command) { commandError('Enter a command first.'); $('commandInput').focus(); return; }
    const draft = state.draft;
    const signature = JSON.stringify({ device: draft.deviceId, command, label });
    if (draft.signature && draft.signature !== signature) draft.requestId = crypto.randomUUID();
    draft.signature = signature;
    setCommandBusy(true); commandError('');
    try {
      const response = await api('/api/jobs', { method: 'POST', json: { device_id: draft.deviceId, request_id: draft.requestId, command, shell: 'auto', timeout_ms: 60000, label } });
      const job = response?.job || response;
      if (!job || typeof job.jobId !== 'string') throw new Error('The server did not return a job reference.');
      await showAcceptedJob(job, draft.deviceName);
    } catch (error) {
      const uncertain = !error.status || error.status >= 500 || error.status === 409;
      draft.uncertain = uncertain;
      commandError(safeMessage(error) + (uncertain ? '\nThe request may already exist. Check job history before submitting it again.' : ''));
      $('checkJobsButton').hidden = !uncertain;
      if (!$('commandDialog').open && state.me) notice(safeMessage(error), 'error');
    } finally { setCommandBusy(false); }
  }
  async function checkSubmittedJob() {
    const draft = state.draft;
    if (!draft) return;
    $('checkJobsButton').disabled = true;
    try {
      const jobs = await api('/api/jobs');
      if (!Array.isArray(jobs)) throw new Error('The job list could not be verified.');
      const existing = jobs.find(job => job.requestId === draft.requestId && job.deviceId === draft.deviceId);
      if (existing) {
        state.data.jobs = jobs;
        await showAcceptedJob(existing, draft.deviceName);
      } else {
        commandError('No matching job is present in the returned history. Acceptance remains unconfirmed. Keep this request reference for verification: ' + draft.requestId);
      }
    } catch (error) { commandError(safeMessage(error)); }
    finally { $('checkJobsButton').disabled = false; }
  }
  function resultText(result, terminal) {
    if (typeof result === 'string') return result;
    if (!result || typeof result !== 'object') return terminal ? 'No text output was recorded.' : 'Waiting for a recorded result…';
    const chunks = [];
    for (const key of ['stdout', 'output', 'text']) if (typeof result[key] === 'string' && result[key] && !chunks.includes(result[key])) chunks.push(result[key]);
    if (typeof result.stderr === 'string' && result.stderr) chunks.push('Standard error\n' + result.stderr);
    if (!chunks.length && typeof result.message === 'string') chunks.push(result.message);
    if (typeof result.error === 'string') chunks.push(result.error);
    else if (typeof result.error?.message === 'string') chunks.push(result.error.message);
    if (result.outputTruncated === true) chunks.push('[The recorded output was truncated by the device runner.]');
    return chunks.join('\n\n') || (terminal ? 'The job returned no text output.' : 'Waiting for a recorded result…');
  }
  function renderJob(job) {
    state.job = job;
    text($('jobTitle'), job.label || titleCase(job.kind) || 'Job details');
    text($('jobSubtitle'), job.result?.replayed === true ? 'Previously recorded result for this request.' : 'Recorded progress and output.');
    text($('jobDevice'), deviceName(job.deviceId)); text($('jobReference'), job.jobId);
    badge($('jobStatus'), job.reconciliationRequired ? 'outcome_unknown' : plain(job.state));
    text($('jobCreated'), formatTime(job.createdAt ?? job.timestamps?.createdAt));
    text($('jobStarted'), formatTime(job.startedAt ?? job.timestamps?.startedAt));
    text($('jobFinished'), formatTime(job.finishedAt ?? job.timestamps?.finishedAt));
    const output = resultText(job.result, job.terminal === true);
    state.output = output.length > 500000 ? output.slice(0, 500000) + '\n\n[Display limited to 500,000 characters.]' : output;
    text($('jobOutput'), state.output);
    const exit = job.result?.exitCode ?? job.result?.exit_code;
    const resultMeta = [];
    if (typeof exit === 'number' || (typeof exit === 'string' && /^-?\d+$/.test(exit))) resultMeta.push('Exit code: ' + exit);
    if (typeof job.result?.code === 'string' && job.result.code) resultMeta.push(job.result.code.slice(0, 80));
    text($('jobExitCode'), resultMeta.join(' · '));
    $('jobReviewBanner').hidden = job.reconciliationRequired !== true;
    $('reconcileJobButton').hidden = job.reconciliationRequired !== true;
    const canCancel = job.terminal !== true && !job.reconciliationRequired && ['queued', 'accepted', 'dispatching', 'dispatched', 'running'].includes(job.state);
    $('cancelJobButton').hidden = !canCancel;
    $('cancelJobButton').disabled = state.jobBusy; $('reconcileJobButton').disabled = state.jobBusy;
    if (Array.isArray(state.data.jobs)) {
      const index = state.data.jobs.findIndex(existing => existing.jobId === job.jobId);
      if (index >= 0) state.data.jobs[index] = { ...state.data.jobs[index], ...job };
      if (state.view === 'jobs') renderJobs();
    }
  }
  async function loadJob(id) {
    if (!state.me || !id) return;
    try {
      const response = await api('/api/jobs/' + encodeURIComponent(id));
      const job = response?.job || response;
      if (!job || job.jobId !== id) throw new Error('The server returned a different or missing job reference.');
      if (state.jobId !== id || !$('jobDialog').open) return;
      $('jobError').hidden = true; renderJob(job);
    } catch (error) {
      if (state.jobId === id && $('jobDialog').open) { text($('jobError'), safeMessage(error)); $('jobError').hidden = false; }
    }
  }
  async function openJob(id) {
    if (!state.me || !id) return;
    state.jobId = id; state.job = null; state.output = '';
    text($('jobTitle'), 'Job details'); text($('jobReference'), id); text($('jobOutput'), 'Loading job details…');
    for (const field of ['jobDevice', 'jobCreated', 'jobStarted', 'jobFinished', 'jobExitCode']) text($(field), '—');
    badge($('jobStatus'), '', 'Loading');
    for (const field of ['jobReviewBanner', 'cancelJobButton', 'reconcileJobButton', 'jobError']) $(field).hidden = true;
    openDialog('jobDialog'); await loadJob(id);
  }
  async function mutateJob(action) {
    if (!state.jobId || state.jobBusy || !state.me) return;
    const id = state.jobId;
    state.jobBusy = true; $('jobError').hidden = true;
    $('cancelJobButton').disabled = true; $('reconcileJobButton').disabled = true;
    try {
      await api('/api/jobs/' + encodeURIComponent(id) + '/' + action, { method: 'POST', json: {} });
      await loadJob(id);
      announce(action === 'cancel' ? 'Cancellation request submitted; inspect the recorded state.' : 'Outcome verification requested.');
    } catch (error) {
      if (state.jobId === id) {
        text($('jobError'), safeMessage(error) + (!error.status || error.status >= 500 ? ' Refresh details to verify whether the request was accepted.' : ''));
        $('jobError').hidden = false;
      }
    } finally {
      state.jobBusy = false;
      if (state.job) renderJob(state.job);
    }
  }
  function applyTheme(theme) {
    const dark = theme === 'dark';
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    $('themeButton').setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode');
    $('themeButton').title = dark ? 'Switch to light mode' : 'Switch to dark mode';
  }
  async function signOut() {
    if (!state.me?.csrf) return location.assign('/login');
    $('signoutButton').disabled = true;
    try {
      const response = await fetch('/logout', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-CSRF-Token': state.me.csrf },
        body: new URLSearchParams({ csrf: state.me.csrf })
      });
      if (!response.ok) throw new Error('Sign out was not confirmed. Please try again.');
      location.assign('/login');
    } catch (error) {
      notice(safeMessage(error), 'error'); $('signoutButton').disabled = false;
    }
  }
  document.addEventListener('click', event => {
    const target = event.target instanceof Element ? event.target : null;
    const viewButton = target?.closest('[data-view]');
    if (viewButton) { event.preventDefault(); setView(viewButton.dataset.view); return; }
    const closeButton = target?.closest('[data-close]');
    if (closeButton && ['commandDialog', 'jobDialog', 'deviceLabelDialog'].includes(closeButton.dataset.close)) { $(closeButton.dataset.close).close(); return; }
    const friendlyEdit = target?.closest('[data-action="friendly-edit"]');
    if (friendlyEdit && !friendlyEdit.disabled) { editFriendlyName(friendlyEdit.dataset.deviceId); return; }
    const friendlyCancel = target?.closest('[data-action="friendly-cancel"]');
    if (friendlyCancel && !friendlyCancel.disabled) { cancelFriendlyName(friendlyCancel.closest('[data-friendly-form]').dataset.deviceId); return; }
    const labelButton = target?.closest('[data-action="device-label"]');
    if (labelButton && !labelButton.disabled) { editDeviceLabel(labelButton.dataset.deviceId); return; }
    const commandButton = target?.closest('[data-action="command"]');
    if (commandButton && !commandButton.disabled) { openCommand(commandButton.dataset.deviceId); return; }
    const jobButton = target?.closest('[data-action="job"]');
    if (jobButton) openJob(jobButton.dataset.jobId);
  });
  for (const id of ['commandDialog', 'jobDialog', 'deviceLabelDialog']) {
    $(id).addEventListener('keydown', event => {
      if (event.key !== 'Tab') return;
      const dialog = $(id);
      const focusable = [...dialog.querySelectorAll('button:not(:disabled), a[href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex="0"]')].filter(node => node.getClientRects().length && !node.closest('[hidden]'));
      const first = focusable[0], last = focusable.at(-1), active = document.activeElement;
      if (!first) { event.preventDefault(); return; }
      if (event.shiftKey && (active === first || !dialog.contains(active))) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && (active === last || !dialog.contains(active))) { event.preventDefault(); first.focus(); }
    });
    $(id).addEventListener('close', () => {
      if (id === 'jobDialog') { state.jobId = null; state.job = null; state.output = ''; text($('jobOutput'), ''); }
      const previous = state.focus.get(id);
      if (!document.querySelector('dialog[open]') && previous instanceof HTMLElement && previous.isConnected && previous.getClientRects().length) previous.focus();
    });
  }
  $('deviceRows').addEventListener('input', event => {
    const input = event.target;
    if (input instanceof HTMLInputElement && input.dataset.field === 'friendly-input' && state.inlineLabel?.deviceId === input.closest('[data-friendly-form]')?.dataset.deviceId) state.inlineLabel.value = input.value;
  });
  $('deviceRows').addEventListener('submit', event => {
    const form = event.target;
    if (form instanceof HTMLFormElement && form.matches('[data-friendly-form]')) submitFriendlyName(event, form);
  });
  $('deviceRows').addEventListener('keydown', event => {
    const form = event.target?.closest?.('[data-friendly-form]');
    if (event.key === 'Escape' && form) { event.preventDefault(); cancelFriendlyName(form.dataset.deviceId); }
  });
  $('commandForm').addEventListener('submit', submitCommand);
  $('deviceLabelForm').addEventListener('submit', submitDeviceLabel);
  $('checkJobsButton').addEventListener('click', checkSubmittedJob);
  $('refreshJobButton').addEventListener('click', () => loadJob(state.jobId));
  $('cancelJobButton').addEventListener('click', () => mutateJob('cancel'));
  $('reconcileJobButton').addEventListener('click', () => mutateJob('reconcile'));
  $('copyOutputButton').addEventListener('click', async () => {
    if (!state.output) return;
    try { await navigator.clipboard.writeText(state.output); announce('Job output copied.'); text($('copyOutputButton'), 'Copied'); setTimeout(() => text($('copyOutputButton'), 'Copy output'), 1500); }
    catch { text($('jobError'), 'Clipboard access is unavailable. Select the output text to copy it.'); $('jobError').hidden = false; }
  });
  $('refreshButton').addEventListener('click', () => refreshActive({ manual: true }));
  $('noticeDismiss').addEventListener('click', () => clearNotice());
  $('signoutButton').addEventListener('click', signOut);
  for (const id of ['deviceSearch', 'deviceFilter']) $(id).addEventListener(id.endsWith('Search') ? 'input' : 'change', renderDevices);
  for (const id of ['jobSearch', 'jobFilter']) $(id).addEventListener(id.endsWith('Search') ? 'input' : 'change', renderJobs);
  $('auditSearch').addEventListener('input', renderAudit);
  $('listLayout').addEventListener('click', () => { state.layout = 'list'; storage.set('layout', 'list'); renderDevices(); });
  $('cardLayout').addEventListener('click', () => { state.layout = 'cards'; storage.set('layout', 'cards'); renderDevices(); });
  $('themeButton').addEventListener('click', () => {
    const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    storage.set('theme', theme); applyTheme(theme);
  });
  document.addEventListener('visibilitychange', () => {
    clearTimeout(state.timer);
    if (document.hidden) state.controller?.abort(); else refreshActive();
  });
  window.addEventListener('hashchange', () => { const view = location.hash.slice(1); if (views[view] && view !== state.view) setView(view); });
  window.addEventListener('pagehide', () => { clearTimeout(state.timer); state.controller?.abort(); });

  async function start() {
    const theme = storage.get('theme');
    applyTheme(theme === 'light' || theme === 'dark' ? theme : matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    const layout = storage.get('layout');
    state.layout = layout === 'list' || layout === 'cards' ? layout : matchMedia('(max-width: 680px)').matches ? 'cards' : 'list';
    try {
      const me = await api('/api/me');
      if (!me || typeof me.userId !== 'string' || typeof me.csrf !== 'string') throw new Error('The account response could not be verified.');
      state.me = me;
      $('attendedSupportLink').hidden = me.attendedSupport !== true;
      $('attendedDownloadLink').hidden = me.attendedDownload !== true;
      text($('accountName'), me.displayName || me.userId);
      text($('accountEmail'), me.email || me.userId); $('accountEmail').title = plain(me.email || me.userId);
      const name = plain(me.displayName || me.userId).trim();
      const initials = name.split(/\s+/).map(word => word[0] || '').slice(0, 2).join('').toUpperCase();
      text($('accountInitials'), initials || 'A');
      $('signoutButton').disabled = false;
      text($('versionLabel'), me.version ? 'ABiT Remote · ' + me.version : 'ABiT Remote');
      text($('limitLabel'), me.monthlyToolCallLimit === null ? 'No monthly call cap · Server resource controls apply' : typeof me.monthlyToolCallLimit === 'number' ? 'Monthly tool-call limit: ' + me.monthlyToolCallLimit : 'Usage follows your workspace resource controls.');
      const requested = location.hash.slice(1);
      setView(views[requested] ? requested : 'devices');
    } catch (error) {
      state.loading.devices = false; renderDevices(); $('refreshButton').disabled = true;
      text($('updateStatus'), 'Account unavailable');
      text($('accountName'), 'Account unavailable'); text($('accountEmail'), 'Sign in to continue');
      text($('limitLabel'), 'Account information unavailable.');
      if (state.noticeKind !== 'auth') notice(safeMessage(error), 'error', 'auth');
    }
  }
  start();
})();
