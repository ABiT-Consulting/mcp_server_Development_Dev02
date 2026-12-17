import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const VERSION = 1;
const MAX_BODY = 1048576;
const SENSITIVE = /password|passwd|secret|token|api.?key|authorization|one.?time|otp/i;
const ACTIONS = ['open', 'list', 'navigate', 'snapshot', 'click', 'fill', 'select', 'key', 'scroll', 'wait_for', 'screenshot', 'diagnostics', 'tabs', 'select_tab', 'close'];

export class BrowserWorkerError extends Error {
  constructor(code, message) { super(message); this.name = 'BrowserWorkerError'; this.code = code; }
}
const fail = (code, message) => { throw new BrowserWorkerError(code, message); };
const expandTargetPath = (value) => /^~(?:[\\/]|$)/.test(value)
  ? path.resolve(os.homedir(), ...value.slice(2).split(/[\\/]/).filter(Boolean)) : path.resolve(value);
const boundedInteger = (value, fallback, min, max, name) => {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < min || value > max) fail('INVALID_ARGUMENT', `${name} is outside its supported range`);
  return value;
};
const canonicalScope = (value) => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('SCOPE_REQUIRED', 'clientId, environmentId and accountId are required');
  const result = {};
  for (const name of ['clientId', 'environmentId', 'accountId']) {
    if (typeof value[name] !== 'string' || !value[name].trim() || value[name].length > 128 || /[\x00-\x1f\x7f]/.test(value[name])) fail('SCOPE_REQUIRED', `Valid ${name} is required`);
    result[name] = value[name].trim();
  }
  return result;
};
const sanitizeUrl = (value) => {
  try {
    const url = new URL(value);
    if (url.username || url.password) { url.username = ''; url.password = ''; }
    for (const key of [...url.searchParams.keys()]) if (SENSITIVE.test(key) || /^(?:code|state|key|signature|sig)$/i.test(key)) url.searchParams.set(key, '[REDACTED]');
    if (url.hash) url.hash = '';
    return url.href;
  } catch { return '[invalid URL]'; }
};

const privateDirectories = new Map();
async function protectPrivatePath(filename, directory) {
  const info = await fs.lstat(filename);
  if (info.isSymbolicLink() || (directory ? !info.isDirectory() : !info.isFile())) fail('RUNTIME_PERMISSIONS', 'Private runtime path must not be a symlink or unexpected file type');
  if (process.platform === 'win32') {
    const script = "$ErrorActionPreference='Stop';$p=$env:ABIT_BROWSER_PRIVATE_PATH;$dir=$env:ABIT_BROWSER_PRIVATE_KIND -eq 'directory';$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().User;$acl=if($dir){New-Object System.Security.AccessControl.DirectorySecurity}else{New-Object System.Security.AccessControl.FileSecurity};$acl.SetAccessRuleProtection($true,$false);$acl.SetOwner($me);$ids=@($me.Value,'S-1-5-18')|Select-Object -Unique;foreach($id in $ids){$sid=New-Object System.Security.Principal.SecurityIdentifier($id);$rule=if($dir){New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')}else{New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')};[void]$acl.AddAccessRule($rule)};Set-Acl -LiteralPath $p -AclObject $acl;$v=Get-Acl -LiteralPath $p;if(-not $v.AreAccessRulesProtected -or $v.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $me.Value){throw 'Private ACL verification failed'};$rules=@($v.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]));if($rules.Count -ne $ids.Count){throw 'Unexpected ACL entries'};foreach($r in $rules){if($r.IdentityReference.Value -notin $ids -or $r.AccessControlType -ne 'Allow' -or $r.FileSystemRights -ne 'FullControl' -or $r.IsInherited){throw 'Private ACL verification failed'}}";
    const result = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { windowsHide: true, stdio: 'ignore', timeout: 20000, env: { ...process.env, ABIT_BROWSER_PRIVATE_PATH: filename, ABIT_BROWSER_PRIVATE_KIND: directory ? 'directory' : 'file' } });
    if (result.status !== 0) fail('RUNTIME_PERMISSIONS', 'Cannot establish and verify a private Windows runtime ACL');
  } else {
    await fs.chmod(filename, directory ? 0o700 : 0o600);
    const secured = await fs.stat(filename);
    if ((secured.mode & 0o077) !== 0 || (typeof process.getuid === 'function' && secured.uid !== process.getuid())) fail('RUNTIME_PERMISSIONS', 'Cannot establish private runtime permissions');
  }
}
async function ensurePrivateDirectory(directory) {
  if (!privateDirectories.has(directory)) privateDirectories.set(directory, (async () => {
    await fs.mkdir(directory, { recursive: true, mode: 0o700 });
    await protectPrivatePath(directory, true);
  })());
  return privateDirectories.get(directory);
}

export class BrowserWorker {
  constructor({ rootDirectory = '~/.abit-remote/browser', playwright, launchOptions = {}, allowedOrigins = [], maxScreenshotBytes = 524288, maxSnapshotElements = 120, maxLogEntries = 100 } = {}) {
    this.rootDirectory = expandTargetPath(rootDirectory);
    this.playwright = playwright;
    this.launchOptions = { headless: true, ...launchOptions };
    this.allowedOrigins = new Set(allowedOrigins.map((value) => new URL(value).origin));
    this.maxScreenshotBytes = boundedInteger(maxScreenshotBytes, 524288, 16384, 2097152, 'maxScreenshotBytes');
    this.maxSnapshotElements = boundedInteger(maxSnapshotElements, 120, 10, 500, 'maxSnapshotElements');
    this.maxLogEntries = boundedInteger(maxLogEntries, 100, 10, 500, 'maxLogEntries');
    this.sessions = new Map();
    this.activeProfiles = new Set();
    this.secrets = new Set();
    this.stopping = false;
  }

  addSecret(value) { if (typeof value === 'string' && value.length >= 4) this.secrets.add(value); }
  redact(value) {
    let text = String(value ?? '').replace(/https?:\/\/[^\s<>"']+/g, (url) => sanitizeUrl(url));
    for (const secret of [...this.secrets].sort((a, b) => b.length - a.length)) text = text.split(secret).join('[REDACTED]');
    return text
      .replace(/\b(Bearer\s+)[A-Za-z0-9._~+\/-]{8,}/gi, '$1[REDACTED]')
      .replace(/((?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|secret)\s*["']?\s*[:=]\s*["']?)[^\s"';,}]+/gi, '$1[REDACTED]')
      .replace(/\b(?:Set-Cookie|Cookie)\s*:[^\r\n]+/gi, 'Cookie: [REDACTED]');
  }
  url(value) { return this.redact(sanitizeUrl(value)); }
  checkedUrl(value) {
    let url;
    try { url = new URL(value); } catch { fail('INVALID_URL', 'An absolute HTTP or HTTPS URL is required'); }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) fail('INVALID_URL', 'Only HTTP or HTTPS URLs without embedded credentials are supported');
    if (this.allowedOrigins.size && !this.allowedOrigins.has(url.origin)) fail('ORIGIN_DENIED', 'The target origin is not allowed for this worker');
    return url.href;
  }
  async dispatch(request) {
    if (!request || typeof request !== 'object' || Array.isArray(request)) fail('INVALID_ARGUMENT', 'A browser action object is required');
    const scope = canonicalScope(request.scope);
    const scopeKey = JSON.stringify(scope);
    if (this.stopping) fail('WORKER_STOPPING', 'Browser worker is stopping');
    if (['attach', 'attach_tab', 'connect_user_tab'].includes(request.action)) fail('ATTACH_UNSUPPORTED', 'User browser attachment is not supported by this worker; use an explicitly authorized attachment adapter');
    if (!ACTIONS.includes(request.action)) fail('ACTION_UNSUPPORTED', 'Unsupported browser action');
    if (request.x !== undefined || request.y !== undefined || request.coordinates !== undefined) fail('COORDINATES_UNSUPPORTED', 'Use a ref from an observed snapshot; arbitrary coordinates are not supported');
    if (request.action === 'open') return this.open(request, scope, scopeKey);
    if (request.action === 'list') return { ok: true, action: 'list', scope, sessions: [...this.sessions.values()].filter((s) => s.scopeKey === scopeKey && !s.closed).map((s) => ({ sessionId: s.id, name: s.name, pageId: s.currentPageId, createdAt: s.createdAt })) };
    if (typeof request.sessionId !== 'string') fail('SESSION_REQUIRED', 'The exact sessionId returned by open is required');
    const session = this.sessions.get(request.sessionId);
    if (!session || session.closed) fail('SESSION_NOT_FOUND', 'Browser session is not active');
    if (session.scopeKey !== scopeKey) fail('SCOPE_MISMATCH', 'This session belongs to another client, environment or account');
    const operation = session.queue.then(async () => {
      if (session.closed) fail('SESSION_NOT_FOUND', 'Browser session is closed');
      try { return await this.perform(session, request); }
      catch (error) {
        if (error instanceof BrowserWorkerError) throw error;
        throw new BrowserWorkerError('BROWSER_ACTION_FAILED', this.redact(error?.message || 'Browser action failed').slice(0, 1600));
      }
    });
    session.queue = operation.catch(() => {});
    return operation;
  }

  async open(request, scope, scopeKey) {
    const name = request.name ?? request.sessionName ?? randomUUID();
    if (typeof name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/.test(name)) fail('INVALID_ARGUMENT', 'Session name must be a bounded identifier');
    const profileKey = createHash('sha256').update(scopeKey + '\n' + name).digest('hex');
    if (this.activeProfiles.has(profileKey)) fail('SESSION_IN_USE', 'This named profile is already open; use its existing sessionId or another name');
    const target = request.url === undefined ? null : this.checkedUrl(request.url);
    const viewport = { width: boundedInteger(request.viewport?.width, 1280, 320, 2560, 'viewport.width'), height: boundedInteger(request.viewport?.height, 800, 240, 1600, 'viewport.height') };
    const timeout = boundedInteger(request.timeoutMs, 30000, 100, 60000, 'timeoutMs');
    this.activeProfiles.add(profileKey);
    let context;
    let session;
    try {
      await ensurePrivateDirectory(this.rootDirectory);
      await ensurePrivateDirectory(path.join(this.rootDirectory, 'profiles'));
      const profile = path.join(this.rootDirectory, 'profiles', profileKey);
      await ensurePrivateDirectory(profile);
      const playwright = this.playwright ??= await import('playwright');
      context = await playwright.chromium.launchPersistentContext(profile, { ...this.launchOptions, viewport, acceptDownloads: false });
      context.setDefaultTimeout(15000);
      session = { id: randomUUID(), scope, scopeKey, name, profileKey, context, pages: new Map(), currentPageId: null, queue: Promise.resolve(), refs: new Map(), snapshot: null, logs: [], closed: false, createdAt: new Date().toISOString() };
      this.sessions.set(session.id, session);
      context.on('page', (page) => this.registerPage(session, page));
      context.on('close', () => { session.closed = true; this.activeProfiles.delete(profileKey); this.sessions.delete(session.id); });
      if (this.allowedOrigins.size) await context.route('**/*', async (route) => {
        const navigation = route.request().isNavigationRequest();
        if (navigation) {
          try { this.checkedUrl(route.request().url()); }
          catch { return route.abort('blockedbyclient'); }
        }
        return route.continue();
      });
      for (const page of context.pages()) this.registerPage(session, page);
      if (!session.pages.size) this.registerPage(session, await context.newPage());
      const page = session.pages.get(session.currentPageId);
      if (target) await page.goto(target, { waitUntil: 'domcontentloaded', timeout });
      return { ok: true, action: 'open', sessionId: session.id, pageId: session.currentPageId, scope, name, headless: this.launchOptions.headless !== false, url: this.url(page.url()) };
    } catch (error) {
      if (context) await context.close().catch(() => {});
      if (session) this.sessions.delete(session.id);
      this.activeProfiles.delete(profileKey);
      if (error instanceof BrowserWorkerError) throw error;
      throw new BrowserWorkerError('BROWSER_START_FAILED', this.redact(error.message).slice(0, 1600));
    }
  }

  registerPage(session, page) {
    for (const [id, existing] of session.pages) if (existing === page) return id;
    const id = randomUUID();
    session.pages.set(id, page);
    session.currentPageId ??= id;
    const log = (entry) => {
      session.logs.push({ at: new Date().toISOString(), pageId: id, ...entry });
      if (session.logs.length > this.maxLogEntries) session.logs.splice(0, session.logs.length - this.maxLogEntries);
    };
    page.on('console', (message) => log({ type: 'console', level: message.type(), text: this.redact(message.text()).slice(0, 2000), url: this.url(message.location().url || page.url()) }));
    page.on('pageerror', (error) => log({ type: 'page_error', text: this.redact(error.message).slice(0, 2000) }));
    page.on('requestfailed', (request) => log({ type: 'network_error', method: request.method(), url: this.url(request.url()), text: this.redact(request.failure()?.errorText || 'Request failed').slice(0, 500) }));
    page.on('response', (response) => { if (response.status() >= 400) log({ type: 'http_error', status: response.status(), method: response.request().method(), url: this.url(response.url()) }); });
    page.on('close', () => { session.pages.delete(id); if (session.currentPageId === id) session.currentPageId = session.pages.keys().next().value ?? null; });
    return id;
  }
  async invalidate(session) {
    const previous = [...session.refs.values()];
    session.refs.clear();
    session.snapshot = null;
    await Promise.allSettled(previous.map((item) => item.handle.dispose()));
  }
  async describe(handle) {
    return handle.evaluate((element) => {
      const tag = element.tagName.toLowerCase();
      const type = element.getAttribute('type') || '';
      const labelledBy = (element.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean).map((id) => document.getElementById(id)?.textContent || '').join(' ');
      const labels = [...(element.labels || [])].map((label) => label.textContent || '').join(' ');
      const name = (element.getAttribute('aria-label') || labelledBy || labels || (['button', 'a', 'summary'].includes(tag) ? element.innerText : '') || element.getAttribute('placeholder') || element.getAttribute('title') || element.getAttribute('name') || element.id || '').trim().replace(/\s+/g, ' ').slice(0, 240);
      const role = element.getAttribute('role') || ({ button: 'button', a: 'link', select: 'combobox', textarea: 'textbox', input: ['checkbox', 'radio'].includes(type) ? type : 'textbox' }[tag] || tag);
      return { tag, type, role, name, disabled: Boolean(element.disabled || element.getAttribute('aria-disabled') === 'true'), readOnly: Boolean(element.readOnly), sensitive: type === 'password' || /password|passwd|token|secret|api.?key|one.?time|otp/i.test((element.getAttribute('name') || '') + ' ' + (element.getAttribute('autocomplete') || '') + ' ' + (element.getAttribute('aria-label') || '')), options: tag === 'select' ? [...element.options].slice(0, 100).map((option) => ({ label: option.label, value: option.value, disabled: option.disabled })) : undefined };
    });
  }
  async snapshot(session, page, pageId) {
    await this.invalidate(session);
    const snapshotId = randomUUID();
    const viewport = page.viewportSize() ?? { width: 1280, height: 800 };
    const handles = await page.$$('button,a[href],input:not([type="hidden"]),textarea,select,[role],[contenteditable="true"],summary');
    const elements = [];
    const retained = new Set();
    for (const handle of handles.slice(0, this.maxSnapshotElements * 8)) {
      if (elements.length >= this.maxSnapshotElements) break;
      try {
        const bounds = await handle.boundingBox();
        if (!bounds || bounds.width <= 0 || bounds.height <= 0 || bounds.x + bounds.width < 0 || bounds.y + bounds.height < 0 || bounds.x > viewport.width || bounds.y > viewport.height) continue;
        const description = await this.describe(handle);
        const ref = `${snapshotId}:${elements.length + 1}`;
        const fingerprint = JSON.stringify([description.tag, description.type, description.role, description.name]);
        session.refs.set(ref, { handle, pageId, fingerprint, description });
        retained.add(handle);
        const safe = JSON.parse(this.redact(JSON.stringify(description)));
        delete safe.sensitive;
        elements.push({ ref, ...safe, bounds: Object.fromEntries(Object.entries(bounds).map(([key, value]) => [key, Math.round(value)])) });
      } catch {}
    }
    await Promise.allSettled(handles.filter((handle) => !retained.has(handle)).map((handle) => handle.dispose()));
    const text = await page.locator('body').innerText({ timeout: 5000 }).catch(() => '');
    session.snapshot = { id: snapshotId, pageId, actualUrl: page.url() };
    return { snapshotId, url: this.url(page.url()), title: this.redact(await page.title()), text: this.redact(text).slice(0, 10000), elements, truncated: elements.length >= this.maxSnapshotElements || text.length > 10000, viewport };
  }
  async observedRef(session, page, pageId, ref) {
    if (typeof ref !== 'string' || !session.refs.has(ref)) fail('REF_REQUIRED', 'Use a ref from the current session snapshot');
    if (!session.snapshot || session.snapshot.pageId !== pageId || session.snapshot.actualUrl !== page.url()) fail('STALE_SNAPSHOT', 'Page changed; request a new snapshot');
    const stored = session.refs.get(ref);
    if (stored.pageId !== pageId) fail('REF_SCOPE_MISMATCH', 'Element ref belongs to another page');
    let current;
    try { current = await this.describe(stored.handle); }
    catch { fail('STALE_REF', 'Element changed; request a new snapshot'); }
    if (JSON.stringify([current.tag, current.type, current.role, current.name]) !== stored.fingerprint) fail('STALE_REF', 'Element identity changed; request a new snapshot');
    return { ...stored, description: current };
  }
  async perform(session, request) {
    const action = request.action;
    const base = { ok: true, action, sessionId: session.id, scope: session.scope };
    if (action === 'close') {
      await this.invalidate(session);
      await session.context.close();
      session.closed = true;
      this.sessions.delete(session.id);
      this.activeProfiles.delete(session.profileKey);
      return { ...base, closed: true };
    }
    if (action === 'diagnostics') {
      const limit = boundedInteger(request.limit, 40, 1, this.maxLogEntries, 'limit');
      const logs = session.logs.slice(-limit).map((entry) => JSON.parse(this.redact(JSON.stringify(entry))));
      if (request.clear === true) session.logs.length = 0;
      return { ...base, logs };
    }
    if (action === 'tabs') return { ...base, currentPageId: session.currentPageId, pages: await Promise.all([...session.pages].map(async ([pageId, page]) => ({ pageId, url: this.url(page.url()), title: this.redact(await page.title().catch(() => '')) }))) };
    const pageId = request.pageId ?? session.currentPageId;
    const page = session.pages.get(pageId);
    if (!page || page.isClosed()) fail('PAGE_NOT_FOUND', 'Page is not in this browser session');
    const result = { ...base, pageId };
    const timeout = boundedInteger(request.timeoutMs, 15000, 100, 60000, 'timeoutMs');
    if (action === 'select_tab') { session.currentPageId = pageId; await this.invalidate(session); return { ...result, selected: true, url: this.url(page.url()) }; }
    if (action === 'navigate') {
      const url = this.checkedUrl(request.url);
      await this.invalidate(session);
      await page.goto(url, { waitUntil: 'domcontentloaded', timeout });
      return { ...result, url: this.url(page.url()), title: this.redact(await page.title()) };
    }
    if (action === 'snapshot') return { ...result, ...(await this.snapshot(session, page, pageId)) };
    if (action === 'screenshot') {
      if (request.fullPage === true) {
        const height = await page.evaluate(() => document.documentElement.scrollHeight);
        if (height > 12000) fail('SCREENSHOT_TOO_LARGE', 'Full-page capture exceeds the supported height; capture the viewport');
      }
      const mask = page.locator('input[type="password"],input[autocomplete="one-time-code"],input[name*="token" i],input[name*="secret" i],input[name*="password" i],input[name*="apikey" i],input[name*="api_key" i],[data-sensitive="true"],[data-abit-sensitive="true"]');
      const bytes = await page.screenshot({ type: 'jpeg', quality: 70, fullPage: request.fullPage === true, mask: [mask], timeout });
      if (bytes.length > this.maxScreenshotBytes) fail('SCREENSHOT_TOO_LARGE', 'Screenshot exceeds the configured response limit');
      return { ...result, url: this.url(page.url()), screenshot: { mimeType: 'image/jpeg', data: bytes.toString('base64'), bytes: bytes.length } };
    }
    if (action === 'wait_for' && typeof request.text === 'string' && request.text.length <= 2000) {
      await page.getByText(request.text, { exact: request.exact === true }).first().waitFor({ state: request.state === 'hidden' ? 'hidden' : 'visible', timeout });
      return { ...result, matched: true };
    }
    if (action === 'scroll' && !request.ref) {
      if (!session.snapshot || request.snapshotId !== session.snapshot.id || session.snapshot.pageId !== pageId || session.snapshot.actualUrl !== page.url()) fail('STALE_SNAPSHOT', 'Page scroll requires the current snapshotId');
      const dx = boundedInteger(request.dx, 0, -4000, 4000, 'dx');
      const dy = boundedInteger(request.dy, 600, -4000, 4000, 'dy');
      await page.evaluate(({ dx, dy }) => window.scrollBy(dx, dy), { dx, dy });
      return { ...result, scrolled: true };
    }
    const observed = await this.observedRef(session, page, pageId, request.ref);
    if (action === 'click') {
      await observed.handle.click({ timeout, clickCount: boundedInteger(request.count, 1, 1, 2, 'count') });
      return { ...result, clicked: true, url: this.url(page.url()) };
    }
    if (action === 'fill') {
      if (typeof request.value !== 'string' || request.value.length > 16384) fail('INVALID_ARGUMENT', 'A bounded string value is required');
      if (observed.description.sensitive || request.secret === true) { this.addSecret(request.value); await observed.handle.evaluate((element) => element.setAttribute('data-abit-sensitive', 'true')); }
      await observed.handle.fill(request.value, { timeout });
      return { ...result, filled: true };
    }
    if (action === 'select') {
      const values = Array.isArray(request.values) ? request.values : [request.value];
      if (!values.length || values.length > 25 || values.some((value) => typeof value !== 'string')) fail('INVALID_ARGUMENT', 'Select values must be strings');
      if (values.some((value) => !observed.description.options?.some((option) => option.value === value && !option.disabled))) fail('SELECT_VALUE_UNOBSERVED', 'Choose an enabled option from the observed snapshot');
      await observed.handle.selectOption(values, { timeout });
      return { ...result, selected: true };
    }
    if (action === 'key') {
      if (typeof request.key !== 'string' || !/^[A-Za-z0-9+_\-]{1,64}$/.test(request.key)) fail('INVALID_ARGUMENT', 'A supported key name or chord is required');
      await observed.handle.press(request.key, { timeout });
      return { ...result, pressed: true };
    }
    if (action === 'scroll') {
      const dx = boundedInteger(request.dx, 0, -4000, 4000, 'dx');
      const dy = boundedInteger(request.dy, 600, -4000, 4000, 'dy');
      await observed.handle.evaluate((element, delta) => element.scrollBy(delta.dx, delta.dy), { dx, dy });
      return { ...result, scrolled: true };
    }
    if (action === 'wait_for') { await observed.handle.waitForElementState(request.state === 'hidden' ? 'hidden' : 'visible', { timeout }); return { ...result, matched: true }; }
    fail('ACTION_UNSUPPORTED', 'Unsupported browser action');
  }
  async closeAll() {
    this.stopping = true;
    await Promise.allSettled([...this.sessions.values()].map(async (session) => {
      await session.queue;
      await this.invalidate(session);
      await session.context.close();
      session.closed = true;
    }));
    this.sessions.clear();
    this.activeProfiles.clear();
  }
}

async function readKey(tokenFile) {
  const info = await fs.lstat(tokenFile);
  if (!info.isFile() || info.isSymbolicLink() || info.size > 256) fail('KEY_INVALID', 'Broker key must be a private regular file');
  if (process.platform !== 'win32' && (info.mode & 0o077)) fail('KEY_PERMISSIONS', 'Broker key permissions must be 0600');
  const key = (await fs.readFile(tokenFile, 'utf8')).trim();
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(key)) fail('KEY_INVALID', 'Invalid broker key');
  return key;
}
async function ensureKey(tokenFile) {
  await ensurePrivateDirectory(path.dirname(tokenFile));
  let created = false;
  try { const file = await fs.open(tokenFile, 'wx', 0o600); await file.close(); created = true; }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  await protectPrivatePath(tokenFile, false);
  if (created) await fs.writeFile(tokenFile, randomBytes(32).toString('base64url') + '\n', { mode: 0o600 });
  return readKey(tokenFile);
}

export async function startBrowserBroker({ rootDirectory = '~/.abit-remote/browser', tokenFile = '~/.abit-remote/browser.key', port = 0, worker } = {}) {
  rootDirectory = expandTargetPath(rootDirectory);
  tokenFile = expandTargetPath(tokenFile);
  port = boundedInteger(port, 0, 0, 65535, 'port');
  const key = await ensureKey(tokenFile);
  worker ??= new BrowserWorker({ rootDirectory });
  worker.addSecret(key);
  let close;
  const server = http.createServer(async (request, response) => {
    const send = (status, body) => {
      let data = JSON.stringify(body);
      if (Buffer.byteLength(data) > 3 * MAX_BODY) { status = 413; data = JSON.stringify({ ok: false, error: { code: 'RESPONSE_TOO_LARGE', message: 'Browser result exceeds response limit' } }); }
      response.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      response.end(data);
    };
    try {
      const ownPort = server.address()?.port;
      if (request.headers.origin || request.headers.host !== `127.0.0.1:${ownPort}`) return send(403, { ok: false, error: { code: 'ORIGIN_DENIED', message: 'Only local agent requests are allowed' } });
      const auth = request.headers.authorization || '';
      const supplied = auth.startsWith('Bearer ') ? Buffer.from(auth.slice(7)) : Buffer.alloc(0);
      const expected = Buffer.from(key);
      if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return send(401, { ok: false, error: { code: 'UNAUTHORIZED', message: 'Broker authentication required' } });
      if (request.method === 'GET' && request.url === '/health') return send(200, { ok: true, version: VERSION, pid: process.pid, headless: true, actions: ACTIONS });
      if (request.method !== 'POST' || !['/action', '/shutdown'].includes(request.url)) return send(404, { ok: false, error: { code: 'NOT_FOUND', message: 'Unknown broker endpoint' } });
      if (!request.headers['content-type']?.startsWith('application/json')) return send(415, { ok: false, error: { code: 'CONTENT_TYPE', message: 'JSON request required' } });
      let length = 0;
      const chunks = [];
      for await (const chunk of request) { length += chunk.length; if (length > MAX_BODY) fail('REQUEST_TOO_LARGE', 'Browser request exceeds limit'); chunks.push(chunk); }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (request.url === '/shutdown') {
        if (body.confirm !== true) fail('INVALID_ARGUMENT', 'Explicit shutdown confirmation is required');
        send(202, { ok: true, stopping: true });
        setImmediate(() => close().catch(() => {}));
        return;
      }
      send(200, await worker.dispatch(body));
    } catch (error) {
      if (!response.headersSent) send(error.code === 'REQUEST_TOO_LARGE' ? 413 : 400, { ok: false, error: { code: error instanceof BrowserWorkerError ? error.code : 'BROWSER_REQUEST_FAILED', message: worker.redact(error instanceof SyntaxError ? 'Invalid JSON request' : error.message).slice(0, 1600) } });
    }
  });
  server.requestTimeout = 75000;
  server.headersTimeout = 10000;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); });
  let closing;
  close = () => closing ??= (async () => {
    await worker.closeAll();
    await new Promise((resolve) => { server.close(resolve); server.closeIdleConnections?.(); });
  })();
  return { server, worker, tokenFile, endpoint: `http://127.0.0.1:${server.address().port}`, close };
}

function cliOptions(argv) {
  const result = { command: argv[0] || '' };
  for (let index = 1; index < argv.length; index += 2) {
    if (!argv[index]?.startsWith('--') || argv[index + 1] === undefined) fail('INVALID_ARGUMENT', 'CLI options require --name value');
    result[argv[index].slice(2)] = argv[index + 1];
  }
  return result;
}
async function brokerInfo(root) {
  const info = JSON.parse(await fs.readFile(path.join(root, 'broker.json'), 'utf8'));
  const url = new URL(info.endpoint);
  if (info.schema !== 1 || url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port || url.username || url.password || url.pathname !== '/' || url.search || url.hash) fail('BROKER_STATE_INVALID', 'Invalid local broker state');
  return info;
}
async function localRequest(info, key, endpoint, body, timeoutMs = 65000) {
  const response = await fetch(info.endpoint + endpoint, { method: body === undefined ? 'GET' : 'POST', headers: { authorization: `Bearer ${key}`, ...(body === undefined ? {} : { 'content-type': 'application/json' }) }, body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs), redirect: 'error' });
  const text = await response.text();
  if (text.length > 4 * MAX_BODY) fail('RESPONSE_TOO_LARGE', 'Local broker result exceeds limit');
  const result = JSON.parse(text);
  if (!response.ok || result.ok !== true) fail(result.error?.code || 'BROKER_REQUEST_FAILED', result.error?.message || 'Local broker request failed');
  return result;
}
async function claimBrokerLock(root) {
  const filename = path.join(root, 'broker.lock');
  const claim = { pid: process.pid, nonce: randomUUID(), startedAt: new Date().toISOString() };
  try { await fs.writeFile(filename, JSON.stringify(claim), { flag: 'wx', mode: 0o600 }); }
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    const existing = JSON.parse(await fs.readFile(filename, 'utf8'));
    if (!Number.isInteger(existing.pid) || existing.pid < 1) fail('BROKER_LOCK_INVALID', 'Existing broker lock is invalid');
    try { process.kill(existing.pid, 0); fail('BROKER_ALREADY_RUNNING', 'A broker process already owns this runtime'); }
    catch (liveError) { if (liveError.code !== 'ESRCH') throw liveError; }
    await fs.unlink(filename);
    await fs.writeFile(filename, JSON.stringify(claim), { flag: 'wx', mode: 0o600 });
  }
  return async () => {
    try { const current = JSON.parse(await fs.readFile(filename, 'utf8')); if (current.nonce === claim.nonce) await fs.unlink(filename); } catch {}
  };
}

export async function runBrowserWorkerCli(argv = process.argv.slice(2)) {
  const [nodeMajor, nodeMinor] = process.versions.node.split('.').map(Number);
  if (nodeMajor < 22 || (nodeMajor === 22 && nodeMinor < 13)) fail('NODE_VERSION_UNSUPPORTED', 'Node.js 22.13 or newer is required');
  const options = cliOptions(argv);
  const root = expandTargetPath(options.root || '~/.abit-remote/browser');
  const tokenFile = expandTargetPath(options['token-file'] || '~/.abit-remote/browser.key');
  if (!['start', 'serve', 'invoke', 'stop', 'health'].includes(options.command)) fail('INVALID_ARGUMENT', 'Use start, serve, invoke, health or stop');
  if (options.command === 'start') {
    await ensurePrivateDirectory(root);
    const key = await ensureKey(tokenFile);
    try {
      const info = await brokerInfo(root);
      const health = await localRequest(info, key, '/health', undefined, 1500);
      return { ok: true, started: false, endpoint: info.endpoint, pid: health.pid };
    } catch {}
    const child = spawn(process.execPath, [fileURLToPath(import.meta.url), 'serve', '--root', root, '--token-file', tokenFile, '--port', options.port || '0'], { detached: true, stdio: 'ignore', windowsHide: true });
    child.unref();
    let exited = false;
    child.once('exit', () => { exited = true; });
    child.once('error', () => { exited = true; });
    for (let attempt = 0; attempt < 60; attempt++) {
      await new Promise((resolve) => setTimeout(resolve, 250));
      try { const info = await brokerInfo(root); const health = await localRequest(info, key, '/health', undefined, 500); return { ok: true, started: true, endpoint: info.endpoint, pid: health.pid }; } catch {}
      if (exited) break;
    }
    fail('BROKER_START_FAILED', 'Browser broker did not pass its local health check; run serve to inspect startup');
  }
  if (options.command === 'serve') {
    await ensurePrivateDirectory(root);
    const release = await claimBrokerLock(root);
    let broker;
    try { broker = await startBrowserBroker({ rootDirectory: root, tokenFile, port: Number(options.port || 0) }); }
    catch (error) { await release(); throw error; }
    const info = { schema: 1, pid: process.pid, endpoint: broker.endpoint, startedAt: new Date().toISOString() };
    const temporary = path.join(root, `broker.${process.pid}.tmp`);
    await fs.writeFile(temporary, JSON.stringify(info), { mode: 0o600 });
    await fs.rename(temporary, path.join(root, 'broker.json'));
    const cleanup = async () => { await broker.close(); await release(); try { const current = await brokerInfo(root); if (current.pid === process.pid) await fs.unlink(path.join(root, 'broker.json')); } catch {} };
    process.once('SIGINT', () => { cleanup().finally(() => process.exit(0)); });
    process.once('SIGTERM', () => { cleanup().finally(() => process.exit(0)); });
    broker.server.once('close', () => { (async () => { await release(); try { const current = await brokerInfo(root); if (current.pid === process.pid) await fs.unlink(path.join(root, 'broker.json')); } catch {} })().catch(() => {}); });
    return { ok: true, serving: true, endpoint: broker.endpoint, pid: process.pid };
  }
  const key = await readKey(tokenFile);
  const info = await brokerInfo(root);
  if (options.command === 'health') return localRequest(info, key, '/health');
  if (options.command === 'stop') return localRequest(info, key, '/shutdown', { confirm: true });
  const encoded = options['request-base64'];
  if (typeof encoded !== 'string' || encoded.length > 2 * MAX_BODY || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) fail('INVALID_ARGUMENT', 'A base64 JSON request is required');
  let request;
  try { request = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8')); } catch { fail('INVALID_ARGUMENT', 'Invalid browser request JSON'); }
  return localRequest(info, key, '/action', request);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  runBrowserWorkerCli().then((result) => process.stdout.write(JSON.stringify(result) + '\n')).catch((error) => {
    process.stderr.write(JSON.stringify({ ok: false, error: { code: error instanceof BrowserWorkerError ? error.code : 'BROWSER_WORKER_FAILED', message: error instanceof BrowserWorkerError ? error.message : 'Browser worker failed; check its local runtime configuration' } }) + '\n');
    process.exitCode = 1;
  });
}
