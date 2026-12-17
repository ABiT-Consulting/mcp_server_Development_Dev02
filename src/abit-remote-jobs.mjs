import { DatabaseSync } from 'node:sqlite';
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, existsSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import path from 'node:path';

const TERMINAL = new Set(['completed', 'failed', 'timed_out', 'cancelled', 'rejected', 'expired']);
const STATES = new Set(['queued', 'running', 'cancel_requested', 'outcome_unknown', ...TERMINAL]);
export class JobError extends Error {
  constructor(code, message) { super(message); this.name = 'JobError'; this.code = code; }
}
const canonical = value => {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  return JSON.stringify(value);
};
const MAX_REDACTION_DEPTH = 64;
function sensitiveKey(value) {
  const key = String(value).replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/[^A-Za-z0-9]+/g, '_').toLowerCase();
  const compact = key.replaceAll('_', '');
  if (['tokenpass','tokenuser','connectionstring','connectionstrings','connstr','credential','credentials','secrets'].includes(compact)) return true;
  return /(?:^|_)(?:password|passwd|pwd|secret|authorization|cookie|credentials?)(?:_|$)/.test(key) ||
    /(?:^|_)(?:token|api_key|access_key(?:_id)?|account_key|private_key|client_key|auth|signature|sig)$/.test(key);
}
function redactUrls(value) {
  return value.replace(/\b[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s<>"']+/g, original => {
    try {
      const url = new URL(original);
      let changed = false;
      if (url.username || url.password) { url.username = 'REDACTED'; url.password = ''; changed = true; }
      for (const key of [...url.searchParams.keys()]) if (sensitiveKey(key) || /^(?:code|state|key)$/i.test(key)) { url.searchParams.set(key, '[REDACTED]'); changed = true; }
      if (url.hash && /(?:token|password|secret|authorization)[=:]/i.test(url.hash)) { url.hash = '[REDACTED]'; changed = true; }
      return changed ? url.href : original;
    } catch {
      return original.replace(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/\s@]+@/, '$1[REDACTED]@');
    }
  });
}
function redactText(value) {
  const text = value
    .replace(/-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----[\s\S]*?-----END (?:[A-Z ]*PRIVATE KEY)-----/g, '[REDACTED PRIVATE KEY]')
    .replace(/\b(Proxy-Authorization|Authorization|Set-Cookie|Cookie)[ \t]*:[ \t]*[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*/gi, '$1: [REDACTED]')
    .replace(/\b(Bearer[ \t]+)[A-Za-z0-9._~+\/-]+={0,2}(?![A-Za-z0-9._~+\/=-])/gi, '$1[REDACTED]')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{15,})\b/g, '[REDACTED TOKEN]')
    .replace(/\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[REDACTED JWT]')
    .replace(/(^|[\s{\[(,;])("(?:\\.|[^"\\])*"|'(?:''|\\.|[^'\\])*'|[A-Za-z_][A-Za-z0-9_.-]*)([ \t]*[:=][ \t]*)("(?:\\.|[^"\\])*"|'(?:''|\\.|[^'\\])*'|[^\s;,}\]"']+)/gm, (matched, prefix, key, separator, original) => {
      let name = key;
      if (key.startsWith('"')) { try { name = JSON.parse(key); } catch { name = key.slice(1, -1); } }
      else if (key.startsWith("'")) name = key.slice(1, -1);
      if (!sensitiveKey(name)) return matched;
      const quote = /^["']/.test(original) ? original[0] : '';
      return prefix + key + separator + quote + '[REDACTED]' + quote;
    });
  return redactUrls(text);
}
function sanitizeString(value, depth) {
  if (depth >= MAX_REDACTION_DEPTH) return '[REDACTED: MAX DEPTH]';
  const trimmed = value.trimStart();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(value);
      const before = JSON.stringify(parsed);
      const after = JSON.stringify(safeResult(parsed, depth + 1));
      // Preserve whitespace and formatting when no credential was changed.
      return before === after ? value : after;
    } catch {}
  }
  return redactText(value);
}
export function redactOutput(value) { return typeof value === 'string' ? sanitizeString(value, 0) : value; }
function safeResult(value, depth = 0) {
  if (depth >= MAX_REDACTION_DEPTH) return '[REDACTED: MAX DEPTH]';
  if (typeof value === 'string') return sanitizeString(value, depth + 1);
  if (Array.isArray(value)) return value.map(item => safeResult(item, depth + 1));
  if (value && typeof value === 'object') {
    const result = Object.create(null);
    for (const [key, item] of Object.entries(value)) {
      if (sensitiveKey(key)) result[key] = '[REDACTED]';
      else result[key] = safeResult(item, depth + 1);
    }
    return result;
  }
  return value;
}

function unsealJobValue(key, value) {
  if (!value) return null;
  const data = Buffer.from(value, 'base64');
  if (data.length < 28) throw new JobError('CORRUPT_STORE', 'Encrypted job record is invalid');
  const decipher = createDecipheriv('aes-256-gcm', key, data.subarray(0, 12));
  decipher.setAuthTag(data.subarray(12, 28));
  return JSON.parse(Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString('utf8'));
}
function legacyUnknownCandidates(db, key) {
  const rows = db.prepare("SELECT id,owner_id,device_id,result,finished_at FROM remote_jobs WHERE state='rejected' AND result IS NOT NULL").all();
  const candidates = [], invalid = [];
  for (const row of rows) {
    try {
      if (unsealJobValue(key, row.result)?.code === 'OUTCOME_UNKNOWN') candidates.push(row);
    } catch { invalid.push({ jobId: row.id }); }
  }
  return { scanned: rows.length, candidates, invalid };
}
// This preview deliberately avoids the store constructor and its restart recovery.
export function previewLegacyUnknownJobs({ dbPath, keyFile }) {
  const key = readFileSync(keyFile);
  let db;
  try {
    if (key.length !== 32) throw new JobError('CORRUPT_STORE', 'Invalid private job encryption key');
    db = new DatabaseSync(dbPath, { readOnly: true });
    db.exec('PRAGMA query_only=ON');
    const { scanned, candidates, invalid } = legacyUnknownCandidates(db, key);
    return {
      rejectedResultsScanned: scanned, candidateCount: candidates.length,
      targets: candidates.map(row => ({
        jobId: row.id, ownerId: row.owner_id, deviceId: row.device_id,
        finishedAt: row.finished_at ? new Date(row.finished_at).toISOString() : null
      })),
      invalidResultCount: invalid.length, invalidResults: invalid
    };
  } finally { try { db?.close(); } finally { key.fill(0); } }
}

export class RemoteJobStore {
  constructor({ dbPath, keyFile, now = Date.now, maxResultBytes = 8 * 1024 * 1024 }) {
    if (!dbPath || !keyFile) throw new Error('Private job database and encryption-key paths are required');
    mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
    mkdirSync(path.dirname(keyFile), { recursive: true, mode: 0o700 });
    if (!existsSync(keyFile)) {
      try { writeFileSync(keyFile, randomBytes(32), { flag: 'wx', mode: 0o600 }); }
      catch (error) { if (error.code !== 'EEXIST') throw error; }
    }
    this.key = readFileSync(keyFile);
    if (this.key.length !== 32) throw new Error('Invalid private job encryption key');
    this.now = now;
    this.maxResultBytes = maxResultBytes;
    this.db = new DatabaseSync(dbPath);
    try { chmodSync(dbPath, 0o600); } catch {}
    this.db.exec(`
      PRAGMA journal_mode=WAL;
      PRAGMA synchronous=FULL;
      PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS remote_jobs (
        id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, device_id TEXT NOT NULL,
        request_id TEXT NOT NULL, request_hash TEXT NOT NULL, kind TEXT NOT NULL,
        state TEXT NOT NULL, parameters TEXT NOT NULL, result TEXT,
        label TEXT NOT NULL, created_at INTEGER NOT NULL, started_at INTEGER,
        finished_at INTEGER, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
        UNIQUE(owner_id, request_id)
      );
      CREATE INDEX IF NOT EXISTS remote_jobs_owner_created ON remote_jobs(owner_id, created_at);
      CREATE TABLE IF NOT EXISTS remote_device_labels (
        owner_id TEXT NOT NULL, device_id TEXT NOT NULL, metadata TEXT NOT NULL,
        PRIMARY KEY(owner_id,device_id)
      );
      CREATE TABLE IF NOT EXISTS remote_audit (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, owner_id TEXT NOT NULL,
        device_id TEXT, job_id TEXT, event TEXT NOT NULL, detail TEXT NOT NULL
      );
    `);
    try { this.restoreLegacyUncertainty(); }
    catch (error) { this.db.close(); this.key.fill(0); throw error; }
    const nowValue = this.now();
    this.db.prepare("UPDATE remote_jobs SET state='outcome_unknown', updated_at=? WHERE state IN ('running','cancel_requested')").run(nowValue);
    this.db.prepare("UPDATE remote_jobs SET state='expired', finished_at=?, updated_at=? WHERE state='queued'").run(nowValue, nowValue);
  }
  seal(value) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.key, iv);
    const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64');
  }
  unseal(value) { return unsealJobValue(this.key, value); }
  restoreLegacyUncertainty() {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const { candidates, invalid } = legacyUnknownCandidates(this.db, this.key);
      if (invalid.length) throw new JobError('CORRUPT_STORE', 'Rejected job results require review before uncertainty recovery');
      const update = this.db.prepare("UPDATE remote_jobs SET state='outcome_unknown', finished_at=NULL, updated_at=? WHERE id=? AND owner_id=? AND state='rejected' AND result=?");
      for (const row of candidates) {
        const changed = update.run(this.now(), row.id, row.owner_id, row.result);
        if (changed.changes !== 1) throw new JobError('CONCURRENT_STORE_CHANGE', 'Legacy job changed during uncertainty recovery');
        this.audit(row.owner_id, row.device_id, row.id, 'job.uncertainty_restored', {
          previousState: 'rejected', code: 'OUTCOME_UNKNOWN',
          previousFinishedAt: row.finished_at ? new Date(row.finished_at).toISOString() : null
        });
      }
      this.db.exec('COMMIT');
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }
  deviceLabel(ownerId, deviceId) {
    const row = this.db.prepare('SELECT metadata FROM remote_device_labels WHERE owner_id=? AND device_id=?').get(ownerId, deviceId);
    if (!row) return null;
    try {
      const label = this.unseal(row.metadata);
      if (label?.ownerId === ownerId && label.deviceId === deviceId &&
          typeof label.displayName === 'string' && typeof label.endpointAlias === 'string' &&
          (label.lookupReferences === undefined || (Array.isArray(label.lookupReferences) &&
            label.lookupReferences.length <= 16 && label.lookupReferences.every(item => typeof item === 'string' && item.length <= 259)))) {
        return { ...label, lookupReferences: label.lookupReferences || [] };
      }
    } catch {}
    throw new JobError('DEVICE_LABEL_UNAVAILABLE', 'Saved device labels could not be verified.');
  }
  saveDeviceLabel(ownerId, deviceId, { displayName, endpointAlias, lookupReferences }) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const previous = this.deviceLabel(ownerId, deviceId);
      endpointAlias ??= previous?.endpointAlias || '';
      lookupReferences ??= previous?.lookupReferences || [];
      if (displayName || endpointAlias || lookupReferences.length) {
        const metadata = this.seal({ ownerId, deviceId, displayName, endpointAlias, lookupReferences });
        this.db.prepare('INSERT INTO remote_device_labels(owner_id,device_id,metadata) VALUES(?,?,?) ON CONFLICT(owner_id,device_id) DO UPDATE SET metadata=excluded.metadata')
          .run(ownerId, deviceId, metadata);
      } else this.db.prepare('DELETE FROM remote_device_labels WHERE owner_id=? AND device_id=?').run(ownerId, deviceId);
      this.audit(ownerId, deviceId, null, 'device.label_saved', { displayNameSet: Boolean(displayName), endpointAliasSet: Boolean(endpointAlias), lookupReferenceCount: lookupReferences.length });
      this.db.exec('COMMIT');
    } catch (error) { this.db.exec('ROLLBACK'); throw error; }
  }
  audit(ownerId, deviceId, jobId, event, detail = {}) {
    this.db.prepare('INSERT INTO remote_audit(at,owner_id,device_id,job_id,event,detail) VALUES(?,?,?,?,?,?)')
      .run(this.now(), ownerId, deviceId ?? null, jobId ?? null, event, JSON.stringify(safeResult(detail)));
  }
  create({ ownerId, deviceId, requestId, kind, parameters, label = kind, queueTtlMs = 5 * 60 * 1000 }) {
    for (const [key, value] of Object.entries({ ownerId, deviceId, requestId, kind })) {
      if (typeof value !== 'string' || !value || value.length > 1024) throw new JobError('INVALID_ARGUMENT', 'Missing or invalid ' + key);
    }
    const requestHash = createHash('sha256').update(canonical({ deviceId, kind, parameters })).digest('hex');
    const existing = this.db.prepare('SELECT * FROM remote_jobs WHERE owner_id=? AND request_id=?').get(ownerId, requestId);
    if (existing) {
      if (existing.request_hash !== requestHash) throw new JobError('REQUEST_CONFLICT', 'This request ID belongs to different parameters; it cannot be reused');
      return { job: this.describe(existing), created: false };
    }
    const id = randomUUID();
    const now = this.now();
    this.db.prepare(`INSERT INTO remote_jobs(id,owner_id,device_id,request_id,request_hash,kind,state,parameters,label,created_at,updated_at,expires_at)
      VALUES(?,?,?,?,?,?,'queued',?,?,?,?,?)`).run(id, ownerId, deviceId, requestId, requestHash, kind, this.seal(parameters), redactOutput(String(label)).slice(0, 160), now, now, now + queueTtlMs);
    this.audit(ownerId, deviceId, id, 'job.queued', { kind, requestId });
    return { job: this.get(ownerId, id), created: true };
  }
  row(ownerId, id) {
    const row = this.db.prepare('SELECT * FROM remote_jobs WHERE owner_id=? AND id=?').get(ownerId, id);
    if (!row) throw new JobError('NOT_FOUND', 'Job was not found for this account');
    return row;
  }
  describe(row, includeResult = false) {
    const output = {
      jobId: row.id, deviceId: row.device_id, requestId: row.request_id, kind: row.kind,
      state: row.state, label: row.label, createdAt: new Date(row.created_at).toISOString(),
      startedAt: row.started_at ? new Date(row.started_at).toISOString() : null,
      finishedAt: row.finished_at ? new Date(row.finished_at).toISOString() : null,
      updatedAt: new Date(row.updated_at).toISOString(), expiresAt: new Date(row.expires_at).toISOString(),
      terminal: TERMINAL.has(row.state),
      reconciliationRequired: row.state === 'outcome_unknown'
    };
    if (includeResult) output.result = safeResult(this.unseal(row.result));
    return output;
  }
  get(ownerId, id, { includeResult = true } = {}) { return this.describe(this.row(ownerId, id), includeResult); }
  hasUnresolvedJob(deviceId, excludedId) {
    return Boolean(this.db.prepare("SELECT 1 FROM remote_jobs WHERE device_id=? AND id!=? AND state IN ('running','cancel_requested','outcome_unknown') LIMIT 1").get(deviceId, excludedId));
  }
  parameters(ownerId, id) { return this.unseal(this.row(ownerId, id).parameters); }
  list(ownerId, limit = 50) {
    return this.db.prepare('SELECT * FROM remote_jobs WHERE owner_id=? ORDER BY created_at DESC LIMIT ?')
      .all(ownerId, Math.max(1, Math.min(Number(limit) || 50, 200))).map(row => this.describe(row));
  }
  transition(ownerId, id, state, result = undefined) {
    if (!STATES.has(state)) throw new JobError('INVALID_STATE', 'Unknown job state');
    const row = this.row(ownerId, id);
    if (TERMINAL.has(row.state) && row.state !== state) throw new JobError('TERMINAL_JOB', 'A terminal job cannot be resubmitted or changed');
    if (row.state === 'queued' && row.expires_at < this.now() && state === 'running') {
      return this.transition(ownerId, id, 'expired', { code: 'QUEUE_EXPIRED', message: 'The queued job expired without being dispatched' });
    }
    const valid = {
      queued: ['running', 'cancelled', 'expired', 'rejected', 'outcome_unknown'],
      running: ['completed', 'failed', 'timed_out', 'cancel_requested', 'cancelled', 'outcome_unknown', 'rejected'],
      cancel_requested: ['completed', 'failed', 'timed_out', 'cancel_requested', 'cancelled', 'outcome_unknown'],
      outcome_unknown: ['completed', 'failed', 'timed_out', 'cancel_requested', 'cancelled', 'outcome_unknown', 'running', 'rejected']
    };
    if (row.state !== state && !(valid[row.state] || []).includes(state)) throw new JobError('INVALID_TRANSITION', 'The requested job transition is not valid');
    let encoded = row.result;
    if (result !== undefined) {
      const sanitized = safeResult(result);
      const bytes = Buffer.byteLength(JSON.stringify(sanitized));
      if (bytes > this.maxResultBytes) {
        encoded = this.seal({ code: 'RESULT_TOO_LARGE', message: 'Result exceeded the configured storage limit', bytes, originalState: state });
      } else encoded = this.seal(sanitized);
    }
    const now = this.now();
    this.db.prepare('UPDATE remote_jobs SET state=?, result=?, started_at=?, finished_at=?, updated_at=? WHERE owner_id=? AND id=?')
      .run(state, encoded, row.started_at || (state === 'running' ? now : null), TERMINAL.has(state) ? now : null, now, ownerId, id);
    if (row.state !== state) this.audit(ownerId, row.device_id, id, 'job.' + state);
    return this.get(ownerId, id);
  }
  auditLog(ownerId, limit = 50) {
    return this.db.prepare('SELECT seq,at,device_id,job_id,event,detail FROM remote_audit WHERE owner_id=? ORDER BY seq DESC LIMIT ?')
      .all(ownerId, Math.max(1, Math.min(Number(limit) || 50, 200)))
      .map(row => ({ seq: row.seq, at: new Date(row.at).toISOString(), deviceId: row.device_id, jobId: row.job_id, event: row.event, detail: JSON.parse(row.detail) }));
  }
  close() { this.db.close(); this.key.fill(0); }
}
