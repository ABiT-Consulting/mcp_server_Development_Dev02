import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

const sha = value => createHash('sha256').update(value).digest('hex');
const escape = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const fault = (code, message) => Object.assign(new Error(message), { code });
const equal = (a, b) => typeof a === 'string' && typeof b === 'string' &&
  Buffer.byteLength(a) === Buffer.byteLength(b) && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const validReference = value => typeof value === 'string' && /^[a-f0-9-]{36}$/.test(value);
const defaultPasswordCheck = value => value.length >= 12 && value.length <= 128 && /[A-Z]/.test(value) && /[a-z]/.test(value) &&
  /[0-9]/.test(value) && /\W/.test(value) ? null :
  'Use at least 12 characters (maximum 128) with uppercase and lowercase letters, a number, and a symbol.';

/**
 * A public reference identifies a setup request; only its HttpOnly browser cookie
 * can claim a separately approved request. This module never issues login, OAuth
 * or Mesh sessions. Approval is a private, authenticated caller operation.
 */
export function createOwnerInvitation({
  db, time = () => Math.floor(Date.now() / 1000), ttl = 900, maxPendingRequests = 100,
  mac, page, setCookie, getCookie, sameOrigin, withinRate,
  provision, validatePassword = defaultPasswordCheck, secure = true
}) {
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > 1800) throw new Error('Setup lifetime must be at most 30 minutes');
  if (!Number.isInteger(maxPendingRequests) || maxPendingRequests < 1 || maxPendingRequests > 10000) throw new Error('Setup pending capacity is invalid');
  for (const fn of [mac, page, setCookie, getCookie, sameOrigin, withinRate, provision, validatePassword]) {
    if (typeof fn !== 'function') throw new Error('Setup requires its authentication and provisioning dependencies');
  }
  const cookieName = secure ? '__Host-abit_remote_setup' : 'abit_remote_setup';
  db.exec([
    'CREATE TABLE IF NOT EXISTS auth_setup_requests (request_id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, state TEXT NOT NULL, username TEXT, group_id TEXT, rights INTEGER, admin_session_id TEXT, admin_user_id TEXT, display_name TEXT, email TEXT, approved_at INTEGER, consumed_at INTEGER, finished_at INTEGER, failure_code TEXT);',
    "CREATE UNIQUE INDEX IF NOT EXISTS auth_setup_active_user ON auth_setup_requests(lower(username)) WHERE state IN ('approved','consuming');",
    "UPDATE auth_setup_requests SET state='failed', failure_code='INTERRUPTED' WHERE state='consuming';"
  ].join('\n'));

  function cleanup() {
    const cutoff = time();
    // Anonymous, never-approved requests carry no provisioning audit and expire completely.
    db.prepare('DELETE FROM auth_setup_requests WHERE approved_at IS NULL AND expires_at<=?').run(cutoff);
    // Preserve all approved and consumed outcomes for operator review.
    db.prepare("UPDATE auth_setup_requests SET state='failed', failure_code='EXPIRED', finished_at=? WHERE state='approved' AND expires_at<=?").run(cutoff, cutoff);
  }
  function rawCookie(req) {
    const value = getCookie(req, cookieName);
    return typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) ? value : null;
  }
  function current(req) {
    cleanup();
    const raw = rawCookie(req);
    return raw ? db.prepare('SELECT * FROM auth_setup_requests WHERE token_hash=?').get(sha(raw)) : null;
  }
  function csrf(req) {
    const raw = rawCookie(req);
    return raw ? mac('owner-setup-csrf:' + raw) : null;
  }
  function summary(row) {
    return row ? { requestId: row.request_id, state: row.state, username: row.username || null, expiresAt: row.expires_at } : null;
  }
  function status(requestId) {
    cleanup();
    return validReference(requestId) ? summary(db.prepare('SELECT * FROM auth_setup_requests WHERE request_id=?').get(requestId)) : null;
  }
  function approve({ requestId, username, groupId, rights, adminSessionId, adminUserId, displayName = '', email = '' }) {
    cleanup();
    if (!validReference(requestId) || typeof username !== 'string' || !/^[A-Za-z0-9._@-]{1,256}$/.test(username) ||
      typeof groupId !== 'string' || groupId.length > 1024 || !/^mesh\/[^/\s]*\/[^/\s]+$/.test(groupId) ||
      !Number.isInteger(rights) || rights < 0 || rights > 0xffffffff ||
      typeof adminSessionId !== 'string' || !adminSessionId || adminSessionId.length > 128 ||
      typeof adminUserId !== 'string' || adminUserId.length > 1024 || !/^user\/[^/\s]*\/[^/\s]+$/.test(adminUserId) ||
      typeof displayName !== 'string' || displayName.length > 256 || typeof email !== 'string' || email.length > 320 ||
      /[\0\r\n]/.test(displayName + email)) {
      throw fault('INVALID_SETUP_APPROVAL', 'Invalid setup approval.');
    }
    if (groupId.split('/')[1] !== adminUserId.split('/')[1]) throw fault('INVALID_SETUP_APPROVAL', 'Approval must stay in the administrator domain.');
    let changed;
    try {
      changed = db.prepare("UPDATE auth_setup_requests SET state='approved', username=?, group_id=?, rights=?, admin_session_id=?, admin_user_id=?, display_name=?, email=?, approved_at=? WHERE request_id=? AND state='pending' AND expires_at>?")
        .run(username, groupId, rights, adminSessionId, adminUserId, displayName, email, time(), requestId, time());
    } catch (error) {
      if (/UNIQUE constraint/i.test(error.message)) throw fault('SETUP_TARGET_BUSY', 'Another request for this account is already approved or being processed.');
      throw error;
    }
    if (changed.changes !== 1) throw fault('SETUP_UNAVAILABLE', 'Setup request is unknown, expired, or already approved.');
    return status(requestId);
  }
  function problem(res, code, message) {
    return res.status(code).type('html').send(page('Account setup', '<p role="alert">' + escape(message) + '</p><p><a href="/login">Sign in</a></p>'));
  }
  function form(req, res, row, message = '', code = 200) {
    return res.status(code).type('html').send(page('Choose your account password',
      '<p>Account: <strong>' + escape(row.username) + '</strong></p>' +
      '<p>Choose a password privately. You will then sign in, set up your authenticator, and sign in again with your password and verification code.</p>' +
      (message ? '<p role="alert">' + escape(message) + '</p>' : '') +
      '<form method="post" action="/setup"><input type="hidden" name="csrf" value="' + escape(csrf(req)) + '">' +
      '<label for="setup-password">New password</label><input id="setup-password" name="password" type="password" autocomplete="new-password" minlength="12" maxlength="128" required>' +
      '<label for="setup-password-confirm">Confirm new password</label><input id="setup-password-confirm" name="passwordConfirm" type="password" autocomplete="new-password" minlength="12" maxlength="128" required>' +
      '<p>Use at least 12 characters (maximum 128) with uppercase and lowercase letters, a number, and a symbol.</p>' +
      '<button type="submit">Create account</button></form>'));
  }
  function install(router) {
    router.get('/setup', (req, res) => {
      cleanup();
      if (!withinRate(req, 'setup-form', 40)) return problem(res, 429, 'Please wait before opening another setup request.');
      let row = current(req);
      if (!row) {
        const token = randomBytes(32).toString('base64url'), requestId = randomUUID(), now = time();
        const created = db.prepare("INSERT INTO auth_setup_requests(request_id,token_hash,created_at,expires_at,state) SELECT ?,?,?,?,'pending' WHERE (SELECT COUNT(*) FROM auth_setup_requests WHERE approved_at IS NULL) < ?")
          .run(requestId, sha(token), now, now + ttl, maxPendingRequests);
        if (created.changes !== 1) return problem(res, 503, 'Setup request capacity is temporarily full. Please try again after older requests expire.');
        setCookie(res, cookieName, token, ttl);
        row = db.prepare('SELECT * FROM auth_setup_requests WHERE request_id=?').get(requestId);
      }
      if (row.state === 'pending') {
        return res.type('html').send(page('Approve this browser for account setup',
          '<p>This browser is waiting for the server administrator to approve this exact request.</p>' +
          '<p>Request reference: <code data-setup-request-id="true">' + escape(row.request_id) + '</code></p>' +
          '<p>The reference does not grant access. Approval works only in this browser and expires shortly.</p>' +
          '<p><a href="/setup">Check approval</a></p>'));
      }
      if (row.state === 'approved' && row.expires_at > time()) return form(req, res, row);
      if (row.state === 'completed') {
        setCookie(res, cookieName, '', 0);
        return res.redirect(303, '/login?setup=account-created');
      }
      if (row.state === 'consuming') return problem(res, 409, 'Account creation is in progress. Wait for the current request to finish.');
      return problem(res, row.failure_code === 'EXPIRED' ? 410 : 409, 'This setup request is closed. Ask the server administrator to review it before requesting another.');
    });
    router.post('/setup', async (req, res) => {
      let password = req.body?.password, confirmation = req.body?.passwordConfirm;
      if (req.body) { delete req.body.password; delete req.body.passwordConfirm; }
      try {
        const row = current(req);
        if (!row || !sameOrigin(req) || !equal(csrf(req), req.body?.csrf)) return problem(res, 403, 'Setup is unavailable or came from another browser or origin.');
        if (row.state !== 'approved' || row.expires_at <= time()) return problem(res, row.failure_code === 'EXPIRED' ? 410 : 409, 'This browser does not have an active setup approval.');
        if (!withinRate(req, 'setup-password', 15)) return problem(res, 429, 'Please wait before trying another password.');
        if (typeof password !== 'string' || password.length < 1 || password.length > 128 ||
          typeof confirmation !== 'string' || password !== confirmation) return form(req, res, row, 'Enter the same valid password in both fields.', 400);
        let policyError;
        try { policyError = validatePassword(password); }
        catch { return problem(res, 503, 'The password policy could not be checked. Please try again later.'); }
        if (policyError) return form(req, res, row, 'The password does not meet the account policy. Use at least 12 characters (maximum 128) with uppercase and lowercase letters, a number, and a symbol.', 400);

        const consumed = db.prepare("UPDATE auth_setup_requests SET state='consuming', consumed_at=? WHERE request_id=? AND token_hash=? AND state='approved' AND expires_at>?")
          .run(time(), row.request_id, sha(rawCookie(req)), time());
        if (consumed.changes !== 1) return problem(res, 409, 'This setup request was already used or expired.');
        try {
          const result = await provision({
            requestId: row.request_id, username: row.username, password,
            groupId: row.group_id, rights: row.rights,
            adminSessionId: row.admin_session_id, adminUserId: row.admin_user_id,
            displayName: row.display_name || '', email: row.email || ''
          });
          const expectedId = 'user/' + row.group_id.split('/')[1] + '/' + row.username.toLowerCase();
          if (result?.userId !== expectedId) throw fault('SETUP_OUTCOME_UNKNOWN', 'Provisioning identity could not be confirmed.');
          const completed = db.prepare("UPDATE auth_setup_requests SET state='completed', finished_at=? WHERE request_id=? AND state='consuming'").run(time(), row.request_id);
          if (completed.changes !== 1) throw fault('SETUP_OUTCOME_UNKNOWN', 'Setup completion could not be confirmed.');
          setCookie(res, cookieName, '', 0);
          return res.redirect(303, '/login?setup=account-created');
        } catch (error) {
          const code = typeof error.code === 'string' && /^[A-Z0-9_]{1,64}$/.test(error.code) ? error.code : 'PROVISION_FAILED';
          db.prepare("UPDATE auth_setup_requests SET state='failed', failure_code=?, finished_at=? WHERE request_id=? AND state='consuming'").run(code, time(), row.request_id);
          setCookie(res, cookieName, '', 0);
          return problem(res, 502, 'Account creation could not be confirmed. This request is closed; the server administrator must review its outcome before another attempt.');
        }
      } finally {
        password = confirmation = null;
      }
    });
  }
  return { install, approve, status, cleanup };
}
