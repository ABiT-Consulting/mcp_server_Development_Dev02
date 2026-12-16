import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { EventEmitter } from 'node:events';
import { DatabaseSync } from 'node:sqlite';
import { prepareAdLoginBudget } from '../src/abit-ad-login-budget.mjs';
import { PassThrough, Writable } from 'node:stream';
import { validateAdConfiguration, createAdAuthenticator, createAdProcessRunner, createAdVerifierClient, AD_VERIFIER, verifyAdRuntime, createAdStatusChecker, createAdStatusClient, createAdPrincipalResolver } from '../src/abit-ad-auth.mjs';

const DOMAIN_SID = 'S-1-5-21-111-222-333';
const USER_SID = DOMAIN_SID + '-1101';
const GROUP_SID = DOMAIN_SID + '-513';
const DN = 'CN=Alice Example,OU=People,DC=example,DC=test';
const PASSWORD = 'synthetic-fixture-password-only';
const CACHE = Buffer.from([5, 4, ...Array(14).fill(0)]);
const CONFIG = Object.freeze({
  realm: 'EXAMPLE.TEST', upnSuffix: 'example.test', dcHostname: 'dc1.example.test',
  searchBase: 'DC=example,DC=test', domainSid: DOMAIN_SID, netbiosDomain: 'EXAMPLE',
  requiredGroupSids: [GROUP_SID],
});
const GENERIC = { code: 'AD_AUTH_FAILED', message: 'Active Directory sign-in failed.' };

function binarySid(sid) {
  const parts = sid.split('-');
  const bytes = Buffer.alloc(8 + (parts.length - 3) * 4);
  bytes[0] = 1; bytes[1] = parts.length - 3; bytes[7] = Number(parts[2]);
  parts.slice(3).forEach((part, index) => bytes.writeUInt32LE(Number(part), 8 + index * 4));
  return bytes;
}
function ldif(fields) {
  const lines = [];
  for (const [key, value] of Object.entries(fields)) {
    if (value === undefined) continue;
    for (const item of Array.isArray(value) ? value : [value]) {
      lines.push(key + (Buffer.isBuffer(item) ? ':: ' + item.toString('base64') : ': ' + item));
    }
  }
  return lines.join('\n') + '\n\n';
}
function userLdif(overrides = {}) {
  return ldif({
    dn: DN, objectSid: binarySid(USER_SID), userPrincipalName: 'Alice@Example.Test',
    sAMAccountName: 'Alice', displayName: Buffer.from('Alice Example', 'utf8'),
    userAccountControl: '66048', 'msDS-User-Account-Control-Computed': '0',
    accountExpires: '9223372036854775807', ...overrides,
  });
}
function groupsLdif(overrides = {}) {
  return ldif({
    dn: DN, objectSid: binarySid(USER_SID), tokenGroups: [binarySid(GROUP_SID)],
    userAccountControl: '66048', 'msDS-User-Account-Control-Computed': '0',
    accountExpires: '9223372036854775807', ...overrides,
  });
}
async function fixture(options = {}) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'abit-ad-fixture-'));
  const calls = [];
  const verification = [];
  const reservations = [];
  const resolutions = [];
  const steps = [];
  let searchNumber = 0;
  const runner = async (call) => {
    const item = {
      ...call, args: [...call.args], env: { ...call.env },
      inputText: call.input?.toString('utf8'), inputReference: call.input,
    };
    calls.push(item);
    steps.push(path.basename(call.command));
    if (call.command.endsWith('/kdestroy.mit')) return { exitCode: 0, stdout: '' };
    if (call.command.endsWith('/kinit.mit')) {
      searchNumber = 0;
      item.configText = await fs.readFile(call.env.KRB5_CONFIG, 'utf8');
      item.cacheBefore = await fs.readFile(call.env.KRB5CCNAME.slice(5), 'utf8');
      await fs.writeFile(call.env.KRB5CCNAME.slice(5), CACHE, { mode: 0o600 });
      if (options.onKinit) await options.onKinit(call);
      if (options.failAt === 'kinit') throw new Error(PASSWORD + ': confidential simulated provider error');
      return { exitCode: 0, stdout: 'Password prompt: ' };
    }
    if (call.command.endsWith('/ldapwhoami')) {
      if (options.failAt === 'whoami') throw new Error('private LDAP detail ' + PASSWORD);
      return { exitCode: 0, stdout: options.whoami ?? 'u:EXAMPLE\\Alice\n' };
    }
    searchNumber++;
    if (options.failAt === 'search' + searchNumber) throw new Error('private LDAP detail ' + PASSWORD);
    return { exitCode: 0, stdout: searchNumber === 1 ? options.user ?? userLdif() : options.groups ?? groupsLdif() };
  };
  const auth = createAdAuthenticator({
    runner, runtimeCheck: options.runtimeCheck || (async () => ({ ready: true, version: 1 })), temporaryRoot: root,
    resolvePrincipal: async (input) => {
      steps.push('resolve-principal');
      resolutions.push(input);
      if (options.failAt === 'resolve') throw new Error('private resolver detail');
      return options.principal || { sid: USER_SID, userPrincipalName: 'alice@example.test' };
    },
    ...(options.realBudget ? {} : { reserveAttempt: (input) => {
      steps.push('reserve-attempt');
      reservations.push(input);
      if (options.failAt === 'budget') throw new Error('private budget detail');
      return { reserved: true };
    } }),
    verifyCache: async (input) => {
      steps.push('verify-tgt');
      verification.push({ ...input, bytes: Buffer.from(input.packet) });
      if (options.failAt === 'verifier') throw new Error('private verifier detail ' + PASSWORD);
      return true;
    },
    ...(options.factory || {}),
  });
  return {
    calls, auth, root, verification, steps, reservations, resolutions,
    invoke: (overrides = {}) => auth({ username: 'alice@example.test', password: PASSWORD, configuration: CONFIG, databasePath: path.join(root, 'auth.sqlite'), ...overrides }),
    async clean() { await fs.rm(root, { recursive: true, force: true }); },
    async assertClean() {
      assert.deepEqual(await fs.readdir(root), []);
      for (const item of verification) assert.ok(item.packet.every((byte) => byte === 0), 'cache transfer buffer must be cleared');
      for (const call of calls.filter((call) => call.inputReference)) {
        assert.ok(call.inputReference.every((byte) => byte === 0), 'password buffer must be cleared');
      }
    },
  };
}
async function denied(options = {}, overrides = {}) {
  const value = await fixture(options);
  try {
    await assert.rejects(value.invoke(overrides), GENERIC);
    await value.assertClean();
    return value.calls;
  } finally { await value.clean(); }
}

test('AD configuration canonicalizes only the explicit pinned domain policy', () => {
  const value = validateAdConfiguration({ ...CONFIG, realm: 'example.test', dcHostname: 'DC1.EXAMPLE.TEST', netbiosDomain: 'example' });
  assert.equal(value.realm, 'EXAMPLE.TEST');
  assert.equal(value.dcHostname, 'dc1.example.test');
  assert.ok(Object.isFrozen(value));
  assert.ok(Object.isFrozen(value.requiredGroupSids));
  for (const changed of [
    { requiredGroupSids: [] }, { requiredGroupSids: [GROUP_SID, GROUP_SID] },
    { requiredGroupSids: ['S-1-5-21-444-555-666-513'] },
    { domainSid: 'S-1-5-21-111-222-4294967296' },
    { dcHostname: 'attacker.example.net' }, { searchBase: 'DC=other,DC=test' },
    { realm: 'EXAMPLE.TEST\n[realms]' }, { netbiosDomain: 'EXAMPLE\\ADMIN' },
    { unsupported: true },
  ]) assert.throws(() => validateAdConfiguration({ ...CONFIG, ...changed }), { code: 'AD_CONFIGURATION_INVALID' });
});

test('online AD success uses sealed authenticated identity, a separate BASE group lookup and zero secret persistence', async () => {
  const value = await fixture();
  try {
    const result = await value.invoke();
    assert.deepEqual(result, {
      sid: USER_SID, userPrincipalName: 'alice@example.test', samAccountName: 'alice', displayName: 'Alice Example',
      groupSids: [GROUP_SID], accountEnabled: true, accountLocked: false, accountExpired: false, passwordExpired: false,
    });
    assert.deepEqual(value.steps, ['resolve-principal', 'reserve-attempt', 'kinit.mit', 'verify-tgt', 'ldapwhoami', 'ldapsearch', 'ldapsearch', 'kdestroy.mit']);
    assert.deepEqual(value.reservations, [{ databasePath: path.join(value.root, 'auth.sqlite'), sid: USER_SID }]);
    assert.equal(value.resolutions[0].userPrincipalName, 'alice@example.test');
    assert.deepEqual(value.verification[0].bytes, CACHE);
    assert.equal(value.verification[0].timeoutMs, 11000);
    assert.ok(Object.isFrozen(result));
    assert.ok(Object.isFrozen(result.groupSids));
    assert.deepEqual(value.calls.map((call) => path.basename(call.command)),
      ['kinit.mit', 'ldapwhoami', 'ldapsearch', 'ldapsearch', 'kdestroy.mit']);
    const first = value.calls[0];
    assert.equal(first.args[first.args.indexOf('-l') + 1], '10m');
    assert.ok(first.args.includes('-F'));
    assert.ok(first.args.includes('-P'));
    assert.ok(!first.args.includes('-r'));
    assert.match(first.configText, /ticket_lifetime = 10m/);
    assert.match(first.configText, /renew_lifetime = 0/);
    assert.equal(first.inputText, PASSWORD + '\n');
    assert.equal(first.cacheBefore, '');
    assert.match(first.configText, /dns_lookup_kdc = false/);
    assert.match(first.configText, /kdc = dc1\.example\.test/);
    assert.match(first.configText, /forwardable = false/);
    assert.equal(first.env.LDAPNOINIT, '1');
    assert.equal(first.env.SSSD_KRB5_LOCATOR_DISABLE, 'true');
    assert.deepEqual(Object.keys(first.env).sort(),
      ['KRB5CCNAME', 'KRB5_CLIENT_KTNAME', 'KRB5_CONFIG', 'KRB5_KTNAME', 'LANG', 'LC_ALL', 'LDAPNOINIT', 'SSSD_KRB5_LOCATOR_DISABLE'].sort());
    for (const call of value.calls) {
      assert.ok(!JSON.stringify(call.args).includes(PASSWORD));
      assert.ok(!JSON.stringify(call.env).includes(PASSWORD));
      assert.ok(!call.args.includes('-x'));
      assert.ok(!call.args.includes('-w'));
      assert.ok(!call.args.includes('-W'));
      assert.ok(!call.args.includes('-Z'));
      assert.ok(!call.args.includes('-k'));
      assert.ok(!call.args.includes('-R'));
      assert.ok(call.timeoutMs > 0 && call.timeoutMs <= 25000);
    }
    for (const call of value.calls.slice(1, 4)) {
      assert.equal(call.args[call.args.indexOf('-Y') + 1], 'GSSAPI');
      assert.equal(call.args[call.args.indexOf('-O') + 1], 'minssf=128,maxssf=256,noanonymous,noplain');
      assert.ok(call.args.includes('-N'));
      assert.ok(call.args.includes('-Q'));
      assert.equal(call.args[call.args.indexOf('-H') + 1], 'ldap://dc1.example.test:389');
    }
    const group = value.calls[3];
    assert.equal(group.args[group.args.indexOf('-s') + 1], 'base');
    assert.equal(group.args[group.args.indexOf('-b') + 1], DN);
    assert.ok(group.args.includes('tokenGroups'));
    assert.equal(value.calls[4].args[2], first.env.KRB5CCNAME);
    await value.assertClean();
  } finally { await value.clean(); }
});

test('exact UPN remains bound to the resolved SID, and SID Who Am I uses a binary SID filter', async () => {
  const value = await fixture({ whoami: 'u:' + USER_SID + '\n' });
  try {
    const result = await value.invoke();
    assert.equal(result.sid, USER_SID);
    assert.equal(value.calls[0].args.at(-1), 'alice@example.test');
    assert.ok(value.calls[0].args.includes('-E'));
    assert.match(value.calls[2].args.find((arg) => arg.startsWith('(&')), /\(objectSid=\\01\\05/);
    await value.assertClean();
  } finally { await value.clean(); }
});

test('invalid user input cannot reach an authentication subprocess', async () => {
  for (const username of ['Alice', '-E', 'alice@example.net', 'EXAMPLE\\alice', ' alice', 'alice\nadmin', 'alice*', 'alice)(objectClass=*)', 'alice/a', 'alice\0']) {
    const calls = await denied({}, { username });
    assert.equal(calls.length, 0);
  }
  for (const password of ['', 'a\nb', 'a\rb', 'a\0b', 'a'.repeat(1025)]) {
    const calls = await denied({}, { password });
    assert.equal(calls.length, 0);
  }
});

test('authentication failures and deadline exhaustion always destroy only the private cache', async () => {
  for (const failAt of ['kinit', 'verifier', 'whoami', 'search1', 'search2']) {
    const calls = await denied({ failAt });
    assert.equal(path.basename(calls.at(-1).command), 'kdestroy.mit');
    assert.equal(calls.at(-1).args[2], calls[0].env.KRB5CCNAME);
  }
  let clock = 100000;
  const calls = await denied({
    factory: { now: () => clock, timeoutMs: 50 },
    onKinit: async () => { clock += 51; },
  });
  assert.deepEqual(calls.map((call) => path.basename(call.command)), ['kinit.mit', 'kdestroy.mit']);
});

test('whoami must identify the pinned domain and match both requested and directory identities', async () => {
  for (const whoami of ['', 'dn:' + DN, 'u:OTHER\\Alice\n', 'u:EXAMPLE\\Bob\n',
    'u:S-1-5-21-444-555-666-1101\n', 'u:EXAMPLE\\Alice\ninjected\n']) await denied({ whoami });
  await denied({ user: userLdif({ userPrincipalName: 'bob@example.test' }) });
  await denied({ user: userLdif({ sAMAccountName: 'Bob' }) });
  await denied({ user: userLdif({ objectSid: binarySid('S-1-5-21-444-555-666-1101') }) });
  await denied({ whoami: 'u:' + DOMAIN_SID + '-9999\n' });
});

test('required account state is complete, enabled, unlocked and unexpired on both LDAP reads', async () => {
  for (const field of ['objectSid', 'userPrincipalName', 'sAMAccountName', 'userAccountControl',
    'msDS-User-Account-Control-Computed', 'accountExpires']) await denied({ user: userLdif({ [field]: undefined }) });
  for (const changed of [
    { userAccountControl: '514' }, { userAccountControl: '4608' },
    { 'msDS-User-Account-Control-Computed': '16' },
    { 'msDS-User-Account-Control-Computed': '8388608' },
    { accountExpires: '1' }, { accountExpires: '-1' }, { accountExpires: '9223372036854775808' },
    { userAccountControl: '4294967296' }, { 'msDS-User-Account-Control-Computed': 'unknown' },
  ]) await denied({ user: userLdif(changed) });
  await denied({ groups: groupsLdif({ userAccountControl: '514' }) });
  await denied({ groups: groupsLdif({ 'msDS-User-Account-Control-Computed': undefined }) });
});

test('nested and primary groups are accepted only as complete SID tokenGroups and all app groups are required', async () => {
  await denied({ groups: groupsLdif({ tokenGroups: undefined }) });
  await denied({ groups: groupsLdif({ tokenGroups: [] }) });
  await denied({ groups: groupsLdif({ tokenGroups: [binarySid(DOMAIN_SID + '-999')] }) });
  await denied({ groups: groupsLdif({ tokenGroups: [binarySid(GROUP_SID), binarySid(GROUP_SID)] }) });
  await denied({ groups: groupsLdif({ tokenGroups: Buffer.from('malformed') }) });
  await denied({}, { configuration: { ...CONFIG, requiredGroupSids: [GROUP_SID, DOMAIN_SID + '-512'] } });
  await denied({ groups: groupsLdif({ objectSid: binarySid(DOMAIN_SID + '-1102') }) });
  await denied({ groups: groupsLdif({ dn: 'CN=Other,DC=example,DC=test' }) });
  await denied({ groups: groupsLdif().replace('tokenGroups::', 'tokenGroups;range=0-1499::') });
});

test('LDAP records cannot introduce referral URLs, duplicate identities, control bytes or malformed binary SID', async () => {
  await denied({ user: userLdif() + userLdif() });
  await denied({ user: userLdif().replace('dn: ', 'dn:< ldap://attacker/') });
  await denied({ user: userLdif() + 'ref: ldap://attacker/\n' });
  await denied({ user: userLdif({ userPrincipalName: ['alice@example.test', 'bob@example.test'] }) });
  await denied({ user: userLdif({ displayName: 'Alice\0\n' }) });
  await denied({ user: userLdif({ objectSid: Buffer.from('not a SID') }) });
  await denied({ user: userLdif({ dn: 'CN=Alice,DC=other,DC=test' }) });
  await denied({ user: userLdif().replace(/objectSid:: .+/, 'objectSid:: !!!!') });
});

test('concurrency admission fails before password processing and releases after cleanup', async () => {
  let started, release;
  const startedPromise = new Promise((resolve) => { started = resolve; });
  const held = new Promise((resolve) => { release = resolve; });
  const value = await fixture({ factory: { maxConcurrent: 1 }, onKinit: async () => { started(); await held; } });
  try {
    const first = value.invoke();
    await startedPromise;
    await assert.rejects(value.invoke(), GENERIC);
    assert.equal(value.calls.length, 1);
    release();
    await first;
    await value.assertClean();
    await value.invoke();
    await value.assertClean();
  } finally { release?.(); await value.clean(); }
});

function fakeSpawn(behavior) {
  const seen = [];
  const spawnProcess = (command, args, options) => {
    const child = new EventEmitter();
    child.stdout = new PassThrough();
    child.stderr = new PassThrough();
    child.input = [];
    child.stdin = new Writable({ write(chunk, encoding, callback) { child.input.push(Buffer.from(chunk)); callback(); } });
    child.kill = (signal) => { child.killed = signal; queueMicrotask(() => child.emit('close', null, signal)); return true; };
    seen.push({ command, args, options, child });
    queueMicrotask(() => behavior(child));
    return child;
  };
  return { spawnProcess, seen };
}
function processInput(extra = {}) {
  return { command: '/usr/bin/kinit.mit', args: ['-c', 'FILE:/private/fixture'], input: Buffer.from(PASSWORD + '\n'),
    env: { LC_ALL: 'C' }, cwd: os.tmpdir(), timeoutMs: 20, maxOutputBytes: 4096, ...extra };
}

test('bounded process runner uses pipe-only input without shell and returns no stderr', async () => {
  const value = fakeSpawn((child) => { child.stdout.end('ok'); child.stderr.end('private fixture error text'); child.emit('close', 0, null); });
  const result = await createAdProcessRunner(value)(processInput());
  assert.deepEqual(result, { stdout: 'ok', exitCode: 0 });
  assert.equal(value.seen[0].options.shell, false);
  assert.deepEqual(value.seen[0].options.stdio, ['pipe', 'pipe', 'pipe']);
  assert.equal(Buffer.concat(value.seen[0].child.input).toString(), PASSWORD + '\n');
  assert.ok(!JSON.stringify(value.seen[0].args).includes(PASSWORD));
});

test('bounded process runner kills timeout or excessive output and redacts provider details', async () => {
  const stalled = fakeSpawn(() => {});
  await assert.rejects(createAdProcessRunner(stalled)(processInput({ timeoutMs: 5 })), GENERIC);
  assert.equal(stalled.seen[0].child.killed, 'SIGKILL');
  const overflow = fakeSpawn((child) => { child.stderr.write('x'.repeat(5000)); });
  await assert.rejects(createAdProcessRunner(overflow)(processInput()), GENERIC);
  assert.equal(overflow.seen[0].child.killed, 'SIGKILL');
  const failed = fakeSpawn((child) => { child.stderr.end(PASSWORD); child.emit('close', 1, null); });
  await assert.rejects(createAdProcessRunner(failed)(processInput()), GENERIC);
  await assert.rejects(createAdProcessRunner({ spawnProcess() { throw new Error(PASSWORD); } })(processInput()), GENERIC);
  await assert.rejects(createAdProcessRunner(failed)(processInput({ command: '/bin/sh' })), GENERIC);
});


test('unavailable protected runtime denies before starting authentication', async () => {
  const calls = await denied({ runtimeCheck: async () => { throw new Error('unavailable'); } });
  assert.deepEqual(calls, []);
  if (process.platform !== 'linux') await assert.rejects(verifyAdRuntime(), GENERIC);
});

function fakeSocketConnect(behavior) {
  const seen = [];
  const connect = (options) => {
    const socket = new EventEmitter();
    socket.destroy = () => { socket.destroyed = true; };
    socket.end = (packet) => { socket.packet = packet; queueMicrotask(() => behavior(socket)); };
    seen.push({ options, socket });
    queueMicrotask(() => socket.emit('connect'));
    return socket;
  };
  return { connect, seen };
}

test('privileged verifier client uses one fixed local socket and exactly one success byte', async () => {
  const value = fakeSocketConnect((socket) => { socket.emit('data', Buffer.from([1])); socket.emit('end'); });
  assert.equal(await createAdVerifierClient(value)({ packet: CACHE, timeoutMs: 100 }), true);
  assert.equal(value.seen[0].options.path, AD_VERIFIER.socket);
  assert.equal(value.seen[0].options.allowHalfOpen, true);
  assert.equal(value.seen[0].socket.packet, CACHE);
  assert.equal(value.seen[0].socket.destroyed, true);
});

test('privileged verifier client denies rejected, extra, malformed, missing or delayed responses', async () => {
  for (const response of [Buffer.from([0]), Buffer.from([1, 1]), Buffer.from('success'), Buffer.alloc(0)]) {
    const value = fakeSocketConnect((socket) => { socket.emit('data', response); socket.emit('end'); });
    await assert.rejects(createAdVerifierClient(value)({ packet: CACHE, timeoutMs: 100 }), GENERIC);
  }
  const stalled = fakeSocketConnect(() => {});
  await assert.rejects(createAdVerifierClient(stalled)({ packet: CACHE, timeoutMs: 5 }), GENERIC);
  assert.equal(stalled.seen[0].socket.destroyed, true);
  const absent = fakeSocketConnect((socket) => socket.emit('error', new Error('ENOENT')));
  await assert.rejects(createAdVerifierClient(absent)({ packet: CACHE, timeoutMs: 100 }), GENERIC);
  for (const packet of [Buffer.from('password'), Buffer.alloc(65537), Buffer.alloc(16)]) {
    await assert.rejects(createAdVerifierClient(absent)({ packet, timeoutMs: 100 }), GENERIC);
  }
});


function statusAccountLdif(overrides = {}) {
  return ldif({
    dn: DN, objectSid: binarySid(USER_SID), userAccountControl: '66048',
    'msDS-User-Account-Control-Computed': '0', accountExpires: '9223372036854775807', ...overrides,
  });
}
function statusChecker(reply, options = {}) {
  const requests = [];
  const check = createAdStatusChecker({
    runtimeCheck: async () => ({ ready: true, version: 1 }),
    statusRequest: async (request) => { requests.push(request); return reply; },
    ...options,
  });
  return { requests, invoke: (values = {}) => check({ sid: USER_SID, configuration: CONFIG, ...values }) };
}

test('password-free status uses immutable SID and distinguishes confirmed AD denial from unavailable evidence', async () => {
  const success = statusChecker({ version: 1, found: true, accountLdif: statusAccountLdif(), groupsLdif: groupsLdif() });
  assert.deepEqual(await success.invoke(), { allowed: true });
  assert.deepEqual(success.requests, [{ sid: USER_SID, requiredGroupSids: [GROUP_SID], timeoutMs: 11000 }]);
  assert.ok(!JSON.stringify(success.requests).includes(PASSWORD));
  for (const reply of [
    { version: 1, found: false },
    { version: 1, found: true, accountLdif: statusAccountLdif({ userAccountControl: '514' }), groupsLdif: groupsLdif() },
    { version: 1, found: true, accountLdif: statusAccountLdif({ 'msDS-User-Account-Control-Computed': '16' }), groupsLdif: groupsLdif() },
    { version: 1, found: true, accountLdif: statusAccountLdif({ accountExpires: '1' }), groupsLdif: groupsLdif() },
    { version: 1, found: true, accountLdif: statusAccountLdif(), groupsLdif: groupsLdif({ tokenGroups: [binarySid(DOMAIN_SID + '-999')] }) },
  ]) assert.deepEqual(await statusChecker(reply).invoke(), { allowed: false });
  for (const reply of [
    { version: 1, error: 'unavailable' }, { version: 1, found: false, unexpected: true },
    { version: 1, found: true, accountLdif: statusAccountLdif({ accountExpires: undefined }), groupsLdif: groupsLdif() },
    { version: 1, found: true, accountLdif: statusAccountLdif(), groupsLdif: groupsLdif({ tokenGroups: undefined }) },
    { version: 1, found: true, accountLdif: statusAccountLdif({ objectSid: binarySid(DOMAIN_SID + '-999') }), groupsLdif: groupsLdif() },
    { version: 1, found: true, accountLdif: statusAccountLdif(), groupsLdif: 'malformed' },
  ]) await assert.rejects(statusChecker(reply).invoke(), GENERIC);
  const outage = statusChecker(null, { statusRequest: async () => { throw new Error('private directory error'); } });
  await assert.rejects(outage.invoke(), GENERIC);
  const invalid = statusChecker(null);
  await assert.rejects(invalid.invoke({ sid: 'S-1-5-21-444-555-666-1101' }), GENERIC);
  assert.deepEqual(invalid.requests, []);
});

test('status socket uses bounded typed request and complete bounded JSON response before EOF', async () => {
  const reply = { version: 1, found: false };
  const transport = fakeSocketConnect((socket) => { socket.emit('data', Buffer.from(JSON.stringify(reply))); socket.emit('end'); });
  assert.deepEqual(await createAdStatusClient(transport)({ sid: USER_SID, requiredGroupSids: [GROUP_SID] }), reply);
  assert.equal(transport.seen[0].options.path, AD_VERIFIER.statusSocket);
  assert.deepEqual(JSON.parse(transport.seen[0].socket.packet.toString()), { sid: USER_SID, requiredGroupSids: [GROUP_SID] });
  const overflow = fakeSocketConnect((socket) => socket.emit('data', Buffer.alloc(512 * 1024 + 1)));
  await assert.rejects(createAdStatusClient(overflow)({ sid: USER_SID, requiredGroupSids: [GROUP_SID] }), GENERIC);
  const stalled = fakeSocketConnect(() => {});
  await assert.rejects(createAdStatusClient(stalled)({ sid: USER_SID, requiredGroupSids: [GROUP_SID], timeoutMs: 5 }), GENERIC);
  const broken = fakeSocketConnect((socket) => { socket.emit('data', Buffer.from('{"version":')); socket.emit('end'); });
  await assert.rejects(createAdStatusClient(broken)({ sid: USER_SID, requiredGroupSids: [GROUP_SID] }), GENERIC);
});


test('protected exact-UPN resolution and durable SID reservation must precede every password subprocess', async () => {
  for (const failAt of ['resolve', 'budget']) {
    const value = await fixture({ failAt });
    try {
      await assert.rejects(value.invoke(), GENERIC);
      assert.deepEqual(value.calls, []);
      assert.equal(value.reservations.length, failAt === 'budget' ? 1 : 0);
      await value.assertClean();
    } finally { await value.clean(); }
  }
  await denied({ principal: { sid: USER_SID, userPrincipalName: 'implicit.alias@example.test' } });
  await denied({ principal: { sid: 'S-1-5-21-444-555-666-1101', userPrincipalName: 'alice@example.test' } });
  await denied({ principal: { sid: DOMAIN_SID + '-1102', userPrincipalName: 'alice@example.test' } });
});

test('principal resolver rejects implicit SAM aliases, multiple records and non-domain identities', async () => {
  const principalLdif = ldif({ dn: DN, objectSid: binarySid(USER_SID), userPrincipalName: 'Alice@EXAMPLE.TEST' });
  const requests = [];
  const resolve = createAdPrincipalResolver({
    statusRequest: async (request) => { requests.push(request); return { version: 1, found: true, principalLdif }; },
  });
  assert.deepEqual(await resolve({ userPrincipalName: 'ALICE@example.test', configuration: CONFIG }),
    { sid: USER_SID, userPrincipalName: 'alice@example.test' });
  assert.deepEqual(requests, [{ userPrincipalName: 'alice@example.test', timeoutMs: 11000 }]);
  for (const reply of [
    { version: 1, found: false }, { version: 1, error: 'unavailable' },
    { version: 1, found: true, principalLdif: principalLdif + principalLdif },
    { version: 1, found: true, principalLdif: principalLdif.replace('Alice@EXAMPLE.TEST', 'alias@example.test') },
    { version: 1, found: true, principalLdif: ldif({ dn: DN, objectSid: binarySid('S-1-5-21-444-555-666-1101'), userPrincipalName: 'alice@example.test' }) },
  ]) {
    const rejected = createAdPrincipalResolver({ statusRequest: async () => reply });
    await assert.rejects(rejected({ userPrincipalName: 'alice@example.test', configuration: CONFIG }), GENERIC);
  }
  await assert.rejects(resolve({ userPrincipalName: 'alice', configuration: CONFIG }), GENERIC);
  const transport = fakeSocketConnect((socket) => { socket.emit('data', Buffer.from(JSON.stringify({ version: 1, found: false }))); socket.emit('end'); });
  await createAdStatusClient(transport)({ userPrincipalName: 'alice@example.test' });
  assert.deepEqual(JSON.parse(transport.seen[0].socket.packet.toString()), { userPrincipalName: 'alice@example.test' });
});


test('the default durable SID limiter prevents a third case-variant login from reaching kinit', async () => {
  const value = await fixture({ realBudget: true });
  const databasePath = path.join(value.root, 'auth.sqlite');
  try {
    await fs.chmod(value.root, 0o700);
    const db = new DatabaseSync(databasePath);
    db.exec("PRAGMA journal_mode=WAL; CREATE TABLE auth_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE auth_sessions(sid TEXT PRIMARY KEY,user_id TEXT,expires_at INTEGER); INSERT INTO auth_meta VALUES('resource','https://mcp.example.test/mcp'); INSERT INTO auth_sessions VALUES('existing-session','user/console/~oidc:existing',9999999999);");
    prepareAdLoginBudget(db);
    db.close();
    await fs.chmod(databasePath, 0o600);
    await value.invoke({ username: 'ALICE@example.test' });
    await value.invoke({ username: 'Alice@EXAMPLE.TEST' });
    await assert.rejects(value.invoke({ username: 'aLiCe@example.test' }), GENERIC);
    assert.equal(value.calls.filter((call) => call.command.endsWith('/kinit.mit')).length, 2);
    const inspect = new DatabaseSync(databasePath);
    try {
      const rows = inspect.prepare('SELECT sid,previous_at,latest_at FROM auth_ad_login_budget').all();
      assert.equal(rows.length, 1);
      assert.equal(rows[0].sid, USER_SID);
      assert.ok(Number.isSafeInteger(rows[0].previous_at));
      assert.ok(rows[0].latest_at >= rows[0].previous_at);
      assert.equal(inspect.prepare('SELECT COUNT(*) AS count FROM auth_sessions').get().count, 1);
    } finally { inspect.close(); }
    assert.ok(!(await fs.readdir(value.root)).some((name) => name.startsWith('abit-ad-')));
  } finally { await value.clean(); }
});
