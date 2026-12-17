import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import test from 'node:test';
import { MESH_OIDC_PATCH, applyOidcPatch, inspectOidcPatch, patchMeshOidcSource, verifyOidcPatch } from '../scripts/abit-mesh-oidc-patch.mjs';
import { MESH_AD_PATCH, restoreGoogleOidcSource } from '../scripts/abit-mesh-ad-patch.mjs';

const require = createRequire(import.meta.url);
const { Issuer, Strategy } = require('openid-client');
const meshRoot = path.dirname(require.resolve('meshcentral/package.json'));
const currentSource = await readFile(path.join(meshRoot, 'webserver.js'));
const sha256 = value => createHash('sha256').update(value).digest('hex');
// Reconstruct only an exact, reviewed AD source in memory. Do not edit the installed package.
const installedSource = sha256(currentSource) === MESH_AD_PATCH.patchedSha256 ? restoreGoogleOidcSource(currentSource) : currentSource;
const installedHash = sha256(installedSource);
assert.ok([MESH_OIDC_PATCH.originalSha256, MESH_OIDC_PATCH.patchedSha256].includes(installedHash));
const patchModule = await readFile(new URL('../scripts/abit-mesh-oidc-patch.mjs', import.meta.url), 'utf8');
// Read exact reviewed snippets only to reconstruct a fixture after installation.
const snippets = vm.runInNewContext(patchModule.slice(patchModule.indexOf('const GOOGLE_IDENTITY'), patchModule.indexOf('export class MeshOidcPatchError')) +
  ';({GOOGLE_IDENTITY,START_BEFORE,START_AFTER,OPTIONS_BEFORE,OPTIONS_AFTER,PROFILE_BEFORE,PROFILE_AFTER})');
const crlf = value => value.replace(/\r?\n/g, '\r\n');
const originalSource = installedHash === MESH_OIDC_PATCH.originalSha256 ? installedSource : Buffer.from(installedSource.toString('utf8')
  .replace("'use strict';" + crlf(snippets.GOOGLE_IDENTITY), "'use strict';")
  .replace(crlf(snippets.START_AFTER), crlf(snippets.START_BEFORE))
  .replace(crlf(snippets.OPTIONS_AFTER), crlf(snippets.OPTIONS_BEFORE))
  .replace(crlf(snippets.PROFILE_AFTER), snippets.PROFILE_BEFORE));
assert.equal(sha256(originalSource), MESH_OIDC_PATCH.originalSha256);
const patchedSource = patchMeshOidcSource(originalSource), patched = patchedSource.toString('utf8');
const identityStart = patched.indexOf('function GetAbitGoogleOidcUser(');
const identityEnd = patched.indexOf('// SerialTunnel object', identityStart);
const googleUser = vm.runInNewContext(patched.slice(identityStart, identityEnd) + ';GetAbitGoogleOidcUser');
const claims = overrides => ({ iss: 'https://accounts.google.com', sub: '123456789012345678901', email: 'fixture@example.invalid', email_verified: true, name: 'Synthetic Google user', ...overrides });
const tokens = value => ({ claims: () => value });
function errorCode(expected) { return error => error.code === expected; }
async function fixture(t, source = originalSource) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'abit-google-patch-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(path.join(directory, 'package.json'), JSON.stringify({ name: 'meshcentral', version: '1.3.2' }));
  await writeFile(path.join(directory, 'webserver.js'), source);
  return directory;
}

test('exact pinned source patch is idempotent, syntactically valid, and rejects unknown bytes', () => {
  assert.equal(sha256(patchedSource), MESH_OIDC_PATCH.patchedSha256);
  assert.deepEqual(patchMeshOidcSource(patchedSource), patchedSource);
  assert.doesNotThrow(() => new vm.Script(patched));
  for (const bytes of [Buffer.concat([originalSource, Buffer.from('\n// local edit')]), Buffer.from(originalSource.toString('utf8').replace(/\r\n/g, '\n'))]) {
    assert.throws(() => patchMeshOidcSource(bytes), errorCode('MESH_OIDC_PATCH_HASH'));
  }
  const mfa = text => text.slice(text.indexOf('obj.force2factorPending = function'), text.indexOf('obj.force2factorPending = function') + 1500);
  assert.equal(mfa(patched), mfa(originalSource.toString('utf8')));
});
test('read-only inspection blocks unpatched source; explicit fixture patch is atomic and repeatable', async t => {
  const directory = await fixture(t);
  assert.equal((await inspectOidcPatch({ meshRoot: directory })).state, 'unpatched');
  await assert.rejects(verifyOidcPatch({ meshRoot: directory }), errorCode('MESH_OIDC_PATCH_REQUIRED'));
  assert.equal((await applyOidcPatch({ meshRoot: directory })).changed, true);
  const before = await stat(path.join(directory, 'webserver.js'));
  assert.equal((await applyOidcPatch({ meshRoot: directory })).changed, false);
  assert.equal((await stat(path.join(directory, 'webserver.js'))).mtimeMs, before.mtimeMs);
  assert.deepEqual((await readdir(directory)).sort(), ['package.json', 'webserver.js']);
  assert.equal((await verifyOidcPatch({ meshRoot: directory })).sourceSha256, MESH_OIDC_PATCH.patchedSha256);
});
test('unknown package/source remains untouched without partial patch files', async t => {
  const changed = Buffer.concat([originalSource, Buffer.from('\r\n// preserve this')]);
  const directory = await fixture(t, changed);
  await assert.rejects(applyOidcPatch({ meshRoot: directory }), errorCode('MESH_OIDC_PATCH_HASH'));
  assert.deepEqual(await readFile(path.join(directory, 'webserver.js')), changed);
  await writeFile(path.join(directory, 'package.json'), JSON.stringify({ name: 'meshcentral', version: '1.3.3' }));
  await assert.rejects(applyOidcPatch({ meshRoot: directory }), errorCode('MESH_OIDC_PATCH_VERSION'));
  assert.deepEqual((await readdir(directory)).sort(), ['package.json', 'webserver.js']);
});
test('Google mapping binds verified issuer and subject without email-based linking or privileges', () => {
  const first = googleUser(tokens(claims()), { sub: claims().sub, name: 'Fixture' });
  assert.equal(first.sid, '~oidc:' + claims().sub);
  assert.equal(first.email_verified, true);
  assert.equal(first.strategy, 'oidc');
  assert.equal(first.preset, 'google');
  assert.equal(Object.hasOwn(first, 'siteadmin'), false);
  assert.equal(Object.hasOwn(first, 'groups'), false);
  const second = googleUser(tokens(claims({ sub: '987654321098765432109' })), null);
  assert.notEqual(second.sid, first.sid);
  assert.equal(second.email, first.email);
  const renamed = googleUser(tokens(claims({ email: 'changed@example.invalid' })), null);
  assert.equal(renamed.sid, first.sid);
});
test('missing, unverified, mismatched or unsafe Google claims fail without generic fallback', () => {
  for (const override of [
    { iss: 'https://issuer.example.invalid' }, { iss: 'accounts.google.com' }, { sub: undefined },
    { sub: '' }, { sub: 'unsafe/subject' }, { sub: 'a'.repeat(256) }, { email_verified: false },
    { email_verified: 'true' }, { email_verified: undefined }, { email: 'invalid' },
    { email: 'bad\n@example.invalid' }, { email: 'bad\0@example.invalid' }, { sub: 'unexpected.subject' }, { email: 'x'.repeat(321) + '@example.invalid' }
  ]) assert.equal(googleUser(tokens(claims(override)), null), null);
  assert.equal(googleUser(tokens(claims()), { sub: 'different-subject' }), null);
  assert.equal(googleUser({ claims() { throw new Error('synthetic token parsing failure'); } }, null), null);
  assert.equal(googleUser(null, { email: 'fixture@example.invalid', email_verified: true }), null);
  assert.ok(patched.indexOf("return done(null, googleUser);") < patched.indexOf('// If profile is null/undefined or roles are requested'));
});
test('native start supplies a fresh cryptographic nonce and chooser for each Google request', () => {
  const values = [];
  const domain = { id: 'console', authstrategies: { oidc: { custom: { preset: 'google' } } },
    passport: { authenticate(name, options) { values.push({ name, options }); return () => {}; } } };
  let handler;
  const context = { authURL: '/console/auth-oidc', getDomain: () => domain, obj: { crypto: { randomBytes }, app: { get(_url, value) { handler = value; } } } };
  vm.runInNewContext(snippets.START_AFTER, context);
  handler({}, {}, () => {}); handler({}, {}, () => {});
  assert.equal(values[0].name, 'oidc-console');
  assert.equal(values[0].options.prompt, 'select_account');
  assert.match(values[0].options.nonce, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(values[0].options.nonce, values[1].options.nonce);
});
function strategyOptions() {
  const source = snippets.OPTIONS_AFTER.slice(0, snippets.OPTIONS_AFTER.indexOf('            // Create client'));
  const context = { preset: 'google', issuer: { issuer: 'https://accounts.google.com' }, strategy: { options: { usePKCE: false, params: { scope: 'unapproved', login_hint: 'old@example.invalid' } } } };
  vm.runInNewContext(source, context);
  assert.equal(context.strategy.options.usePKCE, 'S256');
  assert.equal(context.strategy.options.params.scope, 'openid profile email');
  assert.equal(context.strategy.options.params.prompt, 'select_account');
  assert.equal(context.strategy.options.params.response_type, 'code');
  assert.equal(Object.hasOwn(context.strategy.options.params, 'login_hint'), false);
  assert.throws(() => vm.runInNewContext(source, { ...context, issuer: { issuer: 'https://wrong.example.invalid' } }), /ABIT_GOOGLE_ISSUER_INVALID/);
  return context.strategy.options;
}
function runPassport(strategy, req, options = {}) {
  return new Promise(resolve => {
    const timeout = setTimeout(() => resolve({ type: 'timeout' }), 5000);
    const finish = value => { clearTimeout(timeout); resolve(value); };
    strategy.redirect = url => finish({ type: 'redirect', url });
    strategy.success = user => finish({ type: 'success', user });
    strategy.fail = () => finish({ type: 'fail' });
    strategy.error = () => finish({ type: 'error' });
    strategy.authenticate(req, options);
  });
}
test('pinned native OIDC performs real state/S256/nonce/token validation and consumes callback state', async t => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'fixture-key', alg: 'RS256', use: 'sig' };
  let tokenRequest, activeNonce, override = {}, tokenCalls = 0;
  const clientId = '123-fixture.apps.googleusercontent.com';
  function jwt(value) {
    const header = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'fixture-key' })).toString('base64url');
    const body = Buffer.from(JSON.stringify(value)).toString('base64url');
    const data = header + '.' + body;
    const signature = sign('RSA-SHA256', Buffer.from(data), privateKey);
    if (override.badSignature) signature.fill(0);
    return data + '.' + signature.toString('base64url');
  }
  const server = createServer(async (req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/jwks') return res.end(JSON.stringify({ keys: [jwk] }));
    if (req.url === '/userinfo') return res.end(JSON.stringify(claims({ sub: override.userinfoSub || claims().sub })));
    if (req.url !== '/token') { res.statusCode = 404; return res.end('{}'); }
    tokenCalls++;
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    tokenRequest = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
    const now = Math.floor(Date.now() / 1000);
    const tokenClaims = { ...claims(), aud: clientId, iat: now, exp: now + 60, nonce: activeNonce, ...override };
    delete tokenClaims.userinfoSub;
    return res.end(JSON.stringify({ token_type: 'Bearer', access_token: 'synthetic-access-token', id_token: jwt(tokenClaims) }));
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  t.after(() => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)); });
  const base = 'http://127.0.0.1:' + server.address().port;
  const issuer = new Issuer({ issuer: 'https://accounts.google.com', authorization_endpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
    token_endpoint: base + '/token', userinfo_endpoint: base + '/userinfo', jwks_uri: base + '/jwks', code_challenge_methods_supported: ['S256'] });
  const client = new issuer.Client({ client_id: clientId, client_secret: 'synthetic-client-secret', redirect_uris: ['https://mcp.abit.ai/console/auth-oidc-callback'], response_types: ['code'] });
  function makeStrategy() {
    return new Strategy({ ...strategyOptions(), client, sessionKey: 'oidc-console' }, function(tokenSet, profile, done) {
      const user = googleUser(tokenSet, profile); return user ? done(null, user) : done(null, false);
    });
  }
  for (const mode of ['valid', 'wrong-state', 'wrong-nonce', 'wrong-issuer', 'wrong-audience', 'wrong-signature', 'expired-token', 'unverified-email', 'userinfo-sub-mismatch']) {
    await t.test(mode, async () => {
      override = {};
      activeNonce = randomBytes(32).toString('base64url');
      const session = {};
      const started = await runPassport(makeStrategy(), { method: 'GET', url: '/console/auth-oidc', session }, { nonce: activeNonce, prompt: 'select_account' });
      assert.equal(started.type, 'redirect');
      const url = new URL(started.url);
      assert.equal(url.origin, 'https://accounts.google.com');
      assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
      assert.equal(url.searchParams.get('nonce'), activeNonce);
      assert.equal(url.searchParams.get('prompt'), 'select_account');
      assert.equal(url.searchParams.get('scope'), 'openid profile email');
      const challenge = url.searchParams.get('code_challenge'), state = url.searchParams.get('state');
      assert.ok(state && state.length >= 32);
      if (mode === 'wrong-nonce') override.nonce = 'wrong-synthetic-nonce';
      if (mode === 'wrong-issuer') override.iss = 'https://issuer.example.invalid';
      if (mode === 'wrong-audience') override.aud = 'another-client';
      if (mode === 'wrong-signature') override.badSignature = true;
      if (mode === 'expired-token') override.exp = Math.floor(Date.now() / 1000) - 3600;
      if (mode === 'unverified-email') override.email_verified = false;
      if (mode === 'userinfo-sub-mismatch') override.userinfoSub = 'different-subject';
      const beforeCalls = tokenCalls;
      const callback = { method: 'GET', url: '/console/auth-oidc-callback?code=synthetic-code&state=' + encodeURIComponent(mode === 'wrong-state' ? 'wrong-state' : state), session };
      const completed = await runPassport(makeStrategy(), callback);
      assert.notEqual(completed.type, 'timeout');
      assert.equal(completed.type === 'success', mode === 'valid');
      if (mode === 'wrong-state') assert.equal(tokenCalls, beforeCalls);
      if (mode === 'valid') {
        assert.equal(sha256(Buffer.from(tokenRequest.get('code_verifier'))), Buffer.from(challenge, 'base64url').toString('hex'));
        assert.equal(completed.user.sid, '~oidc:' + claims().sub);
      }
      assert.equal(Object.hasOwn(session, 'oidc-console'), false);
      const replay = await runPassport(makeStrategy(), callback);
      assert.notEqual(replay.type, 'success');
      assert.notEqual(replay.type, 'timeout');
    });
  }
});
test('fixture tests leave installed upstream bytes untouched', async () => {
  assert.equal(sha256(await readFile(path.join(meshRoot, 'webserver.js'))), sha256(currentSource));
});
