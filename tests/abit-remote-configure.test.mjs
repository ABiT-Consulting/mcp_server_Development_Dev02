import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildReleasePlan, writeReleasePlan } from '../scripts/abit-remote-configure.mjs';
import { ensurePrivateDirectory } from '../src/abit-private-runtime.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const script = path.join(repository, 'scripts/abit-remote-configure.mjs');
// Synthetic OAuth registration only. No request is made to Google.
const clientId = '123456789012-abitSyntheticFixture.apps.googleusercontent.com';
const clientSecret = 'SyntheticGoogleClientSecret-OnlyForLocalTests';
const environment = { ABIT_GOOGLE_CLIENT_ID: clientId, ABIT_GOOGLE_CLIENT_SECRET: clientSecret };

function cleanEnvironment(extra = {}) {
  const result = { ...process.env };
  delete result.ABIT_GOOGLE_CLIENT_ID;
  delete result.ABIT_GOOGLE_CLIENT_SECRET;
  return { ...result, ...extra };
}
function privateFixture(t) {
  const directory = mkdtempSync(path.join(repository, '.runtime', 'abit-configure-test-'));
  ensurePrivateDirectory(directory);
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}
function noCredentialOutput(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  assert.ok(!text.includes(clientId), 'Google client ID must not appear in diagnostic output');
  assert.ok(!text.includes(clientSecret), 'Google client secret must not appear in diagnostic output');
}
function run(args, env = cleanEnvironment()) {
  return spawnSync(process.execPath, [...args], {
    cwd: repository, env, encoding: 'utf8', timeout: 15000, windowsHide: true
  });
}

test('Google credentials never enable federation without explicit opt-in', () => {
  const original = buildReleasePlan({}, {});
  for (const env of [environment, { ABIT_GOOGLE_CLIENT_ID: clientId }, { ABIT_GOOGLE_CLIENT_SECRET: clientSecret }]) {
    const plan = buildReleasePlan({}, env);
    assert.deepEqual(plan.meshConfig, original.meshConfig);
    assert.deepEqual(plan.gatewayEnv, original.gatewayEnv);
    assert.equal(plan.googleOidcConfigured, false);
    assert.equal(plan.googleOidc, null);
    assert.equal(plan.meshConfig.domains.console.authStrategies, undefined);
    assert.equal(plan.gatewayEnv.ABIT_GOOGLE_CLIENT_ID, undefined);
  }
});

test('Google opt-in requires a complete valid private environment pair', () => {
  const invalid = [
    {},
    { ABIT_GOOGLE_CLIENT_ID: clientId },
    { ABIT_GOOGLE_CLIENT_SECRET: clientSecret },
    { ...environment, ABIT_GOOGLE_CLIENT_ID: 'wrong-client.invalid' },
    { ...environment, ABIT_GOOGLE_CLIENT_ID: clientId + '.evil.invalid' },
    { ...environment, ABIT_GOOGLE_CLIENT_ID: '123-' + 'x'.repeat(256) + '.apps.googleusercontent.com' },
    { ...environment, ABIT_GOOGLE_CLIENT_SECRET: '' },
    { ...environment, ABIT_GOOGLE_CLIENT_SECRET: 'space is not allowed' },
    { ...environment, ABIT_GOOGLE_CLIENT_SECRET: 'line\nbreak' },
    { ...environment, ABIT_GOOGLE_CLIENT_SECRET: 'x'.repeat(4097) }
  ];
  for (const env of invalid) {
    assert.throws(() => buildReleasePlan({ googleOidc: true }, env), error => {
      assert.match(error.message, /requires valid ABIT_GOOGLE_CLIENT_ID and ABIT_GOOGLE_CLIENT_SECRET/);
      noCredentialOutput(error.message);
      return true;
    });
  }
  assert.throws(() => buildReleasePlan({ googleOidc: 'true' }, environment), /explicit boolean opt-in/);
});

test('Google strategy matches the approved preset without widening password signup, MFA or grants', () => {
  const plan = buildReleasePlan({ googleOidc: true }, environment);
  assert.deepEqual(plan.meshConfig.domains.console.authStrategies, {
    oidc: {
      client: { client_id: clientId, client_secret: clientSecret, redirect_uri: 'https://mcp.abit.ai/console/auth-oidc-callback' },
      custom: { preset: 'google' }, newAccounts: true, newAccountsRights: []
    }
  });
  assert.equal(plan.meshConfig.domains[''].newAccounts, false);
  assert.equal(plan.meshConfig.domains.console.newAccounts, false);
  assert.deepEqual(plan.meshConfig.domains.console.passwordRequirements,
    { min: 12, max: 128, upper: 1, lower: 1, numeric: 1, nonalpha: 1, force2factor: true });
  assert.equal(plan.gatewayEnv.ABIT_GOOGLE_CLIENT_ID, clientId);
  assert.equal(Object.hasOwn(plan.gatewayEnv, 'ABIT_GOOGLE_CLIENT_SECRET'), false);
  assert.equal(plan.googleOidcConfigured, true);
  assert.deepEqual(plan.googleOidc, {
    issuer: 'https://accounts.google.com', redirectUri: 'https://mcp.abit.ai/console/auth-oidc-callback',
    scopes: ['openid', 'profile', 'email']
  });
  noCredentialOutput(plan.googleOidc);
});

test('Google callback stays bound to the configured origin and separate from ChatGPT allowlists', () => {
  const callback = 'https://chatgpt.com/connector/oauth/fixtureConnection42';
  const plan = buildReleasePlan({
    publicUrl: 'https://staging.abit.ai', googleOidc: true, oauthRedirects: [callback]
  }, environment);
  assert.equal(plan.meshConfig.domains.console.authStrategies.oidc.client.redirect_uri, 'https://staging.abit.ai/console/auth-oidc-callback');
  assert.deepEqual(JSON.parse(plan.gatewayEnv.ABIT_OAUTH_REDIRECT_URIS), [callback]);
  assert.equal(plan.callbacksConfigured, 1);
  const noChatGpt = buildReleasePlan({ googleOidc: true }, environment);
  assert.deepEqual(JSON.parse(noChatGpt.gatewayEnv.ABIT_OAUTH_REDIRECT_URIS), []);
  assert.equal(noChatGpt.requiresObservedCallback, true);
  const legacy = buildReleasePlan({ googleOidc: true }, { ...environment, ABIT_GOOGLE_CLIENT_ID: '123456789012.apps.googleusercontent.com' });
  assert.equal(legacy.googleOidcConfigured, true);
});

test('private writes retain Google secret only in Mesh config and refuse existing candidates', t => {
  const directory = privateFixture(t), output = path.join(directory, 'candidate');
  const plan = buildReleasePlan({ googleOidc: true, output }, environment);
  const result = writeReleasePlan(plan);
  assert.deepEqual(readdirSync(output).sort(), ['OPERATIONS.md', 'config.json', 'gateway.env', 'release-manifest.json']);
  const configText = readFileSync(path.join(output, 'config.json'), 'utf8');
  const config = JSON.parse(configText);
  assert.equal(config.domains.console.authStrategies.oidc.client.client_secret, clientSecret);
  const env = readFileSync(path.join(output, 'gateway.env'), 'utf8');
  assert.match(env, /ABIT_GOOGLE_CLIENT_ID=/);
  assert.ok(env.includes(clientId));
  assert.ok(!env.includes(clientSecret));
  for (const file of ['OPERATIONS.md', 'release-manifest.json']) noCredentialOutput(readFileSync(path.join(output, file), 'utf8'));
  const notes = readFileSync(path.join(output, 'OPERATIONS.md'), 'utf8');
  assert.match(notes, /optional dependencies included on Windows and Linux/);
  assert.match(notes, /abit-mesh-oidc-patch\.mjs --apply/);
  assert.match(notes, /abit-mesh-oidc-patch\.mjs --check/);
  const manifest = JSON.parse(readFileSync(path.join(output, 'release-manifest.json'), 'utf8'));
  assert.equal(manifest.googleOidcConfigured, true);
  assert.equal(manifest.googleOidc.redirectUri, plan.googleOidc.redirectUri);
  noCredentialOutput(result);
  if (process.platform !== 'win32') {
    assert.equal(statSync(output).mode & 0o777, 0o700);
    for (const file of result.files) assert.equal(statSync(path.join(output, file)).mode & 0o777, 0o600);
  }
  assert.throws(() => writeReleasePlan(plan), /nonempty candidate directory/);
  assert.equal(readFileSync(path.join(output, 'config.json'), 'utf8'), configText);
});

test('CLI accepts a private Node env file and previews without writing or printing credentials', t => {
  const directory = privateFixture(t), credentialFile = path.join(directory, 'google.env'), output = path.join(directory, 'preview-only');
  writeFileSync(credentialFile, 'ABIT_GOOGLE_CLIENT_ID=' + clientId + '\nABIT_GOOGLE_CLIENT_SECRET=' + clientSecret + '\n', { mode: 0o600, flag: 'wx' });
  ensurePrivateDirectory(directory);
  const result = run(['--env-file=' + credentialFile, script, '--google-oidc', '--output', output]);
  assert.equal(result.status, 0, result.stderr);
  const metadata = JSON.parse(result.stdout);
  assert.equal(metadata.writesPerformed, false);
  assert.equal(metadata.googleOidcConfigured, true);
  assert.equal(metadata.googleOidc.redirectUri, 'https://mcp.abit.ai/console/auth-oidc-callback');
  assert.equal(existsSync(output), false);
  noCredentialOutput(result.stdout + result.stderr);
});

test('CLI failures and unsupported plaintext credential arguments reveal no credential values', () => {
  const missing = run([script, '--google-oidc'], cleanEnvironment({ ABIT_GOOGLE_CLIENT_ID: clientId }));
  assert.equal(missing.status, 1);
  noCredentialOutput(missing.stdout + missing.stderr);
  assert.match(missing.stderr, /requires valid/);
  for (const [flag, value] of [['--google-client-id', clientId], ['--google-client-secret', clientSecret]]) {
    const rejected = run([script, '--google-oidc', flag, value], cleanEnvironment(environment));
    assert.equal(rejected.status, 1);
    assert.match(rejected.stderr, /Unknown configurator option/);
    noCredentialOutput(rejected.stdout + rejected.stderr);
  }
});

test('device pairing opt-in binds native admission and gateway to one private database',()=>{
  assert.throws(()=>buildReleasePlan({devicePairing:true},{}),/requires the reviewed Google, Entra or direct AD sign-in/);
  assert.throws(()=>buildReleasePlan({devicePairing:'true'},environment),/explicit boolean/);
  const disabled=buildReleasePlan({googleOidc:true},environment);
  assert.equal(disabled.gatewayEnv.ABIT_DEVICE_PAIRING_ENABLED,undefined);
  assert.equal(disabled.meshConfig.settings.abitDeviceAdmissionDatabase,undefined);
  const enabled=buildReleasePlan({googleOidc:true,devicePairing:true},environment);
  assert.equal(enabled.devicePairingConfigured,true);
  assert.equal(enabled.gatewayEnv.ABIT_DEVICE_PAIRING_ENABLED,'1');
  assert.equal(enabled.gatewayEnv.ABIT_MESH_CONFIG,path.join(enabled.output,'config.json'));
  assert.equal(enabled.meshConfig.settings.abitDeviceAdmissionDatabase,path.join(enabled.gatewayEnv.ABIT_RUNTIME_DIR,'auth.sqlite'));
});
