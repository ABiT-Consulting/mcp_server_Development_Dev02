import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { RemoteJobStore, redactOutput } from '../src/abit-remote-jobs.mjs';

function fixture(t, extra = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'abit-job-test-'));
  const options = { dbPath: path.join(dir, 'jobs.sqlite'), keyFile: path.join(dir, 'jobs.key'), ...extra };
  let store = new RemoteJobStore(options);
  t.after(() => { try { store.close(); } catch {} rmSync(dir, { recursive: true, force: true }); });
  return { get store() { return store; }, options, dir, restart() { store.close(); store = new RemoteJobStore(options); return store; } };
}
const request = overrides => ({ ownerId: 'user/test/owner', deviceId: 'node/test/device', requestId: 'logical-request-1', kind: 'shell', parameters: { command: 'printf hello', platform: 'linux' }, ...overrides });

test('duplicate logical submission returns same job and different parameters conflict', t => {
  const { store } = fixture(t);
  const first = store.create(request());
  assert.equal(first.created, true);
  const duplicate = store.create(request());
  assert.equal(duplicate.created, false);
  assert.equal(duplicate.job.jobId, first.job.jobId);
  assert.throws(() => store.create(request({ parameters: { command: 'different' } })), { code: 'REQUEST_CONFLICT' });
  assert.equal(store.list('user/test/owner').length, 1);
});
test('another account cannot retrieve parameters, output, audit or reuse a job ID', t => {
  const { store } = fixture(t);
  const { job } = store.create(request());
  store.transition('user/test/owner', job.jobId, 'running');
  store.transition('user/test/owner', job.jobId, 'completed', { exitCode: 0, output: 'private result' });
  assert.throws(() => store.get('user/test/other', job.jobId), { code: 'NOT_FOUND' });
  assert.throws(() => store.parameters('user/test/other', job.jobId), { code: 'NOT_FOUND' });
  assert.deepEqual(store.list('user/test/other'), []);
  assert.deepEqual(store.auditLog('user/test/other'), []);
  const other = store.create(request({ ownerId: 'user/test/other' }));
  assert.notEqual(other.job.jobId, job.jobId);
});
test('gateway restart preserves job ID but never requeues uncertain side effects', t => {
  const f = fixture(t);
  const { job } = f.store.create(request());
  f.store.transition('user/test/owner', job.jobId, 'running');
  const queued = f.store.create(request({ requestId: 'queued-before-crash' })).job;
  f.restart();
  assert.equal(f.store.get('user/test/owner', job.jobId).state, 'outcome_unknown');
  assert.equal(f.store.get('user/test/owner', queued.jobId).state, 'expired');
  assert.equal(f.store.create(request()).created, false);
  f.store.transition('user/test/owner', job.jobId, 'completed', { exitCode: 0, output: 'verified receipt' });
  assert.equal(f.store.get('user/test/owner', job.jobId).state, 'completed');
});
test('expired queue is not dispatched and terminal job cannot return to running', t => {
  let now = 1000;
  const { store } = fixture(t, { now: () => now });
  const { job } = store.create(request({ queueTtlMs: 10 }));
  now = 1011;
  const result = store.transition('user/test/owner', job.jobId, 'running');
  assert.equal(result.state, 'expired');
  assert.throws(() => store.transition('user/test/owner', job.jobId, 'running'), { code: 'TERMINAL_JOB' });
});
test('cancel request does not claim process termination', t => {
  const { store } = fixture(t);
  const { job } = store.create(request());
  store.transition('user/test/owner', job.jobId, 'running');
  const pending = store.transition('user/test/owner', job.jobId, 'cancel_requested');
  assert.equal(pending.terminal, false);
  assert.equal(pending.finishedAt, null);
  const ended = store.transition('user/test/owner', job.jobId, 'cancelled', { code: 'CANCELLED', exitCode: null });
  assert.equal(ended.terminal, true);
});
test('parameters and results are encrypted at rest and returned secrets are redacted', t => {
  const f = fixture(t);
  const rawSecret = 'very-private-command-value-827419';
  const { job } = f.store.create(request({ parameters: { command: rawSecret } }));
  f.store.transition('user/test/owner', job.jobId, 'running');
  f.store.transition('user/test/owner', job.jobId, 'completed', { output: 'password=do-not-display Authorization: Bearer secretcredentialvalue', meshCookie: 'do-not-display-cookie' });
  assert.equal(f.store.parameters('user/test/owner', job.jobId).command, rawSecret);
  const text = JSON.stringify(f.store.get('user/test/owner', job.jobId));
  assert.ok(!text.includes('do-not-display'));
  assert.ok(!text.includes('secretcredentialvalue'));
  assert.ok(text.includes('[REDACTED]'));
  for (const file of [f.options.dbPath, f.options.dbPath + '-wal']) {
    if (existsSync(file)) assert.ok(!readFileSync(file).includes(Buffer.from(rawSecret)));
  }
});
test('job status excludes command body while result is bounded', t => {
  const { store } = fixture(t, { maxResultBytes: 100 });
  const { job } = store.create(request());
  assert.ok(!JSON.stringify(store.list('user/test/owner')).includes('printf hello'));
  store.transition('user/test/owner', job.jobId, 'running');
  store.transition('user/test/owner', job.jobId, 'completed', { output: 'x'.repeat(300) });
  assert.equal(store.get('user/test/owner', job.jobId).result.code, 'RESULT_TOO_LARGE');
});
test('redaction preserves ordinary results but strips credential-shaped outputs', () => {
  assert.equal(redactOutput('exitCode=0 name=demo'), 'exitCode=0 name=demo');
  const text = redactOutput('https://user:password@example.test/ api_key="sensitive"\n-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----');
  assert.ok(!text.includes('sensitive'));
  assert.ok(!text.includes('user:password'));
  assert.ok(!text.includes('\nsecret\n'));
});
test('full Authorization and Cookie headers never leave a credential suffix', () => {
  const source = 'Authorization: Basic Zml4dHVyZTpmaXh0dXJl\r\nCookie: session=fixture-cookie-one; auth=fixture-cookie-two\r\nSet-Cookie: fixture-cookie-three; HttpOnly; Path=/\r\nProxy-Authorization: Negotiate fixture-proxy-credential\r\nX-Result: ordinary';
  const redacted = redactOutput(source);
  for (const value of ['Zml4dHVyZTpmaXh0dXJl', 'fixture-cookie-one', 'fixture-cookie-two', 'fixture-cookie-three', 'fixture-proxy-credential']) assert.ok(!redacted.includes(value), value);
  assert.match(redacted, /X-Result: ordinary/);
  assert.equal(redactOutput(redacted), redacted);
});
test('credential environment and config keys are redacted across key conventions', () => {
  const keys = ['AWS_SECRET_ACCESS_KEY','AWS_ACCESS_KEY_ID','OPENAI_API_KEY','GITHUB_TOKEN','npm_config_authToken','storageAccountKey','sshPrivateKey','DATABASE_PASSWORD','clientSecret','tokenPass','tokenUser','credentials'];
  for (const [index, key] of keys.entries()) {
    const secret = 'fixture-config-value-' + index;
    assert.ok(!redactOutput('export ' + key + '="' + secret + '"').includes(secret), key);
    assert.ok(!redactOutput(key + ': ' + secret).includes(secret), key);
  }
  assert.equal(redactOutput('token_type=Bearer tokenCount=12 name=fixture key=Tab'), 'token_type=Bearer tokenCount=12 name=fixture key=Tab');
});
test('database and other credential URLs redact userinfo and sensitive query values', () => {
  for (const scheme of ['postgres','postgresql','mongodb+srv','redis','amqp','mssql','https']) {
    const source = 'DATABASE_URL=' + scheme + '://fixture-user:fixture-uri-password@db.example.test/database?ssl=true';
    const redacted = redactOutput(source);
    assert.ok(!redacted.includes('fixture-user'), scheme);
    assert.ok(!redacted.includes('fixture-uri-password'), scheme);
    assert.match(redacted, /db\.example\.test/);
    assert.match(redacted, /ssl=true/);
  }
  const url = redactOutput('https://example.test/callback?access_token=fixture-query-token&code=fixture-code&name=ordinary');
  assert.ok(!url.includes('fixture-query-token'));assert.ok(!url.includes('fixture-code'));assert.match(url, /name=ordinary/);
});
test('JSON output remains parseable, preserves safe fields and retains unchanged formatting', () => {
  const source = JSON.stringify({ ok:true, apiKey:'fixture-json-api', secret:'fixture-json-secret', token:'fixture-json-token', headers:{Authorization:'Basic fixture-json-basic',Cookie:'one=fixture-json-cookie; two=fixture-json-cookie2'}, result:{text:'done',count:2}, output:JSON.stringify({clientSecret:'fixture-nested-secret',value:'ordinary'}) }, null, 2);
  const redacted = redactOutput(source);
  const parsed = JSON.parse(redacted);
  assert.equal(parsed.ok,true);assert.equal(parsed.result.text,'done');assert.equal(parsed.result.count,2);
  assert.equal(parsed.apiKey,'[REDACTED]');assert.equal(parsed.secret,'[REDACTED]');assert.equal(parsed.token,'[REDACTED]');
  assert.equal(parsed.headers.Authorization,'[REDACTED]');assert.equal(parsed.headers.Cookie,'[REDACTED]');
  assert.deepEqual(JSON.parse(parsed.output),{clientSecret:'[REDACTED]',value:'ordinary'});
  assert.ok(!redacted.includes('fixture-json-'));assert.ok(!redacted.includes('fixture-nested-secret'));
  const safe = ' {\n  "ok": true, "url": "https://example.test", "tokenCount": 12\n}\n';
  assert.equal(redactOutput(safe),safe);
});
test('stored results and audit objects redact sensitive keys using the same bounded traversal', t => {
  const {store}=fixture(t);
  const {job}=store.create(request());
  const value={apiKey:'fixture-object-api',secret:'fixture-object-secret',token:'fixture-object-token',nested:{AWS_SECRET_ACCESS_KEY:'fixture-object-aws',refreshToken:'fixture-object-refresh'},output:JSON.stringify({api_key:'fixture-output-api',ok:true})};
  store.transition('user/test/owner',job.jobId,'running');
  store.transition('user/test/owner',job.jobId,'completed',value);
  store.audit('user/test/owner',job.deviceId,job.jobId,'fixture.redaction',value);
  const result=store.get('user/test/owner',job.jobId).result;
  assert.equal(result.apiKey,'[REDACTED]');assert.equal(result.nested.AWS_SECRET_ACCESS_KEY,'[REDACTED]');
  assert.deepEqual(JSON.parse(result.output),{api_key:'[REDACTED]',ok:true});
  assert.ok(!JSON.stringify(result).includes('fixture-object-'));
  assert.ok(!JSON.stringify(store.auditLog('user/test/owner')).includes('fixture-object-'));
});
test('redaction bounds nested JSON and cannot create a prototype from untrusted keys', () => {
  let value={secret:'fixture-too-deep-secret'};
  for(let index=0;index<100;index++)value={child:value};
  const redacted=redactOutput(JSON.stringify(value));
  assert.ok(!redacted.includes('fixture-too-deep-secret'));
  assert.match(redacted,/MAX DEPTH/);
  assert.doesNotThrow(()=>JSON.parse(redacted));
  const parsed=JSON.parse(redactOutput('{"__proto__":{"apiKey":"fixture-prototype-secret"},"ok":true}'));
  assert.equal(Object.hasOwn(parsed,'__proto__'),true);
  assert.equal(parsed.__proto__.apiKey,'[REDACTED]');
  assert.equal({}.apiKey,undefined);
});
