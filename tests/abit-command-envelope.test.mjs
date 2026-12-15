import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { exec } from 'node:child_process';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';

const { buildCommandEnvelope } = await import(process.env.ABIT_ENVELOPE_MODULE_PATH ? pathToFileURL(process.env.ABIT_ENVELOPE_MODULE_PATH).href : new URL('../src/abit-command-envelope.mjs', import.meta.url).href);
const execute = promisify(exec);
const isWindows = process.platform === 'win32';
const shell = isWindows ? 'powershell' : 'bash';
const executableShell = isWindows ? 'powershell.exe' : '/bin/bash';
const terminal = new Set(['completed', 'failed', 'timed_out', 'cancelled', 'rejected']);
const runtimeRoot = path.resolve(process.env.ABIT_TEST_RUNTIME_ROOT || path.join(process.cwd(), '.runtime', 'temp'));
const cleanups = new Map();
const cleanup = (root, fn) => cleanups.get(root).push(fn);

async function fixture(t) {
  await fs.mkdir(runtimeRoot, { recursive: true });
  const root = await fs.mkdtemp(path.join(runtimeRoot, 'abit-envelope-'));
  cleanups.set(root, []);
  t.after(async () => { for (const fn of cleanups.get(root).reverse()) await fn(); cleanups.delete(root); await fs.rm(root, { recursive: true, force: true }); });
  return root;
}
function nodeCommand(source) {
  const encoded = Buffer.from(source).toString('base64');
  return `${isWindows ? 'node.exe' : 'node'} -e "eval(Buffer.from('${encoded}','base64').toString('utf8'))"${isWindows ? '; exit $LASTEXITCODE' : ''}`;
}
function envelope(root, jobId, source, options = {}) {
  return buildCommandEnvelope({ jobId, command: nodeCommand(source), shell, platform: process.platform, journalDirectory: root, timeoutMs: 10000, ...options });
}
async function run(envelope, key = 'command') {
  const { stdout, stderr } = await execute(envelope[key], { shell: executableShell, timeout: 20000, maxBuffer: 3 * 1048576, windowsHide: true });
  return envelope.parse(stdout + stderr);
}
async function result(envelope, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  let current;
  while (Date.now() < deadline) {
    current = await run(envelope, 'statusCommand');
    if (terminal.has(current.status)) return current;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw new Error(`Receipt did not complete: ${JSON.stringify(current)}`);
}
async function prepare(job, upload = true) {
  const { stdout, stderr } = await execute(job.prepareCommand, { shell: executableShell, timeout: 30000, maxBuffer: 1048576, windowsHide: true });
  const prepared = job.parsePrepare(stdout + stderr);
  assert.equal(prepared.status, 'prepared', `Preparation must establish a private directory: ${JSON.stringify(prepared)}`);
  if (upload) for (const file of job.stagedFiles) {
    const target = prepared.files.find((entry) => entry.kind === file.kind);
    await fs.writeFile(target.path, file.content, { mode: 0o600 });
  }
  return prepared;
}

test('command runs on device and repeat returns the original durable result without re-execution', async (t) => {
  const root = await fixture(t);
  const counter = path.join(root, 'counter.txt');
  const job = envelope(root, 'once', `const fs=require('node:fs');fs.appendFileSync(${JSON.stringify(counter)},'1');console.log('verified-device-output');`);
  const accepted = await run(job);
  assert.equal(accepted.status, 'running');
  assert.equal(accepted.code, 'ACCEPTED');
  const first = await result(job);
  assert.equal(first.status, 'completed');
  assert.equal(first.exitCode, 0);
  assert.match(first.output, /verified-device-output/);
  const second = await run(job);
  assert.equal(second.status, 'completed');
  assert.equal(second.replayed, true);
  assert.equal(second.output, first.output);
  assert.equal(await fs.readFile(counter, 'utf8'), '1');
  assert.equal(JSON.parse(await fs.readFile(job.receiptPath, 'utf8')).status, 'completed');
});

test('status and cancellation of a missing job never execute its command', async (t) => {
  const root = await fixture(t);
  const marker = path.join(root, 'should-not-exist.txt');
  const job = envelope(root, 'not-started', `require('node:fs').writeFileSync(${JSON.stringify(marker)},'bad');`);
  assert.equal((await run(job, 'statusCommand')).code, 'NOT_FOUND');
  assert.equal((await run(job, 'cancelCommand')).code, 'NOT_FOUND');
  await assert.rejects(fs.access(marker));
  await assert.rejects(fs.access(job.receiptPath));
});

test('job ID conflict cannot execute a different command', async (t) => {
  const root = await fixture(t);
  const first = envelope(root, 'same-id', 'console.log("first")');
  await run(first);
  await result(first);
  const marker = path.join(root, 'conflict.txt');
  const conflict = envelope(root, 'same-id', `require('node:fs').writeFileSync(${JSON.stringify(marker)},'bad');`);
  assert.equal((await run(conflict)).code, 'JOB_CONFLICT');
  await assert.rejects(fs.access(marker));
});

test('interrupted receipt is unknown and never replayed', async (t) => {
  const root = await fixture(t);
  const marker = path.join(root, 'interrupted.txt');
  const job = envelope(root, 'interrupted', `require('node:fs').writeFileSync(${JSON.stringify(marker)},'bad');`);
  await fs.writeFile(job.receiptPath, JSON.stringify({ schema: 1, jobId: 'interrupted', requestHash: job.requestHash, status: 'running', code: 'RUNNING', workerId: 'stale-worker', startedAt: '2020-01-01T00:00:00Z' }));
  const lookup = await run(job, 'statusCommand');
  assert.equal(lookup.status, 'outcome_unknown');
  assert.equal(lookup.code, 'INCOMPLETE_RECEIPT');
  assert.equal((await run(job)).status, 'outcome_unknown');
  await assert.rejects(fs.access(marker));
});

test('launcher returns while worker is running; independent status and cancel work and child is gone', async (t) => {
  const root = await fixture(t);
  const pidFile = path.join(root, 'child.pid');
  const job = envelope(root, 'cancel-live', `require('node:fs').writeFileSync(${JSON.stringify(pidFile)},String(process.pid));setInterval(()=>{},1000);`, { timeoutMs: 90000 });
  let childPid;
  cleanup(root, async () => {
    const cancellation = await run(job, 'cancelCommand');
    if (cancellation.code === 'NOT_FOUND') return;
    const finished = await result(job, 45000);
    assert.ok(terminal.has(finished.status), 'Cleanup must observe a terminal receipt before removing the journal');
    if (childPid) assert.throws(() => process.kill(childPid, 0), /ESRCH|not found/i);
  });
  const started = Date.now();
  const accepted = await run(job);
  assert.equal(accepted.status, 'running');
  assert.ok(Date.now() - started < 30000, 'Detached launcher must return while the 90-second child is still running');
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) { try { await fs.access(pidFile); break; } catch {} await new Promise((resolve) => setTimeout(resolve, 100)); }
  childPid = Number(await fs.readFile(pidFile, 'utf8'));
  const heartbeatPath = path.join(root, 'cancel-live.heartbeat');
  const readUntil = Date.now() + 5000;
  let heartbeatReads = 0;
  const heartbeatPublications = new Set();
  const invalidHeartbeats = [];
  while (Date.now() < readUntil) {
    try {
      const heartbeat = JSON.parse(await fs.readFile(heartbeatPath, 'utf8'));
      assert.equal(heartbeat.requestHash, job.requestHash);
      assert.equal(typeof heartbeat.workerId, 'string');
      assert.ok(Number.isFinite(heartbeat.at));
      heartbeatPublications.add(heartbeat.at);
    } catch (error) {
      if (invalidHeartbeats.length < 5) invalidHeartbeats.push({ code: error.code || error.name, message: error.message });
    }
    heartbeatReads++;
  }
  t.diagnostic(`${heartbeatReads} concurrent heartbeat reads observed ${heartbeatPublications.size} complete publications`);
  assert.ok(heartbeatReads >= 10 && heartbeatPublications.size >= 3, 'Independent reader must observe multiple heartbeat publications');
  assert.deepEqual(invalidHeartbeats, [], 'Live heartbeat publication must never expose truncated JSON to a concurrent reader');
  const liveStatus = await run(job, 'statusCommand');
  assert.equal(liveStatus.status, 'running', `Live child status must remain observable: ${JSON.stringify(liveStatus)}`);
  assert.equal((await run(job, 'cancelCommand')).status, 'cancel_requested');
  const cancelled = await result(job);
  assert.equal(cancelled.status, 'cancelled');
  assert.equal(cancelled.code, 'CANCELLED');
  assert.throws(() => process.kill(childPid, 0), /ESRCH|not found/i);
});

test('timeout finishes with timed_out and does not leave its child running', async (t) => {
  const root = await fixture(t);
  const pidFile = path.join(root, 'timeout.pid');
  const job = envelope(root, 'timeout', `require('node:fs').writeFileSync(${JSON.stringify(pidFile)},String(process.pid));setInterval(()=>{},1000);`, { timeoutMs: isWindows ? 5000 : 1000 });
  await run(job);
  const timedOut = await result(job);
  assert.equal(timedOut.status, 'timed_out');
  assert.equal(timedOut.code, 'TIMEOUT');
  const pid = Number(await fs.readFile(pidFile, 'utf8'));
  assert.throws(() => process.kill(pid, 0), /ESRCH|not found/i);
});

test('output is bounded, redacted and nonzero exit is not success', async (t) => {
  const root = await fixture(t);
  const job = envelope(root, 'bounded', `console.log('Authorization: Bearer TEST_NOT_A_REAL_SECRET_123456789');console.log('X'.repeat(4000));process.exitCode=7;`, { maxOutputBytes: 512 });
  await run(job);
  const completed = await result(job);
  assert.equal(completed.status, 'failed');
  assert.equal(completed.exitCode, 7);
  assert.equal(completed.outputTruncated, true);
  assert.ok(Buffer.byteLength(completed.output) <= 512);
  assert.ok(!completed.output.includes('TEST_NOT_A_REAL_SECRET'));
  assert.match(completed.output, /REDACTED/);
});

test('user text is encoded and transport output alone never means completion', () => {
  const text = "echo `x` $(not-a-real-command) \"quote\" 'single'\nsecond line";
  const job = buildCommandEnvelope({ jobId: 'quoting', command: text, platform: 'win32', shell: 'powershell', journalDirectory: '~/.abit-remote/jobs' });
  assert.ok(!job.command.includes(text));
  assert.ok(!job.command.includes('$(not-a-real-command)'));
  assert.equal(job.parse('Command sent successfully').status, 'outcome_unknown');
  assert.equal(job.parse('Command sent successfully').code, 'NO_RESULT');
  assert.throws(() => buildCommandEnvelope({ jobId: '../bad', command: 'echo hi', platform: 'linux' }), /jobId/);
  assert.throws(() => buildCommandEnvelope({ jobId: 'bad-shell', command: 'echo hi', platform: 'linux', shell: 'powershell' }), /Shell/);
  assert.throws(() => buildCommandEnvelope({ jobId: 'bad-root', command: 'echo hi', platform: 'linux', journalDirectory: 'relative/path' }), /journalDirectory/);
});

test('large commands select staging with bounded launch and self-contained reconciliation', () => {
  const job = buildCommandEnvelope({ jobId: 'large-auto', command: '/*' + 'X'.repeat(100000) + '*/', platform: 'win32', shell: 'node' });
  assert.equal(job.staged, true);
  for (const key of ['command', 'statusCommand', 'cancelCommand', 'prepareCommand']) assert.ok(job[key].length < 15000, key + ' must fit the Windows command transport');
  assert.equal(job.stagedFiles.length, 2);
  assert.ok(job.stagedFiles.every((file) => file.sha256 === createHash('sha256').update(file.content).digest('hex')));
  assert.equal(job.parsePrepare('Command sent').status, 'outcome_unknown');
  assert.throws(() => buildCommandEnvelope({ jobId: 'too-large', command: 'X'.repeat(2097153), platform: 'linux' }), /2 MiB/);
});

test('staging preparation is private, never executes the command, and hash mismatch fails closed', async (t) => {
  const root = await fixture(t);
  const marker = path.join(root, 'stage-side-effect.txt');
  const job = buildCommandEnvelope({ jobId: 'stage-verify', command: `require('node:fs').writeFileSync(${JSON.stringify(marker)},'bad')`, shell: 'node', platform: process.platform, journalDirectory: root, staged: true });
  const initial = await prepare(job, false);
  assert.ok(initial.files.every((file) => file.currentSha256 === null));
  if (!isWindows) assert.equal((await fs.stat(initial.directory)).mode & 0o077, 0);
  await assert.rejects(fs.access(marker));
  await assert.rejects(fs.access(job.receiptPath));
  assert.equal((await run(job)).code, 'STAGING_MISSING');
  assert.equal((await run(job, 'statusCommand')).code, 'NOT_FOUND');
  assert.equal((await run(job, 'cancelCommand')).code, 'NOT_FOUND');
  await prepare(job);
  const runtime = initial.files.find((file) => file.kind === 'runtime');
  await fs.appendFile(runtime.path, '\n/*untrusted alteration*/');
  assert.equal((await run(job)).code, 'STAGING_HASH_MISMATCH');
  await assert.rejects(fs.access(marker));
  await assert.rejects(fs.access(job.receiptPath));
  await prepare(job);
  const verified = await prepare(job, false);
  assert.ok(verified.files.every((file) => file.currentSha256 === file.sha256));
});

test('staged Node source writes a real 1 MiB file exactly once without command-line limits', async (t) => {
  const root = await fixture(t);
  const file = path.join(root, 'one-megabyte.bin');
  const counter = path.join(root, 'staged-counter.txt');
  const expected = Buffer.alloc(1048576, 0x61);
  const source = `const fs=require('node:fs');fs.appendFileSync(${JSON.stringify(counter)},'1');fs.writeFileSync(${JSON.stringify(file)},Buffer.from('${expected.toString('base64')}','base64'));console.log('large-write-verified');`;
  const job = buildCommandEnvelope({ jobId: 'large-node', command: source, shell: 'node', platform: process.platform, journalDirectory: root, staged: true, timeoutMs: 20000 });
  const prepared = await prepare(job);
  assert.equal((await run(job)).status, 'running');
  const done = await result(job);
  assert.equal(done.status, 'completed');
  assert.equal(done.exitCode, 0);
  assert.match(done.output, /large-write-verified/);
  assert.deepEqual(await fs.readFile(file), expected);
  assert.equal((await run(job)).status, 'completed');
  assert.equal(await fs.readFile(counter, 'utf8'), '1');
  await fs.rm(prepared.directory, { recursive: true, force: true });
  const reconciled = await run(job, 'statusCommand');
  assert.equal(reconciled.status, 'completed', 'Receipt reconciliation must survive staging cleanup');
  assert.equal((await run(job, 'cancelCommand')).status, 'completed');
});

test('staged detached worker can be cancelled independently and leaves no live child', async (t) => {
  const root = await fixture(t);
  const pidFile = path.join(root, 'staged-child.pid');
  const job = buildCommandEnvelope({ jobId: 'staged-cancel', command: `require('node:fs').writeFileSync(${JSON.stringify(pidFile)},String(process.pid));setInterval(()=>{},1000);`, shell: 'node', platform: process.platform, journalDirectory: root, staged: true, timeoutMs: 90000 });
  cleanup(root, async () => { try { await run(job, 'cancelCommand'); await result(job); } catch {} });
  await prepare(job);
  const start = Date.now();
  assert.equal((await run(job)).status, 'running');
  assert.ok(Date.now() - start < 30000);
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) { try { await fs.access(pidFile); break; } catch {} await new Promise((resolve) => setTimeout(resolve, 100)); }
  const pid = Number(await fs.readFile(pidFile, 'utf8'));
  assert.equal((await run(job, 'statusCommand')).status, 'running');
  assert.equal((await run(job, 'cancelCommand')).status, 'cancel_requested');
  assert.equal((await result(job)).status, 'cancelled');
  assert.throws(() => process.kill(pid, 0), /ESRCH|not found/i);
});

test('staged native shell executes source beyond the command-line limit', async (t) => {
  const root = await fixture(t);
  const command = isWindows ? '<#' + 'X'.repeat(100000) + '#>\nWrite-Output "native-staged-proof"\nexit 0' : '#' + 'X'.repeat(100000) + '\nprintf "native-staged-proof\\n"\nexit 0';
  const job = buildCommandEnvelope({ jobId: 'native-staged', command, shell, platform: process.platform, journalDirectory: root, staged: true, timeoutMs: 20000 });
  await prepare(job);
  assert.equal((await run(job)).status, 'running');
  const completed = await result(job);
  assert.equal(completed.status, 'completed', JSON.stringify(completed));
  assert.match(completed.output, /native-staged-proof/);
});

test('staged Windows cmd preserves exact script path and exit status', { skip: !isWindows }, async (t) => {
  const root = await fixture(t);
  const journalDirectory = path.join(root, 'cmd space & (proof)');
  const job = buildCommandEnvelope({ jobId: 'cmd-staged', command: '@echo off\r\necho cmd-staged-proof\r\nexit /b 7\r\n', shell: 'cmd', platform: process.platform, journalDirectory, staged: true });
  await prepare(job);
  assert.equal((await run(job)).status, 'running');
  const completed = await result(job);
  assert.equal(completed.status, 'failed');
  assert.equal(completed.exitCode, 7, JSON.stringify(completed));
  assert.match(completed.output, /cmd-staged-proof/);
});


for (const exitCode of [0, 7]) {
  test('an exited command with inherited descendant pipes drains within a bound and preserves exit ' + exitCode, async (t) => {
    const root = await fixture(t);
    const pidFile = path.join(root, 'pipe-holder.pid');
    const stopFile = path.join(root, 'pipe-holder.stop');
    const descendantSource = [
      "const fs=require('node:fs');",
      "setInterval(()=>{if(fs.existsSync(" + JSON.stringify(stopFile) + "))process.exit(0);},50);",
      "setTimeout(()=>process.exit(0),60000);",
    ].join('');
    const source = [
      "const fs=require('node:fs');",
      "const child=require('node:child_process').spawn(process.execPath,['-e'," + JSON.stringify(descendantSource) + "],{detached:true,windowsHide:true,stdio:['ignore',1,2]});",
      "fs.writeFileSync(" + JSON.stringify(pidFile) + ",String(child.pid));",
      "child.unref();fs.writeSync(1,'launcher-output\\n');process.exit(" + exitCode + ");",
    ].join('');
    const job = buildCommandEnvelope({
      jobId: 'inherited-pipes-' + exitCode,
      command: source, shell: 'node', platform: process.platform,
      journalDirectory: root, timeoutMs: 15000, staged: exitCode === 7,
    });
    cleanup(root, async () => {
      await fs.writeFile(stopFile, 'stop');
      const current = await run(job, 'cancelCommand');
      if (current.code !== 'NOT_FOUND') await result(job);
      let pid;
      try { pid = Number(await fs.readFile(pidFile, 'utf8')); } catch { return; }
      const deadline = Date.now() + 7000;
      while (Date.now() < deadline) {
        try { process.kill(pid, 0); } catch (error) { if (error.code === 'ESRCH') return; throw error; }
        await new Promise(resolve => setTimeout(resolve, 50));
      }
      assert.fail('Owned pipe-holder process did not exit during cleanup');
    });
    if (job.staged) await prepare(job);
    const started = Date.now();
    assert.equal((await run(job)).status, 'running');
    const completed = await result(job, 12000);
    assert.equal(completed.status, exitCode === 0 ? 'completed' : 'failed');
    assert.equal(completed.code, exitCode === 0 ? 'OK' : 'COMMAND_EXIT_NONZERO');
    assert.equal(completed.exitCode, exitCode);
    assert.equal(completed.outputDrainTimedOut, true);
    assert.equal(completed.outputTruncated, true, 'Unclosed descendant output must be reported as incomplete');
    assert.match(completed.output, /launcher-output/);
    const deviceElapsed = Date.parse(completed.finishedAt) - Date.parse(completed.startedAt);
    t.diagnostic('Device receipt completed after ' + deviceElapsed + 'ms; external PowerShell observation took ' + (Date.now() - started) + 'ms');
    assert.ok(deviceElapsed >= 0 && deviceElapsed < 15000, 'Known launcher exit must finish before its timeout without waiting for the descendant');
    const descendantPid = Number(await fs.readFile(pidFile, 'utf8'));
    assert.doesNotThrow(() => process.kill(descendantPid, 0), 'Finishing the launcher must not terminate an intentional background process');
    const replay = await run(job);
    assert.equal(replay.status, completed.status);
    assert.equal(replay.replayed, true);
    assert.equal(replay.outputDrainTimedOut, true);
  });
}
