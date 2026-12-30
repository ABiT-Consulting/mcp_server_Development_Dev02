import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { exec, execFile } from 'node:child_process';
import { ensurePrivateDirectory } from '../src/abit-private-runtime.mjs';
import { promisify } from 'node:util';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';

const { buildCommandEnvelope, renderDeviceNodeCommand } = await import(process.env.ABIT_ENVELOPE_MODULE_PATH ? pathToFileURL(process.env.ABIT_ENVELOPE_MODULE_PATH).href : new URL('../src/abit-command-envelope.mjs', import.meta.url).href);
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
    t.diagnostic('Device receipt completed after ' + deviceElapsed + 'ms; external shell observation took ' + (Date.now() - started) + 'ms');
    assert.ok(deviceElapsed >= 0 && deviceElapsed < 15000, 'Known launcher exit must finish before its timeout without waiting for the descendant');
    const descendantPid = Number(await fs.readFile(pidFile, 'utf8'));
    assert.doesNotThrow(() => process.kill(descendantPid, 0), 'Finishing the launcher must not terminate an intentional background process');
    const replay = await run(job);
    assert.equal(replay.status, completed.status);
    assert.equal(replay.replayed, true);
    assert.equal(replay.outputDrainTimedOut, true);
  });
}


// Runtime resolution tests own only temporary files and child-process environment.
// They never install a runtime, edit machine PATH, or restart a device agent.
const executeFile = promisify(execFile);
function runtimeEnvironment(programFiles, lookupPath, extra = {}) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !['PATH','PROGRAMFILES','PROGRAMW6432','NODE_OPTIONS','NODE_PATH'].includes(key.toUpperCase())));
  if (isWindows) Object.assign(env, { ProgramW6432: programFiles, ProgramFiles: programFiles, Path: lookupPath });
  else env.PATH = lookupPath;
  return { ...env, ...extra };
}
async function runtimeShellCommand(command, env) {
  const executable = isWindows ? path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe') : '/bin/bash';
  const parameters = isWindows ? ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(command, 'utf16le').toString('base64')] : ['--noprofile', '--norc', '-c', command];
  const result = await executeFile(executable, parameters, { env, cwd: process.cwd(), timeout: 30000, maxBuffer: 1048576, windowsHide: true });
  assert.equal(result.stderr.trim(), '');
  return result.stdout.trim();
}
async function runtimeInvocation(args, env) {
  return runtimeShellCommand(renderDeviceNodeCommand({
    platform: process.platform, args,
    missingOutput: 'RUNTIME_MISSING', invalidOutput: 'RUNTIME_INVALID', unsupportedOutput: 'RUNTIME_UNSUPPORTED'
  }), env);
}
function runtimePayload(source, extra = []) {
  return ['--input-type=commonjs', '-e', "eval(Buffer.from('" + Buffer.from(source).toString('base64') + "','base64').toString('utf8'))", ...extra];
}

test('runtime resolution retains compatible PATH fallback and isolates inherited Node options', async t => {
  const root = await fixture(t), programFiles = path.join(root, 'No private runtime');
  const poison = path.join(root, 'poison.cjs'), marker = path.join(root, 'must-not-run');
  await fs.writeFile(poison, 'require("node:fs").writeFileSync(' + JSON.stringify(marker) + ',"bad");');
  const originalPath = process.env.Path ?? process.env.PATH;
  const env = runtimeEnvironment(programFiles, path.dirname(process.execPath), { NODE_OPTIONS: '--require=' + poison, NODE_PATH: root });
  const data = JSON.parse(await runtimeInvocation(runtimePayload('console.log(JSON.stringify({executable:process.execPath,version:process.version,options:process.env.NODE_OPTIONS||null,nodePath:process.env.NODE_PATH||null}));'), env));
  assert.equal(path.resolve(data.executable).toLowerCase(), path.resolve(process.execPath).toLowerCase());
  assert.equal(data.version, process.version);
  assert.equal(data.options, null);
  assert.equal(data.nodePath, null);
  assert.equal(process.env.Path ?? process.env.PATH, originalPath);
  await assert.rejects(fs.access(marker));
});

test('runtime resolution returns a bounded missing-runtime result before running payload', async t => {
  const root = await fixture(t), lookup = path.join(root, 'empty-path');
  await fs.mkdir(lookup);
  const result = await runtimeInvocation(runtimePayload('console.log("should-not-run")'), runtimeEnvironment(path.join(root, 'No private runtime'), lookup));
  assert.equal(result, 'RUNTIME_MISSING');
});

test('runtime resolution prefers protected private Windows Node and preserves literal arguments', { skip: !isWindows }, async t => {
  const root = await fixture(t), programFiles = path.join(root, "Program Files ' fixture");
  const runtime = path.join(programFiles, 'ABiT Remote', 'runtime'), node = path.join(runtime, 'node.exe');
  await fs.mkdir(runtime, { recursive: true });
  await fs.copyFile(process.execPath, node);
  ensurePrivateDirectory(root);
  const literal = "literal $(not-executed) 'single' & spaces";
  const env = runtimeEnvironment(programFiles, path.dirname(process.execPath));
  const data = JSON.parse(await runtimeInvocation(runtimePayload(
    "const cp=require('node:child_process');const next=cp.spawnSync('node.exe',['--input-type=commonjs','-p','process.execPath'],{encoding:'utf8',windowsHide:true});console.log(JSON.stringify({executable:process.execPath,version:process.version,literal:process.argv[1],child:next.stdout.trim(),childStatus:next.status}));",
    [literal]
  ), env));
  assert.equal(path.resolve(data.executable).toLowerCase(), node.toLowerCase());
  assert.equal(data.version, process.version);
  assert.equal(data.literal, literal);
  assert.equal(data.childStatus, 0);
  assert.equal(path.resolve(data.child).toLowerCase(), node.toLowerCase());
});

test('runtime resolution refuses a partial or unusable private Windows runtime despite working PATH Node', { skip: !isWindows }, async t => {
  const root = await fixture(t), programFiles = path.join(root, 'Program Files');
  const runtime = path.join(programFiles, 'ABiT Remote', 'runtime');
  await fs.mkdir(runtime, { recursive: true });
  ensurePrivateDirectory(root);
  const env = runtimeEnvironment(programFiles, path.dirname(process.execPath));
  assert.equal(await runtimeInvocation(runtimePayload('console.log("should-not-run")'), env), 'RUNTIME_INVALID');
  await fs.writeFile(path.join(runtime, 'node.exe'), 'not an executable');
  ensurePrivateDirectory(root);
  assert.equal(await runtimeInvocation(runtimePayload('console.log("should-not-run")'), env), 'RUNTIME_INVALID');
});

test('runtime resolution rejects a linked private Windows directory without using fallback', { skip: !isWindows }, async t => {
  const root = await fixture(t), programFiles = path.join(root, 'Program Files');
  const target = path.join(root, 'linked-target'), runtime = path.join(programFiles, 'ABiT Remote', 'runtime');
  await fs.mkdir(target, { recursive: true });
  await fs.mkdir(path.dirname(runtime), { recursive: true });
  await fs.copyFile(process.execPath, path.join(target, 'node.exe'));
  ensurePrivateDirectory(root);
  await fs.symlink(target, runtime, 'junction');
  const result = await runtimeInvocation(runtimePayload('console.log("should-not-run")'), runtimeEnvironment(programFiles, path.dirname(process.execPath)));
  assert.equal(result, 'RUNTIME_INVALID');
});

test('runtime resolution checks actual POSIX probe output and the Node22.13 compatibility boundary', { skip: isWindows }, async t => {
  const root = await fixture(t), lookup = path.join(root, 'node-path');
  await fs.mkdir(lookup);
  await fs.writeFile(path.join(lookup, 'node'), '#!/bin/sh\nif [ "$1" = "--input-type=commonjs" ] && [ "$2" = "-p" ] && [ "$3" = "process.version" ]; then printf "%s\\n" "$ABIT_TEST_NODE_VERSION"; else printf "%s\\n" "PAYLOAD_EXECUTED"; fi\n', { mode: 0o700 });
  for (const [version, expected] of [['v20.99.0','RUNTIME_UNSUPPORTED'], ['v22.12.9','RUNTIME_UNSUPPORTED'], ['invalid-version','RUNTIME_INVALID'], ['v22x13y0','RUNTIME_INVALID'], ['v22.13.0','PAYLOAD_EXECUTED'], ['v24.24.0','PAYLOAD_EXECUTED']]) {
    assert.equal(await runtimeInvocation(['--version'], runtimeEnvironment('', lookup, { ABIT_TEST_NODE_VERSION: version })), expected);
  }
});


test('runtime resolution keeps staged file workers and their receipts on the private Windows executable', { skip: !isWindows }, async t => {
  const root = await fixture(t), programFiles = path.join(root, 'Private Program Files');
  const runtime = path.join(programFiles, 'ABiT Remote', 'runtime'), executable = path.join(runtime, 'node.exe');
  await fs.mkdir(runtime, { recursive: true });
  await fs.copyFile(process.execPath, executable);
  ensurePrivateDirectory(root);
  // Keep Windows built-ins available while omitting every global Node directory.
  const systemPath = [path.join(process.env.SystemRoot, 'System32'), path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0')].join(';');
  const env = runtimeEnvironment(programFiles, systemPath);
  const output = path.join(root, 'worker-result.json');
  const command = 'const value={executable:process.execPath,version:process.version};require("node:fs").writeFileSync(' + JSON.stringify(output) + ',JSON.stringify(value));console.log(JSON.stringify(value));';
  const job = buildCommandEnvelope({ jobId: 'private-worker', command, shell: 'node', platform: 'win32', journalDirectory: path.join(root, 'jobs'), timeoutMs: 10000, staged: true });
  const prepared = job.parsePrepare(await runtimeShellCommand(job.prepareCommand, env));
  assert.equal(prepared.status, 'prepared', JSON.stringify(prepared));
  for (const file of job.stagedFiles) await fs.writeFile(prepared.files.find(value => value.kind === file.kind).path, file.content, { mode: 0o600 });
  const started = job.parse(await runtimeShellCommand(job.command, env));
  assert.equal(started.status, 'running');
  let result;
  const deadline = Date.now() + 15000;
  do {
    result = job.parse(await runtimeShellCommand(job.statusCommand, env));
    if (terminal.has(result.status)) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  } while (Date.now() < deadline);
  assert.equal(result.status, 'completed', JSON.stringify(result));
  assert.equal(result.exitCode, 0);
  const evidence = JSON.parse(await fs.readFile(output, 'utf8'));
  assert.equal(path.resolve(evidence.executable).toLowerCase(), executable.toLowerCase());
  assert.equal(evidence.version, process.version);
  assert.deepEqual(JSON.parse(result.output.trim()), evidence);
  const cancel = job.parse(await runtimeShellCommand(job.cancelCommand, env));
  assert.equal(cancel.status, 'completed');
  assert.equal(cancel.replayed, true);
});


test('staged PowerShell runs under a Restricted parent without changing persistent execution policies', { skip: !isWindows }, async t => {
  const root = await fixture(t);
  const parentPolicy = process.env.PSExecutionPolicyPreference;
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toUpperCase() !== 'PSEXECUTIONPOLICYPREFERENCE'));
  env.PSExecutionPolicyPreference = 'Restricted';
  const policySource = "$ProgressPreference='SilentlyContinue';$policy=[ordered]@{Effective=(Get-ExecutionPolicy).ToString()};foreach($entry in Get-ExecutionPolicy -List){$policy[$entry.Scope.ToString()]=$entry.ExecutionPolicy.ToString()};$policy | ConvertTo-Json -Compress";
  const before = JSON.parse(await runtimeShellCommand(policySource, env));
  if (before.MachinePolicy !== 'Undefined' || before.UserPolicy !== 'Undefined') {
    t.skip('Group Policy controls execution; this test does not change or override it');
    return;
  }
  assert.equal(before.Effective, 'Restricted');
  assert.equal(before.Process, 'Restricted');
  const probe = path.join(root, 'blocked-probe.ps1');
  await fs.writeFile(probe, "Write-Output 'restricted-probe-must-not-run'\n");
  const executable = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  await assert.rejects(executeFile(executable, ['-NoLogo', '-NoProfile', '-NonInteractive', '-File', probe], {
    env, timeout: 15000, maxBuffer: 1048576, windowsHide: true
  }), error => error.code === 1 && /PSSecurityException|UnauthorizedAccess/.test(error.stderr));
  for (const exitCode of [0, 7]) {
    const command = "[Console]::Out.WriteLine('policy-stdout-proof');[Console]::Error.WriteLine('policy-stderr-proof');" +
      "$snapshot=& {" + policySource + "};[Console]::Out.WriteLine('POLICY='+$snapshot);exit " + exitCode;
    const job = buildCommandEnvelope({ jobId: 'restricted-powershell-' + exitCode, command, shell: 'powershell', platform: 'win32', journalDirectory: root, staged: true, timeoutMs: 20000 });
    const prepared = job.parsePrepare(await runtimeShellCommand(job.prepareCommand, env));
    assert.equal(prepared.status, 'prepared', JSON.stringify(prepared));
    for (const file of job.stagedFiles) {
      const target = prepared.files.find(entry => entry.kind === file.kind);
      await fs.writeFile(target.path, file.content, { mode: 0o600 });
    }
    const invoke = async key => job.parse(await runtimeShellCommand(job[key], env));
    cleanup(root, async () => {
      const state = await invoke('cancelCommand');
      if (!terminal.has(state.status) && state.code !== 'NOT_FOUND') {
        const deadline = Date.now() + 20000;
        do {
          const current = await invoke('statusCommand');
          if (terminal.has(current.status)) return;
          await new Promise(resolve => setTimeout(resolve, 150));
        } while (Date.now() < deadline);
        assert.fail('Restricted-parent worker did not finish during cleanup');
      }
    });
    assert.equal((await invoke('command')).status, 'running');
    let completed;
    const deadline = Date.now() + 30000;
    do {
      completed = await invoke('statusCommand');
      if (terminal.has(completed.status)) break;
      await new Promise(resolve => setTimeout(resolve, 150));
    } while (Date.now() < deadline);
    assert.equal(completed.status, exitCode === 0 ? 'completed' : 'failed', JSON.stringify(completed));
    assert.equal(completed.code, exitCode === 0 ? 'OK' : 'COMMAND_EXIT_NONZERO');
    assert.equal(completed.exitCode, exitCode);
    assert.match(completed.output, /policy-stdout-proof/);
    assert.match(completed.output, /policy-stderr-proof/);
    const snapshot = completed.output.match(/^POLICY=(\{[^\r\n]+\})/m);
    assert.ok(snapshot, completed.output);
    const childPolicy = JSON.parse(snapshot[1]);
    assert.equal(childPolicy.Effective, 'Bypass');
    assert.equal(childPolicy.Process, 'Bypass');
    for (const scope of ['MachinePolicy', 'UserPolicy', 'CurrentUser', 'LocalMachine']) assert.equal(childPolicy[scope], before[scope], scope);
    await assert.rejects(fs.access(path.join(prepared.directory, 'command.ps1')), { code: 'ENOENT' });
    const replay = await invoke('command');
    assert.equal(replay.status, completed.status);
    assert.equal(replay.replayed, true);
    assert.equal(replay.exitCode, exitCode);
  }
  assert.deepEqual(JSON.parse(await runtimeShellCommand(policySource, env)), before);
  assert.equal(process.env.PSExecutionPolicyPreference, parentPolicy);
});
