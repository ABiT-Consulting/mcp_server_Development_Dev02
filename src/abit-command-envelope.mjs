import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';

const PREFIX = 'ABIT_JOB_RESULT_V1:';
const PREPARE_PREFIX = 'ABIT_JOB_PREPARE_V1:';
const SUFFIX = ':END_ABIT_JOB_RESULT';
const TERMINAL = new Set(['completed', 'failed', 'timed_out', 'cancelled']);

function invalid(message) {
  const error = new TypeError(message);
  error.code = 'INVALID_ARGUMENT';
  throw error;
}

// Agent workers use the installer-owned runtime without changing machine PATH.
// Existing pilots may use a compatible application from PATH only when no private
// runtime is present. A partial, linked, writable or unusable private runtime fails closed.
export function renderDeviceNodeCommand({ platform, args, missingOutput, invalidOutput, unsupportedOutput } = {}) {
  if (!['win32', 'linux', 'darwin'].includes(platform) || !Array.isArray(args) || args.some(value => typeof value !== 'string' || value.includes('\0'))) invalid('Invalid device runtime invocation');
  for (const value of [missingOutput, invalidOutput, unsupportedOutput]) if (typeof value !== 'string' || value.includes('\0')) invalid('Runtime failure output is required');
  const psQuote = value => "'" + value.replaceAll("'", "''") + "'";
  const shQuote = value => "'" + value.replaceAll("'", "'\\''") + "'";
  if (platform === 'win32') {
    return [
      '& {',
      "$ProgressPreference='SilentlyContinue'; $abitNode=$null; $abitCode='NODE_REQUIRED'; $abitProbe=$null",
      'try {',
      '  $abitBase=$env:ProgramW6432; if([string]::IsNullOrWhiteSpace($abitBase)){$abitBase=$env:ProgramFiles}',
      "  if($abitBase -and $abitBase -notmatch '^[A-Za-z]:[\\\\/]'){throw 'Runtime root is not absolute'}",
      "  $abitPrivate=if($abitBase){Join-Path $abitBase 'ABiT Remote\\runtime'}else{$null}",
      '  $abitPrivateItem=$null; if($abitPrivate){try{$abitPrivateItem=Get-Item -LiteralPath $abitPrivate -Force -ErrorAction Stop}catch [System.Management.Automation.ItemNotFoundException]{}}',
      '  if($abitPrivateItem){',
      "    $abitNode=Join-Path $abitPrivate 'node.exe'; $abitCode='NODE_RUNTIME_INVALID'",
      '    $abitItem=Get-Item -LiteralPath $abitNode -Force -ErrorAction Stop; if($abitItem.PSIsContainer){throw \'Runtime is not a file\'}',
      "    for($abitPath=$abitNode; $abitPath; $abitPath=Split-Path -Parent $abitPath){if((Get-Item -LiteralPath $abitPath -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Runtime path is linked'}}",
      "    $abitAllowed=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')",
      '    foreach($abitPath in @($abitNode,$abitPrivate,(Split-Path -Parent $abitPrivate))){',
      '      $abitAcl=Get-Acl -LiteralPath $abitPath -ErrorAction Stop; $abitAllows=0',
      "      if($abitAllowed -notcontains $abitAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value){throw 'Runtime owner is untrusted'}",
      "      foreach($abitRule in $abitAcl.Access){if($abitRule.AccessControlType -eq 'Allow'){$abitAllows++; if($abitAllowed -notcontains $abitRule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -and ([int]$abitRule.FileSystemRights -band 852310)){throw 'Runtime is writable by another identity'}}}",
      "      if($abitAllows -eq 0){throw 'Empty runtime ACL'}",
      '    }',
      '  } else { $abitFound=Get-Command node.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if($abitFound){$abitNode=$abitFound.Source} }',
      '  if($abitNode){',
      "    $abitCode='NODE_RUNTIME_INVALID'; $abitInfo=New-Object Diagnostics.ProcessStartInfo; $abitInfo.FileName=$abitNode; $abitInfo.Arguments='--input-type=commonjs -p process.version'",
      "    $abitInfo.UseShellExecute=$false; $abitInfo.CreateNoWindow=$true; $abitInfo.RedirectStandardOutput=$true; $abitInfo.RedirectStandardError=$true; $abitInfo.EnvironmentVariables.Remove('NODE_OPTIONS'); $abitInfo.EnvironmentVariables.Remove('NODE_PATH')",
      '    $abitProbe=New-Object Diagnostics.Process; $abitProbe.StartInfo=$abitInfo; [void]$abitProbe.Start(); $abitOut=$abitProbe.StandardOutput.ReadToEndAsync(); $abitErr=$abitProbe.StandardError.ReadToEndAsync()',
      "    if(-not $abitProbe.WaitForExit(5000)){try{$abitProbe.Kill()}catch{}; throw 'Runtime probe timed out'}",
      "    if(-not $abitOut.Wait(1000) -or -not $abitErr.Wait(1000) -or $abitProbe.ExitCode -ne 0){throw 'Runtime probe failed'}",
      "    $abitVersion=$abitOut.Result.Trim(); if($abitVersion -notmatch '^v([0-9]+)\\.([0-9]+)\\.([0-9]+)$' -or $abitErr.Result.Trim()){throw 'Runtime version is invalid'}",
      "    if([int]$Matches[1] -lt 22 -or ([int]$Matches[1] -eq 22 -and [int]$Matches[2] -lt 13)){$abitCode='NODE_VERSION_UNSUPPORTED'}else{$abitCode=$null}",
      '  }',
      "} catch { $abitCode='NODE_RUNTIME_INVALID' } finally { if($abitProbe){$abitProbe.Dispose()} }",
      'if($abitCode){',
      "  switch($abitCode){'NODE_REQUIRED'{Write-Output " + psQuote(missingOutput) + "};'NODE_VERSION_UNSUPPORTED'{Write-Output " + psQuote(unsupportedOutput) + '};default{Write-Output ' + psQuote(invalidOutput) + '}}',
      '} else {',
      '  $abitOldPath=$env:Path; $abitOldOptions=$env:NODE_OPTIONS; $abitOldNodePath=$env:NODE_PATH',
      "  try {$env:Path=(Split-Path -Parent $abitNode)+';'+$abitOldPath; $env:NODE_OPTIONS=$null; $env:NODE_PATH=$null; $abitArguments=@(" + args.map(psQuote).join(',') + '); & $abitNode @abitArguments}',
      '  finally {$env:Path=$abitOldPath; $env:NODE_OPTIONS=$abitOldOptions; $env:NODE_PATH=$abitOldNodePath}',
      '}',
      '}'
    ].join('\n');
  }
  const privateRoot = platform === 'linux' ? '/opt/abit-remote/runtime' : '';
  return [
    '(',
    'abit_node=; abit_node_code=NODE_REQUIRED; abit_private=' + shQuote(privateRoot),
    'if [ -n "$abit_private" ] && { [ -e "$abit_private" ] || [ -L "$abit_private" ]; }; then',
    '  abit_node="$abit_private/bin/node"; abit_node_code=NODE_RUNTIME_INVALID; abit_secure=1; abit_check="$abit_node"',
    '  [ -f "$abit_node" ] && [ -x "$abit_node" ] || abit_secure=0',
    '  while [ "$abit_check" != / ] && [ -n "$abit_check" ]; do',
    '    [ ! -L "$abit_check" ] && [ -e "$abit_check" ] || { abit_secure=0; break; }',
    "    abit_meta=$(/usr/bin/stat -c '%a:%u' -- \"$abit_check\" 2>/dev/null) || { abit_secure=0; break; }",
    '    [[ "$abit_meta" =~ ^([0-7]{3,4}):([0-9]+)$ ]] || { abit_secure=0; break; }',
    '    abit_mode="${BASH_REMATCH[1]}"; abit_owner="${BASH_REMATCH[2]}"',
    '    [ "$((8#$abit_mode & 022))" -eq 0 ] && { [ "$abit_owner" -eq 0 ] || [ "$abit_owner" -eq "$EUID" ]; } || { abit_secure=0; break; }',
    '    abit_check="${abit_check%/*}"; [ -n "$abit_check" ] || abit_check=/',
    '  done',
    '  [ "$abit_secure" -ne 1 ] || abit_node_code=',
    'else',
    '  abit_node="$(type -P node 2>/dev/null || true)"; [ -z "$abit_node" ] || abit_node_code=',
    'fi',
    'if [ -n "$abit_node" ] && [ -z "$abit_node_code" ]; then',
    '  abit_timeout="$(type -P timeout 2>/dev/null || true)"',
    '  if [ -n "$abit_timeout" ]; then abit_version=$(NODE_OPTIONS= NODE_PATH= "$abit_timeout" 5 "$abit_node" --input-type=commonjs -p process.version 2>/dev/null); abit_status=$?; else abit_version=$(NODE_OPTIONS= NODE_PATH= "$abit_node" --input-type=commonjs -p process.version 2>/dev/null); abit_status=$?; fi',
    '  if [ "$abit_status" -ne 0 ] || [[ ! "$abit_version" =~ ^v([0-9]+)\\.([0-9]+)\\.([0-9]+)$ ]]; then abit_node_code=NODE_RUNTIME_INVALID',
    '  elif [ "${BASH_REMATCH[1]}" -lt 22 ] || { [ "${BASH_REMATCH[1]}" -eq 22 ] && [ "${BASH_REMATCH[2]}" -lt 13 ]; }; then abit_node_code=NODE_VERSION_UNSUPPORTED; fi',
    'fi',
    'case "$abit_node_code" in',
    "  NODE_REQUIRED) printf '%s\\n' " + shQuote(missingOutput) + ';;',
    "  NODE_VERSION_UNSUPPORTED) printf '%s\\n' " + shQuote(unsupportedOutput) + ';;',
    "  NODE_RUNTIME_INVALID) printf '%s\\n' " + shQuote(invalidOutput) + ';;',
    '  *) abit_node_directory="${abit_node%/*}"; PATH="$abit_node_directory${PATH:+:$PATH}" NODE_OPTIONS= NODE_PATH= "$abit_node" ' + args.map(shQuote).join(' ') + ';;',
    'esac',
    ')'
  ].join('\n');
}

// This self-contained function is serialized and executes on the selected device.
// The gateway never executes the requested command and never invents a receipt.
async function remoteRuntime(p) {
  const fs = require('node:fs');
  const path = require('node:path');
  const os = require('node:os');
  const crypto = require('node:crypto');
  const { spawn, spawnSync } = require('node:child_process');
  if (/^~(?:[\\/]|$)/.test(p.journalDirectory)) p.journalDirectory = path.join(os.homedir(), ...p.journalDirectory.slice(2).split(/[\\/]/).filter(Boolean));
  const receiptPath = path.join(p.journalDirectory, p.jobId + '.json');
  const cancelPath = path.join(p.journalDirectory, p.jobId + '.cancel.json');
  const heartbeatPath = path.join(p.journalDirectory, p.jobId + '.heartbeat');
  const workClaimPath = path.join(p.journalDirectory, p.jobId + '.worker.claim');
  const terminal = new Set(['completed', 'failed', 'timed_out', 'cancelled']);
  let reserved = false;
  let startedAt = null;
  let workerId = crypto.randomUUID();
  let workerPermit;
  const secrets = Object.entries(process.env)
    .filter(([key, value]) => /password|passwd|secret|token|api.?key|authorization/i.test(key) && value && value.length >= 8)
    .map(([, value]) => value).sort((a, b) => b.length - a.length);
  const redact = (value) => {
    let text = String(value ?? '');
    for (const secret of secrets) text = text.split(secret).join('[REDACTED]');
    return text
      .replace(/\b(Bearer\s+)[A-Za-z0-9._~+\/-]{8,}/gi, '$1[REDACTED]')
      .replace(/((?:password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)\s*["']?\s*[:=]\s*["']?)[^\s"';,}]+/gi, '$1[REDACTED]');
  };
  const make = (status, code, extra = {}) => ({
    schema: 1, jobId: p.jobId, requestHash: p.requestHash, status, code,
    exitCode: null, output: '', outputTruncated: false, startedAt,
    finishedAt: null, receiptPath, replayed: false, ...extra,
  });
  const emit = (result) => {
    const data = Buffer.from(JSON.stringify(result), 'utf8').toString('base64');
    process.stdout.write('ABIT_JOB_RESULT_V1:' + p.frameToken + ':' + data + ':END_ABIT_JOB_RESULT\n');
  };
  const readRecord = () => {
    const info = fs.lstatSync(receiptPath);
    if (!info.isFile() || info.isSymbolicLink() || info.size > 8_388_608) throw new Error('Invalid receipt');
    const data = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
    if (data.schema !== 1 || data.jobId !== p.jobId || typeof data.requestHash !== 'string') throw new Error('Invalid receipt');
    return data;
  };
  const storeRecord = (result) => {
    const temporary = receiptPath + '.' + process.pid + '.' + crypto.randomBytes(6).toString('hex') + '.tmp';
    let descriptor;
    try {
      descriptor = fs.openSync(temporary, 'wx', 0o600);
      fs.writeFileSync(descriptor, JSON.stringify(result), 'utf8');
      fs.fsyncSync(descriptor);
      fs.closeSync(descriptor);
      descriptor = undefined;
      fs.renameSync(temporary, receiptPath);
    } finally {
      if (descriptor !== undefined) fs.closeSync(descriptor);
      try { fs.unlinkSync(temporary); } catch {}
    }
  };
  const freshHeartbeat = (record) => {
    try {
      const heartbeat = JSON.parse(fs.readFileSync(heartbeatPath, 'utf8'));
      return heartbeat.requestHash === p.requestHash && heartbeat.workerId === record.workerId &&
        Number.isFinite(heartbeat.at) && Date.now() - heartbeat.at >= 0 && Date.now() - heartbeat.at < 6000;
    } catch { return false; }
  };
  try {
    if ((() => { const [major, minor] = process.versions.node.split('.').map(Number); return major < 22 || (major === 22 && minor < 13); })()) return emit(make('rejected', 'NODE_VERSION_UNSUPPORTED'));
    if (process.platform !== p.platform) return emit(make('rejected', 'PLATFORM_MISMATCH'));
    if (!['execute', 'launch', 'work'].includes(p.mode)) {
      let prior;
      try { prior = readRecord(); }
      catch (error) { return emit(make('outcome_unknown', error.code === 'ENOENT' ? 'NOT_FOUND' : 'RECEIPT_INVALID')); }
      startedAt = prior.startedAt ?? null;
      if (prior.requestHash !== p.requestHash) return emit(make('rejected', 'JOB_CONFLICT'));
      if (terminal.has(prior.status)) return emit({ ...prior, replayed: true });
      if (prior.status !== 'running') return emit(make('outcome_unknown', 'RECEIPT_INVALID'));
      if (p.mode === 'status') {
        const fresh = freshHeartbeat(prior);
        const starting = prior.code === 'RESERVED' && typeof prior.workerPermitHash === 'string' && Date.now() - Date.parse(prior.startedAt) >= 0 && Date.now() - Date.parse(prior.startedAt) < 10000;
        return emit(make(fresh || starting ? 'running' : 'outcome_unknown', fresh ? 'RUNNING' : starting ? 'STARTING' : 'INCOMPLETE_RECEIPT'));
      }
      if (p.mode !== 'cancel') return emit(make('rejected', 'INVALID_MODE'));
      try {
        const descriptor = fs.openSync(cancelPath, 'wx', 0o600);
        try {
          fs.writeFileSync(descriptor, JSON.stringify({ schema: 1, jobId: p.jobId, requestHash: p.requestHash, requestedAt: new Date().toISOString() }));
          fs.fsyncSync(descriptor);
        } finally { fs.closeSync(descriptor); }
      } catch (error) {
        if (error.code !== 'EEXIST') return emit(make('outcome_unknown', 'CANCEL_REQUEST_WRITE_FAILED'));
        const existing = JSON.parse(fs.readFileSync(cancelPath, 'utf8'));
        if (existing.requestHash !== p.requestHash) return emit(make('rejected', 'JOB_CONFLICT'));
      }
      return emit(make('cancel_requested', 'CANCEL_REQUESTED'));
    }

    if (p.mode === 'work') {
      let prior;
      try { prior = readRecord(); } catch { return emit(make('outcome_unknown', 'RECEIPT_INVALID')); }
      if (prior.requestHash !== p.requestHash) return emit(make('rejected', 'JOB_CONFLICT'));
      if (terminal.has(prior.status)) return emit({ ...prior, replayed: true });
      if (typeof p.workerPermit !== 'string' || prior.workerPermitHash !== crypto.createHash('sha256').update(p.workerPermit).digest('hex')) return emit(make('rejected', 'WORKER_CLAIM_DENIED'));
      startedAt = prior.startedAt;
      workerId = prior.workerId;
      try {
        const claim = fs.openSync(workClaimPath, 'wx', 0o600);
        fs.writeFileSync(claim, JSON.stringify({ workerId, pid: process.pid }));
        fs.fsyncSync(claim);
        fs.closeSync(claim);
        reserved = true;
        storeRecord({ ...prior, code: 'RUNNING', workerPid: process.pid });
      } catch { return emit(make('outcome_unknown', 'INCOMPLETE_RECEIPT')); }
    } else try {
      fs.mkdirSync(p.journalDirectory, { recursive: true, mode: 0o700 });
      const directory = fs.lstatSync(p.journalDirectory);
      if (!directory.isDirectory() || directory.isSymbolicLink()) throw new Error('Journal must be a real directory');
      let descriptor;
      try {
        descriptor = fs.openSync(receiptPath, 'wx', 0o600);
        reserved = true;
        startedAt = new Date().toISOString();
        workerPermit = p.mode === 'launch' ? crypto.randomBytes(32).toString('hex') : null;
        const initial = make('running', 'RESERVED', { workerPid: p.mode === 'launch' ? null : process.pid, workerId, ...(workerPermit ? { workerPermitHash: crypto.createHash('sha256').update(workerPermit).digest('hex') } : {}) });
        fs.writeFileSync(descriptor, JSON.stringify(initial));
        fs.fsyncSync(descriptor);
      } finally { if (descriptor !== undefined) fs.closeSync(descriptor); }
    } catch (error) {
      if (error.code === 'EEXIST') {
        let prior;
        try { prior = readRecord(); } catch { return emit(make('outcome_unknown', 'RECEIPT_INVALID')); }
        if (prior.requestHash !== p.requestHash) return emit(make('rejected', 'JOB_CONFLICT'));
        if (terminal.has(prior.status)) return emit({ ...prior, replayed: true });
        return emit(make('outcome_unknown', 'INCOMPLETE_RECEIPT', { startedAt: prior.startedAt ?? null, replayed: true }));
      }
      return emit(make(reserved ? 'outcome_unknown' : 'rejected', 'JOURNAL_UNAVAILABLE'));
    }

    if (p.mode === 'launch') {
      try {
        const next = p.staging ? { ...p.staging.control, mode: 'work', workerPermit } : { ...p, mode: 'work', workerPermit };
        const encoded = Buffer.from(JSON.stringify(next)).toString('base64');
        const helper = spawn(process.execPath, ['--input-type=commonjs', '-e', "eval(Buffer.from(process.argv[1],'base64').toString('utf8'))", p.staging?.bootstrap ?? process.argv[1], encoded], { detached: true, stdio: 'ignore', windowsHide: true });
        await new Promise((resolve, reject) => { helper.once('spawn', resolve); helper.once('error', reject); });
        helper.unref();
        return emit(make('running', 'ACCEPTED', { workerPid: helper.pid }));
      } catch {
        const result = make('failed', 'WORKER_START_FAILED', { finishedAt: new Date().toISOString() });
        try { storeRecord(result); } catch { return emit(make('outcome_unknown', 'RECEIPT_WRITE_FAILED')); }
        return emit(result);
      }
    }

    const heartbeatTemporary = heartbeatPath + '.' + workerId + '.tmp';
    const beat = () => {
      // Readers must observe a complete heartbeat while a live worker publishes it.
      try {
        fs.writeFileSync(heartbeatTemporary, JSON.stringify({ requestHash: p.requestHash, workerId, at: Date.now() }), { mode: 0o600, flag: 'wx' });
        fs.renameSync(heartbeatTemporary, heartbeatPath);
      } catch {} finally {
        try { fs.unlinkSync(heartbeatTemporary); } catch {}
      }
    };
    beat();
    let capture = Buffer.alloc(0);
    let totalBytes = 0;
    let timedOut = false;
    let cancelled = false;
    let spawnFailed = false;
    let outputDrainTimedOut = false;
    let killTimer;
    let child;
    const captureData = (data) => {
      const buffer = Buffer.isBuffer(data) ? data : Buffer.from(data);
      totalBytes += buffer.length;
      if (capture.length < p.maxOutputBytes) capture = Buffer.concat([capture, buffer.subarray(0, p.maxOutputBytes - capture.length)]);
    };
    const terminateOwnChild = () => {
      if (!child || child.exitCode !== null || child.signalCode !== null) return;
      if (process.platform === 'win32') {
        spawnSync('taskkill.exe', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore', timeout: 15000 });
      } else {
        try { process.kill(-child.pid, 'SIGTERM'); } catch {}
        killTimer = setTimeout(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch {} }, 1500);
        killTimer.unref?.();
      }
    };
    let argumentsForShell = p.shell === 'node' ? ['-e', p.command] : p.shell === 'powershell'
      ? ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(p.command, 'utf16le').toString('base64')]
      : p.shell === 'cmd' ? ['/d', '/s', '/c', '"' + p.command + '"'] : ['--noprofile', '--norc', '-c', p.command];
    let commandFile;
    if (p.staging) {
      commandFile = path.join(p.staging.directory, 'command.' + (p.shell === 'node' ? 'cjs' : p.shell === 'powershell' ? 'ps1' : p.shell === 'cmd' ? 'cmd' : 'sh'));
      const descriptor = fs.openSync(commandFile, 'wx', 0o600);
      try {
        fs.writeFileSync(descriptor, (p.shell === 'powershell' ? '\ufeff' : '') + p.command, 'utf8');
        fs.fsyncSync(descriptor);
      } finally { fs.closeSync(descriptor); }
      // Scope the policy to this private generated script process; Group Policy still takes precedence.
      argumentsForShell = p.shell === 'node' ? [commandFile] : p.shell === 'powershell'
        ? ['-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', commandFile]
        : p.shell === 'cmd' ? ['/d', '/s', '/c', '""' + commandFile + '""'] : ['--noprofile', '--norc', commandFile];
    }
    const executable = p.shell === 'node' ? process.execPath : p.shell === 'powershell' ? 'powershell.exe' : p.shell === 'cmd' ? 'cmd.exe' : '/bin/bash';
    let timeout;
    let monitor;
    let outputDrainTimer;
    const finished = await new Promise((resolve) => {
      let settled = false;
      const finish = (code, signal) => {
        if (settled) return;
        settled = true;
        clearTimeout(outputDrainTimer);
        resolve({ code, signal });
      };
      child = spawn(executable, argumentsForShell, { windowsHide: true, windowsVerbatimArguments: process.platform === 'win32' && p.shell === 'cmd', detached: process.platform !== 'win32', stdio: ['ignore', 'pipe', 'pipe'] });
      child.stdout.on('data', captureData);
      child.stderr.on('data', captureData);
      child.once('error', () => { spawnFailed = true; });
      child.once('exit', (code, signal) => {
        // Descendants can inherit these pipes after the requested process exits.
        // Its exit is known; allow bounded draining without waiting for a daemon.
        clearTimeout(timeout);
        outputDrainTimer = setTimeout(() => {
          outputDrainTimedOut = true;
          child.stdout.destroy();
          child.stderr.destroy();
          finish(code, signal);
        }, 2000);
      });
      child.once('close', finish);
      timeout = setTimeout(() => { if (child.exitCode === null && child.signalCode === null) { timedOut = true; terminateOwnChild(); } }, p.timeoutMs);
      monitor = setInterval(() => {
        beat();
        if (cancelled || timedOut) return;
        try {
          const request = JSON.parse(fs.readFileSync(cancelPath, 'utf8'));
          if (request.jobId === p.jobId && request.requestHash === p.requestHash && child.exitCode === null && child.signalCode === null) { cancelled = true; terminateOwnChild(); }
        } catch {}
      }, 250);
    });
    clearTimeout(timeout);
    clearTimeout(killTimer);
    clearInterval(monitor);
    if (commandFile) { try { fs.unlinkSync(commandFile); } catch {} }
    try { fs.unlinkSync(heartbeatPath); } catch {}
    const status = cancelled ? 'cancelled' : timedOut ? 'timed_out' : spawnFailed || finished.code !== 0 ? 'failed' : 'completed';
    const code = cancelled ? 'CANCELLED' : timedOut ? 'TIMEOUT' : spawnFailed ? 'PROCESS_START_FAILED' : finished.code === 0 ? 'OK' : 'COMMAND_EXIT_NONZERO';
    const safeOutput = Buffer.from(redact(capture.toString('utf8')), 'utf8');
    const result = make(status, code, {
      exitCode: Number.isInteger(finished.code) ? finished.code : null,
      signal: finished.signal ?? null,
      output: safeOutput.subarray(0, p.maxOutputBytes).toString('utf8'),
      outputTruncated: outputDrainTimedOut || totalBytes > p.maxOutputBytes || safeOutput.length > p.maxOutputBytes,
      outputDrainTimedOut,
      finishedAt: new Date().toISOString(),
    });
    try { storeRecord(result); }
    catch { return emit(make('outcome_unknown', 'RECEIPT_WRITE_FAILED', { exitCode: result.exitCode, finishedAt: result.finishedAt })); }
    emit(result);
  } catch {
    emit(make(reserved ? 'outcome_unknown' : 'rejected', reserved ? 'WORKER_INTERRUPTED' : 'ENVELOPE_REJECTED'));
  }
}

// Stage preparation contains no requested command. It secures a per-job directory
// before the caller uploads either the request (which can contain secrets) or code.
async function prepareStaging(p) {
  const fs = require('node:fs');
  const path = require('node:path');
  const os = require('node:os');
  const crypto = require('node:crypto');
  const { spawnSync } = require('node:child_process');
  const emit = (status, code, extra = {}) => process.stdout.write('ABIT_JOB_PREPARE_V1:' + p.frameToken + ':' + Buffer.from(JSON.stringify({ schema: 1, jobId: p.jobId, requestHash: p.requestHash, status, code, ...extra })).toString('base64') + ':END_ABIT_JOB_RESULT\n');
  try {
    if ((() => { const [major, minor] = process.versions.node.split('.').map(Number); return major < 22 || (major === 22 && minor < 13); })()) return emit('rejected', 'NODE_VERSION_UNSUPPORTED');
    if (process.platform !== p.platform) return emit('rejected', 'PLATFORM_MISMATCH');
    const directory = /^~[\\/]/.test(p.directory) ? path.join(os.homedir(), ...p.directory.slice(2).split(/[\\/]/).filter(Boolean)) : path.normalize(p.directory);
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    const info = fs.lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink()) return emit('rejected', 'STAGING_DIRECTORY_INVALID');
    if (process.platform === 'win32') {
      const script = "$ErrorActionPreference='Stop';$p=$env:ABIT_STAGE_PRIVATE_DIRECTORY;$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().User;$acl=New-Object System.Security.AccessControl.DirectorySecurity;$acl.SetAccessRuleProtection($true,$false);$acl.SetOwner($me);$ids=@($me.Value,'S-1-5-18')|Select-Object -Unique;foreach($id in $ids){$sid=New-Object System.Security.Principal.SecurityIdentifier($id);$rule=New-Object System.Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow');[void]$acl.AddAccessRule($rule)};Set-Acl -LiteralPath $p -AclObject $acl;$v=Get-Acl -LiteralPath $p;if(-not $v.AreAccessRulesProtected -or $v.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $me.Value){throw 'Private ACL verification failed'};$rules=@($v.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]));if($rules.Count -ne $ids.Count){throw 'Unexpected ACL entries'};foreach($r in $rules){if($r.IdentityReference.Value -notin $ids -or $r.AccessControlType -ne 'Allow' -or $r.FileSystemRights -ne 'FullControl' -or $r.IsInherited){throw 'Private ACL verification failed'}}";
      const secured = spawnSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { windowsHide: true, stdio: 'ignore', timeout: 20000, env: { ...process.env, ABIT_STAGE_PRIVATE_DIRECTORY: directory } });
      if (secured.status !== 0) return emit('rejected', 'STAGING_PERMISSIONS');
    } else {
      fs.chmodSync(directory, 0o700);
      const secured = fs.statSync(directory);
      if ((secured.mode & 0o077) !== 0 || (typeof process.getuid === 'function' && secured.uid !== process.getuid())) return emit('rejected', 'STAGING_PERMISSIONS');
    }
    const files = p.files.map((file) => {
      const filePath = path.join(directory, file.name);
      let currentSha256 = null;
      try {
        const info = fs.lstatSync(filePath);
        if (!info.isFile() || info.isSymbolicLink() || info.size > 8388608) throw new Error('Invalid staged file');
        currentSha256 = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
      return { kind: file.kind, path: filePath, sha256: file.sha256, currentSha256 };
    });
    emit('prepared', 'PREPARED', { directory, files });
  } catch { emit('rejected', 'STAGING_PREPARE_FAILED'); }
}

// Only this bounded bootstrap travels over runcommands. Both uploaded files are
// read once and hashed before evaluation, including in the detached worker.
async function stagedBootstrap(p) {
  const fs = require('node:fs');
  const path = require('node:path');
  const os = require('node:os');
  const crypto = require('node:crypto');
  const expand = (value) => /^~[\\/]/.test(value) ? path.join(os.homedir(), ...value.slice(2).split(/[\\/]/).filter(Boolean)) : path.normalize(value);
  const directory = expand(p.directory);
  const receiptPath = path.join(expand(p.journalDirectory), p.jobId + '.json');
  const fail = (code) => process.stdout.write('ABIT_JOB_RESULT_V1:' + p.frameToken + ':' + Buffer.from(JSON.stringify({ schema: 1, jobId: p.jobId, requestHash: p.requestHash, status: ['status', 'cancel', 'work'].includes(p.mode) ? 'outcome_unknown' : 'rejected', code, exitCode: null, output: '', outputTruncated: false, startedAt: null, finishedAt: null, receiptPath, replayed: false })).toString('base64') + ':END_ABIT_JOB_RESULT\n');
  try {
    if ((() => { const [major, minor] = process.versions.node.split('.').map(Number); return major < 22 || (major === 22 && minor < 13); })()) return fail('NODE_VERSION_UNSUPPORTED');
    if (process.platform !== p.platform) return fail('PLATFORM_MISMATCH');
    const info = fs.lstatSync(directory);
    if (!info.isDirectory() || info.isSymbolicLink()) return fail('STAGING_DIRECTORY_INVALID');
    if (process.platform !== 'win32' && ((info.mode & 0o077) !== 0 || (typeof process.getuid === 'function' && info.uid !== process.getuid()))) return fail('STAGING_PERMISSIONS');
    const contents = {};
    for (const file of p.files) {
      const filePath = path.join(directory, file.name);
      const info = fs.lstatSync(filePath);
      if (!info.isFile() || info.isSymbolicLink() || info.size !== file.bytes || info.size > 8388608) return fail('STAGING_HASH_MISMATCH');
      const bytes = fs.readFileSync(filePath);
      if (bytes.length !== file.bytes || crypto.createHash('sha256').update(bytes).digest('hex') !== file.sha256) return fail('STAGING_HASH_MISMATCH');
      contents[file.kind] = bytes.toString('utf8');
    }
    const request = JSON.parse(contents.request);
    if (request.jobId !== p.jobId || request.requestHash !== p.requestHash || request.platform !== p.platform || request.journalDirectory !== p.journalDirectory) return fail('STAGING_REQUEST_MISMATCH');
    const run = eval(contents.runtime);
    if (typeof run !== 'function') return fail('STAGING_RUNTIME_INVALID');
    await run({ ...request, mode: p.mode, frameToken: p.frameToken, ...(p.workerPermit ? { workerPermit: p.workerPermit } : {}), staging: { directory, bootstrap: process.argv[1], control: p } });
  } catch (error) { fail(error.code === 'ENOENT' ? 'STAGING_MISSING' : 'STAGING_INVALID'); }
}

// Reconciliation does not depend on the staging upload or evaluate uploaded code.
// In particular, cancellation only records a request for the live worker itself.
async function journalControl(p) {
  const fs = require('node:fs');
  const path = require('node:path');
  const os = require('node:os');
  const journal = /^~[\\/]/.test(p.journalDirectory) ? path.join(os.homedir(), ...p.journalDirectory.slice(2).split(/[\\/]/).filter(Boolean)) : p.journalDirectory;
  const receiptPath = path.join(journal, p.jobId + '.json');
  const make = (status, code, extra = {}) => ({ schema: 1, jobId: p.jobId, requestHash: p.requestHash, status, code, exitCode: null, output: '', outputTruncated: false, startedAt: null, finishedAt: null, receiptPath, replayed: false, ...extra });
  const emit = (result) => process.stdout.write('ABIT_JOB_RESULT_V1:' + p.frameToken + ':' + Buffer.from(JSON.stringify(result)).toString('base64') + ':END_ABIT_JOB_RESULT\n');
  try {
    if ((() => { const [major, minor] = process.versions.node.split('.').map(Number); return major < 22 || (major === 22 && minor < 13); })()) return emit(make('rejected', 'NODE_VERSION_UNSUPPORTED'));
    if (process.platform !== p.platform) return emit(make('rejected', 'PLATFORM_MISMATCH'));
    let prior;
    try {
      const info = fs.lstatSync(receiptPath);
      if (!info.isFile() || info.isSymbolicLink() || info.size > 8388608) throw new Error('Invalid receipt');
      prior = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
      if (prior.schema !== 1 || prior.jobId !== p.jobId || typeof prior.requestHash !== 'string') throw new Error('Invalid receipt');
    } catch (error) { return emit(make('outcome_unknown', error.code === 'ENOENT' ? 'NOT_FOUND' : 'RECEIPT_INVALID')); }
    if (prior.requestHash !== p.requestHash) return emit(make('rejected', 'JOB_CONFLICT'));
    if (['completed', 'failed', 'timed_out', 'cancelled'].includes(prior.status)) return emit({ ...prior, replayed: true });
    if (prior.status !== 'running') return emit(make('outcome_unknown', 'RECEIPT_INVALID'));
    if (p.mode === 'status') {
      let fresh = false;
      try {
        const heartbeat = JSON.parse(fs.readFileSync(path.join(journal, p.jobId + '.heartbeat'), 'utf8'));
        fresh = heartbeat.requestHash === p.requestHash && heartbeat.workerId === prior.workerId && Number.isFinite(heartbeat.at) && Date.now() - heartbeat.at >= 0 && Date.now() - heartbeat.at < 6000;
      } catch {}
      const starting = prior.code === 'RESERVED' && typeof prior.workerPermitHash === 'string' && Date.now() - Date.parse(prior.startedAt) >= 0 && Date.now() - Date.parse(prior.startedAt) < 10000;
      return emit(make(fresh || starting ? 'running' : 'outcome_unknown', fresh ? 'RUNNING' : starting ? 'STARTING' : 'INCOMPLETE_RECEIPT', { startedAt: prior.startedAt ?? null }));
    }
    if (p.mode !== 'cancel') return emit(make('rejected', 'INVALID_MODE'));
    const cancelPath = path.join(journal, p.jobId + '.cancel.json');
    try {
      const descriptor = fs.openSync(cancelPath, 'wx', 0o600);
      try {
        fs.writeFileSync(descriptor, JSON.stringify({ schema: 1, jobId: p.jobId, requestHash: p.requestHash, requestedAt: new Date().toISOString() }));
        fs.fsyncSync(descriptor);
      } finally { fs.closeSync(descriptor); }
    } catch (error) {
      if (error.code !== 'EEXIST') return emit(make('outcome_unknown', 'CANCEL_REQUEST_WRITE_FAILED'));
      const existing = JSON.parse(fs.readFileSync(cancelPath, 'utf8'));
      if (existing.requestHash !== p.requestHash) return emit(make('rejected', 'JOB_CONFLICT'));
    }
    emit(make('cancel_requested', 'CANCEL_REQUESTED', { startedAt: prior.startedAt ?? null }));
  } catch { emit(make('outcome_unknown', 'RECEIPT_INVALID')); }
}

export function buildCommandEnvelope({ jobId, command, shell = 'auto', platform, journalDirectory, maxOutputBytes = 65536, timeoutMs = 120000, detached = true, staged = false } = {}) {
  if (typeof jobId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$/.test(jobId)) invalid('jobId must be a bounded safe identifier');
  platform = platform === 'windows' ? 'win32' : platform;
  if (!['win32', 'linux', 'darwin'].includes(platform)) invalid('Explicit target platform is required');
  if (shell === 'auto') shell = platform === 'win32' ? 'powershell' : 'bash';
  if (!(platform === 'win32' ? ['powershell', 'cmd', 'node'] : ['bash', 'node']).includes(shell)) invalid('Shell does not match target platform');
  if (typeof command !== 'string' || !command.trim() || command.includes('\0') || Buffer.byteLength(command) > 2097152) invalid('command is required and must be at most 2 MiB');
  if (!Number.isInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 3600000) invalid('timeoutMs must be between 100 and 3600000');
  if (!Number.isInteger(maxOutputBytes) || maxOutputBytes < 256 || maxOutputBytes > 1048576) invalid('maxOutputBytes must be between 256 and 1048576');
  if (typeof detached !== 'boolean') invalid('detached must be a boolean');
  if (typeof staged !== 'boolean') invalid('staged must be a boolean');
  const targetPath = platform === 'win32' ? path.win32 : path.posix;
  journalDirectory ??= '~/.abit-remote/jobs';
  if (typeof journalDirectory !== 'string' || Buffer.byteLength(journalDirectory) > 4096 || /[\0\r\n]/.test(journalDirectory) || (platform === 'win32' && /["<>|?*]/.test(journalDirectory)) || (!targetPath.isAbsolute(journalDirectory) && !/^~[\\/]/.test(journalDirectory))) invalid('journalDirectory must be an absolute target-device path or ~/ path');
  journalDirectory = /^~[\\/]/.test(journalDirectory) ? '~/' + journalDirectory.slice(2).replaceAll('\\', '/') : targetPath.normalize(journalDirectory);
  const semantic = { schema: 1, jobId, command, shell, platform, journalDirectory, maxOutputBytes, timeoutMs };
  const requestHash = createHash('sha256').update(JSON.stringify(semantic)).digest('hex');
  const frameToken = randomBytes(16).toString('hex');
  const receiptPath = targetPath.join(journalDirectory, jobId + '.json');
  const base = { ...semantic, requestHash, frameToken };
  const serialized = (fn) => Buffer.from('(' + fn.toString() + ')(JSON.parse(Buffer.from(process.argv[2],\'base64\').toString(\'utf8\')))', 'utf8').toString('base64');
  const runtime = serialized(remoteRuntime);
  const unknown = (code) => ({ schema: 1, jobId, requestHash, status: 'outcome_unknown', code, exitCode: null, output: '', outputTruncated: false, startedAt: null, finishedAt: null, receiptPath, replayed: false });
  const render = (source, payload, prepare = false) => {
    const failureFrame = code => (prepare ? PREPARE_PREFIX : PREFIX) + frameToken + ':' + Buffer.from(JSON.stringify({ ...unknown(code), status: 'rejected' })).toString('base64') + SUFFIX;
    const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
    const boot = 'eval(Buffer.from(process.argv[1],\'base64\').toString(\'utf8\'))';
    return renderDeviceNodeCommand({
      platform, args: ['--input-type=commonjs', '-e', boot, source, encoded],
      missingOutput: failureFrame('NODE_REQUIRED'),
      invalidOutput: failureFrame('NODE_RUNTIME_INVALID'),
      unsupportedOutput: failureFrame('NODE_VERSION_UNSUPPORTED')
    });
  };
  const build = (mode) => {
    const payload = { ...base, mode };
    if (mode === 'status' || mode === 'cancel') delete payload.command;
    return render(runtime, payload);
  };
  const readFrame = (raw, prefix) => {
    if (typeof raw !== 'string') return unknown('NO_RESULT');
    const escaped = (prefix + frameToken + ':').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const expression = new RegExp(escaped + '([A-Za-z0-9+/=]+)' + SUFFIX, 'g');
    const matches = [...raw.matchAll(expression)];
    if (!matches.length) return unknown('NO_RESULT');
    try {
      return JSON.parse(Buffer.from(matches.at(-1)[1], 'base64').toString('utf8'));
    } catch { return unknown('INVALID_RESULT'); }
  };
  const parse = (raw) => {
    try {
      const result = readFrame(raw, PREFIX);
      const allowed = new Set([...TERMINAL, 'running', 'cancel_requested', 'outcome_unknown', 'rejected']);
      if (result.schema !== 1 || result.jobId !== jobId || result.requestHash !== requestHash || !allowed.has(result.status) || typeof result.output !== 'string' || Buffer.byteLength(result.output) > maxOutputBytes + 1024) return unknown('INVALID_RESULT');
      return result;
    } catch { return unknown('INVALID_RESULT'); }
  };
  const inline = staged ? '' : build(detached ? 'launch' : 'execute');
  if (!staged && inline.length < (platform === 'win32' ? 28000 : 100000)) return { command: inline, statusCommand: build('status'), cancelCommand: build('cancel'), receiptPath, requestHash, parse, staged: false };
  const directory = targetPath.join(journalDirectory, '.staged', jobId + '-' + requestHash.slice(0, 16));
  const stagedFiles = [
    { kind: 'runtime', content: '(' + remoteRuntime.toString() + ')' },
    { kind: 'request', content: JSON.stringify({ ...semantic, requestHash }) },
  ].map((file) => {
    const sha256 = createHash('sha256').update(file.content).digest('hex');
    const name = file.kind + '-' + sha256 + (file.kind === 'runtime' ? '.cjs' : '.json');
    return { ...file, path: targetPath.join(directory, name), name, sha256, bytes: Buffer.byteLength(file.content) };
  });
  const control = { jobId, requestHash, frameToken, platform, journalDirectory, directory, files: stagedFiles.map(({ kind, name, sha256, bytes }) => ({ kind, name, sha256, bytes })) };
  const stageRuntime = serialized(stagedBootstrap);
  const controlRuntime = serialized(journalControl);
  const receiptControl = { jobId, requestHash, frameToken, platform, journalDirectory };
  const parsePrepare = (raw) => {
    try {
    const result = readFrame(raw, PREPARE_PREFIX);
    if (result.schema !== 1 || result.jobId !== jobId || result.requestHash !== requestHash || !['prepared', 'rejected', 'outcome_unknown'].includes(result.status)) return unknown('INVALID_PREPARE_RESULT');
    if (result.status !== 'prepared') return result;
    if (typeof result.directory !== 'string' || !targetPath.isAbsolute(result.directory) || targetPath.basename(result.directory) !== targetPath.basename(directory) || (!/^~[\\/]/.test(directory) && targetPath.normalize(result.directory) !== targetPath.normalize(directory)) || !Array.isArray(result.files) || result.files.length !== stagedFiles.length) return unknown('INVALID_PREPARE_RESULT');
    for (const expected of stagedFiles) {
      const file = result.files.find((file) => file.kind === expected.kind);
      if (!file || file.sha256 !== expected.sha256 || file.path !== targetPath.join(result.directory, expected.name) || (file.currentSha256 !== null && !/^[a-f0-9]{64}$/.test(file.currentSha256))) return unknown('INVALID_PREPARE_RESULT');
    }
    return result;
    } catch { return unknown('INVALID_PREPARE_RESULT'); }
  };
  return {
    command: render(stageRuntime, { ...control, mode: detached ? 'launch' : 'execute' }),
    statusCommand: render(controlRuntime, { ...receiptControl, mode: 'status' }),
    cancelCommand: render(controlRuntime, { ...receiptControl, mode: 'cancel' }),
    prepareCommand: render(serialized(prepareStaging), control, true), parsePrepare, stagedFiles, staged: true,
    receiptPath, requestHash, parse,
  };
}
