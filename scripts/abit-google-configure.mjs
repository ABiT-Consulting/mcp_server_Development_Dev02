/**
 * Prepare or explicitly apply Google OIDC to this repository's existing private
 * Mesh runtime. Paths only on the CLI. No network, service or account actions.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { parseEnv } from 'node:util';
import { pathToFileURL } from 'node:url';
import { buildReleasePlan } from './abit-remote-configure.mjs';
import { assertHubNodeVersion, validateMeshConfiguration } from './abit-mesh-start.mjs';

const privatePlans = new WeakMap();
const lockName = '.abit-google-configure.lock';
const hash = value => createHash('sha256').update(value).digest('hex');
const isObject = value => !!value && typeof value === 'object' && !Array.isArray(value);
const pathKey = value => process.platform === 'win32' ? value.toLowerCase() : value;
const allowedMetadata = Object.freeze({
  issuer: 'https://accounts.google.com',
  scopes: ['openid', 'profile', 'email'],
  accountChooser: 'select_account',
  automaticDeviceGrants: false,
  localAdministratorMfa: true
});

export class GoogleConfigurationError extends Error {
  constructor(code, message, details) {
    super(message);
    this.name = 'GoogleConfigurationError';
    this.code = code;
    if (details) this.details = details;
  }
}
function fail(code, message, details) { throw new GoogleConfigurationError(code, message, details); }
function safeFailure(error) {
  return error instanceof GoogleConfigurationError ? error :
    new GoogleConfigurationError('CONFIGURATION_IO_FAILED', 'Private configuration access failed. Check the supplied paths and permissions; no credential values are reported.');
}
function safePath(value) {
  if (typeof value !== 'string' || !value || /[\x00-\x1f\x7f]/.test(value)) fail('PATH_INVALID', 'Supply existing file paths without control characters.');
  return path.resolve(value);
}
function noLinks(target) {
  let current = target;
  while (true) {
    if (fs.existsSync(current) && fs.lstatSync(current).isSymbolicLink()) fail('PRIVATE_PATH_REQUIRED', 'Configuration paths cannot cross a symbolic link or junction.');
    const parent = path.dirname(current);
    if (current === parent) break;
    current = parent;
  }
}
function assertPrivateFiles(files) {
  const targets = new Map();
  for (const file of files) {
    noLinks(file);
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) fail('PRIVATE_PATH_REQUIRED', 'Inputs and generated files must be regular, unlinked private files.');
    targets.set(file, stat);
    const parent = path.dirname(file), parentStat = fs.lstatSync(parent);
    if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) fail('PRIVATE_PATH_REQUIRED', 'The containing directory must be a real private directory.');
    targets.set(parent, parentStat);
  }
  if (process.platform === 'win32') {
    const encoded = Buffer.from(JSON.stringify([...targets.keys()]), 'utf8').toString('base64');
    const script = [
      "$ErrorActionPreference='Stop'",
      "$paths=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encoded + "')))",
      "$allowed=@([Security.Principal.WindowsIdentity]::GetCurrent().User.Value,'S-1-5-18','S-1-5-32-544')",
      "foreach($p in $paths){",
      " $item=Get-Item -LiteralPath $p -Force",
      " if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse point'}",
      " $acl=Get-Acl -LiteralPath $p",
      " $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value",
      " if($allowed -notcontains $owner){throw 'Unexpected owner'}",
      " $allows=0; foreach($rule in $acl.Access){if($rule.AccessControlType -eq 'Allow'){$allows++; if($allowed -notcontains $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value){throw 'Nonprivate ACL'}}}",
      " if($allows -eq 0){throw 'Empty or null DACL'}",
      "}"
    ].join('\n');
    try {
      execFileSync('powershell.exe', ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { windowsHide: true, timeout: 30000, stdio: 'pipe' });
    } catch { fail('PRIVATE_PATH_REQUIRED', 'Files and their containing directories must admit only this service identity, SYSTEM and Administrators.'); }
  } else {
    for (const stat of targets.values()) {
      if (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0 || (stat.isFile() && (stat.mode & 0o111) !== 0)) {
        fail('PRIVATE_PATH_REQUIRED', 'Files must be owner-private and nonexecutable, with owner-private containing directories.');
      }
    }
  }
}
function snapshot(file, maximumBytes = 1024 * 1024) {
  const before = fs.lstatSync(file);
  if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1 || before.size > maximumBytes) fail('PRIVATE_FILE_INVALID', 'A private input is not a supported regular file or exceeds its size limit.');
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const opened = fs.fstatSync(fd);
    if (opened.dev !== before.dev || opened.ino !== before.ino || opened.nlink !== 1) fail('INPUT_CHANGED', 'A private input changed during validation.');
    const bytes = fs.readFileSync(fd);
    const after = fs.fstatSync(fd);
    if (bytes.length > maximumBytes || opened.size !== after.size || opened.mtimeMs !== after.mtimeMs || opened.ctimeMs !== after.ctimeMs) fail('INPUT_CHANGED', 'A private input changed during validation.');
    return { path: file, bytes, sha256: hash(bytes), dev: opened.dev, ino: opened.ino, maximumBytes };
  } finally { fs.closeSync(fd); }
}
function textOf(record) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(record.bytes); }
  catch { fail('PRIVATE_FILE_INVALID', 'A private input must contain valid UTF-8 text.'); }
}
function jsonOf(record, kind) {
  try { return JSON.parse(textOf(record).replace(/^\uFEFF/, '')); }
  catch (error) {
    if (error instanceof GoogleConfigurationError) throw error;
    fail(kind, 'A supplied JSON document is invalid; its contents are not reported.');
  }
}
function caseKey(object, name) {
  if (!isObject(object)) fail('CONFIG_PROFILE_INVALID', 'The existing Mesh configuration must match the reviewed console profile.');
  const keys = Object.keys(object).filter(key => key.toLowerCase() === name.toLowerCase());
  if (keys.length > 1) fail('CONFIG_PROFILE_INVALID', 'The configuration contains ambiguous property names.');
  return keys[0];
}
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!isObject(value)) return value;
  const result = Object.create(null);
  for (const key of Object.keys(value).sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()))) {
    const lower = key.toLowerCase();
    if (['__proto__', 'prototype', 'constructor'].includes(lower) || Object.hasOwn(result, lower)) fail('CONFIG_PROFILE_INVALID', 'The configuration contains ambiguous or unsafe property names.');
    result[lower] = canonical(value[key]);
  }
  return result;
}
function parseGateway(record) {
  const text = textOf(record);
  let values;
  try { values = parseEnv(text); } catch { fail('GATEWAY_ENV_INVALID', 'The gateway environment file could not be parsed safely.'); }
  const publicCount = (text.match(/^[ \t]*(?:export[ \t]+)?ABIT_PUBLIC_URL[ \t]*=/gm) || []).length;
  const googleCount = (text.match(/^[ \t]*(?:export[ \t]+)?ABIT_GOOGLE_CLIENT_ID[ \t]*=/gm) || []).length;
  if (publicCount !== 1 || !values.ABIT_PUBLIC_URL || googleCount > 1) fail('GATEWAY_ENV_INVALID', 'The gateway public origin and Google client setting must be unambiguous.');
  if (Object.hasOwn(values, 'ABIT_GOOGLE_CLIENT_SECRET')) fail('GATEWAY_ENV_CONFLICT', 'Google client secrets belong in protected Mesh configuration, not the gateway environment.');
  return { text, values };
}
function googleWebCredentials(value, publicOrigin) {
  if (!isObject(value) || Object.keys(value).length !== 1 || !isObject(value.web)) fail('GOOGLE_WEB_CLIENT_REQUIRED', 'Use the downloaded Google OAuth Web application client JSON.');
  const web = value.web, callback = publicOrigin + '/console/auth-oidc-callback';
  if (!Array.isArray(web.redirect_uris) || !web.redirect_uris.every(item => typeof item === 'string') || !web.redirect_uris.includes(callback)) {
    fail('GOOGLE_CALLBACK_MISMATCH', 'The Google Web client must register the exact ABiT public OIDC callback.');
  }
  if (web.javascript_origins !== undefined && (!Array.isArray(web.javascript_origins) || !web.javascript_origins.every(item => typeof item === 'string') || (web.javascript_origins.length && !web.javascript_origins.includes(publicOrigin)))) {
    fail('GOOGLE_ORIGIN_MISMATCH', 'The Google Web client JavaScript origins do not include the exact public origin.');
  }
  if ((web.auth_uri !== undefined && !['https://accounts.google.com/o/oauth2/auth', 'https://accounts.google.com/o/oauth2/v2/auth'].includes(web.auth_uri)) ||
      (web.token_uri !== undefined && web.token_uri !== 'https://oauth2.googleapis.com/token')) {
    fail('GOOGLE_PROVIDER_MISMATCH', 'The credential document does not describe the approved Google provider.');
  }
  return { ABIT_GOOGLE_CLIENT_ID: web.client_id, ABIT_GOOGLE_CLIENT_SECRET: web.client_secret };
}
function unchanged(record) {
  assertPrivateFiles(record.inputs.map(item => item.path));
  for (const original of record.inputs) {
    const current = snapshot(original.path, original.maximumBytes);
    if (current.dev !== original.dev || current.ino !== original.ino || current.sha256 !== original.sha256) {
      fail('INPUT_CHANGED', 'An input changed after preview. Prepare a fresh preview before writing.');
    }
  }
}

export function prepareGoogleConfiguration({ config, gatewayEnv, credentialsFile } = {}) {
  try {
    assertHubNodeVersion();
    const configPath = safePath(config), envPath = safePath(gatewayEnv), credentialsPath = safePath(credentialsFile);
    if (new Set([configPath, envPath, credentialsPath].map(pathKey)).size !== 3) fail('PATH_CONFLICT', 'Mesh configuration, gateway environment and credential inputs must be different files.');
    assertPrivateFiles([configPath, envPath, credentialsPath]);
    const runtime = fs.realpathSync(path.dirname(configPath));
    if (pathKey(runtime) !== pathKey(fs.realpathSync(path.dirname(envPath)))) fail('RUNTIME_MISMATCH', 'Mesh configuration and gateway environment must share the same existing private runtime directory.');
    if (fs.existsSync(path.join(runtime, lockName))) fail('RECOVERY_REQUIRED', 'An existing Google configuration transaction requires review before another attempt.');
    const configInput = snapshot(configPath), envInput = snapshot(envPath, 256 * 1024), credentialsInput = snapshot(credentialsPath, 256 * 1024);
    const configObject = jsonOf(configInput, 'CONFIG_JSON_INVALID'), gateway = parseGateway(envInput);
    let publicUrl;
    try {
      const url = new URL(gateway.values.ABIT_PUBLIC_URL);
      if (url.protocol !== 'https:' || url.username || url.password || url.pathname !== '/' || url.search || url.hash) throw new Error();
      publicUrl = url.origin;
    } catch { fail('PUBLIC_ORIGIN_INVALID', 'The existing gateway must specify a bare public HTTPS origin.'); }
    const environment = googleWebCredentials(jsonOf(credentialsInput, 'GOOGLE_JSON_INVALID'), publicUrl);
    let generated;
    try { generated = buildReleasePlan({ publicUrl, output: runtime, googleOidc: true }, environment); }
    catch { fail('GOOGLE_CONFIGURATION_INVALID', 'The Google credential pair or current repository runtime does not satisfy the reviewed configuration requirements.'); }
    const strategy = generated.meshConfig.domains.console.authStrategies;
    const candidate = structuredClone(configObject);
    const domainsKey = caseKey(candidate, 'domains'), domains = candidate[domainsKey];
    const consoleKey = caseKey(domains, 'console'), consoleDomain = domains[consoleKey];
    const strategiesKey = caseKey(consoleDomain, 'authStrategies');
    let configChanged = false;
    if (strategiesKey !== undefined) {
      if (JSON.stringify(canonical(consoleDomain[strategiesKey])) !== JSON.stringify(canonical(strategy))) fail('PROVIDER_CONFLICT', 'Existing federation differs from the supplied approved Google configuration; it will not be overwritten.');
    } else {
      consoleDomain.authStrategies = strategy;
      configChanged = true;
    }
    let profile;
    try { profile = validateMeshConfiguration(candidate, runtime); }
    catch { fail('CONFIG_PROFILE_INVALID', 'The merged configuration does not satisfy the reviewed Mesh profile, MFA and zero-grant requirements.'); }
    if (profile.publicUrl !== publicUrl || profile.googleOidc !== true) fail('PUBLIC_ORIGIN_MISMATCH', 'Mesh and gateway public origins must match the exact Google callback origin.');
    const currentId = gateway.values.ABIT_GOOGLE_CLIENT_ID;
    if (currentId !== undefined && currentId !== environment.ABIT_GOOGLE_CLIENT_ID) fail('GATEWAY_GOOGLE_CONFLICT', 'The existing gateway Google client setting conflicts with this registration; it will not be overwritten.');
    const envChanged = currentId === undefined;
    const newline = gateway.text.includes('\r\n') ? '\r\n' : '\n';
    const newEnvText = envChanged ? gateway.text + (gateway.text.endsWith('\n') ? '' : newline) + "ABIT_GOOGLE_CLIENT_ID='" + environment.ABIT_GOOGLE_CLIENT_ID + "'" + newline : gateway.text;
    const expectedEnv = { ...gateway.values, ABIT_GOOGLE_CLIENT_ID: environment.ABIT_GOOGLE_CLIENT_ID };
    const actualEnv = parseEnv(newEnvText);
    if (JSON.stringify(Object.entries(actualEnv).sort()) !== JSON.stringify(Object.entries(expectedEnv).sort())) fail('GATEWAY_ENV_INVALID', 'Appending the Google setting would change unrelated environment values.');
    const configNewline = textOf(configInput).includes('\r\n') ? '\r\n' : '\n';
    const configText = JSON.stringify(candidate, null, 2).replace(/\n/g, configNewline) + configNewline;
    const targets = [
      { ...configInput, changed: configChanged, next: configChanged ? Buffer.from(configText, 'utf8') : configInput.bytes },
      { ...envInput, changed: envChanged, next: envChanged ? Buffer.from(newEnvText, 'utf8') : envInput.bytes }
    ];
    const metadata = {
      mode: 'preview', writesPerformed: false, alreadyConfigured: !configChanged && !envChanged,
      publicOrigin: publicUrl, redirectUri: generated.googleOidc.redirectUri,
      ...allowedMetadata,
      clientIdFingerprint: hash(environment.ABIT_GOOGLE_CLIENT_ID).slice(0, 16),
      configurationFile: configPath, gatewayEnvironmentFile: envPath,
      changes: [
        ...(configChanged ? ['domains.console.authStrategies.oidc'] : []),
        ...(envChanged ? ['ABIT_GOOGLE_CLIENT_ID'] : [])
      ],
      servicesRestarted: false, accountGrantsChanged: false, googleAccountLoginVerified: false
    };
    const preview = structuredClone(metadata);
    privatePlans.set(preview, { metadata, runtime, inputs: [configInput, envInput, { ...credentialsInput, bytes: undefined }], targets });
    return preview;
  } catch (error) { throw safeFailure(error); }
}

function writePrivate(io, filename, bytes) {
  const fd = io.openSync(filename, 'wx', 0o600);
  let opened, failed;
  try {
    opened = io.fstatSync(fd);
    // Windows mode 0600 does not create a DACL. Verify the still-empty file
    // before any secret-bearing backup, staged or recovery bytes are written.
    assertPrivateFiles([filename]);
    io.writeFileSync(fd, bytes); io.fsyncSync(fd);
  } catch (error) { failed = error; }
  finally { io.closeSync(fd); }
  if (failed) {
    try {
      const current = fs.lstatSync(filename);
      if (opened && current.dev === opened.dev && current.ino === opened.ino && current.size === 0) removeOwn(io, filename);
    } catch { /* The caller retains the transaction barrier when cleanup is uncertain. */ }
    throw failed;
  }
}
function syncDirectory(io, directory) {
  if (process.platform === 'win32') return;
  const fd = io.openSync(directory, 'r');
  try { io.fsyncSync(fd); } finally { io.closeSync(fd); }
}
function removeOwn(io, filename) {
  if (!filename) return;
  try { io.unlinkSync(filename); } catch (error) { if (error.code !== 'ENOENT') throw error; }
}
// The filesystem adapter is injectable only by trusted in-process fault tests.
// The CLI always uses node:fs and exposes no mutation or recovery bypass flag.
export function applyGoogleConfiguration(preview, io = fs) {
  const record = privatePlans.get(preview);
  if (!record) fail('PLAN_INVALID', 'Prepare a fresh private configuration preview before writing.');
  privatePlans.delete(preview);
  let lockFd, acquired = false, phase = 'unstarted';
  const transactionId = randomUUID(), lockPath = path.join(record.runtime, lockName), files = [];
  const journal = () => {
    const body = Buffer.from(JSON.stringify({
      schema: 'abit-google-configuration/v1', transactionId, phase,
      files: files.map(item => ({
        target: path.basename(item.target.path), backup: path.basename(item.backup),
        beforeSha256: item.target.sha256, afterSha256: hash(item.target.next), backupVerified: item.backupVerified === true
      }))
    }) + '\n');
    io.ftruncateSync(lockFd, 0); io.writeSync(lockFd, body, 0, body.length, 0); io.fsyncSync(lockFd);
  };
  try {
    unchanged(record);
    if (fs.existsSync(lockPath)) fail('RECOVERY_REQUIRED', 'An existing Google configuration transaction requires review before another attempt.');
    if (!record.targets.some(item => item.changed)) return { ...record.metadata, mode: 'unchanged', writesPerformed: false, backupFiles: [] };
    try { lockFd = io.openSync(lockPath, 'wx', 0o600); acquired = true; }
    catch { fail('RECOVERY_REQUIRED', 'Another Google configuration transaction exists or the private runtime is not writable.'); }
    phase = 'preparing'; journal();
    unchanged(record);
    for (const target of record.targets) {
      const basename = path.basename(target.path);
      const entry = {
        target, backup: path.join(record.runtime, basename + '.before-google-' + transactionId + '.bak'),
        staged: target.changed ? path.join(record.runtime, basename + '.google-' + transactionId + '.tmp') : null
      };
      files.push(entry);
      writePrivate(io, entry.backup, target.bytes);
      if (snapshot(entry.backup).sha256 !== target.sha256) fail('WRITE_VERIFICATION_FAILED', 'A private backup could not be verified.');
      entry.backupVerified = true;
      if (entry.staged) writePrivate(io, entry.staged, target.next);
    }
    assertPrivateFiles([lockPath, ...files.flatMap(item => item.staged ? [item.backup, item.staged] : [item.backup])]);
    unchanged(record);
    phase = 'prepared'; journal(); syncDirectory(io, record.runtime);
    for (const item of files) {
      if (!item.staged) continue;
      phase = 'committing'; journal();
      io.renameSync(item.staged, item.target.path);
      syncDirectory(io, record.runtime);
    }
    assertPrivateFiles(record.targets.map(item => item.path));
    for (const target of record.targets) if (snapshot(target.path).sha256 !== hash(target.next)) fail('WRITE_VERIFICATION_FAILED', 'Written configuration could not be verified.');
    phase = 'completed'; journal();
    io.closeSync(lockFd); lockFd = undefined;
    removeOwn(io, lockPath);
    syncDirectory(io, record.runtime); acquired = false;
    return { ...record.metadata, mode: 'written', writesPerformed: true, backupFiles: files.map(item => item.backup) };
  } catch (error) {
    if (!acquired) throw safeFailure(error);
    let restored = true;
    for (const target of record.targets) {
      let restoration;
      try {
        assertPrivateFiles([target.path]);
        const current = snapshot(target.path);
        if (current.sha256 === target.sha256) continue;
        if (current.sha256 !== hash(target.next)) { restored = false; continue; }
        restoration = path.join(record.runtime, path.basename(target.path) + '.google-restore-' + transactionId + '.tmp');
        writePrivate(io, restoration, target.bytes);
        io.renameSync(restoration, target.path);
        if (snapshot(target.path).sha256 !== target.sha256) restored = false;
      } catch { restored = false; }
      finally { try { removeOwn(io, restoration); } catch { restored = false; } }
    }
    for (const item of files) { try { removeOwn(io, item.staged); } catch { restored = false; } }
    try { phase = restored ? 'restored' : 'recovery-required'; if (lockFd !== undefined) journal(); } catch { restored = false; }
    try { if (lockFd !== undefined) io.closeSync(lockFd); lockFd = undefined; } catch { restored = false; }
    if (restored) {
      try { removeOwn(io, lockPath); syncDirectory(io, record.runtime); } catch { restored = false; }
    }
    const details = { rollback: restored ? 'restored' : 'review-required', backupFiles: files.filter(item => item.backupVerified && fs.existsSync(item.backup)).map(item => item.backup) };
    if (!restored) {
      // Even an unlink/directory-sync failure must leave a visible retry barrier.
      try {
        if (!fs.existsSync(lockPath)) writePrivate(io, lockPath, Buffer.from(JSON.stringify({ schema: 'abit-google-configuration/v1', transactionId, phase: 'recovery-required' }) + '\n'));
      } catch { /* Safe error still requires manual review when the filesystem is unavailable. */ }
      details.transactionMarker = lockPath;
    }
    fail(restored ? 'WRITE_FAILED_RESTORED' : 'RECOVERY_REQUIRED',
      restored ? 'The write failed; original configuration was restored. Any verified recovery copies are listed separately.' :
        'The write outcome needs private recovery review. Backups and the transaction marker are retained; do not restart services or retry the write.',
      details);
  }
}
function parseArgs(args) {
  const result = {}, names = { '--config': 'config', '--gateway-env': 'gatewayEnv', '--credentials-file': 'credentialsFile' };
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === '--write') result.write = true;
    else if (arg === '--help' || arg === '-h') result.help = true;
    else if (names[arg]) {
      if (result[names[arg]] !== undefined || !args[index + 1] || args[index + 1].startsWith('--')) fail('ARGUMENT_INVALID', 'Each required file-path option must be supplied exactly once.');
      result[names[arg]] = args[++index];
    } else fail('ARGUMENT_INVALID', 'Unknown option. Supply file paths only; credential values are not accepted as command-line arguments.');
  }
  return result;
}
if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const options = parseArgs(process.argv.slice(2));
    if (options.help) {
      console.log('Usage: node scripts/abit-google-configure.mjs --config FILE --gateway-env FILE --credentials-file GOOGLE_WEB_CLIENT_JSON [--write]\nDefault is a read-only, redacted preview. --write preserves unrelated configuration, creates private backups in the same runtime and replaces files atomically. No services are restarted and no account rights are granted. Credential values are never CLI arguments.');
    } else {
      const preview = prepareGoogleConfiguration(options);
      console.log(JSON.stringify(options.write ? applyGoogleConfiguration(preview) : preview, null, 2));
    }
  } catch (error) {
    const safe = safeFailure(error);
    console.error(JSON.stringify({ error: { code: safe.code, message: safe.message, ...(safe.details || {}) } }));
    process.exitCode = 1;
  }
}
