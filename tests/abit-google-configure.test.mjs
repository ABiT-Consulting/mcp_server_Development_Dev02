import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { parseEnv } from 'node:util';
import { buildReleasePlan, writeReleasePlan } from '../scripts/abit-remote-configure.mjs';
import { prepareGoogleConfiguration, applyGoogleConfiguration, GoogleConfigurationError } from '../scripts/abit-google-configure.mjs';
import { ensurePrivateDirectory } from '../src/abit-private-runtime.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const script = path.join(repository, 'scripts', 'abit-google-configure.mjs');
const clientId = '123456789012-safeFixture.apps.googleusercontent.com';
const secret = 'Synthetic-Only-Private-Google-Client-Secret';
const callback = 'https://mcp.abit.ai/console/auth-oidc-callback';
const defaultWeb = () => ({
  client_id: clientId, client_secret: secret, project_id: 'synthetic-local-tests',
  auth_uri: 'https://accounts.google.com/o/oauth2/auth',
  token_uri: 'https://oauth2.googleapis.com/token',
  redirect_uris: [callback], javascript_origins: ['https://mcp.abit.ai']
});
function safeOutput(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  assert.ok(!text.includes(secret), 'A Google secret appeared in diagnostic output');
  assert.ok(!text.includes(clientId), 'A Google client ID appeared in diagnostic output');
}
function fixture(t) {
  const root = fs.mkdtempSync(path.join(repository, '.runtime', 'abit-google-configure-test-'));
  ensurePrivateDirectory(root);
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const runtime = path.join(root, 'runtime');
  writeReleasePlan(buildReleasePlan({ output: runtime }, {}));
  const files = {
    config: path.join(runtime, 'config.json'),
    gatewayEnv: path.join(runtime, 'gateway.env'),
    credentialsFile: path.join(root, 'google-web-client.json')
  };
  fs.writeFileSync(files.credentialsFile, JSON.stringify({ web: defaultWeb() }), { mode: 0o600, flag: 'wx' });
  ensurePrivateDirectory(root);
  return {
    ...files, root, runtime,
    credentials(value) { fs.writeFileSync(files.credentialsFile, typeof value === 'string' ? value : JSON.stringify(value)); },
    configValue() { return JSON.parse(fs.readFileSync(files.config, 'utf8')); },
    configWrite(value) { fs.writeFileSync(files.config, JSON.stringify(value, null, 2) + '\n'); },
    bytes() { return [fs.readFileSync(files.config), fs.readFileSync(files.gatewayEnv)]; }
  };
}
function code(expected) {
  return error => {
    assert.ok(error instanceof GoogleConfigurationError);
    assert.equal(error.code, expected);
    safeOutput({ message: error.message, details: error.details });
    return true;
  };
}
function noTransaction(f) {
  assert.equal(fs.existsSync(path.join(f.runtime, '.abit-google-configure.lock')), false);
  assert.deepEqual(fs.readdirSync(f.runtime).filter(name => name.endsWith('.tmp')), []);
}
function run(f, extra = []) {
  return spawnSync(process.execPath, [script, '--config', f.config, '--gateway-env', f.gatewayEnv, '--credentials-file', f.credentialsFile, ...extra], {
    cwd: repository, encoding: 'utf8', timeout: 30000, windowsHide: true
  });
}

test('dry run validates the exact Google registration without writing or returning credentials', t => {
  const f = fixture(t), before = f.bytes(), names = fs.readdirSync(f.runtime).sort();
  const preview = prepareGoogleConfiguration(f);
  assert.equal(preview.mode, 'preview');
  assert.equal(preview.writesPerformed, false);
  assert.equal(preview.publicOrigin, 'https://mcp.abit.ai');
  assert.equal(preview.redirectUri, callback);
  assert.deepEqual(preview.scopes, ['openid', 'profile', 'email']);
  assert.equal(preview.accountChooser, 'select_account');
  assert.equal(preview.automaticDeviceGrants, false);
  assert.equal(preview.localAdministratorMfa, true);
  assert.equal(preview.googleAccountLoginVerified, false);
  assert.deepEqual(preview.changes, ['domains.console.authStrategies.oidc', 'ABIT_GOOGLE_CLIENT_ID']);
  safeOutput(preview);
  assert.deepEqual(f.bytes(), before);
  assert.deepEqual(fs.readdirSync(f.runtime).sort(), names);
});

test('explicit write preserves unrelated config/env and retains exact private same-directory backups', t => {
  const f = fixture(t), original = f.configValue();
  original.settings.sessionKey = 'SyntheticExistingMeshSessionKey';
  original.domains.console.title = 'Preserved existing console';
  f.configWrite(original);
  fs.writeFileSync(f.gatewayEnv, '# Existing operator comment\r\n' + fs.readFileSync(f.gatewayEnv, 'utf8').replace(/\r?\n/g, '\r\n') + "EXISTING_SETTING='a=b # preserved'\r\n");
  const before = f.bytes();
  const result = applyGoogleConfiguration(prepareGoogleConfiguration(f));
  assert.equal(result.mode, 'written');
  assert.equal(result.writesPerformed, true);
  assert.equal(result.servicesRestarted, false);
  assert.equal(result.accountGrantsChanged, false);
  safeOutput(result);
  const actual = f.configValue(), strategy = actual.domains.console.authStrategies;
  assert.deepEqual(strategy, { oidc: {
    client: { client_id: clientId, client_secret: secret, redirect_uri: callback },
    custom: { preset: 'google' }, newAccounts: true, newAccountsRights: []
  } });
  delete actual.domains.console.authStrategies;
  assert.deepEqual(actual, original);
  const env = fs.readFileSync(f.gatewayEnv, 'utf8');
  assert.ok(env.startsWith(before[1].toString('utf8')));
  assert.equal(parseEnv(env).ABIT_GOOGLE_CLIENT_ID, clientId);
  assert.equal(parseEnv(env).EXISTING_SETTING, 'a=b # preserved');
  assert.ok(!env.includes(secret));
  assert.equal(result.backupFiles.length, 2);
  for (const [index, backup] of result.backupFiles.entries()) {
    assert.equal(path.dirname(backup), f.runtime);
    assert.deepEqual(fs.readFileSync(backup), before[index]);
    if (process.platform !== 'win32') assert.equal(fs.statSync(backup).mode & 0o777, 0o600);
  }
  if (process.platform !== 'win32') {
    for (const name of [f.config, f.gatewayEnv]) assert.equal(fs.statSync(name).mode & 0o777, 0o600);
  }
  noTransaction(f);
  const files = fs.readdirSync(f.runtime).sort(), applied = f.bytes();
  const again = applyGoogleConfiguration(prepareGoogleConfiguration(f));
  assert.equal(again.mode, 'unchanged');
  assert.equal(again.writesPerformed, false);
  assert.deepEqual(again.backupFiles, []);
  assert.deepEqual(fs.readdirSync(f.runtime).sort(), files);
  assert.deepEqual(f.bytes(), applied);
});

test('downloaded credentials must be a Web client with the exact callback and approved provider', t => {
  const f = fixture(t), before = f.bytes();
  const invalid = [
    [{ installed: defaultWeb() }, 'GOOGLE_WEB_CLIENT_REQUIRED'],
    [{ web: { ...defaultWeb(), redirect_uris: [callback + '/'] } }, 'GOOGLE_CALLBACK_MISMATCH'],
    [{ web: { ...defaultWeb(), redirect_uris: ['https://other.abit.ai/console/auth-oidc-callback'] } }, 'GOOGLE_CALLBACK_MISMATCH'],
    [{ web: { ...defaultWeb(), javascript_origins: ['https://other.abit.ai'] } }, 'GOOGLE_ORIGIN_MISMATCH'],
    [{ web: { ...defaultWeb(), token_uri: 'https://tokens.invalid/token' } }, 'GOOGLE_PROVIDER_MISMATCH'],
    [{ web: { ...defaultWeb(), client_secret: 'invalid whitespace' } }, 'GOOGLE_CONFIGURATION_INVALID'],
    [{ web: { ...defaultWeb(), client_id: 'client.invalid' } }, 'GOOGLE_CONFIGURATION_INVALID'],
    ['{"web":"' + secret, 'GOOGLE_JSON_INVALID']
  ];
  for (const [value, expected] of invalid) {
    f.credentials(value);
    assert.throws(() => prepareGoogleConfiguration(f), code(expected));
    assert.deepEqual(f.bytes(), before);
  }
  noTransaction(f);
});

test('conflicting federation, default grants, or mismatched origins are never merged', t => {
  const f = fixture(t), original = f.configValue();
  for (const mutate of [
    config => { config.domains.console.authStrategies = { google: { clientid: clientId } }; },
    config => { config.domains.console.newAccountsUserGroups = ['unrequested-group']; },
    config => { config.domains.console.newAccountsRights = ['fulladmin']; },
    config => { config.domains.console.newAccounts = true; },
    config => { config.domains.console.passwordRequirements.force2factor = false; }
  ]) {
    const altered = structuredClone(original); mutate(altered); f.configWrite(altered);
    const before = f.bytes();
    assert.throws(() => prepareGoogleConfiguration(f), error => {
      assert.ok(['PROVIDER_CONFLICT', 'CONFIG_PROFILE_INVALID'].includes(error.code)); safeOutput(error.message); return true;
    });
    assert.deepEqual(f.bytes(), before);
  }
  const other = buildReleasePlan({ output: f.runtime, publicUrl: 'https://other.abit.ai' }, {}).meshConfig;
  f.configWrite(other);
  const mismatched = f.bytes();
  // The reused Mesh validator rejects the foreign-origin callback before the
  // helper's final origin comparison; no configuration may be written either way.
  assert.throws(() => prepareGoogleConfiguration(f), code('CONFIG_PROFILE_INVALID'));
  assert.deepEqual(f.bytes(), mismatched);
  noTransaction(f);
});

test('existing provider credentials and gateway identity cannot be silently replaced', t => {
  const f = fixture(t);
  applyGoogleConfiguration(prepareGoogleConfiguration(f));
  const installed = f.bytes();
  f.credentials({ web: { ...defaultWeb(), client_secret: secret + '-rotation' } });
  assert.throws(() => prepareGoogleConfiguration(f), code('PROVIDER_CONFLICT'));
  assert.deepEqual(f.bytes(), installed);
  f.credentials({ web: defaultWeb() });
  fs.writeFileSync(f.gatewayEnv, installed[1].toString().replace(clientId, '987654321-different.apps.googleusercontent.com'));
  assert.throws(() => prepareGoogleConfiguration(f), code('GATEWAY_GOOGLE_CONFLICT'));
  fs.writeFileSync(f.gatewayEnv, installed[1].toString() + 'ABIT_GOOGLE_CLIENT_SECRET=' + secret + '\n');
  assert.throws(() => prepareGoogleConfiguration(f), code('GATEWAY_ENV_CONFLICT'));
});

test('preview-to-write edits are detected for config, environment and credential inputs', t => {
  const f = fixture(t);
  for (const filename of [f.config, f.gatewayEnv, f.credentialsFile]) {
    const original = fs.readFileSync(filename);
    const preview = prepareGoogleConfiguration(f);
    fs.appendFileSync(filename, '\n ');
    const changed = fs.readFileSync(filename);
    assert.throws(() => applyGoogleConfiguration(preview), code('INPUT_CHANGED'));
    assert.deepEqual(fs.readFileSync(filename), changed);
    assert.equal(fs.readdirSync(f.runtime).some(name => name.endsWith('.bak')), false);
    fs.writeFileSync(filename, original);
  }
  noTransaction(f);
});

test('an existing transaction marker blocks previews and a second writer', t => {
  const f = fixture(t), preview = prepareGoogleConfiguration(f), before = f.bytes();
  const marker = path.join(f.runtime, '.abit-google-configure.lock');
  fs.writeFileSync(marker, '{"phase":"recovery-required"}\n', { mode: 0o600 });
  assert.throws(() => prepareGoogleConfiguration(f), code('RECOVERY_REQUIRED'));
  assert.throws(() => applyGoogleConfiguration(preview), code('RECOVERY_REQUIRED'));
  assert.deepEqual(f.bytes(), before);
  assert.ok(fs.existsSync(marker));
});

test('hardlinks, linked parent directories and nonprivate credentials are rejected', t => {
  const f = fixture(t), hardlink = path.join(f.root, 'credential-alias.json');
  fs.linkSync(f.credentialsFile, hardlink);
  assert.throws(() => prepareGoogleConfiguration(f), code('PRIVATE_PATH_REQUIRED'));
  fs.unlinkSync(hardlink);
  const linked = path.join(f.root, 'linked-runtime');
  fs.symlinkSync(f.runtime, linked, process.platform === 'win32' ? 'junction' : 'dir');
  assert.throws(() => prepareGoogleConfiguration({ ...f, config: path.join(linked, 'config.json') }), code('PRIVATE_PATH_REQUIRED'));
  fs.unlinkSync(linked);
  if (process.platform === 'win32') {
    const literal = f.credentialsFile.replaceAll("'", "''");
    const ps = "$p='" + literal + "';$a=Get-Acl -LiteralPath $p;$s=New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545');$r=New-Object Security.AccessControl.FileSystemAccessRule($s,'Read','Allow');$a.AddAccessRule($r);Set-Acl -LiteralPath $p -AclObject $a";
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(ps, 'utf16le').toString('base64')], { windowsHide: true, stdio: 'pipe' });
  } else fs.chmodSync(f.credentialsFile, 0o644);
  assert.throws(() => prepareGoogleConfiguration(f), code('PRIVATE_PATH_REQUIRED'));
  ensurePrivateDirectory(f.root);
});

test('a second-file rename failure rolls back both originals and exposes no injected secret', t => {
  const f = fixture(t), before = f.bytes(), preview = prepareGoogleConfiguration(f);
  const io = { ...fs, renameSync(from, to) {
    if (to === f.gatewayEnv && !from.includes('.google-restore-')) throw new Error(secret);
    return fs.renameSync(from, to);
  } };
  assert.throws(() => applyGoogleConfiguration(preview, io), code('WRITE_FAILED_RESTORED'));
  assert.deepEqual(f.bytes(), before);
  assert.equal(fs.readdirSync(f.runtime).filter(name => name.endsWith('.bak')).length, 2);
  noTransaction(f);
  assert.throws(() => applyGoogleConfiguration(preview), code('PLAN_INVALID'));
});

test('a rename that succeeds then reports failure is detected and restored', t => {
  const f = fixture(t), before = f.bytes(), preview = prepareGoogleConfiguration(f);
  let thrown = false;
  const io = { ...fs, renameSync(from, to) {
    fs.renameSync(from, to);
    if (!thrown && to === f.config) { thrown = true; throw new Error(secret); }
  } };
  assert.throws(() => applyGoogleConfiguration(preview, io), code('WRITE_FAILED_RESTORED'));
  assert.deepEqual(f.bytes(), before);
  noTransaction(f);
});

test('unexpected concurrent content is preserved with a retained recovery marker', t => {
  const f = fixture(t), original = f.bytes(), preview = prepareGoogleConfiguration(f);
  const changed = Buffer.from('{"concurrentOperatorEdit":true}\n');
  const io = { ...fs, renameSync(from, to) {
    if (to === f.gatewayEnv) {
      fs.writeFileSync(f.config, changed);
      throw new Error(secret);
    }
    fs.renameSync(from, to);
  } };
  assert.throws(() => applyGoogleConfiguration(preview, io), error => {
    code('RECOVERY_REQUIRED')(error);
    assert.equal(error.details.rollback, 'review-required');
    assert.ok(fs.existsSync(error.details.transactionMarker));
    return true;
  });
  assert.deepEqual(fs.readFileSync(f.config), changed);
  assert.deepEqual(fs.readFileSync(f.gatewayEnv), original[1]);
  assert.throws(() => prepareGoogleConfiguration(f), code('RECOVERY_REQUIRED'));
  assert.equal(fs.readdirSync(f.runtime).filter(name => name.endsWith('.bak')).length, 2);
});

test('CLI is paths-only, defaults to redacted preview and requires explicit write', t => {
  const f = fixture(t), before = f.bytes();
  const preview = run(f);
  assert.equal(preview.status, 0, preview.stderr);
  safeOutput(preview.stdout + preview.stderr);
  assert.equal(JSON.parse(preview.stdout).writesPerformed, false);
  assert.deepEqual(f.bytes(), before);
  const rejected = run(f, ['--client-secret', secret]);
  assert.equal(rejected.status, 1);
  safeOutput(rejected.stdout + rejected.stderr);
  assert.equal(JSON.parse(rejected.stderr).error.code, 'ARGUMENT_INVALID');
  assert.deepEqual(f.bytes(), before);
  const written = run(f, ['--write']);
  assert.equal(written.status, 0, written.stderr);
  safeOutput(written.stdout + written.stderr);
  assert.equal(JSON.parse(written.stdout).mode, 'written');
  assert.equal(f.configValue().domains.console.authStrategies.oidc.client.client_secret, secret);
  noTransaction(f);
});

test('unsafe permissions on a newly created backup are rejected before any private bytes are written', t => {
  const f = fixture(t), before = f.bytes();
  if (process.platform === 'win32') {
    // A private parent without inheritable ACEs must not be assumed to protect children.
    const literal = f.runtime.replaceAll("'", "''");
    const ps = "$p='" + literal + "';$a=New-Object Security.AccessControl.DirectorySecurity;$a.SetAccessRuleProtection($true,$false);$id=[Security.Principal.WindowsIdentity]::GetCurrent().User;$a.SetOwner($id);foreach($s in @($id.Value,'S-1-5-18','S-1-5-32-544')|Select-Object -Unique){$sid=New-Object Security.Principal.SecurityIdentifier($s);$a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','Allow')))};Set-Acl -LiteralPath $p -AclObject $a";
    execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(ps, 'utf16le').toString('base64')], { windowsHide: true, stdio: 'pipe' });
  }
  const preview = prepareGoogleConfiguration(f);
  let unsafeFd, unsafePath, credentialWriteCalls = 0;
  const io = { ...fs,
    openSync(filename, flags, mode) {
      const fd = fs.openSync(filename, flags, mode);
      if (filename.endsWith('.bak') && unsafeFd === undefined) {
        unsafeFd = fd; unsafePath = filename;
        if (process.platform === 'win32') {
          const literal = filename.replaceAll("'", "''");
          const ps = "$p='" + literal + "';$a=Get-Acl -LiteralPath $p;$s=New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545');$a.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($s,'Read','Allow')));Set-Acl -LiteralPath $p -AclObject $a";
          execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(ps, 'utf16le').toString('base64')], { windowsHide: true, stdio: 'pipe' });
        } else fs.chmodSync(filename, 0o644);
      }
      return fd;
    },
    writeFileSync(target, bytes, options) {
      if (target === unsafeFd) credentialWriteCalls++;
      return fs.writeFileSync(target, bytes, options);
    }
  };
  assert.throws(() => applyGoogleConfiguration(preview, io), code('WRITE_FAILED_RESTORED'));
  assert.equal(credentialWriteCalls, 0);
  assert.ok(unsafePath);
  assert.equal(fs.existsSync(unsafePath), false);
  assert.deepEqual(f.bytes(), before);
  noTransaction(f);
  ensurePrivateDirectory(f.root);
});

test('a partial failed backup is never advertised as a verified recovery copy', t => {
  const f = fixture(t), before = f.bytes(), preview = prepareGoogleConfiguration(f);
  let backupFd, failed = false;
  const io = { ...fs,
    openSync(filename, flags, mode) {
      const fd = fs.openSync(filename, flags, mode);
      if (filename.endsWith('.bak') && backupFd === undefined) backupFd = fd;
      return fd;
    },
    writeFileSync(target, bytes, options) {
      if (target === backupFd && !failed) {
        failed = true; fs.writeFileSync(target, bytes.subarray(0, 8));
        throw new Error(secret);
      }
      return fs.writeFileSync(target, bytes, options);
    }
  };
  assert.throws(() => applyGoogleConfiguration(preview, io), error => {
    code('WRITE_FAILED_RESTORED')(error);
    assert.deepEqual(error.details.backupFiles, []);
    return true;
  });
  assert.equal(failed, true);
  assert.deepEqual(f.bytes(), before);
  noTransaction(f);
});
