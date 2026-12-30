import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import {
  CURRENT_AD_CI_PROVIDER, CURRENT_AD_CI_ENVIRONMENT,
  validateCurrentAdCiProfile, focusedTestFiles
} from '../scripts/abit-remote-activate.mjs';
import { buildReleasePlan } from '../scripts/abit-remote-configure.mjs';

// Synthetic, read-only profile fixtures. No live configuration/database reads,
// service commands, directory authentication, prepare, activation or recovery.
const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const runtime = path.join(repository, '.runtime', 'abit-access-recovery-ci-fixture');
const clone = value => structuredClone(value);
function fixture() {
  const plan = buildReleasePlan({
    publicUrl: 'https://mcp.abit.ai', output: runtime,
    googleOidc: true, adAuth: true, adGoogleMigration: true, devicePairing: true
  }, {
    ...CURRENT_AD_CI_ENVIRONMENT,
    ABIT_GOOGLE_CLIENT_ID: '123456789-ci-fixture.apps.googleusercontent.com',
    ABIT_GOOGLE_CLIENT_SECRET: 'synthetic-google-secret-for-ci-only'
  });
  // The plan intentionally freezes its native directory profile. Negative
  // tests vary a copy so they exercise the verifier, not JavaScript's setter.
  return { configuration: clone(plan.meshConfig), environment: clone(plan.gatewayEnv) };
}
const validate = value => validateCurrentAdCiProfile(value.configuration, value.environment, { runtime });

test('current AD verification validates the real configuration boundary and preserves every input', () => {
  const value = fixture(), before = clone(value);
  assert.deepEqual(validate(value), {
    provider: CURRENT_AD_CI_PROVIDER, readOnly: true, activationPermitted: false
  });
  assert.deepEqual(value, before);
  assert.equal(JSON.stringify(validate(value)).includes('synthetic-google-secret'), false);
  assert.ok(Object.isFrozen(CURRENT_AD_CI_ENVIRONMENT));
});
test('current AD verification rejects a Google-only profile and a missing migration provider', () => {
  const google = fixture();
  for (const name of ['auth', 'abitad', 'ldapUserKey', 'ldapUserName', 'ldapUserEmail', 'ldapUserRealName', 'abitad_google_migration'])
    delete google.configuration.domains.console[name];
  delete google.configuration.settings.abitAdLoginAttemptDatabase;
  assert.throws(() => validate(google), error => error.code === 'CURRENT_AD_PROVIDER_REQUIRED');
  const adOnly = fixture();
  delete adOnly.configuration.domains.console.authStrategies;
  delete adOnly.configuration.domains.console.abitad_google_migration;
  assert.throws(() => validate(adOnly), error => error.code === 'CURRENT_AD_PROVIDER_REQUIRED');
});
test('the current AD domain and directory endpoint cannot silently change', () => {
  for (const change of [
    value => { value.configuration.domains.console.abitad.dc_hostname = 'otherdc.abitcons.com'; },
    value => { value.configuration.domains.console.abitad.domain_sid = 'S-1-5-21-1-2-3'; },
    value => { value.configuration.domains.console.abitad.required_group_sids = ['S-1-5-21-2761477701-903393555-3608614079-512']; }
  ]) {
    const value = fixture(); change(value);
    const before = clone(value);
    assert.throws(() => validate(value));
    assert.deepEqual(value, before);
  }
});
test('private AD environment policy, provider identity and inherited overrides fail closed', () => {
  for (const change of [
    value => { value.environment.ABIT_AD_ENABLED = '0'; },
    value => { value.environment.ABIT_AD_GOOGLE_MIGRATION = '0'; },
    value => { value.environment.ABIT_AD_DC_HOSTNAME = 'otherdc.abitcons.com'; },
    value => { value.environment.ABIT_AD_UNREVIEWED_OPTION = '1'; },
    value => { value.environment.ABIT_ENTRA_CLIENT_ID = 'unreviewed'; },
    value => { value.environment.ABIT_GOOGLE_CLIENT_ID = 'different.apps.googleusercontent.com'; }
  ]) {
    const value = fixture(); change(value);
    const before = clone(value);
    assert.throws(() => validate(value));
    assert.deepEqual(value, before);
  }
  const value = fixture();
  assert.throws(() => validateCurrentAdCiProfile(value.configuration, value.environment, {
    runtime, inheritedEnvironment: { ABIT_AD_ENABLED: '1' }
  }), error => error.code === 'CURRENT_AD_INHERITED_OVERRIDE_DENIED');
});
test('current AD verification keeps MFA, explicit device grants and exact private routes', () => {
  for (const change of [
    value => { value.configuration.domains.console.passwordRequirements.force2factor = false; },
    value => { value.configuration.domains.console.passwordRequirements.skip2factor = ['127.0.0.1']; },
    value => { value.configuration.domains.console.newAccountsRights = 4294967295; },
    value => { value.environment.ABIT_MESH_CONFIG = path.join(runtime, 'other.json'); },
    value => { value.environment.ABIT_RUNTIME_DIR = path.dirname(runtime); },
    value => { value.environment.ABIT_MESH_BASE_URL = 'http://192.0.2.1:3896/console/'; },
    value => { value.environment.ABIT_DEVICE_PAIRING_ENABLED = '0'; }
  ]) {
    const value = fixture(); change(value);
    assert.throws(() => validate(value));
  }
});
test('both recovery suites are explicitly present in the exact committed CI test set', () => {
  const files = focusedTestFiles();
  assert.ok(files.includes('tests/abit-device-access-recovery.test.mjs'));
  assert.ok(files.includes('tests/abit-access-recovery-ci.test.mjs'));
  assert.equal(new Set(files).size, files.length);
});

function actualPipelineSections() {
  const yaml = fs.readFileSync(path.join(repository, 'azure-pipelines-abit-remote.yml'), 'utf8');
  const first = yaml.indexOf("      import fcntl,");
  const last = yaml.indexOf("\n      PY\n", first);
  assert.ok(first >= 0 && last > first);
  const python = yaml.slice(first, last).replace(/^      /gm, '');
  function section(start, end) {
    const from = python.indexOf(start), to = python.indexOf(end, from + start.length);
    assert.ok(from >= 0 && to > from, 'reviewed pipeline boundary is present');
    return python.slice(from, to).replace(/^    /gm, '');
  }
  return {
    guards: section("    require(re.fullmatch('[a-f0-9]{40}', expected)", "    require(run(['id', '-un'])"),
    preparation: section("    if retained_prior_commit:", "    print(json.dumps({'status': 'completed'"),
    capture: section("    capture_name =", "    baseline ="),
    integrity: section("    require(json.loads(run([node, '--input-type=module', '-e', capture]).stdout) == baseline,",
                       "    require(untracked_fingerprints()"),
    yaml
  };
}
function exercisePipeline(input) {
  const python = "\nimport json,re,sys\nfrom types import SimpleNamespace\nvalue=json.load(sys.stdin)\ndef require(ok,code):\n if not ok: raise RuntimeError(code)\nbase=dict(expected='a'*40,run_id='12345',deploy='false',activate_ad='false',\n rollback_ad='false',verify_current_ad='true',ad_approval='',ad_plan_hash='',ad_activation_run='',retained_prior_commit='',retained_prior_run='')\nresults=[]\nfor overrides in value.get('modes',[]):\n scope=dict(base,**overrides);actions=[]\n def inspection(args,**kwargs):\n  if args != ['unused','scripts/abit-remote-retained-ad-inspect.mjs','a'*40,'12345',scope['retained_prior_commit'],scope['retained_prior_run']]: raise RuntimeError('UNEXPECTED_PROCESS')\n  actions.append('read_only_inspection')\n  observed=dict(status='read_only_release_preflight_passed',candidate='a'*40,ciRun='12345',rollbackSource=scope['retained_prior_commit'],priorActivationRun=scope['retained_prior_run'],activationAttempted=False,activationPermitted=scope.get('pretend_activation_permitted',False))\n  return SimpleNamespace(returncode=0,stdout=json.dumps(observed))\n scope.update(require=require,re=re,json=json,ad_action=lambda mode:actions.append(mode),\n  run=inspection,record={},atomic_record=lambda:None,print=lambda *args,**kwargs:None,\n  node='unused',expected='a'*40,run_id='12345')\n try:\n  exec(value['guards'],scope)\n  exec(value['capture'],scope)\n  exec(value['preparation'],scope)\n  results.append(dict(accepted=True,actions=actions,capture=scope['capture_name']))\n except RuntimeError as error: results.append(dict(accepted=False,code=str(error),actions=actions))\nchecks=[]\nbaseline=dict(protectedHashes={'config.json':'fixture-config','gateway/auth.key':'fixture-key'},\n nativeHashes={'native.js':'fixture-native'},recoveryDriverHashes={'driver.js':'fixture-driver'},services={'mesh':{'MainPID':'42'}})\nfor field in ['unchanged','protectedHashes','nativeHashes','recoveryDriverHashes','services']:\n observed=json.loads(json.dumps(baseline))\n if field!='unchanged': observed[field]={'changed':'must-reject'}\n scope=dict(require=require,json=json,node='unused',capture='unused',baseline=baseline,\n  run=lambda *args,**kwargs:SimpleNamespace(stdout=json.dumps(observed)))\n try:\n  exec(value['integrity'],scope);checks.append(dict(field=field,accepted=True))\n except RuntimeError as error:checks.append(dict(field=field,accepted=False,code=str(error)))\nprint(json.dumps(dict(modes=results,integrity=checks)))\n";
  const run = spawnSync('python3', ['-c', python], {
    input: JSON.stringify(input), encoding: 'utf8', timeout: 10000
  });
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}
test('actual pipeline mode gates prohibit AD verification from preparing or activating a release', () => {
  const source = actualPipelineSections();
  assert.match(source.yaml, /- name: verifyCurrentAd\n[\s\S]*?default: false/);
  assert.match(source.yaml, /VERIFY_CURRENT_AD: \$\{\{ parameters\.verifyCurrentAd \}\}/);
  assert.match(source.yaml, /'verifyCurrentAdRequested': verify_current_ad == 'true'/);
  const result = exercisePipeline({ ...source, modes: [
    {},
    { deploy: 'true' },
    { activate_ad: 'true', ad_approval: 'approved-fixture', ad_plan_hash: 'b'.repeat(64) },
    { rollback_ad: 'true', ad_approval: 'approved-fixture', ad_plan_hash: 'b'.repeat(64), ad_activation_run: '12344' },
    { verify_current_ad: 'invalid' },
    { ad_approval: 'unneeded-fixture' },
    { verify_current_ad: 'false' }
  ] });
  assert.deepEqual(result.modes[0], { accepted: true, actions: [], capture: 'captureCurrentAdCIBaseline' });
  for (const item of result.modes.slice(1, 6)) {
    assert.equal(item.accepted, false);
    assert.deepEqual(item.actions, []);
  }
  assert.deepEqual(result.modes[6], { accepted: true, actions: ['prepare'], capture: 'captureCIBaseline' });
});
test('actual pipeline verification rejects changed protected, native or service evidence', () => {
  const result = exercisePipeline({ ...actualPipelineSections(), modes: [] });
  assert.deepEqual(result.integrity[0], { field: 'unchanged', accepted: true });
  for (const item of result.integrity.slice(1)) {
    assert.equal(item.accepted, false);
    assert.equal(item.code, 'PROTECTED_STATE_CHANGED_BY_TESTS');
  }
});


test('retained AD release inspection is confined to exact read-only pipeline mode', () => {
  const prior={retained_prior_commit:'b'.repeat(40),retained_prior_run:'12344'};
  const modes=exercisePipeline({...actualPipelineSections(),modes:[
    prior,
    {...prior,verify_current_ad:'false'},
    {...prior,retained_prior_commit:'a'.repeat(40)},
    {...prior,retained_prior_run:''},
    {...prior,pretend_activation_permitted:true}
  ]}).modes;
  assert.deepEqual(modes[0],{accepted:true,actions:['read_only_inspection'],capture:'captureCurrentAdCIBaseline'});
  for(const x of modes.slice(1,4)) assert.deepEqual(x,{accepted:false,actions:[],code:'CURRENT_AD_INSPECTION_REQUIRES_EXACT_PRIOR_RELEASE'});
  assert.deepEqual(modes[4],{accepted:false,actions:['read_only_inspection'],code:'RETAINED_AD_INSPECTION_RESULT_INVALID'});
});
