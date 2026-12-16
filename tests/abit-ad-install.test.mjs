import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const source = path.join(root, 'scripts', 'abit-ad-install.py');
const python = process.platform === 'win32' ? 'C:\\Program Files\\Python311\\python.exe' : '/usr/bin/python3';
const execute = promisify(execFile);
const options = { cwd: root, timeout: 20000, maxBuffer: 256 * 1024, windowsHide: true };

test('administrator installer manifest pins exactly the reviewed helper and systemd files', async () => {
  const { stdout, stderr } = await execute(python, ['-I', '-B', source, 'manifest'], options);
  assert.equal(stderr, '');
  const manifest = JSON.parse(stdout);
  assert.equal(manifest.finalized, true);
  assert.equal(manifest.keytabPermissionsChanged, false);
  assert.equal(manifest.applicationUserChanged, false);
  assert.deepEqual(manifest.artifacts.map(item => item.path), [
    '/usr/local/libexec/abit-ad-verify-tgt',
    '/etc/systemd/system/abit-ad-verify-tgt.socket',
    '/etc/systemd/system/abit-ad-verify-tgt@.service',
    '/etc/systemd/system/abit-ad-status.socket',
    '/etc/systemd/system/abit-ad-status@.service',
    '/etc/tmpfiles.d/abit-ad-verifier.conf',
  ]);
  for (const artifact of manifest.artifacts) {
    const bytes = await fs.readFile(path.join(root, artifact.source));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), artifact.sha256, artifact.source);
    assert.ok(!bytes.includes(13), artifact.source + ' must preserve LF bytes');
  }
  const attributes = await fs.readFile(path.join(root, '.gitattributes'), 'utf8');
  assert.ok(attributes.includes('/scripts/abit-ad-install.py text eol=lf'));
  assert.ok(!(await fs.readFile(source)).includes(13));
});

const fixtures = String.raw`
import contextlib, copy, importlib.util, io, json, os, pathlib, stat, sys, tempfile, types, unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("abit_ad_install_fixture", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
SCRIPT = b"reviewed synthetic installer bytes"
COMMIT = "a" * 40
RUN = "12345"
OLD_HELPER = b"reviewed synthetic prior helper bytes"

def command_arguments(action="install"):
    return [action, "--expected-commit", COMMIT, "--ci-run-id", RUN,
            "--ci-evidence-sha256", "b" * 64, "--script-sha256", module.sha256(SCRIPT),
            "--approval-reference", "fixture-reviewed",
            "--rollback-run-id", "12346", "--rollback-evidence-sha256", "c" * 64]

def valid_ci():
    return {"schema": 1, "phase": "verified", "commit": COMMIT, "runId": RUN,
            "pipelineFailureCode": None, "testExitCode": 0,
            "testSummary": {"pass": 1, "fail": 0}, "testFiles": list(module.REQUIRED_TESTS)}

def encoded(value):
    return json.dumps(value, sort_keys=True).encode("utf-8")

def valid_prior_install():
    return {"schema": 1, "phase": "installed_verified", "action": "install",
            "sourceCommit": module.PREVIOUS_INSTALL["sourceCommit"],
            "ciRunId": module.PREVIOUS_INSTALL["ciRunId"],
            "artifactManifest": list(module.PREVIOUS_ARTIFACTS),
            "keytabMetadataUnchanged": True, "applicationServicesRestarted": False,
            "mutationAttempted": True}

class FakeRootExecution:
    """Mock every privileged or external operation; never mutate protected paths."""
    def __init__(self):
        self.stack = contextlib.ExitStack()
        self.records = []
        self.events = []
        self.output = io.StringIO()
        self.active_instances = ""
    def patch(self, obj, name, **arguments):
        return self.stack.enter_context(mock.patch.object(obj, name, **arguments))
    def __enter__(self):
        self.patch(module.sys, "platform", new="linux")
        self.patch(module.os, "getuid", return_value=0, create=True)
        self.patch(module.os, "geteuid", return_value=0, create=True)
        self.patch(module.os, "uname", return_value=types.SimpleNamespace(nodename=module.HOSTNAME), create=True)
        self.umask = self.patch(module.os, "umask", return_value=0o077)
        self.chmod = self.patch(module.os, "chmod")
        previous = dict(module.PREVIOUS_INSTALL, helperSHA256=module.sha256(OLD_HELPER))
        self.patch(module, "PREVIOUS_INSTALL", new=previous)
        self.patch(module, "PREVIOUS_ARTIFACTS", new=tuple(
            dict(item, sha256=previous["helperSHA256"]) if index == 0 else dict(item)
            for index, item in enumerate(module.ARTIFACTS)))
        self.reader = self.patch(module, "safe_read", side_effect=lambda filename, *args, **kwargs:
            OLD_HELPER if str(filename) == module.ARTIFACTS[0]["path"] else SCRIPT)
        self.metadata = self.patch(module, "metadata", return_value={"uid": 0, "gid": 0, "mode": 0o600})
        self.root_file = self.patch(module, "root_file",
            side_effect=lambda filename, *args, **kwargs: self.events.append(("check", str(filename), args, kwargs)))
        self.patch(module, "root_parents")
        self.patch(module, "checked_ci", return_value={"sha256": "b" * 64, "testSummary": {"pass": 1, "fail": 0}})
        self.source_load = self.patch(module, "source_bytes", side_effect=self.load_source)
        self.records_call = self.patch(module, "root_record", side_effect=self.record)
        self.create = self.patch(module, "create_exact_file", side_effect=lambda *args:
            self.events.append(("create", *args)))
        self.replace = self.patch(module, "replace_exact_file", side_effect=lambda *args:
            self.events.append(("replace", *args)))
        self.ready = self.patch(module, "sockets_ready")
        self.live_google = self.patch(module, "live_google", return_value={"liveGoogleVerified": True})
        self.prior = self.patch(module, "verified_prior_install", return_value={
            "path": module.PREVIOUS_INSTALL["receipt"], "sha256": "d" * 64,
            "sourceCommit": module.PREVIOUS_INSTALL["sourceCommit"],
            "ciRunId": module.PREVIOUS_INSTALL["ciRunId"]})
        self.google = self.patch(module, "gateway_is_google")
        self.rollback = self.patch(module, "verified_live_rollback", return_value={"liveGoogleVerified": True})
        self.exists = self.patch(pathlib.Path, "exists", return_value=False)
        self.patch(pathlib.Path, "is_symlink", return_value=False)
        self.mkdir = self.patch(pathlib.Path, "mkdir")
        self.unlink = self.patch(pathlib.Path, "unlink")
        self.commands = self.patch(module, "run_fixed", side_effect=self.run_fixed)
        self.stack.enter_context(contextlib.redirect_stdout(self.output))
        return self
    def load_source(self):
        self.events.append(("source-loaded",))
        return {item["path"]: b"reviewed" for item in module.ARTIFACTS}
    def record(self, filename, value, **kwargs):
        self.events.append(("record", str(filename), value["phase"]))
        self.records.append(copy.deepcopy(value))
    def run_fixed(self, arguments, timeout=30):
        self.events.append(("command", tuple(arguments)))
        if arguments[0] == module.KLIST:
            return "KVNO Principal\n1 " + module.HOST_PRINCIPAL + "\n1 " + module.MACHINE_CLIENT_PRINCIPAL + "\n"
        if "list-units" in arguments:
            return self.active_instances
        return ""
    def __exit__(self, *arguments):
        return self.stack.__exit__(*arguments)

class InstallerFixtures(unittest.TestCase):
    def test_missing_approval_and_nonroot_execution_never_read_or_mutate(self):
        with contextlib.ExitStack() as stack:
            operations = [stack.enter_context(mock.patch.object(module, name))
                          for name in ["safe_read", "root_file", "metadata", "run_fixed", "root_record", "source_bytes"]]
            missing = command_arguments()
            at = missing.index("--approval-reference")
            del missing[at:at + 2]
            with self.assertRaisesRegex(module.GateError, "APPROVAL"):
                module.main(missing)
            with mock.patch.object(module.sys, "platform", "linux"), \
                 mock.patch.object(module.os, "getuid", return_value=1000, create=True), \
                 mock.patch.object(module.os, "geteuid", return_value=1000, create=True):
                with self.assertRaisesRegex(module.GateError, "ADMINISTRATOR"):
                    module.main(command_arguments())
            for operation in operations:
                operation.assert_not_called()

    def test_argument_pins_reject_invalid_commit_run_hash_and_approval(self):
        for key, invalid in [("--expected-commit", "../main"), ("--ci-run-id", "1;id"),
                             ("--ci-evidence-sha256", "x" * 64), ("--script-sha256", "f" * 63),
                             ("--approval-reference", "bad approval")]:
            arguments = command_arguments()
            arguments[arguments.index(key) + 1] = invalid
            with self.subTest(key=key), self.assertRaises(module.GateError):
                module.approved_arguments(arguments)

    def test_source_bytes_are_hash_bound_and_held_before_privileged_writes(self):
        data = b"reviewed fixture\n"
        with tempfile.TemporaryDirectory() as directory:
            source_root = pathlib.Path(directory).resolve()
            item = {"source": "fixture.py", "path": "/fixed/reviewed-target", "sha256": module.sha256(data)}
            with mock.patch.object(module, "safe_read", return_value=data) as reader:
                self.assertEqual(module.source_bytes((item,), source_root), {item["path"]: data})
                reader.assert_called_once_with(source_root / "fixture.py")
            with mock.patch.object(module, "safe_read", return_value=data + b"changed"):
                with self.assertRaisesRegex(module.GateError, "SOURCE_HASH"):
                    module.source_bytes((item,), source_root)

    def test_ci_requires_exact_reviewed_bytes_complete_tests_and_success(self):
        base = valid_ci()
        mutations = [dict(base, phase="running"), dict(base, commit="d" * 40),
                     dict(base, runId="999"), dict(base, pipelineFailureCode="failed"),
                     dict(base, testExitCode=1), dict(base, testSummary={"pass": 0, "fail": 0}),
                     dict(base, testSummary={"pass": 1, "fail": 1}), dict(base, testFiles=base["testFiles"][:-1])]
        arguments = module.approved_arguments(command_arguments())
        arguments.ci_evidence_sha256 = module.sha256(encoded(base))
        with mock.patch.object(module, "safe_read", return_value=encoded(base)) as reader:
            proof = module.checked_ci(arguments)
            self.assertEqual(proof["sha256"], arguments.ci_evidence_sha256)
            self.assertEqual(reader.call_args.kwargs, {"owner": module.CALLER_UID, "mode": 0o600})
            self.assertEqual(reader.call_args.args[1], 1048576)
        with mock.patch.object(module, "safe_read", return_value=encoded(base) + b" "):
            with self.assertRaisesRegex(module.GateError, "CI_HASH"):
                module.checked_ci(arguments)
        for value in mutations:
            arguments.ci_evidence_sha256 = module.sha256(encoded(value))
            with self.subTest(value=value), mock.patch.object(module, "safe_read", return_value=encoded(value)):
                with self.assertRaisesRegex(module.GateError, "VERIFIED_AD_TESTS"):
                    module.checked_ci(arguments)

    def test_partial_install_is_recorded_and_never_auto_removes_or_restarts_apps(self):
        with FakeRootExecution() as fixture:
            fixture.create.side_effect = [None, module.GateError("SYNTHETIC_SECOND_FILE_FAILURE")]
            self.assertEqual(module.main(command_arguments()), 1)
            record = fixture.records[-1]
            self.assertEqual(record["phase"], "root_action_outcome_unverified")
            self.assertTrue(record["mutationAttempted"])
            self.assertTrue(record["requiresReconciliation"])
            self.assertFalse(record["automaticRollback"])
            self.assertFalse(record["applicationServicesRestarted"])
            self.assertEqual(fixture.create.call_count, 2)
            fixture.unlink.assert_not_called()
            fixture.chmod.assert_called_once_with(pathlib.Path("/usr/local/libexec"), 0o755)
            self.assertEqual([call.args[0][0] for call in fixture.commands.call_args_list], [module.KLIST])

    def test_existing_root_receipt_blocks_repeat_before_install_or_upgrade(self):
        for action in ["install", "upgrade"]:
            with self.subTest(action=action), FakeRootExecution() as fixture:
                fixture.exists.return_value = True
                with self.assertRaisesRegex(module.GateError, "RECONCILIATION"):
                    module.main(command_arguments(action))
                fixture.records_call.assert_not_called()
                fixture.create.assert_not_called()
                fixture.replace.assert_not_called()
                fixture.mkdir.assert_not_called()
                fixture.unlink.assert_not_called()

    def test_missing_expected_host_principal_prevents_any_root_write(self):
        with FakeRootExecution() as fixture:
            fixture.commands.return_value = "1 " + module.MACHINE_CLIENT_PRINCIPAL + "\n1 host/unrelated.example@OTHER.EXAMPLE\n"
            fixture.commands.side_effect = None
            with self.assertRaisesRegex(module.GateError, "HOST_PRINCIPAL"):
                module.main(command_arguments())
            fixture.records_call.assert_not_called()
            fixture.create.assert_not_called()


    def test_exclusive_upgrade_receipt_collision_never_overwrites_an_existing_attempt(self):
        with FakeRootExecution() as fixture:
            fixture.records_call.side_effect = FileExistsError("synthetic exclusive-create collision")
            with self.assertRaises(FileExistsError):
                module.main(command_arguments("upgrade"))
            self.assertEqual(fixture.records_call.call_count, 1)
            self.assertEqual(fixture.records_call.call_args.kwargs, {"initial": True})
            fixture.create.assert_not_called()
            fixture.replace.assert_not_called()
            fixture.source_load.assert_not_called()
            fixture.prior.assert_not_called()
            fixture.live_google.assert_not_called()

    def test_missing_expected_machine_client_principal_prevents_any_root_write(self):
        with FakeRootExecution() as fixture:
            fixture.commands.return_value = "1 " + module.HOST_PRINCIPAL + "\n"
            fixture.commands.side_effect = None
            with self.assertRaisesRegex(module.GateError, "MACHINE_CLIENT_PRINCIPAL"):
                module.main(command_arguments("upgrade"))
            fixture.records_call.assert_not_called()
            fixture.create.assert_not_called()
            fixture.replace.assert_not_called()

    def test_prior_install_proof_requires_exact_root_receipt_and_successful_fixed_manifest(self):
        expected = valid_prior_install()
        data = encoded(expected)
        with mock.patch.object(module, "root_parents") as parents, \
             mock.patch.object(module, "safe_read", return_value=data) as reader:
            proof = module.verified_prior_install()
            self.assertEqual(proof, {
                "path": str(pathlib.Path(module.PREVIOUS_INSTALL["receipt"])), "sha256": module.sha256(data),
                "sourceCommit": module.PREVIOUS_INSTALL["sourceCommit"], "ciRunId": module.PREVIOUS_INSTALL["ciRunId"]})
            parents.assert_called_once_with(pathlib.Path(module.PREVIOUS_INSTALL["receipt"]))
            reader.assert_called_once_with(pathlib.Path(module.PREVIOUS_INSTALL["receipt"]), 1048576, owner=0, mode=0o600)
        mutations = [
            lambda v: v.update(schema=2), lambda v: v.update(phase="root_action_outcome_unverified"),
            lambda v: v.update(action="upgrade"), lambda v: v.update(sourceCommit="e" * 40),
            lambda v: v.update(ciRunId="11227"), lambda v: v.update(keytabMetadataUnchanged=False),
            lambda v: v.update(applicationServicesRestarted=True), lambda v: v.update(mutationAttempted=False),
            lambda v: v["artifactManifest"][0].update(sha256="e" * 64),
            lambda v: v["artifactManifest"][1].update(path="/etc/systemd/system/unreviewed.socket"),
            lambda v: v["artifactManifest"].pop(),
        ]
        for change in mutations:
            value = copy.deepcopy(expected)
            change(value)
            before = copy.deepcopy(value)
            with self.subTest(value=value), mock.patch.object(module, "root_parents"), \
                 mock.patch.object(module, "safe_read", return_value=encoded(value)):
                with self.assertRaisesRegex(module.GateError, "EXACT_PRIOR_INSTALL"):
                    module.verified_prior_install()
            self.assertEqual(value, before)
        for code in ["READ_OWNER_MISMATCH", "READ_MODE_MISMATCH", "SAFE_READ_FAILED"]:
            with self.subTest(code=code), mock.patch.object(module, "root_parents"), \
                 mock.patch.object(module, "safe_read", side_effect=module.GateError(code)):
                with self.assertRaisesRegex(module.GateError, code):
                    module.verified_prior_install()

    def test_upgrade_gates_google_prior_proof_known_bytes_and_sockets_before_mutation(self):
        for gate in ["google", "live_google", "prior", "ready", "source_load", "old-artifact", "old-helper-bytes"]:
            with self.subTest(gate=gate), FakeRootExecution() as fixture:
                if gate == "old-artifact":
                    def changed_artifact(filename, *args, **kwargs):
                        if args:
                            raise module.GateError("ROOT_FILE_HASH_MISMATCH")
                    fixture.root_file.side_effect = changed_artifact
                elif gate == "old-helper-bytes":
                    fixture.reader.side_effect = lambda filename, *args, **kwargs: SCRIPT
                else:
                    getattr(fixture, gate).side_effect = module.GateError("UPGRADE_PREREQUISITE_NOT_VERIFIED")
                self.assertEqual(module.main(command_arguments("upgrade")), 1)
                record = fixture.records[-1]
                self.assertEqual(record["phase"], "preflight_failed")
                self.assertFalse(record["mutationAttempted"])
                fixture.create.assert_not_called()
                fixture.replace.assert_not_called()
                fixture.unlink.assert_not_called()
                self.assertEqual([call.args[0][0] for call in fixture.commands.call_args_list], [module.KLIST])

    def test_upgrade_backs_up_once_drains_sockets_replaces_only_helper_and_retains_prior_receipt(self):
        with FakeRootExecution() as fixture:
            self.assertEqual(module.main(command_arguments("upgrade")), 0)
            record = fixture.records[-1]
            self.assertEqual(record["phase"], "upgraded_verified")
            self.assertTrue(record["keytabMetadataUnchanged"])
            self.assertTrue(record["unchangedUnitsRetained"])
            self.assertFalse(record["applicationServicesRestarted"])
            self.assertFalse(record["automaticRollback"])
            self.assertEqual(fixture.live_google.call_count, 2)
            self.assertEqual(fixture.prior.call_count, 2)
            helper = module.ARTIFACTS[0]
            fixture.replace.assert_called_once_with(pathlib.Path(helper["path"]), b"reviewed",
                                                    helper["mode"], module.PREVIOUS_INSTALL["helperSHA256"])
            backup = pathlib.Path("/var/lib/abit-ad-upgrade-" + RUN + "-" + COMMIT[:12] + ".json.helper.before.py")
            fixture.create.assert_called_once_with(backup, OLD_HELPER, 0o600)
            self.assertEqual(record["helperBackup"], {"path": str(backup), "sha256": module.sha256(OLD_HELPER)})
            fixture.unlink.assert_not_called()
            fixture.mkdir.assert_not_called()
            fixture.chmod.assert_not_called()
            self.assertTrue(all(str(call.args[0]) != module.PREVIOUS_INSTALL["receipt"]
                                for call in fixture.records_call.call_args_list))
            commands = [call.args[0] for call in fixture.commands.call_args_list]
            self.assertEqual(commands, [
                [module.KLIST, "-k", str(module.KEYTAB)],
                [module.SYSTEMCTL, "stop", *module.SOCKETS],
                [module.SYSTEMCTL, "list-units", "--no-legend", "--plain", "--state=active,activating",
                 "abit-ad-verify-tgt@*.service", "abit-ad-status@*.service"],
                [module.SYSTEMCTL, "start", *module.SOCKETS],
            ])
            events = fixture.events
            backup_index = next(i for i, e in enumerate(events) if e[0] == "create")
            stop_index = next(i for i, e in enumerate(events) if e == ("command", tuple(commands[1])))
            replace_index = next(i for i, e in enumerate(events) if e[0] == "replace")
            start_index = next(i for i, e in enumerate(events) if e == ("command", tuple(commands[-1])))
            self.assertLess(backup_index, stop_index)
            self.assertLess(stop_index, replace_index)
            self.assertLess(replace_index, start_index)
            self.assertTrue(any(e[0] == "check" and e[1] == helper["path"] and
                                e[2] and e[2][0] == module.PREVIOUS_INSTALL["helperSHA256"]
                                for e in events[stop_index + 1:replace_index]))
            output = json.loads(fixture.output.getvalue())
            self.assertEqual(output["phase"], "upgraded_verified")
            self.assertFalse(output["applicationActivationPerformed"])

    def test_upgrade_backup_collision_and_backup_write_failure_never_stop_sockets(self):
        for collision in [True, False]:
            with self.subTest(collision=collision), FakeRootExecution() as fixture:
                if collision:
                    fixture.exists.side_effect = [False, True]
                else:
                    fixture.create.side_effect = module.GateError("SYNTHETIC_BACKUP_FAILURE")
                self.assertEqual(module.main(command_arguments("upgrade")), 1)
                fixture.replace.assert_not_called()
                fixture.unlink.assert_not_called()
                self.assertEqual([call.args[0][0] for call in fixture.commands.call_args_list], [module.KLIST])
                self.assertEqual(fixture.records[-1]["mutationAttempted"], not collision)
                self.assertFalse(fixture.records[-1]["automaticRollback"])

    def test_upgrade_never_kills_active_helpers_or_replays_a_partial_replacement(self):
        for failure in ["active", "replace", "start"]:
            with self.subTest(failure=failure), FakeRootExecution() as fixture:
                if failure == "active":
                    fixture.active_instances = "abit-ad-status@fixture.service loaded active running\n"
                    fixture.patch(module.time, "monotonic", side_effect=[0, 16])
                elif failure == "replace":
                    fixture.replace.side_effect = module.GateError("SYNTHETIC_REPLACEMENT_FAILURE")
                else:
                    original = fixture.run_fixed
                    def failed_start(arguments, timeout=30):
                        if arguments[:2] == [module.SYSTEMCTL, "start"]:
                            raise module.GateError("SYNTHETIC_SOCKET_START_FAILURE")
                        return original(arguments, timeout)
                    fixture.commands.side_effect = failed_start
                self.assertEqual(module.main(command_arguments("upgrade")), 1)
                record = fixture.records[-1]
                self.assertEqual(record["phase"], "root_action_outcome_unverified")
                self.assertTrue(record["requiresReconciliation"])
                self.assertTrue(record["mutationAttempted"])
                self.assertFalse(record["automaticRollback"])
                self.assertFalse(record["applicationServicesRestarted"])
                fixture.unlink.assert_not_called()
                self.assertEqual(fixture.replace.call_count, 0 if failure == "active" else 1)
                commands = [call.args[0] for call in fixture.commands.call_args_list]
                self.assertEqual(commands.count([module.SYSTEMCTL, "stop", *module.SOCKETS]), 1)
                self.assertEqual(commands.count([module.SYSTEMCTL, "start", *module.SOCKETS]), 1 if failure == "start" else 0)
                self.assertTrue(all("kill" not in command and "restart" not in command and "disable" not in command
                                    for command in commands))
                self.assertTrue(all(str(call.args[0]) != module.PREVIOUS_INSTALL["receipt"]
                                    for call in fixture.records_call.call_args_list))

    def test_upgrade_postconditions_deny_changed_keytab_or_prior_evidence_without_automatic_recovery(self):
        for changed in ["keytab", "prior"]:
            with self.subTest(changed=changed), FakeRootExecution() as fixture:
                if changed == "keytab":
                    fixture.metadata.side_effect = [{"uid": 0, "gid": 0, "mode": 0o600},
                                                    {"uid": 0, "gid": 0, "mode": 0o640}]
                else:
                    proof = fixture.prior.return_value
                    fixture.prior.side_effect = [proof, dict(proof, sha256="f" * 64)]
                self.assertEqual(module.main(command_arguments("upgrade")), 1)
                self.assertEqual(fixture.records[-1]["phase"], "root_action_outcome_unverified")
                self.assertTrue(fixture.records[-1]["requiresReconciliation"])
                self.assertFalse(fixture.records[-1]["automaticRollback"])
                self.assertEqual(fixture.replace.call_count, 1)
                self.assertEqual(fixture.create.call_count, 1)
                fixture.unlink.assert_not_called()

    def test_remove_requires_both_config_and_verified_live_rollback(self):
        for gate in ["google", "rollback"]:
            with self.subTest(gate=gate), FakeRootExecution() as fixture:
                getattr(fixture, gate).side_effect = module.GateError("ROLLBACK_NOT_VERIFIED")
                self.assertEqual(module.main(command_arguments("remove")), 1)
                fixture.unlink.assert_not_called()
                self.assertEqual(fixture.records[-1]["phase"], "preflight_failed")
                self.assertFalse(fixture.records[-1]["mutationAttempted"])
                self.assertEqual([call.args[0][0] for call in fixture.commands.call_args_list], [module.KLIST])

    def test_remove_stops_before_unlink_if_known_files_changed_or_helpers_remain_active(self):
        with FakeRootExecution() as fixture:
            def file_gate(filename, *args, **kwargs):
                if args:
                    raise module.GateError("ROOT_FILE_HASH_MISMATCH")
            fixture.root_file.side_effect = file_gate
            self.assertEqual(module.main(command_arguments("remove")), 1)
            fixture.unlink.assert_not_called()
            self.assertFalse(fixture.records[-1]["mutationAttempted"])
        with FakeRootExecution() as fixture:
            fixture.active_instances = "abit-ad-status@1.service loaded active running\n"
            with mock.patch.object(module.time, "monotonic", side_effect=[0, 16]):
                self.assertEqual(module.main(command_arguments("remove")), 1)
            fixture.unlink.assert_not_called()
            self.assertTrue(fixture.records[-1]["requiresReconciliation"])
            commands = [call.args[0] for call in fixture.commands.call_args_list]
            self.assertIn([module.SYSTEMCTL, "disable", "--now", *module.SOCKETS], commands)

    def test_live_rollback_requires_pinned_private_receipt_and_current_google_health(self):
        arguments = module.approved_arguments(command_arguments("remove"))
        value = {"phase": "rolled_back", "sourceCommit": COMMIT, "provider": "google",
                 "protectedFilesUnchanged": True, "identityKeysUnchanged": True,
                 "identityAuthorizationUnchanged": True}
        data = encoded(value)
        arguments.rollback_evidence_sha256 = module.sha256(data)
        class Response:
            def __init__(self, url, body, status=200):
                self.url = url
                self.body = body
                self.status = status
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, count): return self.body[:count]
        health = encoded({"status": "ok", "service": "abit-remote"})
        login = b'<form action="/login/google"></form>'
        for mode in ["good", "ad", "unhealthy", "redirected", "oversized", "wrong-receipt", "changed-keys", "changed-authorization"]:
            with self.subTest(mode=mode):
                def open_response(request, timeout):
                    self.assertEqual(timeout, 10)
                    self.assertEqual(request.get_header("User-agent"), "Mozilla/5.0")
                    self.assertIn(request.full_url, ["https://mcp.abit.ai/health", "https://mcp.abit.ai/login"])
                    body = health if request.full_url.endswith("/health") else login
                    if mode == "ad" and request.full_url.endswith("/login"):
                        body += b">Company account<"
                    if mode == "unhealthy" and request.full_url.endswith("/health"):
                        body = encoded({"status": "failed", "service": "abit-remote"})
                    if mode == "oversized":
                        body = b"x" * 262145
                    return Response("https://other.example/login" if mode == "redirected" else request.full_url, body)
                opener = types.SimpleNamespace(open=open_response)
                read_data = data if mode != "wrong-receipt" else data + b" "
                arguments.rollback_evidence_sha256 = module.sha256(data)
                if mode in ["changed-keys", "changed-authorization"]:
                    changed = dict(value)
                    changed["identityKeysUnchanged" if mode == "changed-keys" else "identityAuthorizationUnchanged"] = False
                    read_data = encoded(changed)
                    arguments.rollback_evidence_sha256 = module.sha256(read_data)
                with mock.patch.object(module, "safe_read", return_value=read_data) as reader, \
                     mock.patch.object(module.urllib.request, "build_opener", return_value=opener):
                    if mode == "good":
                        self.assertTrue(module.verified_live_rollback(arguments)["liveGoogleVerified"])
                    else:
                        with self.assertRaises(module.GateError):
                            module.verified_live_rollback(arguments)
                    self.assertEqual(reader.call_args.kwargs, {"owner": module.CALLER_UID, "mode": 0o600})


    @unittest.skipUnless(sys.platform == "linux", "Linux-only atomic replacement under isolated temporary paths")
    def test_helper_replacement_is_atomic_exact_and_refuses_intervening_byte_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            target = base / "fixed-helper"
            neighbor = base / "unchanged-service"
            before, after = b"old reviewed helper fixture", b"new reviewed helper fixture"
            neighbor.write_bytes(b"unit fixture stays unchanged")
            artifact = {"path": str(target), "mode": 0o755, "sha256": module.sha256(after)}
            previous = dict(module.PREVIOUS_INSTALL, helperSHA256=module.sha256(before))
            real_replace = os.replace
            for scenario in ["success", "changed-before", "changed-during"]:
                target.write_bytes(before if scenario != "changed-before" else b"unreviewed initial bytes")
                target.chmod(0o755)
                checks = []
                def fixture_root_file(filename, expected_hash=None, expected_mode=None, executable=False):
                    self.assertEqual(pathlib.Path(filename), target)
                    checks.append(expected_hash)
                    if scenario == "changed-during" and len(checks) == 2:
                        target.write_bytes(b"unreviewed intervening bytes")
                    data = module.safe_read(target, owner=os.getuid(), mode=expected_mode)
                    module.require(module.sha256(data) == expected_hash, "ROOT_FILE_HASH_MISMATCH")
                def checked_replace(source, destination):
                    self.assertEqual(pathlib.Path(destination), target)
                    self.assertEqual(target.read_bytes(), before)
                    self.assertEqual(pathlib.Path(source).read_bytes(), after)
                    self.assertEqual(stat.S_IMODE(pathlib.Path(source).stat().st_mode), 0o755)
                    return real_replace(source, destination)
                with self.subTest(scenario=scenario), \
                     mock.patch.object(module, "ARTIFACTS", (artifact,)), \
                     mock.patch.object(module, "PREVIOUS_INSTALL", previous), \
                     mock.patch.object(module, "root_file", side_effect=fixture_root_file), \
                     mock.patch.object(module.os, "replace", side_effect=checked_replace) as replacement:
                    if scenario == "success":
                        module.replace_exact_file(target, after, 0o755, previous["helperSHA256"])
                        replacement.assert_called_once()
                        self.assertEqual(target.read_bytes(), after)
                    else:
                        with self.assertRaisesRegex(module.GateError, "ROOT_FILE_HASH_MISMATCH"):
                            module.replace_exact_file(target, after, 0o755, previous["helperSHA256"])
                        replacement.assert_not_called()
                        self.assertIn(b"unreviewed", target.read_bytes())
                self.assertEqual(neighbor.read_bytes(), b"unit fixture stays unchanged")
                self.assertEqual(set(path.name for path in base.iterdir()), {target.name, neighbor.name})
            target.write_bytes(before)
            target.chmod(0o755)
            with mock.patch.object(module, "ARTIFACTS", (artifact,)), \
                 mock.patch.object(module, "PREVIOUS_INSTALL", previous), \
                 mock.patch.object(module, "root_file") as checked, \
                 mock.patch.object(module.os, "replace") as replacement:
                for filename, data, mode, old_hash in [
                    (neighbor, after, 0o755, previous["helperSHA256"]),
                    (target, after + b"changed", 0o755, previous["helperSHA256"]),
                    (target, after, 0o777, previous["helperSHA256"]),
                    (target, after, 0o755, "f" * 64),
                ]:
                    with self.subTest(filename=str(filename), mode=mode), \
                         self.assertRaisesRegex(module.GateError, "EXACT_HELPER_UPGRADE_REQUIRED"):
                        module.replace_exact_file(filename, data, mode, old_hash)
                checked.assert_not_called()
                replacement.assert_not_called()
                self.assertEqual(target.read_bytes(), before)

    @unittest.skipUnless(sys.platform == "linux", "Linux-only no-follow descriptor operations")
    def test_safe_reader_rejects_symlink_parent_link_fifo_and_hardlink(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            regular = base / "regular"
            regular.write_bytes(b"fixture")
            regular.chmod(0o600)
            self.assertEqual(module.safe_read(regular, owner=os.getuid(), mode=0o600), b"fixture")
            leaf = base / "leaf"
            leaf.symlink_to(regular)
            parent = base / "parent"
            parent.symlink_to(base, target_is_directory=True)
            fifo = base / "fifo"
            os.mkfifo(fifo, 0o600)
            for candidate in [leaf, parent / "regular", fifo, base]:
                with self.subTest(candidate=candidate), self.assertRaises(module.GateError):
                    module.safe_read(candidate)
            alias = base / "hardlink"
            os.link(regular, alias)
            with self.assertRaises(module.GateError):
                module.safe_read(regular)

    @unittest.skipUnless(sys.platform == "linux", "Linux-only ownership and file descriptor operations")
    def test_safe_reader_checks_metadata_and_closes_all_descriptors_on_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = pathlib.Path(directory) / "private"
            filename.write_bytes(b"fixture")
            filename.chmod(0o600)
            for kwargs in [{"owner": os.getuid() + 1}, {"mode": 0o644}, {"maximum": 3}]:
                descriptors = []
                original_open = os.open
                def open_file(*args, **values):
                    descriptor = original_open(*args, **values)
                    descriptors.append(descriptor)
                    return descriptor
                with self.subTest(kwargs=kwargs), mock.patch.object(module.os, "open", side_effect=open_file):
                    with self.assertRaises(module.GateError):
                        module.safe_read(filename, **kwargs)
                self.assertTrue(descriptors)
                for descriptor in set(descriptors):
                    with self.assertRaises(OSError):
                        os.fstat(descriptor)

    @unittest.skipUnless(sys.platform == "linux", "Linux-only bounded concurrent file reads")
    def test_safe_reader_rejects_growth_and_never_requests_unbounded_input(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = pathlib.Path(directory) / "growing"
            filename.write_bytes(b"12345678")
            read = os.read
            sizes = []
            def changed_read(descriptor, count):
                sizes.append(count)
                filename.write_bytes(b"123456789")
                return read(descriptor, count)
            with mock.patch.object(module.os, "read", side_effect=changed_read):
                with self.assertRaises(module.GateError):
                    module.safe_read(filename, maximum=8)
            self.assertTrue(sizes)
            self.assertLessEqual(max(sizes), 9)

    @unittest.skipUnless(sys.platform == "linux", "Linux-only real source and CI descriptor validation")
    def test_source_and_ci_files_reject_changed_symlink_fifo_oversize_and_public_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory).resolve()
            filename = base / "fixture.py"
            data = b"reviewed"
            filename.write_bytes(data)
            item = {"source": filename.name, "path": "/fixed/target", "sha256": module.sha256(data)}
            self.assertEqual(module.source_bytes((item,), base), {item["path"]: data})
            target = base / "target"
            target.write_bytes(data)
            for mode in ["changed", "symlink", "fifo", "oversize"]:
                filename.unlink()
                if mode == "symlink": filename.symlink_to(target)
                elif mode == "fifo": os.mkfifo(filename, 0o600)
                else: filename.write_bytes(data + b"x" if mode == "changed" else b"x" * 131073)
                with self.subTest(mode=mode), self.assertRaises(module.GateError):
                    module.source_bytes((item,), base)
            arguments = module.approved_arguments(command_arguments())
            evidence = encoded(valid_ci())
            arguments.ci_evidence_sha256 = module.sha256(evidence)
            ci_path = base / ("ar-ci-" + RUN + "-" + COMMIT[:12] + ".json")
            ci_path.write_bytes(evidence)
            ci_path.chmod(0o600)
            with mock.patch.object(module, "RUNTIME", base), mock.patch.object(module, "CALLER_UID", os.getuid()):
                self.assertEqual(module.checked_ci(arguments)["sha256"], module.sha256(evidence))
                ci_path.chmod(0o644)
                with self.assertRaisesRegex(module.GateError, "MODE"):
                    module.checked_ci(arguments)
                ci_path.chmod(0o600)
                with mock.patch.object(module, "CALLER_UID", os.getuid() + 1):
                    with self.assertRaisesRegex(module.GateError, "OWNER"):
                        module.checked_ci(arguments)
                for mode in ["changed", "symlink", "fifo", "oversize"]:
                    ci_path.unlink()
                    if mode == "symlink": ci_path.symlink_to(target)
                    elif mode == "fifo": os.mkfifo(ci_path, 0o600)
                    else:
                        ci_path.write_bytes(evidence + b" " if mode == "changed" else b"x" * 1048577)
                        ci_path.chmod(0o600)
                    with self.subTest(mode=mode), self.assertRaises(module.GateError):
                        module.checked_ci(arguments)

report = io.StringIO()
result = unittest.TextTestRunner(stream=report, verbosity=1).run(unittest.defaultTestLoader.loadTestsFromTestCase(InstallerFixtures))
print(json.dumps({"tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors), "skipped": len(result.skipped)}))
if not result.wasSuccessful():
    print(report.getvalue())
    sys.exit(1)
`;

test('installer fixtures reject unsafe reads and preserve reconciliation gates without privileged actions', async () => {
  const { stdout, stderr } = await execute(python, ['-I', '-B', '-c', fixtures, source], options);
  assert.equal(stderr, '');
  const result = JSON.parse(stdout.trim());
  assert.equal(result.failures, 0);
  assert.equal(result.errors, 0);
  assert.ok(result.tests >= 23);
  assert.equal(result.skipped, process.platform === 'linux' ? 0 : 5);
});
