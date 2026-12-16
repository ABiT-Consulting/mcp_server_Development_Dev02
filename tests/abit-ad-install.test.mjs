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

class FakeRootExecution:
    """Mock every privileged or external operation; never mutate protected paths."""
    def __init__(self):
        self.stack = contextlib.ExitStack()
        self.records = []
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
        self.patch(module, "safe_read", return_value=SCRIPT)
        self.patch(module, "metadata", return_value={"uid": 0, "gid": 0, "mode": 0o600})
        self.root_file = self.patch(module, "root_file")
        self.patch(module, "root_parents")
        self.patch(module, "checked_ci", return_value={"sha256": "b" * 64, "testSummary": {"pass": 1, "fail": 0}})
        self.patch(module, "source_bytes", return_value={item["path"]: b"reviewed" for item in module.ARTIFACTS})
        self.records_call = self.patch(module, "root_record",
            side_effect=lambda filename, value, **kw: self.records.append(copy.deepcopy(value)))
        self.create = self.patch(module, "create_exact_file")
        self.patch(module, "sockets_ready")
        self.google = self.patch(module, "gateway_is_google")
        self.rollback = self.patch(module, "verified_live_rollback", return_value={"liveGoogleVerified": True})
        self.exists = self.patch(pathlib.Path, "exists", return_value=False)
        self.patch(pathlib.Path, "is_symlink", return_value=False)
        self.mkdir = self.patch(pathlib.Path, "mkdir")
        self.unlink = self.patch(pathlib.Path, "unlink")
        self.commands = self.patch(module, "run_fixed", side_effect=self.run_fixed)
        self.stack.enter_context(contextlib.redirect_stdout(self.output))
        return self
    def run_fixed(self, arguments, timeout=30):
        if arguments[0] == module.KLIST:
            return "KVNO Principal\n1 " + module.HOST_PRINCIPAL + "\n"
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

    def test_existing_root_receipt_blocks_repeat_before_install(self):
        with FakeRootExecution() as fixture:
            fixture.exists.return_value = True
            with self.assertRaisesRegex(module.GateError, "RECONCILIATION"):
                module.main(command_arguments())
            fixture.records_call.assert_not_called()
            fixture.create.assert_not_called()
            fixture.mkdir.assert_not_called()
            fixture.unlink.assert_not_called()

    def test_missing_expected_host_principal_prevents_any_root_write(self):
        with FakeRootExecution() as fixture:
            fixture.commands.return_value = "1 host/unrelated.example@OTHER.EXAMPLE\n"
            fixture.commands.side_effect = None
            with self.assertRaisesRegex(module.GateError, "HOST_PRINCIPAL"):
                module.main(command_arguments())
            fixture.records_call.assert_not_called()
            fixture.create.assert_not_called()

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
  assert.ok(result.tests >= 14);
  assert.equal(result.skipped, process.platform === 'linux' ? 0 : 4);
});
