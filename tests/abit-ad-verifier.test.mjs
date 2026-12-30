import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { AD_VERIFIER, AD_VERIFIER_FILES } from '../src/abit-ad-auth.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const execute = promisify(execFile);

test('privileged helper and unit artifacts have the exact runtime-pinned LF bytes', async () => {
  const files = [{ source: 'scripts/abit-ad-verify-tgt.py', sha256: AD_VERIFIER.sha256 }, ...AD_VERIFIER_FILES];
  const attributes = await fs.readFile(path.join(root, '.gitattributes'), 'utf8');
  for (const file of files) {
    const bytes = await fs.readFile(path.join(root, file.source));
    assert.equal(createHash('sha256').update(bytes).digest('hex'), file.sha256, file.source);
    assert.ok(!bytes.includes(13), 'fixed Linux artifact must use LF: ' + file.source);
    assert.ok(attributes.includes('/' + file.source + ' text eol=lf'), file.source);
  }
});

const fixtures = String.raw`
import base64, contextlib, importlib.util, io, json, os, pathlib, socket, sys, tempfile, time, unittest
from unittest import mock

source = sys.argv[1]
spec = importlib.util.spec_from_file_location("abit_ad_verifier_fixture", source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
PACKET = bytearray(b"\x05\x04" + b"\x00" * 14)
SID = module.DOMAIN_SID + "-999001"
GROUP = module.DOMAIN_SID + "-513"
DN = "CN=Synthetic Fixture,OU=Testing," + module.SEARCH_BASE
REQUEST = {"sid": SID, "requiredGroupSids": [GROUP]}
UNAVAILABLE = {"version": 1, "error": "unavailable"}
HOST_PROOF = "host/abit-dev-linux.abitcons.com@ABITCONS.COM"
MACHINE_CLIENT = "ABIT-DEV-LINUX$@ABITCONS.COM"

def account(sid=SID, dn=DN):
    return (("dn: " + dn + "\nobjectSid:: " + base64.b64encode(module.sid_bytes(sid)).decode("ascii")
             + "\nuserAccountControl: 512\nmsDS-User-Account-Control-Computed: 0\naccountExpires: 0\n\n").encode("utf-8"))

class VerifierFixtures(unittest.TestCase):
    def test_packet_boundaries(self):
        self.assertTrue(module.valid_packet(PACKET))
        for value in [b"", b"\x05\x03" + b"\x00" * 14, b"\x05\x04" + b"\x00" * 65535, "not-bytes"]:
            self.assertFalse(module.valid_packet(value))

    def test_fixed_host_proof_uses_private_copy_and_cleans(self):
        seen = []
        with tempfile.TemporaryDirectory() as parent:
            def command(args, env, directory, timeout):
                seen.append((args, env, directory, timeout))
                self.assertNotIn("KEYTAB_PASSWORD", env)
                self.assertNotIn("KRB5_TRACE", env)
                self.assertLessEqual(timeout, 6.0)
                self.assertEqual(pathlib.Path(env["KRB5CCNAME"][5:]).read_bytes(), PACKET)
                self.assertIn(module.DC_ADDRESS, pathlib.Path(env["KRB5_CONFIG"]).read_text())
                self.assertEqual(env["SSSD_KRB5_LOCATOR_DISABLE"], "true")
                if os.name != "nt":
                    self.assertEqual(pathlib.Path(directory).stat().st_mode & 0o777, 0o700)
                    self.assertEqual(pathlib.Path(env["KRB5CCNAME"][5:]).stat().st_mode & 0o777, 0o600)
                return True
            self.assertTrue(module.verify_copied_cache(PACKET, parent, time.monotonic() + 9, command))
            self.assertEqual(list(pathlib.Path(parent).iterdir()), [])
        args = seen[0][0]
        self.assertEqual(args[:2], [module.KVNO, "-q"])
        self.assertEqual(args[-3:], ["-k", module.KEYTAB, HOST_PROOF])
        self.assertEqual(seen[-1][0][0], module.KDESTROY)
        self.assertEqual(seen[-1][0][-1], seen[0][1]["KRB5CCNAME"])

    def test_failed_host_proof_and_expired_deadline_never_succeed(self):
        for mode in ["false", "exception", "deadline"]:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as parent:
                seen = []
                def command(args, env, directory, timeout):
                    seen.append(args[0])
                    if mode == "exception":
                        raise RuntimeError("synthetic-private-error")
                    return False
                deadline = time.monotonic() - 1 if mode == "deadline" else time.monotonic() + 9
                self.assertFalse(module.verify_copied_cache(PACKET, parent, deadline, command))
                self.assertEqual(list(pathlib.Path(parent).iterdir()), [])
                if mode == "deadline":
                    self.assertNotIn(module.KVNO, seen)

    def test_cleanup_failure_cannot_report_verified(self):
        with tempfile.TemporaryDirectory() as parent:
            with mock.patch.object(module.shutil, "rmtree", side_effect=OSError("synthetic failure")):
                self.assertFalse(module.verify_copied_cache(PACKET, parent, time.monotonic() + 9, lambda *args: True))

    def test_status_request_has_only_pinned_sids_and_no_duplicate_keys(self):
        self.assertEqual(module.status_request(json.dumps(REQUEST).encode()), REQUEST)
        invalid = [
            {"sid": "S-1-5-21-1-2-3-999001", "requiredGroupSids": [GROUP]},
            {"sid": SID, "requiredGroupSids": []},
            {"sid": SID, "requiredGroupSids": [GROUP, GROUP]},
            {"sid": SID, "requiredGroupSids": [GROUP], "host": "other"},
            {"sid": SID + ")(objectClass=*)", "requiredGroupSids": [GROUP]},
            {"sid": SID, "requiredGroupSids": ["S-1-5-21-1-2-3-513"]},
        ]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises((ValueError, TypeError)):
                module.status_request(json.dumps(value).encode())
        with self.assertRaises(ValueError):
            module.status_request(('{"sid":"' + SID + '","sid":"' + SID + '","requiredGroupSids":["' + GROUP + '"]}').encode())
        with self.assertRaises(ValueError):
            module.status_request(b"x" * 4097)


    def test_exact_upn_lookup_precedes_any_password_auth_and_rejects_aliases(self):
        principal = (("dn: " + DN + "\nobjectSid:: " + base64.b64encode(module.sid_bytes(SID)).decode("ascii")
                      + "\nuserPrincipalName: Synthetic.Fixture@abitcons.com\n\n").encode("utf-8"))
        lookup = {"userPrincipalName": "synthetic.fixture@abitcons.com"}
        self.assertEqual(module.status_request(json.dumps(lookup).encode()), lookup)
        self.assertEqual(module.status_dn(principal, expected_upn=lookup["userPrincipalName"]), DN)
        for changed in [
            {"userPrincipalName": "synthetic.fixture"},
            {"userPrincipalName": "synthetic.fixture@other.example"},
            {"userPrincipalName": "fixture*)(objectClass=*)@abitcons.com"},
            {**lookup, "sid": SID},
        ]:
            with self.assertRaises(ValueError):
                module.status_request(json.dumps(changed).encode())
        with self.assertRaises(ValueError):
            module.status_dn(principal, expected_upn="implicit.alias@abitcons.com")
        with self.assertRaises(ValueError):
            module.status_dn(principal + principal, expected_upn=lookup["userPrincipalName"])
        with tempfile.TemporaryDirectory() as parent:
            commands = []
            captures = []
            def command(args, *rest):
                commands.append(args)
                return args[0] != module.KINIT or (args[-1] == MACHINE_CLIENT and args[args.index("-l") + 1] == "10m")
            def capture(args, *rest):
                captures.append(args)
                return principal
            result = module.directory_status(lookup, parent, time.monotonic() + 9, command, capture)
            self.assertEqual(result, {"version": 1, "found": True, "principalLdif": principal.decode("utf-8")})
            self.assertEqual(len(captures), 1)
            self.assertIn("(userPrincipalName=synthetic.fixture@abitcons.com)", " ".join(captures[0]))
            self.assertEqual(captures[0][-2:], ["objectSid", "userPrincipalName"])
            self.assertEqual(commands[0][0], module.KINIT)
            self.assertEqual(commands[0][-1], MACHINE_CLIENT)
            self.assertEqual(commands[0][commands[0].index("-l") + 1], "10m")
            self.assertIn("-k", commands[0])
            self.assertEqual(list(pathlib.Path(parent).iterdir()), [])

    def test_status_dn_is_bound_to_exact_sid_and_pinned_base(self):
        self.assertEqual(module.status_dn(account(), SID), DN)
        self.assertIsNone(module.status_dn(b"", SID))
        for value in [
            account(module.DOMAIN_SID + "-999002"), account() + account(),
            account(dn="CN=Other,DC=other,DC=test"), b"ref: ldap://other/\n",
            account().replace(b"objectSid:: ", b"objectSid:< file:/etc/krb5.keytab"),
            account().replace(b"CN=Synthetic", b"CN=\x00Synthetic"),
        ]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                module.status_dn(value, SID)

    def test_status_uses_fresh_machine_auth_and_fixed_sealed_base_group_query(self):
        commands = []
        captures = []
        with tempfile.TemporaryDirectory() as parent:
            def command(args, env, directory, timeout):
                commands.append((args, env, directory))
                self.assertNotIn("KRB5_TRACE", env)
                self.assertEqual(env["LDAPNOINIT"], "1")
                return args[0] != module.KINIT or (args[-1] == MACHINE_CLIENT and args[args.index("-l") + 1] == "10m")
            def capture(args, env, directory, timeout):
                captures.append(args)
                self.assertEqual(args[0], module.LDAPSEARCH)
                self.assertEqual(args[args.index("-Y") + 1], "GSSAPI")
                self.assertEqual(args[args.index("-O") + 1], "minssf=128,maxssf=256,noanonymous,noplain")
                self.assertIn("-N", args)
                self.assertNotIn("-x", args)
                self.assertNotIn("-w", args)
                return account()
            result = module.directory_status(REQUEST, parent, time.monotonic() + 9, command, capture)
            self.assertTrue(result["found"])
            self.assertEqual(result["version"], 1)
            self.assertEqual(result["accountLdif"], account().decode())
            self.assertEqual(list(pathlib.Path(parent).iterdir()), [])
        initial = commands[0][0]
        self.assertEqual(initial[0], module.KINIT)
        self.assertEqual(initial[initial.index("-t") + 1], module.KEYTAB)
        self.assertEqual(initial[-1], MACHINE_CLIENT)
        self.assertEqual(initial[initial.index("-l") + 1], "10m")
        self.assertIn("-F", initial)
        self.assertIn("-P", initial)
        self.assertNotIn("-r", initial)
        self.assertEqual(module.TOTAL_TIMEOUT, 9.0)
        self.assertIn("-k", initial)
        self.assertEqual(commands[-1][0][0], module.KDESTROY)
        self.assertEqual(captures[0][captures[0].index("-s") + 1], "sub")
        self.assertEqual(captures[1][captures[1].index("-s") + 1], "base")
        self.assertEqual(captures[1][captures[1].index("-b") + 1], DN)
        self.assertIn("tokenGroups", captures[1])

    def test_machine_as_rejection_never_falls_back_to_host_service_principal(self):
        commands = []
        capture = mock.Mock()
        with tempfile.TemporaryDirectory() as parent:
            def command(args, *rest):
                commands.append(args)
                return args[0] != module.KINIT
            result = module.directory_status({"userPrincipalName": "synthetic.fixture@abitcons.com"},
                                             parent, time.monotonic() + 9, command, capture)
            self.assertEqual(result, UNAVAILABLE)
            attempts = [args for args in commands if args[0] == module.KINIT]
            self.assertEqual(len(attempts), 1)
            self.assertEqual(attempts[0][-1], MACHINE_CLIENT)
            self.assertEqual(attempts[0][attempts[0].index("-l") + 1], "10m")
            self.assertNotIn(HOST_PROOF, attempts[0])
            capture.assert_not_called()
            self.assertEqual(commands[-1][0], module.KDESTROY)
            self.assertEqual(list(pathlib.Path(parent).iterdir()), [])

    def test_deleted_account_differs_from_transport_or_incomplete_proof(self):
        cases = [("missing", {"version": 1, "found": False}), ("kdc", UNAVAILABLE),
                 ("ldap", UNAVAILABLE), ("wrong-sid", UNAVAILABLE)]
        for mode, expected in cases:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as parent:
                def command(args, *rest):
                    return not (mode == "kdc" and args[0] == module.KINIT)
                def capture(*args):
                    if mode == "missing": return b""
                    if mode == "ldap": return None
                    return account(module.DOMAIN_SID + "-999002")
                self.assertEqual(module.directory_status(REQUEST, parent, time.monotonic() + 9, command, capture), expected)
                self.assertEqual(list(pathlib.Path(parent).iterdir()), [])

    def test_main_untrusted_runtime_does_not_read_stdin_or_key_material(self):
        with mock.patch.object(module, "runtime_is_trusted", return_value=False), mock.patch.object(module, "read_message") as reader, mock.patch.object(sys, "argv", ["fixture"]):
            self.assertEqual(module.main(), (1, b"\x00"))
            reader.assert_not_called()


    @unittest.skipUnless(sys.platform == "linux", "Linux-only private cache lifecycle")
    def test_stale_cleanup_preserves_active_unrelated_and_symlink_entries(self):
        with tempfile.TemporaryDirectory() as parent:
            base = pathlib.Path(parent)
            stale = base / "attempt-aaaaaaaa"
            active = base / "attempt-bbbbbbbb"
            unrelated = base / "unrelated"
            wrong_mode = base / "attempt-cccccccc"
            for item in [stale, active, unrelated, wrong_mode]:
                item.mkdir(mode=0o700)
            wrong_mode.chmod(0o755)
            (stale / "credentials").write_bytes(b"synthetic-cache")
            link = base / "attempt-dddddddd"
            link.symlink_to(unrelated, target_is_directory=True)
            future = time.time() + 1000
            os.utime(active, (future, future))
            with mock.patch.object(module.time, "time", return_value=future):
                module.cleanup_stale_attempts(parent)
            self.assertFalse(stale.exists())
            self.assertTrue(active.exists())
            self.assertTrue(unrelated.exists())
            self.assertTrue(wrong_mode.exists())
            self.assertTrue(link.is_symlink())

    @unittest.skipUnless(sys.platform == "linux", "Linux-only peer credentials")
    def test_peer_uid_binding_and_socket_role(self):
        first, second = socket.socketpair()
        try:
            with mock.patch.object(module, "CALLER_UID", os.getuid()):
                self.assertTrue(module.peer_is_allowed(first.fileno()))
                self.assertIsNone(module.connection_role(first.fileno()))
            with mock.patch.object(module, "CALLER_UID", os.getuid() + 1):
                self.assertFalse(module.peer_is_allowed(first.fileno()))
        finally:
            first.close(); second.close()

    @unittest.skipUnless(sys.platform == "linux", "Linux-only descriptor polling")
    def test_bounded_message_read_eof_size_and_timeout(self):
        for content in [bytes(PACKET), b"x" * 4097, None]:
            first, second = socket.socketpair()
            try:
                if content is not None:
                    second.sendall(content); second.shutdown(socket.SHUT_WR)
                if content == bytes(PACKET):
                    self.assertEqual(module.read_message(first.fileno(), time.monotonic() + 1, 4096), PACKET)
                else:
                    with self.assertRaises(ValueError):
                        module.read_message(first.fileno(), time.monotonic() + 0.02, 4096)
            finally:
                first.close(); second.close()

report = io.StringIO()
result = unittest.TextTestRunner(stream=report, verbosity=1).run(unittest.defaultTestLoader.loadTestsFromTestCase(VerifierFixtures))
print(json.dumps({"tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors), "skipped": len(result.skipped)}))
if not result.wasSuccessful():
    print(report.getvalue())
    sys.exit(1)
`;

test('root verifier fixture checks never read a real keytab or invoke authentication commands', async () => {
  const python = process.platform === 'win32' ? 'C:\\Program Files\\Python311\\python.exe' : '/usr/bin/python3';
  const { stdout, stderr } = await execute(python, ['-I', '-B', '-c', fixtures, path.join(root, 'scripts', 'abit-ad-verify-tgt.py')], {
    cwd: root, timeout: 15000, maxBuffer: 128 * 1024, windowsHide: true,
  });
  assert.equal(stderr, '');
  const result = JSON.parse(stdout.trim());
  assert.equal(result.failures, 0);
  assert.equal(result.errors, 0);
  assert.ok(result.tests >= 13);
  assert.equal(result.skipped, process.platform === 'linux' ? 0 : 3);
});
