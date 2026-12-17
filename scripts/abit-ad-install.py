#!/usr/bin/python3 -I
"""One-time, reviewed ABiT AD verifier installation.

Do not invoke this file directly with elevated privileges from a mutable checkout.
Use the generated administrator command, which reads these exact reviewed bytes,
checks their SHA256 in memory, and only then executes them in isolated Python.

No application database/password/keytab key material is exposed or modified.
Only klist -k principal metadata is inspected; keytab permissions stay unchanged.
Ordinary gateway, Mesh, agent and Azure Pipelines processes remain unprivileged.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import time
import urllib.request

SOURCE = pathlib.Path("/srv/abit-dev-linux/mcp_server_Development_Dev02")
RUNTIME = SOURCE / ".runtime/abit-remote-release"
CALLER_UID = 722237112
HOSTNAME = "abit-dev-linux"
KEYTAB = pathlib.Path("/etc/krb5.keytab")
PRIVATE_DIRECTORY = pathlib.Path("/run/abit-ad-verifier")
SYSTEMCTL = "/usr/bin/systemctl"
TMPFILES = "/usr/bin/systemd-tmpfiles"
KLIST = "/usr/bin/klist.mit"
HOST_PRINCIPAL = "host/abit-dev-linux.abitcons.com@ABITCONS.COM"
MACHINE_CLIENT_PRINCIPAL = "ABIT-DEV-LINUX$@ABITCONS.COM"
PREVIOUS_INSTALL = {
    "sourceCommit": "e64ded323f7c7a190a3fea624592958a756d1b54", "ciRunId": "11228",
    "receipt": "/var/lib/abit-ad-install-11228-e64ded323f7c.json",
    "helperSHA256": "e68b5f6c981daeca049a4233c04f8e1c9ff6d9e2ce67c2a3d998a19aaa6e4113",
}
SOCKETS = ("abit-ad-verify-tgt.socket", "abit-ad-status.socket")
SOCKET_PATHS = ("/run/abit-ad-verifier.sock", "/run/abit-ad-status.sock")
MANIFEST_FINALIZED = True
ARTIFACTS = (
    {"source": "scripts/abit-ad-verify-tgt.py", "path": "/usr/local/libexec/abit-ad-verify-tgt", "mode": 0o755,
     "sha256": "eb8b518d59b075e0657fbd3a9fc2cd247b124423f9dc527344ef1b0e87897790"},
    {"source": "scripts/abit-ad-verify-tgt.socket", "path": "/etc/systemd/system/abit-ad-verify-tgt.socket", "mode": 0o644,
     "sha256": "0e0b3b569dd6fdbb74cd0dc7f95b91629a17c23375e48822f87f34bc5c3cc145"},
    {"source": "scripts/abit-ad-verify-tgt@.service", "path": "/etc/systemd/system/abit-ad-verify-tgt@.service", "mode": 0o644,
     "sha256": "dcfe5626c281535ddd2fc6fb70b592925d4cb0274db03a192769dd749ad3d469"},
    {"source": "scripts/abit-ad-status.socket", "path": "/etc/systemd/system/abit-ad-status.socket", "mode": 0o644,
     "sha256": "12bb29499d8f086cbd2c9b200e1d510e024f4c2a51086bf589e08a806a45c27e"},
    {"source": "scripts/abit-ad-status@.service", "path": "/etc/systemd/system/abit-ad-status@.service", "mode": 0o644,
     "sha256": "48f2d111aed9876e3cfea00afd519b10c4380d48af30fc8f75680ca0e6191e88"},
    {"source": "scripts/abit-ad-verifier.tmpfiles", "path": "/etc/tmpfiles.d/abit-ad-verifier.conf", "mode": 0o644,
     "sha256": "02e3ddcae62e76abf2b4cb6dedba391887492d0c9be9f079eb1c3a8f9c85b2a7"},
)
PREVIOUS_ARTIFACTS = tuple(dict(item, sha256=PREVIOUS_INSTALL["helperSHA256"]) if index == 0 else dict(item)
                           for index, item in enumerate(ARTIFACTS))
REQUIRED_TESTS = (
    "tests/abit-ad-auth.test.mjs", "tests/abit-ad-authorization.test.mjs",
    "tests/abit-ad-native.test.mjs", "tests/abit-ad-signin.test.mjs",
    "tests/abit-ad-verifier.test.mjs", "tests/abit-ad-login-budget.test.mjs",
    "tests/abit-ad-install.test.mjs",
    "tests/abit-ad-activation.test.mjs", "tests/abit-agent-proxy.test.mjs",
    "tests/abit-console-proxy.test.mjs",
)


class GateError(Exception):
    pass


def require(condition, code):
    if not condition:
        raise GateError(code)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def safe_read(filename, maximum=131072, owner=None, mode=None):
    """Bind all checks and bounded reads to one no-follow regular-file descriptor."""
    candidate = pathlib.Path(filename)
    require(candidate.is_absolute() and all(part not in (".", "..") for part in candidate.parts),
            "ABSOLUTE_READ_PATH_REQUIRED")
    require(isinstance(maximum, int) and 1 <= maximum <= 2097152, "READ_LIMIT_INVALID")
    require(hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"), "SAFE_DESCRIPTOR_READ_UNAVAILABLE")
    parent = None
    descriptor = None
    try:
        parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        for component in candidate.parts[1:-1]:
            next_parent = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=parent)
            os.close(parent)
            parent = next_parent
        descriptor = os.open(candidate.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=parent)
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= maximum,
                "BOUNDED_REGULAR_FILE_REQUIRED")
        if owner is not None:
            require(before.st_uid == owner, "READ_OWNER_MISMATCH")
        if mode is not None:
            require(stat.S_IMODE(before.st_mode) == mode, "READ_MODE_MISMATCH")
        data = bytearray()
        while True:
            chunk = os.read(descriptor, min(65536, maximum + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            require(len(data) <= maximum, "READ_LIMIT_EXCEEDED")
        after = os.fstat(descriptor)
        require(after.st_size == before.st_size and len(data) == before.st_size and
                after.st_mtime_ns == before.st_mtime_ns and after.st_ctime_ns == before.st_ctime_ns,
                "READ_FILE_CHANGED")
        return bytes(data)
    except OSError:
        raise GateError("SAFE_READ_FAILED")
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if parent is not None:
            os.close(parent)


def metadata(filename):
    info = pathlib.Path(filename).lstat()
    return {"uid": info.st_uid, "gid": info.st_gid, "mode": stat.S_IMODE(info.st_mode),
            "inode": info.st_ino, "device": info.st_dev, "size": info.st_size,
            "mtimeNs": info.st_mtime_ns, "ctimeNs": info.st_ctime_ns}


def root_parents(filename):
    candidate = pathlib.Path(filename)
    require(candidate.is_absolute(), "ABSOLUTE_TARGET_REQUIRED")
    for parent in reversed(candidate.parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "UNTRUSTED_ROOT_PARENT")


def root_file(filename, expected_hash=None, expected_mode=None, executable=False):
    root_parents(filename)
    info = pathlib.Path(filename).lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0 and not info.st_mode & 0o022,
            "UNTRUSTED_ROOT_FILE")
    if expected_mode is not None:
        require(stat.S_IMODE(info.st_mode) == expected_mode, "ROOT_FILE_MODE_MISMATCH")
    if executable:
        require(bool(info.st_mode & 0o111), "EXECUTABLE_REQUIRED")
    if expected_hash is not None:
        require(info.st_size <= 131072 and sha256(safe_read(filename, 131072, owner=0, mode=expected_mode)) == expected_hash,
                "ROOT_FILE_HASH_MISMATCH")


def source_bytes(artifacts=ARTIFACTS, source=SOURCE):
    """Load exact reviewed bytes into memory before any privileged write."""
    result = {}
    require(source.resolve() == source, "SOURCE_PATH_MISMATCH")
    for item in artifacts:
        candidate = source / item["source"]
        data = safe_read(candidate)
        require(sha256(data) == item["sha256"], "SOURCE_HASH_MISMATCH")
        result[item["path"]] = data
    return result


def checked_ci(arguments):
    path = RUNTIME / ("ar-ci-" + arguments.ci_run_id + "-" + arguments.expected_commit[:12] + ".json")
    data = safe_read(path, 1048576, owner=CALLER_UID, mode=0o600)
    require(sha256(data) == arguments.ci_evidence_sha256, "REVIEWED_CI_HASH_MISMATCH")
    value = json.loads(data)
    require(value.get("schema") == 1 and value.get("phase") == "verified" and
            value.get("commit") == arguments.expected_commit and value.get("runId") == arguments.ci_run_id and
            not value.get("pipelineFailureCode") and value.get("testExitCode") == 0 and
            value.get("testSummary", {}).get("fail") == 0 and
            value.get("testSummary", {}).get("pass", 0) > 0 and
            set(REQUIRED_TESTS).issubset(value.get("testFiles", [])), "VERIFIED_AD_TESTS_REQUIRED")
    return {"path": str(path), "sha256": sha256(data), "testSummary": value["testSummary"]}


def run_fixed(arguments, timeout=30):
    result = subprocess.run(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
                            cwd="/", shell=False, timeout=timeout)
    require(result.returncode == 0, "ROOT_COMMAND_FAILED")
    require(len(result.stdout) + len(result.stderr) <= 262144, "ROOT_COMMAND_OUTPUT_LIMIT")
    return result.stdout.decode("utf-8")


def root_record(path, value, initial=False):
    root_parents(path)
    if not initial:
        root_file(path, expected_mode=0o600)
    temporary = pathlib.Path(str(path) + "." + str(os.getpid()) + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            json.dump(value, output, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        if initial:
            os.link(temporary, path, follow_symlinks=False)
        else:
            os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def create_exact_file(target, data, mode):
    root_parents(target)
    temporary = pathlib.Path(str(target) + ".abit-ad-" + str(os.getpid()) + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, mode)
        os.link(temporary, target, follow_symlinks=False)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass



def replace_exact_file(target, data, mode, old_hash):
    """Replace only the reviewed old helper; all service units remain unchanged."""
    require(str(target) == ARTIFACTS[0]["path"] and mode == ARTIFACTS[0]["mode"] and
            old_hash == PREVIOUS_INSTALL["helperSHA256"] and sha256(data) == ARTIFACTS[0]["sha256"],
            "EXACT_HELPER_UPGRADE_REQUIRED")
    root_file(target, old_hash, mode)
    temporary = pathlib.Path(str(target) + ".abit-ad-upgrade-" + str(os.getpid()) + ".tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, mode)
        root_file(target, old_hash, mode)
        os.replace(temporary, target)
        root_file(target, ARTIFACTS[0]["sha256"], mode)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def verified_prior_install():
    filename = pathlib.Path(PREVIOUS_INSTALL["receipt"])
    root_parents(filename)
    data = safe_read(filename, 1048576, owner=0, mode=0o600)
    value = json.loads(data)
    require(value.get("schema") == 1 and value.get("phase") == "installed_verified" and
            value.get("action") == "install" and value.get("sourceCommit") == PREVIOUS_INSTALL["sourceCommit"] and
            value.get("ciRunId") == PREVIOUS_INSTALL["ciRunId"] and
            value.get("artifactManifest") == list(PREVIOUS_ARTIFACTS) and
            value.get("keytabMetadataUnchanged") is True and
            value.get("applicationServicesRestarted") is False and value.get("mutationAttempted") is True,
            "EXACT_PRIOR_INSTALL_RECEIPT_REQUIRED")
    return {"path": str(filename), "sha256": sha256(data),
            "sourceCommit": value["sourceCommit"], "ciRunId": value["ciRunId"]}


def wait_for_helpers():
    deadline = time.monotonic() + 15
    while True:
        active = run_fixed([SYSTEMCTL, "list-units", "--no-legend", "--plain", "--state=active,activating",
                            "abit-ad-verify-tgt@*.service", "abit-ad-status@*.service"]).strip()
        if not active:
            return
        require(time.monotonic() < deadline, "ACTIVE_HELPER_INSTANCE_REQUIRES_RECONCILIATION")
        time.sleep(0.5)


def gateway_is_google():
    """Rollback removes helpers only after a separately reviewed app rollback."""
    filename = RUNTIME / "config.json"
    value = json.loads(safe_read(filename, 1048576, owner=CALLER_UID, mode=0o600))
    domain = value.get("domains", {}).get("console", {})
    require(domain.get("auth") != "abit-ad" and not domain.get("abitad") and
            domain.get("authStrategies", domain.get("authstrategies", {})).get("oidc", {}).get("custom", {}).get("preset") == "google",
            "GOOGLE_APP_ROLLBACK_REQUIRED")


def verified_live_rollback(arguments):
    require(bool(re.fullmatch(r"[0-9]{1,16}", arguments.rollback_run_id or "")) and
            bool(re.fullmatch(r"[a-f0-9]{64}", arguments.rollback_evidence_sha256 or "")),
            "REVIEWED_ROLLBACK_EVIDENCE_REQUIRED")
    filename = RUNTIME / ("ar-ad-rollback-" + arguments.rollback_run_id + "-" + arguments.expected_commit[:12] + ".json")
    data = safe_read(filename, 1048576, owner=CALLER_UID, mode=0o600)
    require(sha256(data) == arguments.rollback_evidence_sha256, "ROLLBACK_EVIDENCE_HASH_MISMATCH")
    value = json.loads(data)
    require(value.get("phase") == "rolled_back" and value.get("sourceCommit") == arguments.expected_commit and
            value.get("provider") == "google" and value.get("protectedFilesUnchanged") is True and
            value.get("identityKeysUnchanged") is True and value.get("identityAuthorizationUnchanged") is True,
            "LIVE_GOOGLE_ROLLBACK_REQUIRED")
    live_google()
    return {"path": str(filename), "sha256": sha256(data), "liveGoogleVerified": True}


def live_google():
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, response, code, message, headers, url):
            return None
    opener = urllib.request.build_opener(NoRedirect())
    def public(path):
        request = urllib.request.Request("https://mcp.abit.ai" + path, headers={"Cache-Control": "no-store", "User-Agent": "Mozilla/5.0"})
        with opener.open(request, timeout=10) as response:
            require(response.status == 200 and response.url == "https://mcp.abit.ai" + path, "LIVE_ROLLBACK_HTTP_FAILED")
            body = response.read(262145)
            require(len(body) <= 262144, "LIVE_ROLLBACK_RESPONSE_TOO_LARGE")
            return body
    health = json.loads(public("/health"))
    login = public("/login").decode("utf-8")
    require(health.get("status") == "ok" and health.get("service") == "abit-remote" and
            'action="/login/google"' in login and '>Company account<' not in login and
            "Windows Active Directory account" not in login, "LIVE_GOOGLE_ROLLBACK_REQUIRED")
    return {"liveGoogleVerified": True}


def sockets_ready():
    for name in SOCKETS:
        state = run_fixed([SYSTEMCTL, "show", name, "--property=ActiveState,SubState"])
        require("ActiveState=active\n" in state and "SubState=listening\n" in state, "SOCKET_NOT_LISTENING")
    for name in SOCKET_PATHS:
        info = pathlib.Path(name).lstat()
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == CALLER_UID and info.st_gid == 0 and
                stat.S_IMODE(info.st_mode) == 0o600, "SOCKET_OWNERSHIP_MISMATCH")
    info = PRIVATE_DIRECTORY.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
            "PRIVATE_HELPER_DIRECTORY_REQUIRED")


def approved_arguments(argv):
    parser = argparse.ArgumentParser(description="Install, upgrade or remove the reviewed fixed ABiT AD verifier only.")
    parser.add_argument("action", choices=("manifest", "install", "upgrade", "remove"))
    parser.add_argument("--expected-commit")
    parser.add_argument("--ci-run-id")
    parser.add_argument("--ci-evidence-sha256")
    parser.add_argument("--script-sha256")
    parser.add_argument("--approval-reference")
    parser.add_argument("--rollback-run-id")
    parser.add_argument("--rollback-evidence-sha256")
    arguments = parser.parse_args(argv)
    if arguments.action != "manifest":
        require(bool(re.fullmatch(r"[a-f0-9]{40}", arguments.expected_commit or "")), "EXACT_COMMIT_REQUIRED")
        require(bool(re.fullmatch(r"[0-9]{1,16}", arguments.ci_run_id or "")), "CI_RUN_REQUIRED")
        for value in (arguments.ci_evidence_sha256, arguments.script_sha256):
            require(bool(re.fullmatch(r"[a-f0-9]{64}", value or "")), "REVIEWED_HASH_REQUIRED")
        require(bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{5,127}", arguments.approval_reference or "")),
                "PRODUCTION_SECURITY_APPROVAL_REFERENCE_REQUIRED")
    return arguments


def main(argv):
    arguments = approved_arguments(argv)
    if arguments.action == "manifest":
        print(json.dumps({"schema": 1, "finalized": MANIFEST_FINALIZED, "host": HOSTNAME,
                          "artifacts": ARTIFACTS, "callerUid": CALLER_UID, "sockets": SOCKET_PATHS,
                          "keytabPermissionsChanged": False, "applicationUserChanged": False}))
        return 0
    require(MANIFEST_FINALIZED, "REVIEWED_MANIFEST_NOT_FINALIZED")
    require(sys.platform == "linux" and os.getuid() == 0 and os.geteuid() == 0 and sys.flags.isolated,
            "ISOLATED_ADMINISTRATOR_EXECUTION_REQUIRED")
    require(os.uname().nodename == HOSTNAME, "HOST_MISMATCH")
    require(sha256(safe_read(__file__)) == arguments.script_sha256, "INSTALLER_HASH_MISMATCH")
    root_file(os.path.realpath(sys.executable), executable=True)
    root_file(SYSTEMCTL, executable=True)
    root_file(TMPFILES, executable=True)
    root_file(KLIST, executable=True)
    root_file(KEYTAB)
    keytab_before = metadata(KEYTAB)
    require(not keytab_before["mode"] & 0o077, "PRIVATE_KEYTAB_REQUIRED")
    listing = run_fixed([KLIST, "-k", str(KEYTAB)])
    principals = {line.split()[-1] for line in listing.splitlines() if line.split()}
    require(HOST_PRINCIPAL in principals, "HOST_PRINCIPAL_METADATA_REQUIRED")
    require(MACHINE_CLIENT_PRINCIPAL in principals, "MACHINE_CLIENT_PRINCIPAL_METADATA_REQUIRED")
    del listing
    ci = checked_ci(arguments)
    os.umask(0o077)
    receipt = pathlib.Path("/var/lib/abit-ad-" + arguments.action + "-" +
                           arguments.ci_run_id + "-" + arguments.expected_commit[:12] + ".json")
    require(not receipt.exists() and not receipt.is_symlink(), "PRIOR_ROOT_ACTION_REQUIRES_RECONCILIATION")
    root_parents(receipt)
    record = {"schema": 1, "phase": "preflight", "action": arguments.action,
              "sourceCommit": arguments.expected_commit, "ciRunId": arguments.ci_run_id,
              "approvalReference": arguments.approval_reference, "ciEvidence": ci,
              "installerSHA256": arguments.script_sha256, "keytabMetadataBefore": keytab_before,
              "artifactManifest": ARTIFACTS, "mutationAttempted": False,
              "automaticRollback": False, "applicationServicesRestarted": False}
    root_record(receipt, record, initial=True)
    try:
        if arguments.action == "install":
            contents = source_bytes()
            for item in ARTIFACTS:
                candidate = pathlib.Path(item["path"])
                require(not candidate.exists() and not candidate.is_symlink(), "EXISTING_ROOT_FILE_REQUIRES_RECONCILIATION")
            for name in SOCKET_PATHS:
                require(not pathlib.Path(name).exists() and not pathlib.Path(name).is_symlink(), "EXISTING_SOCKET_REQUIRES_RECONCILIATION")
            helper_parent = pathlib.Path("/usr/local/libexec")
            if not helper_parent.exists():
                root_parents(helper_parent)
            for item in ARTIFACTS:
                if pathlib.Path(item["path"]).parent != helper_parent or helper_parent.exists():
                    root_parents(item["path"])
            record["phase"] = "installing"; record["mutationAttempted"] = True
            root_record(receipt, record)
            if not helper_parent.exists():
                helper_parent.mkdir(mode=0o755)
                os.chmod(helper_parent, 0o755)
                record["createdHelperParent"] = str(helper_parent)
                root_record(receipt, record)
            for item in ARTIFACTS:
                create_exact_file(pathlib.Path(item["path"]), contents[item["path"]], item["mode"])
            run_fixed([TMPFILES, "--create", "/etc/tmpfiles.d/abit-ad-verifier.conf"])
            run_fixed([SYSTEMCTL, "daemon-reload"])
            run_fixed([SYSTEMCTL, "enable", "--now", *SOCKETS])
            for item in ARTIFACTS:
                root_file(item["path"], item["sha256"], item["mode"])
            sockets_ready()
            record["phase"] = "installed_verified"
        elif arguments.action == "upgrade":
            gateway_is_google()
            live_google()
            prior = verified_prior_install()
            contents = source_bytes()
            for item in PREVIOUS_ARTIFACTS:
                root_file(item["path"], item["sha256"], item["mode"])
            sockets_ready()
            helper = ARTIFACTS[0]
            previous_bytes = safe_read(helper["path"], 131072, owner=0, mode=helper["mode"])
            require(sha256(previous_bytes) == PREVIOUS_INSTALL["helperSHA256"], "PREVIOUS_HELPER_CHANGED")
            backup = pathlib.Path(str(receipt) + ".helper.before.py")
            require(not backup.exists() and not backup.is_symlink(), "PRIOR_UPGRADE_BACKUP_REQUIRES_RECONCILIATION")
            record.update({"priorInstallation": prior, "previousArtifactManifest": PREVIOUS_ARTIFACTS,
                           "helperBackup": {"path": str(backup), "sha256": sha256(previous_bytes)},
                           "phase": "upgrading", "mutationAttempted": True})
            root_record(receipt, record)
            create_exact_file(backup, previous_bytes, 0o600)
            run_fixed([SYSTEMCTL, "stop", *SOCKETS])
            wait_for_helpers()
            for item in PREVIOUS_ARTIFACTS:
                root_file(item["path"], item["sha256"], item["mode"])
            replace_exact_file(pathlib.Path(helper["path"]), contents[helper["path"]],
                               helper["mode"], PREVIOUS_INSTALL["helperSHA256"])
            run_fixed([SYSTEMCTL, "start", *SOCKETS])
            for item in ARTIFACTS:
                root_file(item["path"], item["sha256"], item["mode"])
            sockets_ready()
            gateway_is_google()
            live_google()
            require(verified_prior_install() == prior, "PRIOR_INSTALL_RECEIPT_CHANGED")
            record["phase"] = "upgraded_verified"
            record["unchangedUnitsRetained"] = True
        else:
            gateway_is_google()
            record["rollbackEvidence"] = verified_live_rollback(arguments)
            for item in ARTIFACTS:
                root_file(item["path"], item["sha256"], item["mode"])
            record["phase"] = "removing"; record["mutationAttempted"] = True
            root_record(receipt, record)
            run_fixed([SYSTEMCTL, "disable", "--now", *SOCKETS])
            wait_for_helpers()
            for item in ARTIFACTS:
                root_file(item["path"], item["sha256"], item["mode"])
                pathlib.Path(item["path"]).unlink()
            run_fixed([SYSTEMCTL, "daemon-reload"])
            record["phase"] = "removed_verified"
            record["privateRuntimeAndAuditEvidenceRetained"] = True
        require(metadata(KEYTAB) == keytab_before, "KEYTAB_METADATA_CHANGED")
        record["keytabMetadataUnchanged"] = True
        record["completedAt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        root_record(receipt, record)
        print(json.dumps({"phase": record["phase"], "receipt": str(receipt),
                          "receiptSHA256": sha256(safe_read(receipt, 1048576, owner=0, mode=0o600)),
                          "applicationActivationPerformed": False}))
        return 0
    except BaseException as error:
        record["phase"] = "root_action_outcome_unverified" if record["mutationAttempted"] else "preflight_failed"
        record["failureCode"] = str(error) if isinstance(error, GateError) else type(error).__name__
        record["requiresReconciliation"] = record["mutationAttempted"]
        record["recovery"] = "Inspect this private receipt and actual file/unit state. Do not repeat the command or restore application databases. Use a separately reviewed exact rollback."
        try:
            root_record(receipt, record)
        except BaseException:
            pass
        print(json.dumps({"phase": record["phase"], "code": record["failureCode"], "receipt": str(receipt)}))
        return 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except GateError as error:
        print(json.dumps({"phase": "not_executed", "code": str(error)}))
        sys.exit(1)
