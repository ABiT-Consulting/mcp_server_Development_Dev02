#!/usr/bin/python3 -I
"""Fixed ABiT AD host-key verifier and directory status reader.

Only the protected systemd Unix sockets may invoke this root-owned helper.
The proof socket verifies a bounded credential-cache copy against the existing
host key. The status socket resolves exact company UPNs and reads fixed account
state for a pinned domain SID using fresh machine credentials. Neither returns tickets or keys,
accepts commands/paths, or changes existing sudo and application audit policy.
"""
import contextlib
import base64
import json
import re
import os
import pathlib
import selectors
import shutil
import signal
import socket
import struct
import stat
import subprocess
import sys
import tempfile
import time

INSTALL_PATH = "/usr/local/libexec/abit-ad-verify-tgt"
RUN_DIRECTORY = "/run/abit-ad-verifier"
KEYTAB = "/etc/krb5.keytab"
KVNO = "/usr/bin/kvno"
KDESTROY = "/usr/bin/kdestroy.mit"
KINIT = "/usr/bin/kinit.mit"
LDAPSEARCH = "/usr/bin/ldapsearch"
PROOF_SOCKET = "/run/abit-ad-verifier.sock"
STATUS_SOCKET = "/run/abit-ad-status.sock"
DOMAIN_SID = "S-1-5-21-2761477701-903393555-3608614079"
SEARCH_BASE = "DC=abitcons,DC=com"
DC_HOSTNAME = "devserver16.abitcons.com"
MAX_LDIF_BYTES = 262144
MAX_RESPONSE_BYTES = 524288
PRINCIPAL = "host/abit-dev-linux.abitcons.com@ABITCONS.COM"
# AD machine AS credentials use the computer account; kvno keeps the host service SPN.
MACHINE_CLIENT_PRINCIPAL = "ABIT-DEV-LINUX$@ABITCONS.COM"
REALM = "ABITCONS.COM"
DC_ADDRESS = "192.168.1.198"
CALLER_UID = 722237112
MAX_CACHE_BYTES = 65536
MAX_CONCURRENT = 4
READ_TIMEOUT = 2.0
VERIFY_TIMEOUT = 6.0
TOTAL_TIMEOUT = 9.0


def trusted_path(filename, private=False, executable=False):
    """Do not follow links or accept a caller-writable trusted path."""
    candidate = pathlib.Path(filename)
    if not candidate.is_absolute():
        return False
    try:
        for parent in reversed(candidate.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return False
        info = candidate.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            return False
        if private and info.st_mode & 0o077:
            return False
        if executable and not info.st_mode & 0o111:
            return False
        return True
    except OSError:
        return False


def runtime_is_trusted():
    if sys.platform != "linux" or os.geteuid() != 0 or os.getuid() != 0 or not sys.flags.isolated:
        return False
    if os.path.abspath(__file__) != INSTALL_PATH:
        return False
    return (trusted_path(INSTALL_PATH, executable=True)
            and trusted_path(KEYTAB, private=True)
            and trusted_path(KVNO, executable=True)
            and trusted_path(KDESTROY, executable=True)
            and trusted_path(KINIT, executable=True)
            and trusted_path(LDAPSEARCH, executable=True)
            and trusted_path(os.path.realpath(sys.executable), executable=True))


def peer_is_allowed(descriptor):
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISSOCK(info.st_mode):
            return False
        with socket.socket(fileno=os.dup(descriptor)) as connection:
            if connection.family != socket.AF_UNIX or connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
                return False
            peer = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            process_id, user_id, _ = struct.unpack("3i", peer)
            return process_id > 0 and user_id == CALLER_UID
    except (OSError, ValueError, AttributeError):
        return False


def connection_role(descriptor):
    if not peer_is_allowed(descriptor):
        return None
    try:
        with socket.socket(fileno=os.dup(descriptor)) as connection:
            address = connection.getsockname()
            if address == PROOF_SOCKET:
                return "proof"
            if address == STATUS_SOCKET:
                return "status"
    except OSError:
        pass
    return None


def cleanup_stale_attempts(parent):
    """Parent is fixed/root-validated by main; never touch active or other files."""
    cutoff = time.time() - 120.0
    with os.scandir(parent) as entries:
        for count, entry in enumerate(entries):
            if count >= 128:
                break
            if not re.fullmatch(r"attempt-[a-z0-9_]{8}", entry.name):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            # main already requires UID 0; the equality also makes this pure
            # filesystem routine safely testable by an unprivileged fixture.
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                continue
            if max(info.st_mtime, info.st_ctime) >= cutoff:
                continue
            try:
                shutil.rmtree(entry.path)
            except FileNotFoundError:
                pass


def private_runtime_directory():
    parent = pathlib.Path(RUN_DIRECTORY)
    info = parent.parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("unavailable")
    try:
        os.mkdir(parent, 0o700)
    except FileExistsError:
        pass
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("unavailable")
    cleanup_stale_attempts(str(parent))
    return str(parent)


@contextlib.contextmanager
def admission_slot(parent):
    import fcntl
    held = None
    try:
        for index in range(MAX_CONCURRENT):
            descriptor = os.open(os.path.join(parent, "slot-" + str(index)),
                                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                info = os.fstat(descriptor)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
                    raise ValueError("unavailable")
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                held = descriptor
                break
            except BlockingIOError:
                os.close(descriptor)
            except BaseException:
                os.close(descriptor)
                raise
        if held is None:
            raise ValueError("unavailable")
        yield
    finally:
        if held is not None:
            os.close(held)


def valid_packet(data):
    return isinstance(data, (bytes, bytearray)) and 16 <= len(data) <= MAX_CACHE_BYTES and data[:2] == b"\x05\x04"


def read_message(descriptor, deadline, limit=MAX_CACHE_BYTES):
    if os.isatty(descriptor):
        raise ValueError("unavailable")
    packet = bytearray()
    selector = selectors.DefaultSelector()
    try:
        os.set_blocking(descriptor, False)
        selector.register(descriptor, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise ValueError("unavailable")
            chunk = os.read(descriptor, min(4096, limit + 1 - len(packet)))
            if not chunk:
                return packet
            packet.extend(chunk)
            if len(packet) > limit:
                raise ValueError("unavailable")
    except BaseException:
        packet[:] = b"\x00" * len(packet)
        raise
    finally:
        selector.close()


def fixed_krb_config():
    return ("\n".join([
        "[libdefaults]", " default_realm = " + REALM,
        " dns_lookup_kdc = false", " dns_lookup_realm = false",
        " dns_canonicalize_hostname = false", " rdns = false",
        " forwardable = false", " proxiable = false", " udp_preference_limit = 1",
        "[realms]", " " + REALM + " = {", "  kdc = " + DC_ADDRESS, " }", "",
    ])).encode("ascii")


def private_file(filename, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(filename, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise ValueError("unavailable")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def run_fixed(command, environment, directory, timeout):
    """No shell, environment inheritance, caller-selected program or output."""
    process = None
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   cwd=directory, env=environment, shell=False,
                                   close_fds=True, start_new_session=True)
        return process.wait(timeout=timeout) == 0
    except BaseException:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                process.kill()
            try:
                process.wait(timeout=1.0)
            except BaseException:
                pass
        return False


def verify_copied_cache(packet, parent, deadline, command_runner=run_fixed):
    """Only main supplies a root-validated parent; injectable runner is for tests."""
    if not valid_packet(packet):
        return False
    directory = None
    environment = None
    cache_name = None
    result = False
    try:
        directory = tempfile.mkdtemp(prefix="attempt-", dir=parent)
        os.chmod(directory, 0o700)
        cache_file = os.path.join(directory, "credentials")
        config_file = os.path.join(directory, "krb5.conf")
        private_file(cache_file, packet)
        private_file(config_file, fixed_krb_config())
        cache_name = "FILE:" + cache_file
        environment = {
            "LANG": "C", "LC_ALL": "C", "KRB5_CONFIG": config_file, "KRB5CCNAME": cache_name,
            "KRB5_CLIENT_KTNAME": "FILE:" + os.path.join(directory, "absent-client.keytab"),
            "SSSD_KRB5_LOCATOR_DISABLE": "true",
        }
        remaining = min(VERIFY_TIMEOUT, deadline - time.monotonic() - 1.0)
        if remaining <= 0:
            return False
        result = bool(command_runner([KVNO, "-q", "-c", cache_name, "-k", KEYTAB, PRINCIPAL],
                                     environment, directory, remaining))
    except BaseException:
        result = False
    finally:
        if environment and cache_name:
            try:
                command_runner([KDESTROY, "-q", "-c", cache_name], environment, directory, 0.5)
            except BaseException:
                pass
        if directory:
            try:
                shutil.rmtree(directory)
            except BaseException:
                result = False
    return result



def domain_sid(value):
    if not isinstance(value, str) or not value.startswith(DOMAIN_SID + "-"):
        return False
    rid = value[len(DOMAIN_SID) + 1:]
    return bool(re.fullmatch(r"[1-9][0-9]{0,9}", rid)) and int(rid) <= 4294967295


def sid_bytes(value):
    if not domain_sid(value):
        raise ValueError("unavailable")
    parts = [int(part) for part in value.split("-")[3:]]
    return bytes([1, len(parts), 0, 0, 0, 0, 0, 5]) + b"".join(struct.pack("<I", part) for part in parts)


def status_request(packet):
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("unavailable")
            result[key] = value
        return result
    if not isinstance(packet, (bytes, bytearray)) or len(packet) > 4096:
        raise ValueError("unavailable")
    value = json.loads(packet.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(value, dict):
        raise ValueError("unavailable")
    if set(value) == {"userPrincipalName"}:
        upn = value["userPrincipalName"]
        if not isinstance(upn, str) or not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}@abitcons\.com", upn):
            raise ValueError("unavailable")
        return {"userPrincipalName": upn}
    if set(value) != {"sid", "requiredGroupSids"} or not domain_sid(value["sid"]):
        raise ValueError("unavailable")
    groups = value["requiredGroupSids"]
    if not isinstance(groups, list) or not 1 <= len(groups) <= 32 or any(not domain_sid(group) for group in groups):
        raise ValueError("unavailable")
    if len(set(groups)) != len(groups):
        raise ValueError("unavailable")
    return value


def run_capture(command, environment, directory, timeout):
    """Bound stdout before retaining it; stderr and stdin never become logs."""
    process = None
    selector = selectors.DefaultSelector()
    output = bytearray()
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, cwd=directory, env=environment,
                                   shell=False, close_fds=True, start_new_session=True)
        descriptor = process.stdout.fileno()
        os.set_blocking(descriptor, False)
        selector.register(descriptor, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise ValueError("unavailable")
            chunk = os.read(descriptor, 4096)
            if not chunk:
                break
            if len(output) + len(chunk) > MAX_LDIF_BYTES:
                raise ValueError("unavailable")
            output.extend(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0 or process.wait(timeout=remaining) != 0:
            return None
        return bytes(output)
    except BaseException:
        return None
    finally:
        selector.close()
        if process is not None:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except OSError:
                    process.kill()
                try:
                    process.wait(timeout=1.0)
                except BaseException:
                    pass
            if process.stdout:
                process.stdout.close()
        output[:] = b"\x00" * len(output)


def status_dn(data, expected_sid=None, expected_upn=None):
    """Extract one pinned SID or exact UPN record from the fixed search."""
    if (expected_sid is None) == (expected_upn is None):
        raise ValueError("unavailable")
    if not isinstance(data, bytes) or len(data) > MAX_LDIF_BYTES:
        raise ValueError("unavailable")
    text = data.decode("utf-8")
    if "\x00" in text or re.search(r"\r(?!\n)", text):
        raise ValueError("unavailable")
    lines = []
    for line in text.replace("\r\n", "\n").split("\n"):
        if line.startswith(" "):
            if not lines or not lines[-1]:
                raise ValueError("unavailable")
            lines[-1] += line[1:]
        else:
            lines.append(line)
    meaningful = [line for line in lines if line and not line.startswith("#")]
    if not meaningful:
        return None
    allowed = {"dn", "objectsid", "useraccountcontrol", "msds-user-account-control-computed", "accountexpires"}
    if expected_upn is not None:
        allowed.add("userprincipalname")
    distinguished_names = []
    object_sids = []
    user_principals = []
    for line in meaningful:
        match = re.fullmatch(r"([a-zA-Z][a-zA-Z0-9-]*)(::?)(?: (.*))?", line)
        if not match or match[1].lower() not in allowed:
            raise ValueError("unavailable")
        name = match[1].lower()
        raw = match[3] or ""
        value = base64.b64decode(raw, validate=True) if match[2] == "::" else raw.encode("utf-8")
        if name == "dn":
            distinguished_names.append(value.decode("utf-8"))
        if name == "objectsid":
            object_sids.append(value)
        if name == "userprincipalname":
            user_principals.append(value.decode("utf-8").lower())
    if len(distinguished_names) != 1 or len(object_sids) != 1:
        raise ValueError("unavailable")
    if expected_sid is not None and object_sids != [sid_bytes(expected_sid)]:
        raise ValueError("unavailable")
    if expected_upn is not None:
        binary = object_sids[0]
        if len(binary) != 28 or binary[:8] != bytes([1, 5, 0, 0, 0, 0, 0, 5]):
            raise ValueError("unavailable")
        resolved_sid = "S-1-5-" + "-".join(str(part) for part in struct.unpack("<5I", binary[8:]))
        if not domain_sid(resolved_sid) or user_principals != [expected_upn]:
            raise ValueError("unavailable")
    dn = distinguished_names[0]
    if not dn or len(dn) > 4096 or any(ord(character) < 32 or ord(character) == 127 for character in dn) or not dn.lower().endswith("," + SEARCH_BASE.lower()):
        raise ValueError("unavailable")
    return dn


def machine_environment(directory, cache_name, config_file):
    return {
        "LANG": "C", "LC_ALL": "C", "KRB5_CONFIG": config_file, "KRB5CCNAME": cache_name,
        "KRB5_KTNAME": "FILE:" + os.path.join(directory, "absent-server.keytab"),
        "KRB5_CLIENT_KTNAME": "FILE:" + os.path.join(directory, "absent-client.keytab"),
        "LDAPNOINIT": "1", "SSSD_KRB5_LOCATOR_DISABLE": "true",
    }


def ldap_arguments():
    return [
        LDAPSEARCH, "-Q", "-N", "-Y", "GSSAPI", "-O", "minssf=128,maxssf=256,noanonymous,noplain",
        "-H", "ldap://" + DC_HOSTNAME + ":389", "-o", "nettimeout=3",
        "-LLL", "-o", "ldif-wrap=no", "-P", "3", "-a", "never", "-l", "3",
    ]


def directory_status(request, parent, deadline, command_runner=run_fixed, capture_runner=run_capture):
    """Return only fixed account-state attributes; policy is checked by the app."""
    directory = None
    environment = None
    cache_name = None
    response = {"version": 1, "error": "unavailable"}
    try:
        request = status_request(json.dumps(request, separators=(",", ":")).encode("utf-8"))
        directory = tempfile.mkdtemp(prefix="attempt-", dir=parent)
        os.chmod(directory, 0o700)
        cache_file = os.path.join(directory, "credentials")
        config_file = os.path.join(directory, "krb5.conf")
        private_file(cache_file, b"")
        private_file(config_file, fixed_krb_config())
        cache_name = "FILE:" + cache_file
        environment = machine_environment(directory, cache_name, config_file)
        def remaining():
            value = min(3.0, deadline - time.monotonic() - 1.0)
            if value <= 0:
                raise ValueError("unavailable")
            return value
        if not command_runner([KINIT, "-F", "-P", "-l", "10m", "-k", "-t", KEYTAB, "-c", cache_name, MACHINE_CLIENT_PRINCIPAL],
                              environment, directory, remaining()):
            raise ValueError("unavailable")
        lookup = "userPrincipalName" in request
        if lookup:
            # The strict ASCII UPN allowlist excludes filter metacharacters;
            # escaping is still explicit at this LDAP boundary.
            escaped_upn = "".join("\\" + format(ord(character), "02x") if character in "\x00()*\\" else character
                                  for character in request["userPrincipalName"])
            selector = "(userPrincipalName=" + escaped_upn + ")"
            attributes = ["objectSid", "userPrincipalName"]
        else:
            filter_sid = "".join("\\" + format(byte, "02x") for byte in sid_bytes(request["sid"]))
            selector = "(objectSid=" + filter_sid + ")"
            attributes = ["objectSid", "userAccountControl", "msDS-User-Account-Control-Computed", "accountExpires"]
        first = capture_runner(ldap_arguments() + ["-z", "2", "-b", SEARCH_BASE, "-s", "sub",
                               "(&(objectCategory=person)(objectClass=user)" + selector + ")"] + attributes,
                               environment, directory, remaining())
        dn = status_dn(first, expected_upn=request["userPrincipalName"]) if lookup else status_dn(first, request["sid"])
        if dn is None:
            response = {"version": 1, "found": False}
        elif lookup:
            response = {"version": 1, "found": True, "principalLdif": first.decode("utf-8")}
        else:
            second = capture_runner(ldap_arguments() + ["-z", "1", "-b", dn, "-s", "base", "(objectClass=user)"] +
                                    attributes + ["tokenGroups"], environment, directory, remaining())
            if not isinstance(second, bytes) or len(second) > MAX_LDIF_BYTES:
                raise ValueError("unavailable")
            response = {"version": 1, "found": True, "accountLdif": first.decode("utf-8"), "groupsLdif": second.decode("utf-8")}
        if len(json.dumps(response, separators=(",", ":")).encode("utf-8")) > MAX_RESPONSE_BYTES:
            raise ValueError("unavailable")
    except BaseException:
        response = {"version": 1, "error": "unavailable"}
    finally:
        if environment and cache_name:
            try:
                command_runner([KDESTROY, "-q", "-c", cache_name], environment, directory, 0.5)
            except BaseException:
                pass
        if directory:
            try:
                shutil.rmtree(directory)
            except BaseException:
                response = {"version": 1, "error": "unavailable"}
    return response


def write_response(descriptor, response):
    if not isinstance(response, bytes) or len(response) > MAX_RESPONSE_BYTES:
        return False
    selector = selectors.DefaultSelector()
    try:
        os.set_blocking(descriptor, False)
        selector.register(descriptor, selectors.EVENT_WRITE)
        deadline = time.monotonic() + 1.0
        view = memoryview(response)
        while view:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                return False
            written = os.write(descriptor, view[:8192])
            if written <= 0:
                return False
            view = view[written:]
        return True
    except OSError:
        return False
    finally:
        selector.close()


def main():
    packet = None
    role = None
    try:
        if len(sys.argv) != 1 or not runtime_is_trusted():
            return 1, b"\x00"
        role = connection_role(sys.stdin.fileno())
        if role is None:
            return 1, b"\x00"
        os.umask(0o077)
        deadline = time.monotonic() + TOTAL_TIMEOUT
        parent = private_runtime_directory()
        with admission_slot(parent):
            packet = read_message(sys.stdin.fileno(), min(deadline, time.monotonic() + READ_TIMEOUT),
                                  4096 if role == "status" else MAX_CACHE_BYTES)
            if role == "status":
                response = directory_status(status_request(packet), parent, deadline)
                return (1 if "error" in response else 0), json.dumps(response, separators=(",", ":")).encode("utf-8")
            if not valid_packet(packet):
                return 1, b"\x00"
            valid = verify_copied_cache(packet, parent, deadline)
            return (0, b"\x01") if valid else (1, b"\x00")
    except BaseException:
        if role == "status":
            return 1, b'{"version":1,"error":"unavailable"}'
        return 1, b"\x00"
    finally:
        if packet is not None:
            packet[:] = b"\x00" * len(packet)


if __name__ == "__main__":
    outcome, response = main()
    try:
        if stat.S_ISSOCK(os.fstat(sys.stdout.fileno()).st_mode):
            if not write_response(sys.stdout.fileno(), response):
                outcome = 1
    except OSError:
        outcome = 1
    sys.exit(outcome)
