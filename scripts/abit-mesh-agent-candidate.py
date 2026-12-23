"""Verify exact upstream Windows KVM routing fix artifact; never installs it."""
import hashlib
import io
import json
import pathlib
import struct
import sys
import zipfile

UPSTREAM = '97bb7b9597bab06d69b1e024fb98babcb2755b1a'
RUN = 41630531540
ARTIFACT = 13228855132
ARCHIVE_SHA = 'd684fb6dbc0d074dd93e3c68eb5c9de79fd5bcc2b96af3aae5888e81d1a394af'
SERVICE_SHA = '156f3392b014a746656f4086751f44e8cf742e1852cb7d04a72c76328c6462d2'
PRIOR_SHA = 'cbf10a37fc01f74f2473aeca0a4b391dca6f9d0a8d0300aa7181dbce7bacc51e'
def sha(data):
    return hashlib.sha256(data).hexdigest()
def verify(data):
    if sha(data) != ARCHIVE_SHA:
        raise ValueError('MESH_AGENT_ARCHIVE_HASH_MISMATCH')
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if sorted(z.namelist()) != ['MeshConsole64.exe', 'MeshService64.exe']:
            raise ValueError('MESH_AGENT_ARCHIVE_SCOPE_MISMATCH')
        exe = z.read('MeshService64.exe')
    if sha(exe) != SERVICE_SHA:
        raise ValueError('MESH_AGENT_BINARY_HASH_MISMATCH')
    off = struct.unpack_from('<I', exe, 60)[0]
    if exe[:2] != b'MZ' or exe[off:off+4] != b'PE\0\0' or struct.unpack_from('<H', exe, off+4)[0] != 0x8664:
        raise ValueError('MESH_AGENT_NOT_X64_PE')
    opt = off + 24
    if struct.unpack_from('<H', exe, opt)[0] != 0x20b:
        raise ValueError('MESH_AGENT_NOT_PE32_PLUS')
    certificate_table = struct.unpack_from('<II', exe, opt + 112 + 4*8)
    return exe, {'scope':'DEV-02-candidate-only','upstreamCommit':UPSTREAM,'run':RUN,'artifact':ARTIFACT,
        'archiveSha256':ARCHIVE_SHA,'serviceSha256':SERVICE_SHA,'priorServiceSha256':PRIOR_SHA,
        'hasPeCertificateTable':certificate_table != (0,0),'activated':False,
        'acceptanceRequired':['actual session 20 process identity before frames/input and after lock/restart',
            'all other user sessions untouched','Web-RDP authenticated login and input','verified rollback']}
def main():
    if len(sys.argv) != 2:
        raise SystemExit('Expected CI artifact staging output path')
    candidate, receipt = verify(sys.stdin.buffer.read(10_000_000))
    output = pathlib.Path(sys.argv[1])
    if not output.is_dir():
        raise SystemExit('CI artifact staging directory required')
    for name, data in [('MeshService64.exe',candidate),('candidate-receipt.json',(json.dumps(receipt,indent=2)+'\n').encode())]:
        with (output/name).open('xb') as target:
            target.write(data)
    print(json.dumps(receipt))
if __name__ == '__main__':
    main()
