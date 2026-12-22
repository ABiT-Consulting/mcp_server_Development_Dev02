"""Retrieve and verify upstream candidate only. Never install or publish it publicly."""
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import zipfile

REPO = "Ylianst/MeshAgent"
COMMIT = "97bb7b9597bab06d69b1e024fb98babcb2755b1a"
RUN = 41630531540
ARTIFACT = 13228855132
ZIP_SHA = "d684fb6dbc0d074dd93e3c68eb5c9de79fd5bcc2b96af3aae5888e81d1a394af"
NAME = "MeshService64.exe"

def api(path):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}"], timeout=60))

def require(value, reason):
    if not value:
        raise RuntimeError(reason)

def main():
    out = pathlib.Path(sys.argv[1])
    run = api(f"actions/runs/{RUN}")
    meta = api(f"actions/artifacts/{ARTIFACT}")
    require(run["head_sha"] == COMMIT and run["conclusion"] == "success" and run["status"] == "completed", "Upstream run mismatch")
    require(meta["name"] == "meshagent-windows-x64" and meta["workflow_run"]["id"] == RUN and meta["workflow_run"]["head_sha"] == COMMIT and meta["digest"] == "sha256:" + ZIP_SHA and not meta["expired"], "Artifact provenance mismatch")
    with tempfile.TemporaryDirectory() as temp:
        archive = pathlib.Path(temp) / "artifact.zip"
        with archive.open("wb") as stream:
            subprocess.run(["gh", "api", f"repos/{REPO}/actions/artifacts/{ARTIFACT}/zip"], stdout=stream, check=True, timeout=120)
        blob = archive.read_bytes()
        require(len(blob) == meta["size_in_bytes"] and hashlib.sha256(blob).hexdigest() == ZIP_SHA, "Archive digest mismatch")
        with zipfile.ZipFile(archive) as z:
            matches = [i for i in z.infolist() if i.filename == NAME]
            require(len(matches) == 1 and 1000000 < matches[0].file_size < 20000000, "Candidate member mismatch")
            binary = z.read(matches[0])
        require(binary[:2] == b"MZ", "Missing DOS header")
        pe = struct.unpack_from("<I", binary, 60)[0]
        require(pe < len(binary) - 26 and binary[pe:pe+4] == bytes.fromhex("50450000") and struct.unpack_from("<H", binary, pe+4)[0] == 0x8664 and struct.unpack_from("<H", binary, pe+24)[0] == 0x20b, "Not a Windows x64 PE32+ executable")
        out.mkdir(parents=True, exist_ok=True)
        (out / NAME).write_bytes(binary)
        evidence = {"upstreamRepository": REPO, "commit": COMMIT, "run": RUN, "artifact": ARTIFACT, "archiveSha256": ZIP_SHA, "candidateSha256": hashlib.sha256(binary).hexdigest(), "size": len(binary), "state": "candidate-only; no Windows runtime or code-signing verification; no deployment"}
        (out / "candidate.json").write_text(json.dumps(evidence, indent=2) + "\n")
        print(json.dumps(evidence))
if __name__ == "__main__":
    main()
