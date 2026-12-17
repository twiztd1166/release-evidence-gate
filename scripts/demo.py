"""Run the bundled invented-data example inside an isolated temporary copy."""
import json
from pathlib import Path
import shutil
import tempfile

from release_evidence_gate.gate import load_policy, stage
from release_evidence_gate.workflows import check_workflows


source = Path(__file__).resolve().parent.parent / "examples/demo"
with tempfile.TemporaryDirectory(prefix="evidence-gate-demo-") as temp:
    target = Path(temp) / "demo"
    shutil.copytree(source, target)
    policy = load_policy(target)
    checked = check_workflows(target, policy)
    staged = stage(target, policy, "ci")
    assert staged["status"] == checked["status"] == "PASS"
    assert (target / staged["files"][0]["path"]).read_bytes() == (target / "input/checks.json").read_bytes()
    print(json.dumps({"status":"PASS","synthetic":True,"governedUploads":checked["governedUploads"],"stagedFiles":len(staged["files"])}))
