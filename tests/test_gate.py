from contextlib import redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

from release_evidence_gate.cli import main
from release_evidence_gate.gate import GateError, credential_screen, load_policy, stage, strict_json, validate_policy
from release_evidence_gate.workflows import check_workflows, parse_workflow


PIN = "0" * 40  # Synthetic syntax fixture, not an executable action revision.
SCHEMA = {"type": "object", "properties": {
    "status": {"type": "string", "enum": ["PASS", "FAIL"]},
    "checks": {"type": "integer", "minimum": 0, "maximum": 10000},
    "sourceCommit": {"type": "string", "format": "git-sha"},
}}
EVIDENCE = {"status": "PASS", "checks": 12, "sourceCommit": "a" * 40}


def policy():
    return {"schemaVersion": 1, "maxEvidenceBytes": 1048576,
            "profiles": {"ci": {"sourceDirectory": "artifacts/evidence", "stageDirectory": "artifacts/upload/ci", "files": {"checks.json": copy.deepcopy(SCHEMA)}}},
            "workflowUploads": {".github/workflows/ci.yml": {"profile": "ci", "retentionDays": 7}}}


def workflow(quoted=False, flow=False, path="artifacts/upload/ci/checks.json", ref=None):
    uses = "actions/upload-artifact@" + (ref or PIN)
    cfg = {"name": "evidence", "path": path, "if-no-files-found": "error", "include-hidden-files": False, "overwrite": False, "retention-days": 7}
    step = {"uses": uses, "with": cfg}
    if flow:
        return 'name: fixture\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - ' + json.dumps(step) + '\n'
    key = '"uses"' if quoted else 'uses'
    value = json.dumps(uses) if quoted else uses
    return f'''name: fixture
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - {key}: {value}
        with:
          name: evidence
          path: {path}
          if-no-files-found: error
          include-hidden-files: false
          overwrite: false
          retention-days: 7
'''


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="evidence-gate-test-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        self.source = self.root / "artifacts/evidence"
        self.source.mkdir(parents=True)
        self.file = self.source / "checks.json"
        self.file.write_text(json.dumps(EVIDENCE))
        self.p = policy()
        self.workflows = self.root / ".github/workflows"
        self.workflows.mkdir(parents=True)
        self.wf = self.workflows / "ci.yml"
        self.wf.write_text(workflow())

    def assert_stage_rejected(self):
        with self.assertRaises((GateError, OSError)):
            stage(self.root, self.p, "ci")

    def assert_workflow_rejected(self):
        with self.assertRaises((GateError, OSError)):
            check_workflows(self.root, self.p)


class StageTests(Fixture):
    def test_success_exact_bytes_hash_permissions(self):
        result = stage(self.root, self.p, "ci")
        dest = self.root / "artifacts/upload/ci/checks.json"
        self.assertEqual(dest.read_bytes(), self.file.read_bytes())
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
        self.assertEqual(len(result["files"][0]["sha256"]), 64)

    def test_replay_never_deletes_existing_stage(self):
        stage(self.root, self.p, "ci")
        marker = self.root / "artifacts/upload/ci/marker"
        marker.write_text("preserve")
        self.assert_stage_rejected()
        self.assertEqual(marker.read_text(), "preserve")

    def test_upload_root_symlink_preserves_outside(self):
        outside = self.base / "outside"
        (outside / "ci").mkdir(parents=True)
        marker = outside / "ci/marker"
        marker.write_text("preserve")
        (self.root / "artifacts/upload").symlink_to(outside, target_is_directory=True)
        self.assert_stage_rejected()
        self.assertEqual(marker.read_text(), "preserve")
        self.assertFalse((outside / "ci/checks.json").exists())

    def test_stage_leaf_symlink(self):
        outside = self.base / "outside"
        outside.mkdir()
        (self.root / "artifacts/upload").mkdir()
        (self.root / "artifacts/upload/ci").symlink_to(outside)
        self.assert_stage_rejected()
        self.assertFalse(list(outside.iterdir()))

    def test_source_parent_symlink(self):
        self.source.rename(self.root / "original")
        self.source.symlink_to(self.root / "original")
        self.assert_stage_rejected()

    def test_file_symlink(self):
        self.file.unlink()
        outside = self.base / "outside.json"
        outside.write_text(json.dumps(EVIDENCE))
        self.file.symlink_to(outside)
        self.assert_stage_rejected()

    def test_hardlink(self):
        os.link(self.file, self.base / "other.json")
        self.assert_stage_rejected()

    def test_fifo_nonblocking(self):
        self.file.unlink()
        os.mkfifo(self.file)
        self.assert_stage_rejected()

    def test_unexpected_file(self):
        (self.source / "extra.json").write_text("{}")
        self.assert_stage_rejected()

    def test_missing_required_file(self):
        self.file.unlink()
        self.assert_stage_rejected()

    def test_personal_field(self):
        self.file.write_text(json.dumps({**EVIDENCE, "home_address": "123 Synthetic Lane"}))
        self.assert_stage_rejected()
        self.assertFalse((self.root / "artifacts/upload").exists())

    def test_email_no_log_disclosure(self):
        value = "person@example.invalid"
        self.file.write_text(json.dumps({**EVIDENCE, "status": value}))
        (self.root / "evidence-policy.json").write_text(json.dumps(self.p))
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["--root", str(self.root), "stage", "--profile", "ci"]), 1)
        self.assertNotIn(value, output.getvalue())

    def test_secret_patterns(self):
        for prefix in ("sk-proj-", "sk-ant-", "github_pat_", "ghp_", "Bearer "):
            with self.subTest(prefix=prefix):
                self.file.write_text(json.dumps({**EVIDENCE, "status": prefix + "A" * 48}))
                self.assert_stage_rejected()

    def test_duplicate_json_key(self):
        self.file.write_text('{"status":"PASS","status":"FAIL"}')
        self.assert_stage_rejected()

    def test_invalid_json_and_nonfinite(self):
        for raw in (b'{', b'{"checks":NaN}', b'\xff'):
            with self.subTest(raw=raw):
                self.file.write_bytes(raw)
                self.assert_stage_rejected()

    def test_oversize(self):
        self.p["maxEvidenceBytes"] = 10
        self.assert_stage_rejected()

    def test_bool_not_integer(self):
        self.file.write_text(json.dumps({**EVIDENCE, "checks": True}))
        self.assert_stage_rejected()

    def test_bounds_and_hash(self):
        for field, value in (("checks", -1), ("checks", 10001), ("sourceCommit", "not-a-hash"), ("status", "unknown")):
            with self.subTest(field=field, value=value):
                self.file.write_text(json.dumps({**EVIDENCE, field: value}))
                self.assert_stage_rejected()

    def test_output_failure_not_success_and_source_preserved(self):
        (self.root / "artifacts/upload").write_text("existing regular file")
        original = self.file.read_bytes()
        self.assert_stage_rejected()
        self.assertEqual(self.file.read_bytes(), original)

    def test_unknown_profile(self):
        with self.assertRaises(GateError):
            stage(self.root, self.p, "unknown")


class PolicyTests(Fixture):
    def test_roundtrip_policy(self):
        (self.root / "evidence-policy.json").write_text(json.dumps(self.p))
        self.assertEqual(load_policy(self.root), self.p)

    def test_symlink_policy(self):
        p = self.root / "evidence-policy.json"
        outside = self.base / "policy.json"
        outside.write_text(json.dumps(self.p))
        p.symlink_to(outside)
        with self.assertRaises(OSError):
            load_policy(self.root)

    def test_path_traversal_absolute_and_overlap(self):
        for source in ("../outside", "/tmp", "artifacts/upload", "artifacts/upload/ci", "artifacts/upload/ci/nested", "artifacts", "a/./b", "a//b", "a\\b", "a/*"):
            with self.subTest(source=source):
                self.p = policy()
                self.p["profiles"]["ci"]["sourceDirectory"] = source
                with self.assertRaises(GateError):
                    validate_policy(self.p)

    def test_arbitrary_stage_rejected(self):
        self.p["profiles"]["ci"]["stageDirectory"] = "artifacts/upload"
        with self.assertRaises(GateError):
            validate_policy(self.p)

    def test_free_text_schema_rejected(self):
        self.p["profiles"]["ci"]["files"]["checks.json"] = {"type": "string"}
        with self.assertRaises(GateError):
            validate_policy(self.p)

    def test_unknown_field_and_schema(self):
        self.p["ignored"] = True
        with self.assertRaises(GateError):
            validate_policy(self.p)

    def test_bool_byte_limit_rejected(self):
        self.p["maxEvidenceBytes"] = True
        with self.assertRaises(GateError):
            validate_policy(self.p)

    def test_nested_array_schema(self):
        self.p["profiles"]["ci"]["files"]["checks.json"] = {"type":"object", "properties":{"checks":{"type":"array","maxItems":2,"items":{"type":"boolean"}}}}
        self.file.write_text('{"checks":[true,false]}')
        stage(self.root, self.p, "ci")

    def test_nesting_limit(self):
        with self.assertRaises(GateError):
            strict_json("[" * 30 + "0" + "]" * 30)

    def test_huge_integer_fails_without_raw_value(self):
        with self.assertRaises(GateError):
            strict_json("9" * 10000)

    def test_total_byte_limit_before_output(self):
        import release_evidence_gate.gate as gate
        from unittest.mock import patch
        with patch.object(gate, "MAX_TOTAL", 10):
            self.assert_stage_rejected()
        self.assertFalse((self.root / "artifacts/upload").exists())

    def test_secret_like_schema_name_rejected(self):
        schema = self.p["profiles"]["ci"]["files"]["checks.json"]
        schema["properties"]["client_secret"] = {"type":"string","enum":["synthetic"]}
        with self.assertRaises(GateError):
            validate_policy(self.p)

    def test_array_bound_is_enforced(self):
        self.p["profiles"]["ci"]["files"]["checks.json"] = {"type":"array", "maxItems":1, "items":{"type":"boolean"}}
        self.file.write_text('[true,false]')
        self.assert_stage_rejected()

    def test_io_failure_never_returns_pass(self):
        import release_evidence_gate.gate as gate
        from unittest.mock import patch
        with patch.object(gate.os, "fsync", side_effect=OSError("synthetic failure")):
            self.assert_stage_rejected()
        self.assertTrue(self.file.exists())
        self.assert_stage_rejected()  # Existing partial stage cannot be reused.


class WorkflowTests(Fixture):
    def test_plain_quoted_and_flow_syntax(self):
        for quoted, flow in ((False, False), (True, False), (False, True)):
            with self.subTest(quoted=quoted, flow=flow):
                self.wf.write_text(workflow(quoted=quoted, flow=flow))
                self.assertEqual(check_workflows(self.root, self.p)["governedUploads"], 1)

    def test_quoted_and_flow_unsafe_paths(self):
        for quoted, flow in ((True, False), (False, True)):
            self.wf.write_text(workflow(quoted=quoted, flow=flow, path="."))
            self.assert_workflow_rejected()

    def test_missing_policy_entry(self):
        self.p["workflowUploads"] = {}
        self.wf.write_text(workflow(quoted=True))
        self.assert_workflow_rejected()

    def test_unpinned_or_dynamic_reference(self):
        for ref in ("main", "v4", "${{ inputs.ref }}"):
            with self.subTest(ref=ref):
                self.wf.write_text(workflow(ref=ref))
                self.assert_workflow_rejected()

    def test_unsafe_path_forms(self):
        for path in ("../private.json", "artifacts/upload/ci/*.json", "${{ inputs.path }}", "artifacts/upload/ci/", "/tmp/checks.json"):
            with self.subTest(path=path):
                self.wf.write_text(workflow(flow=True, path=path))
                self.assert_workflow_rejected()

    def test_upload_flags_and_retention(self):
        for old, new in (("include-hidden-files: false", "include-hidden-files: true"), ("overwrite: false", "overwrite: true"), ("if-no-files-found: error", "if-no-files-found: warn"), ("retention-days: 7", "retention-days: 90")):
            with self.subTest(old=old):
                self.wf.write_text(workflow().replace(old, new))
                self.assert_workflow_rejected()

    def test_duplicate_yaml_key(self):
        self.wf.write_text(workflow().replace("          name: evidence", "          name: evidence\n          name: replacement"))
        self.assert_workflow_rejected()

    def test_aliases_anchors_tags(self):
        for extra in ("x: &a [one]\ny: *a\n", "x: !!str one\n"):
            self.wf.write_text(workflow() + extra)
            self.assert_workflow_rejected()

    def test_reusable_workflow_rejected(self):
        self.wf.write_text('jobs:\n  test:\n    uses: some/workflow@main\n')
        self.assert_workflow_rejected()

    def test_composite_local_action_rejected(self):
        self.wf.write_text(workflow().replace("actions/upload-artifact@" + PIN, "./local-action"))
        self.assert_workflow_rejected()

    def test_missing_expected_step(self):
        self.wf.write_text('jobs:\n  test:\n    steps:\n      - run: echo synthetic\n')
        self.assert_workflow_rejected()

    def test_multiple_uploads(self):
        text = workflow()
        self.wf.write_text(text + text[text.index("      - uses:"):])
        self.assert_workflow_rejected()

    def test_workflow_symlink(self):
        self.wf.unlink()
        outside = self.base / "outside.yml"
        outside.write_text(workflow())
        self.wf.symlink_to(outside)
        self.assert_workflow_rejected()

    def test_invalid_yaml_and_empty_jobs(self):
        for raw in (b"{bad", b"jobs: {}", b"jobs: []", b"jobs: null", b"jobs: {test: null}"):
            with self.subTest(raw=raw):
                with self.assertRaises(GateError):
                    # Job structure is checked while inspecting uploads.
                    self.wf.write_bytes(raw)
                    check_workflows(self.root, self.p)

    def test_nested_yaml_rejected(self):
        with self.assertRaises(GateError):
            parse_workflow(("x: " + "[" * 30 + "0" + "]" * 30).encode())

    def test_cli_success_and_failure_codes(self):
        (self.root / "evidence-policy.json").write_text(json.dumps(self.p))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--root", str(self.root), "check-workflows"]), 0)
            self.assertEqual(main(["--root", str(self.root), "stage", "--profile", "ci"]), 0)
            self.assertEqual(main(["--root", str(self.root), "stage", "--profile", "ci"]), 1)


if __name__ == "__main__":
    unittest.main()
