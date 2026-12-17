"""Structural checks for direct actions/upload-artifact workflow steps."""
from __future__ import annotations

import os
import re
import yaml

from .gate import GateError, MAX_WORKFLOW, bounded, directory_fd, read_regular, repository_fd, require, validate_policy


class UniqueLoader(yaml.SafeLoader):
    pass


def construct_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        require(isinstance(key, (str, bool, int)), "unsupported YAML mapping key")
        require(key not in result, "duplicate YAML key")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping)


def parse_workflow(raw):
    require(len(raw) <= MAX_WORKFLOW, "workflow exceeds byte limit")
    try:
        depth, tokens = 0, 0
        for token in yaml.scan(raw):
            tokens += 1
            require(tokens <= 20000, "workflow token limit exceeded")
            require(not isinstance(token, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken)), "YAML aliases, anchors and explicit tags unsupported")
            if isinstance(token, (yaml.tokens.BlockMappingStartToken, yaml.tokens.BlockSequenceStartToken, yaml.tokens.FlowMappingStartToken, yaml.tokens.FlowSequenceStartToken)):
                depth += 1
                require(depth <= 24, "workflow nesting limit exceeded")
            elif isinstance(token, (yaml.tokens.BlockEndToken, yaml.tokens.FlowMappingEndToken, yaml.tokens.FlowSequenceEndToken)):
                depth -= 1
        data = yaml.load(raw, Loader=UniqueLoader)
        bounded(data)
        require(isinstance(data, dict) and isinstance(data.get("jobs"), dict) and data["jobs"], "workflow must contain jobs")
        return data
    except (yaml.YAMLError, UnicodeError, RecursionError) as error:
        raise GateError("invalid or unsupported workflow YAML") from error


def workflow_uploads(data):
    found = []
    for job in data["jobs"].values():
        require(isinstance(job, dict), "invalid workflow job")
        require("uses" not in job, "reusable workflow jobs need separate review")
        steps = job.get("steps")
        require(isinstance(steps, list) and steps, "job must contain steps")
        for step in steps:
            require(isinstance(step, dict), "invalid workflow step")
            if "uses" not in step:
                continue
            uses = step["uses"]
            require(isinstance(uses, str) and "${{" not in uses, "dynamic or invalid action reference")
            if uses.startswith("./"):
                # Local/composite actions could hide uploads and are outside this scope.
                raise GateError("local actions need separate review")
            if uses.lower().split("@", 1)[0] != "actions/upload-artifact":
                continue
            require(re.fullmatch(r"actions/upload-artifact@[0-9a-f]{40}", uses) is not None, "upload action needs a full immutable SHA")
            cfg = step.get("with")
            require(isinstance(cfg, dict), "upload configuration missing")
            found.append(cfg)
    return found


def check_workflows(root, policy):
    validate_policy(policy)
    seen, total = set(), 0
    with repository_fd(root) as root_fd, directory_fd(root_fd, [".github", "workflows"]) as parent:
        names = sorted(name for name in os.listdir(parent) if name.endswith((".yml", ".yaml")))
        require(names, "no workflow files")
        for name in names:
            uploads = workflow_uploads(parse_workflow(read_regular(parent, name, MAX_WORKFLOW)))
            rel = ".github/workflows/" + name
            if not uploads:
                continue
            require(rel in policy["workflowUploads"], "upload workflow absent from policy")
            require(len(uploads) == 1, "exactly one governed upload per workflow required")
            cfg = uploads[0]
            rule = policy["workflowUploads"][rel]
            profile = policy["profiles"][rule["profile"]]
            raw_paths = cfg.get("path")
            require(isinstance(raw_paths, str), "upload paths must be a literal string")
            actual = raw_paths.splitlines()
            expected = [profile["stageDirectory"] + "/" + filename for filename in profile["files"]]
            require(actual == expected, "upload paths differ from exact evidence policy")
            require(cfg.get("if-no-files-found") == "error", "missing evidence must fail upload")
            require(cfg.get("include-hidden-files") is False, "hidden files must be excluded")
            require(cfg.get("overwrite") is False, "artifact overwrites forbidden")
            require(type(cfg.get("retention-days")) is int and cfg["retention-days"] == rule["retentionDays"], "retention differs from policy")
            allowed = {"name", "path", "if-no-files-found", "include-hidden-files", "overwrite", "retention-days"}
            require(set(cfg) <= allowed, "unsupported upload setting")
            require(isinstance(cfg.get("name"), str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", cfg["name"]), "artifact name must be static")
            seen.add(rel)
            total += 1
    require(seen == set(policy["workflowUploads"]), "expected upload step missing")
    return {"schemaVersion": 1, "status": "PASS", "governedUploads": total}
