"""Bounded evidence checks. No network requests or workflow execution."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat


class GateError(ValueError):
    """A policy, evidence, workflow or filesystem precondition failed."""


MAX_POLICY = 262144
MAX_WORKFLOW = 262144
MAX_TOTAL = 10 * 1024 * 1024
MAX_DEPTH = 24
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\Z")
SECRET_KEY = re.compile(r"(?:password|passwd|secret|authorization|cookie|session|api.?key|private.?key|access.?token|refresh.?token)", re.I)
SECRET_VALUES = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\b(?:github_pat_|gh[pousr]_|sk-proj-|sk-ant-|sk-)[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.I),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"https?://[^/\s:@]+:[^@\s/]+@", re.I),
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
]


def require(condition, message):
    if not condition:
        raise GateError(message)


def exact_keys(value, required, optional=()):
    require(isinstance(value, dict), "expected an object")
    require(set(required) <= value.keys() <= set(required) | set(optional), "missing or unsupported object field")


def relative_parts(value):
    require(isinstance(value, str) and 0 < len(value) <= 300, "invalid relative path")
    parts = value.split("/")
    require(not any(p in ("", ".", "..") or not (NAME.fullmatch(p) or p == ".github") for p in parts), "path must contain plain relative components")
    return parts


def strict_json(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            require(k not in result, "duplicate JSON key")
            result[k] = v
        return result

    def invalid_constant(_):
        raise GateError("non-finite JSON number")

    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise GateError("invalid or excessively nested JSON") from error
    bounded(value)
    return value


def bounded(value, depth=0):
    require(depth <= MAX_DEPTH, "document nesting limit exceeded")
    if isinstance(value, dict):
        require(len(value) <= 100, "object field limit exceeded")
        for child in value.values():
            bounded(child, depth + 1)
    elif isinstance(value, list):
        require(len(value) <= 1000, "array item limit exceeded")
        for child in value:
            bounded(child, depth + 1)


def credential_screen(value):
    if isinstance(value, dict):
        for key, child in value.items():
            require(not SECRET_KEY.search(key), "secret-like field rejected")
            credential_screen(child)
    elif isinstance(value, list):
        for child in value:
            credential_screen(child)
    elif isinstance(value, str):
        require(not any(p.search(value) for p in SECRET_VALUES), "credential-like or email value rejected")


def validate_schema(schema, depth=0):
    require(depth <= 16, "schema nesting limit exceeded")
    require(isinstance(schema, dict), "invalid evidence schema")
    kind = schema.get("type")
    if kind == "object":
        exact_keys(schema, {"type", "properties"})
        props = schema["properties"]
        require(isinstance(props, dict) and 0 < len(props) <= 100, "schema needs bounded properties")
        for key, child in props.items():
            require(isinstance(key, str) and NAME.fullmatch(key) and not SECRET_KEY.search(key), "invalid schema field name")
            validate_schema(child, depth + 1)
    elif kind == "array":
        exact_keys(schema, {"type", "items", "maxItems"})
        require(type(schema["maxItems"]) is int and 0 <= schema["maxItems"] <= 1000, "invalid array bound")
        validate_schema(schema["items"], depth + 1)
    elif kind == "string":
        require(set(schema) in ({"type", "enum"}, {"type", "format"}), "strings require enum or approved hash format")
        if "enum" in schema:
            require(isinstance(schema["enum"], list) and 0 < len(schema["enum"]) <= 100, "invalid string enum")
            require(all(isinstance(v, str) and len(v) <= 100 for v in schema["enum"]), "invalid enum member")
            credential_screen(schema["enum"])
        else:
            require(schema["format"] in ("sha256", "git-sha"), "unsupported string format")
    elif kind == "integer":
        exact_keys(schema, {"type", "minimum", "maximum"})
        require(type(schema["minimum"]) is int and type(schema["maximum"]) is int and 0 <= schema["minimum"] <= schema["maximum"] <= 2**53 - 1, "invalid integer range")
    elif kind == "boolean":
        exact_keys(schema, {"type"})
    else:
        raise GateError("unsupported evidence schema type")


def validate_value(value, schema):
    kind = schema["type"]
    if kind == "object":
        require(isinstance(value, dict) and value.keys() == schema["properties"].keys(), "evidence fields differ from schema")
        for key, child in schema["properties"].items():
            validate_value(value[key], child)
    elif kind == "array":
        require(isinstance(value, list) and len(value) <= schema["maxItems"], "evidence array bound failed")
        for child in value:
            validate_value(child, schema["items"])
    elif kind == "string":
        require(isinstance(value, str), "expected evidence string")
        if "enum" in schema:
            require(value in schema["enum"], "evidence value outside enum")
        else:
            length = 64 if schema["format"] == "sha256" else 40
            require(re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None, "invalid evidence hash")
    elif kind == "integer":
        require(type(value) is int and schema["minimum"] <= value <= schema["maximum"], "evidence integer bound failed")
    else:
        require(type(value) is bool, "expected evidence boolean")


def validate_policy(policy):
    exact_keys(policy, {"schemaVersion", "maxEvidenceBytes", "profiles", "workflowUploads"})
    require(type(policy["schemaVersion"]) is int and policy["schemaVersion"] == 1, "unsupported policy schema")
    require(type(policy["maxEvidenceBytes"]) is int and 0 < policy["maxEvidenceBytes"] <= 1048576, "invalid evidence byte limit")
    profiles = policy["profiles"]
    require(isinstance(profiles, dict) and 0 < len(profiles) <= 20, "invalid profiles")
    sources, stages = [], []
    for name, profile in profiles.items():
        require(isinstance(name, str) and NAME.fullmatch(name), "invalid profile name")
        exact_keys(profile, {"sourceDirectory", "stageDirectory", "files"})
        source = relative_parts(profile["sourceDirectory"])
        stage = relative_parts(profile["stageDirectory"])
        require(stage == ["artifacts", "upload", name], "stage must be artifacts/upload/<profile>")
        sources.append(source)
        stages.append(stage)
        files = profile["files"]
        require(isinstance(files, dict) and 0 < len(files) <= 100, "invalid evidence file list")
        for filename, schema in files.items():
            require(len(relative_parts(filename)) == 1 and filename.endswith(".json"), "evidence names must be plain JSON filenames")
            validate_schema(schema)
    for source in sources:
        for stage in stages:
            require(source[:len(stage)] != stage and stage[:len(source)] != source, "source/stage overlap forbidden")
    uploads = policy["workflowUploads"]
    require(isinstance(uploads, dict) and len(uploads) <= 100, "invalid workflow upload policy")
    for filename, rule in uploads.items():
        parts = relative_parts(filename)
        require(len(parts) == 3 and parts[:2] == [".github", "workflows"] and PurePosixPath(filename).suffix in (".yml", ".yaml"), "invalid workflow path")
        exact_keys(rule, {"profile", "retentionDays"})
        require(isinstance(rule["profile"], str) and rule["profile"] in profiles, "unknown upload profile")
        require(type(rule["retentionDays"]) is int and 1 <= rule["retentionDays"] <= 90, "invalid retention limit")
    return policy


@contextmanager
def repository_fd(root):
    require(os.name == "posix" and hasattr(os, "O_NOFOLLOW") and os.open in os.supports_dir_fd, "requires POSIX no-follow directory descriptors")
    # The selected repository root is trusted; all descendants are opened no-follow.
    fd = os.open(os.fspath(root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def directory_fd(root_fd, parts, create=False):
    fd = os.dup(root_fd)
    try:
        for component in parts:
            if create:
                try:
                    os.mkdir(component, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        yield fd
    finally:
        os.close(fd)


def read_regular(parent_fd, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "expected single-link regular file")
        require(before.st_size <= limit, "file exceeds byte limit")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(limit + 1)
        after = os.fstat(fd)
        require(len(raw) <= limit and (before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (after.st_size, after.st_mtime_ns, after.st_ctime_ns), "file changed or exceeded byte limit")
        return raw
    finally:
        os.close(fd)


def load_policy(root, filename="evidence-policy.json"):
    parts = relative_parts(filename)
    with repository_fd(root) as root_fd, directory_fd(root_fd, parts[:-1]) as parent:
        return validate_policy(strict_json(read_regular(parent, parts[-1], MAX_POLICY)))


def stage(root, policy, profile_name):
    validate_policy(policy)
    require(isinstance(profile_name, str) and profile_name in policy["profiles"], "unknown profile")
    profile = policy["profiles"][profile_name]
    source_parts = relative_parts(profile["sourceDirectory"])
    stage_parts = relative_parts(profile["stageDirectory"])
    buffers = {}
    with repository_fd(root) as root_fd:
        with directory_fd(root_fd, source_parts) as source_fd:
            require(set(os.listdir(source_fd)) == set(profile["files"]), "source files differ from policy")
            for name, schema in profile["files"].items():
                raw = read_regular(source_fd, name, policy["maxEvidenceBytes"])
                value = strict_json(raw)
                credential_screen(value)
                validate_value(value, schema)
                buffers[name] = raw
                require(sum(map(len, buffers.values())) <= MAX_TOTAL, "total evidence byte limit exceeded")
        # Validate everything before creating a new, exclusive output directory.
        # Never delete or reuse an existing stage, including on a failed retry.
        with directory_fd(root_fd, stage_parts[:-1], create=True) as parent:
            os.mkdir(stage_parts[-1], mode=0o700, dir_fd=parent)
            with directory_fd(parent, [stage_parts[-1]]) as target:
                for name, raw in buffers.items():
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=target)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw)
                        stream.flush()
                        os.fsync(stream.fileno())
    return {"schemaVersion": 1, "status": "PASS", "files": [{"path": profile["stageDirectory"] + "/" + name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} for name, raw in buffers.items()]}
