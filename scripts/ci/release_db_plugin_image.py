#!/usr/bin/env python3
"""Build and verify digest-bound delivery metadata for the DB plugin image."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

import jsonschema

SCHEMA = "xbits.db-plugin-image-release/v1"
RUNTIME_SCHEMA = "xbits.db-plugin-image-runtime/v1"
ROOT = Path(__file__).resolve().parents[2]
RELEASE_SCHEMA_PATH = ROOT / "src" / "xbits_ntm" / "schemas" / "db-plugin-image-release-v1.schema.json"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_IMAGE_PATHS = (
    "/opt/xbits/zeek/bin/zeek",
    "/opt/xbits/zeek/bin/zeek-config",
    "/opt/xbits/zeek/share/zeek/site/local.zeek",
    "/opt/xbits/zeek/lib/zeek/plugins/xbits-db/__zeek_plugin__",
    "/opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter/__zeek_plugin__",
    "/usr/local/bin/xbits-entrypoint",
)
RUNTIME_ROOTS = ("/opt/xbits/zeek", "/usr/local/bin/xbits-entrypoint")


def canonical_json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json_bytes(value))


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def parse_utc(value: str) -> datetime:
    require(value.endswith("Z"), "built_at must be UTC ending in Z")
    parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    require(parsed.tzinfo == timezone.utc, "built_at must be UTC")
    return parsed


def docker_output(command: Sequence[str]) -> str:
    result = subprocess.run(
        list(command),
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "DOCKER_CLI_HINTS": "false"},
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    return result.stdout


def inspect_image(image_ref: str, docker: str = "docker") -> dict[str, Any]:
    raw = docker_output((docker, "image", "inspect", image_ref))
    parsed = json.loads(raw)
    if isinstance(parsed, list):
        require(len(parsed) == 1, "image inspect must return exactly one image")
        parsed = parsed[0]
    require(isinstance(parsed, dict), "image inspect did not return an object")
    return parsed


def collect_runtime(image_ref: str, docker: str = "docker") -> tuple[dict[str, Any], str]:
    script = r'''
import hashlib
import json
import os
import stat

roots = ["/opt/xbits/zeek", "/usr/local/bin/xbits-entrypoint"]
files = []

def one(path):
    info = os.lstat(path)
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISLNK(info.st_mode):
        files.append({
            "path": path,
            "type": "symlink",
            "mode": f"{mode:04o}",
            "target": os.readlink(path),
        })
        return
    if not stat.S_ISREG(info.st_mode):
        return
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    files.append({
        "path": path,
        "type": "file",
        "mode": f"{mode:04o}",
        "size": info.st_size,
        "sha256": digest.hexdigest(),
    })

for root in roots:
    if os.path.isdir(root) and not os.path.islink(root):
        for base, dirs, names in os.walk(root, topdown=True, followlinks=False):
            dirs.sort()
            names.sort()
            for name in names:
                one(os.path.join(base, name))
    else:
        one(root)

files.sort(key=lambda item: item["path"])
print(json.dumps(files, sort_keys=True, separators=(",", ":")))
'''
    files_raw = docker_output(
        (docker, "run", "--rm", "--network=none", "--entrypoint", "python3", image_ref, "-c", script)
    )
    files = json.loads(files_raw)
    require(isinstance(files, list) and files, "runtime file collection was empty")
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in files:
        require(isinstance(item, dict), "runtime file entry is not an object")
        path = item.get("path")
        require(isinstance(path, str) and path.startswith("/"), "runtime path is invalid")
        require(path not in seen, f"duplicate runtime path: {path}")
        seen.add(path)
        normalized.append(item)
    runtime = {
        "schema": RUNTIME_SCHEMA,
        "roots": list(RUNTIME_ROOTS),
        "file_count": len(normalized),
        "files": normalized,
    }
    runtime["tree_sha256"] = hashlib.sha256(canonical_json_bytes(normalized)).hexdigest()

    packages = docker_output(
        (
            docker,
            "run",
            "--rm",
            "--network=none",
            "--entrypoint",
            "dpkg-query",
            image_ref,
            "-W",
        )
    )
    package_lines = sorted(line for line in packages.splitlines() if line.strip())
    require(package_lines, "installed package inventory was empty")
    package_text = "\n".join(package_lines) + "\n"
    return runtime, package_text


def collect(args: argparse.Namespace) -> None:
    require(HEX40.fullmatch(args.source_commit) is not None, "source_commit must be 40 lowercase hex")
    require(HEX40.fullmatch(args.source_tree) is not None, "source_tree must be 40 lowercase hex")
    require(SHA256_DIGEST.fullmatch(args.image_id) is not None, "image_id must be sha256:<64 hex>")
    require(SHA256_HEX.fullmatch(args.zeek_source_sha256) is not None, "zeek_source_sha256 is invalid")
    parse_utc(args.built_at)

    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    archive = Path(args.archive)
    require(archive.is_file(), f"image archive is missing: {archive}")

    inspect = inspect_image(args.image_ref, args.docker)
    actual_id = inspect.get("Id")
    require(actual_id == args.image_id, f"image id mismatch: expected {args.image_id}, got {actual_id}")
    config = inspect.get("Config") or {}
    require(isinstance(config, dict), "image Config is invalid")
    created = inspect.get("Created")
    size = inspect.get("Size")
    require(isinstance(created, str) and created, "image Created is missing")
    require(isinstance(size, int) and size > 0, "image Size is invalid")
    rootfs = inspect.get("RootFS") or {}
    layers = rootfs.get("Layers") if isinstance(rootfs, dict) else None
    require(isinstance(layers, list) and layers, "image RootFS layers are missing")
    for layer in layers:
        require(isinstance(layer, str) and SHA256_DIGEST.fullmatch(layer) is not None, "image layer digest is invalid")

    runtime, package_text = collect_runtime(args.image_ref, args.docker)
    runtime_path = output / "runtime-files.json"
    packages_path = output / "deb-packages.txt"
    write_json(runtime_path, runtime)
    packages_path.write_text(package_text, encoding="utf-8")

    runtime_paths = {entry["path"] for entry in runtime["files"]}
    for required_path in REQUIRED_IMAGE_PATHS:
        require(required_path in runtime_paths, f"required runtime path is missing: {required_path}")

    release = {
        "schema": SCHEMA,
        "source": {
            "repository": args.repository,
            "commit": args.source_commit,
            "tree": args.source_tree,
            "workflow_run_id": args.workflow_run_id,
            "workflow_run_attempt": args.workflow_run_attempt,
            "workflow_run_url": args.workflow_run_url,
            "built_at": args.built_at,
        },
        "image": {
            "reference": args.image_ref,
            "image_id": actual_id,
            "content_digest": actual_id,
            "created": created,
            "size_bytes": size,
            "platform": "linux/amd64",
            "rootfs_layer_digests": layers,
            "archive": archive.name,
            "archive_sha256": sha256_file(archive),
            "load_command": f"zstd -dc {archive.name} | docker load",
        },
        "zeek": {
            "version": "9.0.2",
            "source_url": "https://github.com/zeek/zeek/releases/download/v9.0.2/zeek-9.0.2.tar.gz",
            "source_sha256": args.zeek_source_sha256,
        },
        "plugins": [
            {
                "name": "Xbits::DB",
                "path": "/opt/xbits/zeek/lib/zeek/plugins/xbits-db",
                "protocols": ["postgresql", "mysql", "redis", "mssql", "oracle"],
            },
            {
                "name": "Xbits::LogWriter",
                "path": "/opt/xbits/zeek/lib/zeek/plugins/xbits-logwriter",
            },
        ],
        "runtime": {
            "entrypoint": config.get("Entrypoint"),
            "working_dir": config.get("WorkingDir"),
            "user": config.get("User") or "0:0",
            "environment": config.get("Env") or [],
            "files_manifest": "runtime-files.json",
            "files_manifest_sha256": sha256_file(runtime_path),
            "file_count": runtime["file_count"],
            "tree_sha256": runtime["tree_sha256"],
            "packages_manifest": "deb-packages.txt",
            "packages_manifest_sha256": sha256_file(packages_path),
            "required_mounts": [
                "/run/xbits:/run/xbits",
                "/etc/xbits/zeek-plugin.conf:/etc/xbits/zeek-plugin.conf:ro",
            ],
        },
        "verification": {
            "container_build_assertions": "pass",
            "plugin_registration": ["Xbits::DB", "Xbits::LogWriter"],
            "log_streams": [
                "xbits_db_postgresql",
                "xbits_db_mysql",
                "xbits_db_redis",
                "xbits_db_mssql",
                "xbits_db_oracle",
            ],
            "notice_framework_loaded": False,
        },
    }
    release_path = output / "image-release.json"
    write_json(release_path, release)
    print(release_path)


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    require(isinstance(value, dict), f"{path.name} must be a JSON object")
    return value


def validate_release(output: Path) -> dict[str, Any]:
    release_path = output / "image-release.json"
    runtime_path = output / "runtime-files.json"
    packages_path = output / "deb-packages.txt"
    release = _load_json(release_path)
    runtime = _load_json(runtime_path)

    schema = _load_json(RELEASE_SCHEMA_PATH)
    validator = jsonschema.Draft202012Validator(schema)
    try:
        validator.validate(release)
    except jsonschema.ValidationError as exc:
        location = "/".join(str(part) for part in exc.absolute_path) or "<root>"
        raise ValueError(f"release manifest schema violation at {location}") from None

    require(release.get("schema") == SCHEMA, "release schema is invalid")
    require(runtime.get("schema") == RUNTIME_SCHEMA, "runtime schema is invalid")
    source = release.get("source") or {}
    image = release.get("image") or {}
    runtime_meta = release.get("runtime") or {}
    require(HEX40.fullmatch(str(source.get("commit"))) is not None, "source commit is invalid")
    require(HEX40.fullmatch(str(source.get("tree"))) is not None, "source tree is invalid")
    require(SHA256_DIGEST.fullmatch(str(image.get("image_id"))) is not None, "image id is invalid")
    require(image.get("content_digest") == image.get("image_id"), "content digest must equal image id")
    archive_name = image.get("archive")
    require(isinstance(archive_name, str) and Path(archive_name).name == archive_name, "archive name is unsafe")
    require(
        image.get("reference") == f"xbits-zeek-db:{source.get('commit')}",
        "image reference is not bound to the source commit",
    )
    require(
        image.get("load_command") == f"zstd -dc {archive_name} | docker load",
        "archive load command is invalid",
    )
    archive = output / archive_name
    require(archive.is_file(), f"archive is missing: {archive_name}")
    require(image.get("archive_sha256") == sha256_file(archive), "archive digest mismatch")
    require(runtime_meta.get("files_manifest") == runtime_path.name, "runtime manifest name mismatch")
    require(runtime_meta.get("files_manifest_sha256") == sha256_file(runtime_path), "runtime manifest digest mismatch")
    require(runtime_meta.get("packages_manifest") == packages_path.name, "package manifest name mismatch")
    require(runtime_meta.get("packages_manifest_sha256") == sha256_file(packages_path), "package manifest digest mismatch")

    files = runtime.get("files")
    require(isinstance(files, list) and files, "runtime files are missing")
    require(runtime.get("roots") == list(RUNTIME_ROOTS), "runtime roots are invalid")
    require(runtime.get("file_count") == len(files), "runtime file count mismatch")
    require(
        runtime.get("tree_sha256") == hashlib.sha256(canonical_json_bytes(files)).hexdigest(),
        "runtime tree digest mismatch",
    )
    require(runtime_meta.get("file_count") == len(files), "release runtime file count mismatch")
    require(runtime_meta.get("tree_sha256") == runtime.get("tree_sha256"), "release runtime tree digest mismatch")
    paths: set[str] = set()
    for item in files:
        require(isinstance(item, dict), "runtime file entry is invalid")
        path = item.get("path")
        require(isinstance(path, str) and path.startswith("/"), "runtime path is invalid")
        require("\x00" not in path and "/../" not in path, "runtime path is unsafe")
        require(
            any(path == root or path.startswith(root + "/") for root in RUNTIME_ROOTS),
            f"runtime path is outside the declared roots: {path}",
        )
        require(path not in paths, f"duplicate runtime path: {path}")
        paths.add(path)
        kind = item.get("type")
        require(kind in {"file", "symlink"}, f"unsupported runtime type: {kind}")
        if kind == "file":
            require(isinstance(item.get("size"), int) and item["size"] >= 0, "runtime file size is invalid")
            require(SHA256_HEX.fullmatch(str(item.get("sha256"))) is not None, "runtime file digest is invalid")
        else:
            require(isinstance(item.get("target"), str) and item["target"], "symlink target is invalid")
    for required_path in REQUIRED_IMAGE_PATHS:
        require(required_path in paths, f"required runtime path is missing: {required_path}")

    plugins = release.get("plugins")
    require(isinstance(plugins, list), "plugin inventory is invalid")
    plugin_names = [plugin.get("name") for plugin in plugins if isinstance(plugin, dict)]
    require(plugin_names == ["Xbits::DB", "Xbits::LogWriter"], "plugin inventory is incomplete")
    log_streams = (release.get("verification") or {}).get("log_streams")
    require(
        log_streams
        == [
            "xbits_db_postgresql",
            "xbits_db_mysql",
            "xbits_db_redis",
            "xbits_db_mssql",
            "xbits_db_oracle",
        ],
        "log stream inventory is invalid",
    )
    return release


def verify(args: argparse.Namespace) -> None:
    release = validate_release(Path(args.bundle_dir))
    print(
        "verified "
        f"image={release['image']['image_id']} "
        f"archive={release['image']['archive_sha256']} "
        f"files={release['runtime']['file_count']}"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    collect_parser = subparsers.add_parser("collect")
    collect_parser.add_argument("--image-ref", required=True)
    collect_parser.add_argument("--image-id", required=True)
    collect_parser.add_argument("--archive", required=True)
    collect_parser.add_argument("--output-dir", required=True)
    collect_parser.add_argument("--repository", required=True)
    collect_parser.add_argument("--source-commit", required=True)
    collect_parser.add_argument("--source-tree", required=True)
    collect_parser.add_argument("--workflow-run-id", required=True)
    collect_parser.add_argument("--workflow-run-attempt", required=True)
    collect_parser.add_argument("--workflow-run-url", required=True)
    collect_parser.add_argument("--built-at", required=True)
    collect_parser.add_argument("--zeek-source-sha256", required=True)
    collect_parser.add_argument("--docker", default="docker")
    collect_parser.set_defaults(func=collect)

    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--bundle-dir", required=True)
    verify_parser.set_defaults(func=verify)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"release metadata error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
