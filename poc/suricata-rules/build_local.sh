#!/usr/bin/env bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
DEFAULT_SOURCE="/root/xbits-engines/research/etopen-20261211/emerging.rules.tar.gz"
DEFAULT_IMAGE_TAG="xbits-suricata-rules:et-open-2026-12-11-v1"
DEFAULT_OUTPUT_ROOT="${XBITS_RULES_BUILD_ROOT:-/root/xbits-notes/item131-rules-image-builds}"
LOCKED_SOURCE_BYTES="5695594"
LOCKED_SOURCE_SHA256="85526cefc252b3d0739e7113522b7edcf57d52257dc884e2dba4a2eb6d4a6ef2"
LOCKED_RULESET_VERSION="et-open-2026-12-11-threat-pool-v1"
EXPECTED_RULE_COUNT="47094"
EXPECTED_EXCLUDED_COUNT="6126"
EXPECTED_EVENT_TYPE_COUNT="37"

usage() {
  cat <<'EOF'
Usage: build_local.sh [options]

Build the internal Suricata rules image from the locally pinned R-05 ET Open
archive. Rules content and build artifacts stay on this host and are never
uploaded by this script.

Options:
  --source PATH          Local emerging.rules.tar.gz (default: /root/xbits-engines/research/etopen-20261211/emerging.rules.tar.gz)
  --image-tag TAG        Local image tag (default: xbits-suricata-rules:et-open-2026-12-11-v1)
  --output-dir DIR       Empty/nonexistent build record directory (default: a timestamped directory under /root/xbits-notes/item131-rules-image-builds)
  --source-commit SHA    40-hex source commit recorded in the manifest (default: current HEAD)
  --allow-dirty          Permit tracked/untracked changes; mark the build record as dirty
  --replace-tag          Replace an existing local image tag with the newly built image
  -h, --help             Show this help
EOF
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 2
}

SOURCE="$DEFAULT_SOURCE"
IMAGE_TAG="$DEFAULT_IMAGE_TAG"
OUTPUT_DIR=""
SOURCE_COMMIT=""
ALLOW_DIRTY=0
REPLACE_TAG=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source)
      [[ $# -ge 2 ]] || die "--source requires a value"
      SOURCE="$2"
      shift 2
      ;;
    --image-tag)
      [[ $# -ge 2 ]] || die "--image-tag requires a value"
      IMAGE_TAG="$2"
      shift 2
      ;;
    --output-dir)
      [[ $# -ge 2 ]] || die "--output-dir requires a value"
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --source-commit)
      [[ $# -ge 2 ]] || die "--source-commit requires a value"
      SOURCE_COMMIT="$2"
      shift 2
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      shift
      ;;
    --replace-tag)
      REPLACE_TAG=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

for command_name in python3 git docker tar sha256sum diff; do
  command -v "$command_name" >/dev/null 2>&1 || die "required command is missing: $command_name"
done
docker buildx version >/dev/null 2>&1 || die "docker buildx is required"

if [[ -z "$OUTPUT_DIR" ]]; then
  mkdir -p "$DEFAULT_OUTPUT_ROOT"
  OUTPUT_DIR="$(mktemp -d "$DEFAULT_OUTPUT_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")"
else
  [[ ! -e "$OUTPUT_DIR" && ! -L "$OUTPUT_DIR" ]] || die "output directory already exists or is a symlink: $OUTPUT_DIR"
  mkdir -p "$OUTPUT_DIR"
fi
OUTPUT_DIR="$(cd -- "$OUTPUT_DIR" && pwd -P)"

python3 -B - "$REPO_ROOT" "$OUTPUT_DIR" <<'PY'
from pathlib import Path
import sys

repo = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2]).resolve()
if output == repo or repo in output.parents:
    relative = output.relative_to(repo)
    if not relative.parts or relative.parts[0] not in {"ci-artifacts", "local-docs"}:
        raise SystemExit(
            "build artifacts contain rules; choose a path outside the repository "
            "or under ignored ci-artifacts/ or local-docs/"
        )
PY

mkdir -p "$OUTPUT_DIR/logs"
LOG_FILE="$OUTPUT_DIR/logs/build.log"
exec > >(tee -a "$LOG_FILE") 2>&1

printf 'build started (UTC): %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf 'repository: %s\n' "$REPO_ROOT"
printf 'output directory: %s\n' "$OUTPUT_DIR"
printf 'image tag: %s\n' "$IMAGE_TAG"

[[ -e "$SOURCE" ]] || die "source tarball does not exist: $SOURCE"
[[ ! -L "$SOURCE" ]] || die "source tarball must not be a symlink: $SOURCE"
[[ -f "$SOURCE" ]] || die "source tarball must be a regular file: $SOURCE"

python3 -B - \
  "$SOURCE" \
  "$SCRIPT_DIR/source-baseline.json" \
  "$LOCKED_SOURCE_BYTES" \
  "$LOCKED_SOURCE_SHA256" \
  "$LOCKED_RULESET_VERSION" \
  "$EXPECTED_RULE_COUNT" \
  "$EXPECTED_EXCLUDED_COUNT" \
  "$EXPECTED_EVENT_TYPE_COUNT" <<'PY'
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

source = Path(sys.argv[1])
baseline_path = Path(sys.argv[2])
locked_bytes = int(sys.argv[3])
locked_sha = sys.argv[4]
locked_version = sys.argv[5]
expected_rules = int(sys.argv[6])
expected_excluded = int(sys.argv[7])
expected_types = int(sys.argv[8])

info = os.lstat(source)
if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
    raise SystemExit("source tarball must be a non-symlink regular file")
if info.st_size != locked_bytes:
    raise SystemExit(
        f"source tarball size mismatch: expected {locked_bytes}, got {info.st_size}"
    )
digest = hashlib.sha256()
with source.open("rb") as handle:
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
actual_sha = digest.hexdigest()
if actual_sha != locked_sha:
    raise SystemExit(
        f"source tarball sha256 mismatch: expected {locked_sha}, got {actual_sha}"
    )

baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
if baseline.get("ruleset_version") != locked_version:
    raise SystemExit("repository baseline ruleset_version drifted")
source_meta = baseline.get("source", {})
if source_meta.get("tarball_bytes") != locked_bytes:
    raise SystemExit("repository baseline tarball_bytes drifted")
if source_meta.get("tarball_sha256") != locked_sha:
    raise SystemExit("repository baseline tarball_sha256 drifted")
expected = baseline.get("expected", {})
if (
    expected.get("included_rules") != expected_rules
    or expected.get("excluded_rules") != expected_excluded
    or expected.get("event_types") != expected_types
):
    raise SystemExit("repository baseline expected counts drifted")

print(
    "source verified: "
    f"bytes={info.st_size} sha256={actual_sha} "
    f"ruleset_version={locked_version} included={expected_rules} "
    f"excluded={expected_excluded} event_types={expected_types}"
)
PY

HEAD_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD)"
if [[ -z "$SOURCE_COMMIT" ]]; then
  SOURCE_COMMIT="$HEAD_COMMIT"
elif [[ "$SOURCE_COMMIT" != "$HEAD_COMMIT" && "$ALLOW_DIRTY" -ne 1 ]]; then
  die "--source-commit differs from HEAD; pass --allow-dirty to record an explicit override"
fi
[[ "$SOURCE_COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "source commit must be a lowercase 40-hex SHA"

DIRTY_STATUS="$(git -C "$REPO_ROOT" status --porcelain --untracked-files=all)"
if [[ -n "$DIRTY_STATUS" && "$ALLOW_DIRTY" -ne 1 ]]; then
  printf '%s\n' "$DIRTY_STATUS"
  die "working tree is dirty; commit changes or pass --allow-dirty (the manifest will record a dirty tree)"
fi
if [[ -n "$DIRTY_STATUS" ]]; then
  SOURCE_TREE_DIRTY="true"
else
  SOURCE_TREE_DIRTY="false"
fi

python3 -B - "$IMAGE_TAG" <<'PY'
import re
import sys

pattern = re.compile(
    r"^(?:[a-z0-9][a-z0-9._-]*/)*[a-z0-9][a-z0-9._-]*:"
    r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$"
)
if pattern.fullmatch(sys.argv[1]) is None:
    raise SystemExit(
        "image tag must be a lowercase repository plus a valid tag, "
        "for example xbits-suricata-rules:et-open-2026-12-11-v1"
    )
PY

HOST_ARCH="$(docker info --format '{{.Architecture}}')"
case "$HOST_ARCH" in
  x86_64|amd64) ;;
  *) die "local image build requires an x86_64 host, got: $HOST_ARCH" ;;
esac

OLD_IMAGE_ID=""
if docker image inspect "$IMAGE_TAG" >/dev/null 2>&1; then
  OLD_IMAGE_ID="$(docker image inspect "$IMAGE_TAG" --format '{{.Id}}')"
  if [[ "$REPLACE_TAG" -ne 1 ]]; then
    die "local image tag already exists ($IMAGE_TAG -> $OLD_IMAGE_ID); pass --replace-tag or choose a new tag"
  fi
  printf 'replacing existing local tag %s (old image ID %s)\n' "$IMAGE_TAG" "$OLD_IMAGE_ID"
fi

DOCKER_VERSION="$(docker version --format '{{.Server.Version}}')"
BUILDX_VERSION="$(docker buildx version)"
printf 'docker server: %s\n' "$DOCKER_VERSION"
printf 'docker buildx: %s\n' "$BUILDX_VERSION"

RULESET_DIR="$OUTPUT_DIR/ruleset"
RELEASE_DIR="$OUTPUT_DIR/release"
CONTEXT_DIR="$OUTPUT_DIR/image-context"
IMAGE_DIR="$OUTPUT_DIR/image"
OCI_ARCHIVE="$IMAGE_DIR/xbits-suricata-rules-linux-amd64.oci.tar"
mkdir -p "$IMAGE_DIR"

python3 -B "$SCRIPT_DIR/build_ruleset.py" \
  --source-tarball "$SOURCE" \
  --output-dir "$RULESET_DIR" \
  > "$OUTPUT_DIR/ruleset-build.json"
cat "$OUTPUT_DIR/ruleset-build.json"

read -r RULESET_VERSION RULESET_SHA256 RULE_COUNT EXCLUDED_COUNT EVENT_TYPE_COUNT < <(
  python3 -B - "$OUTPUT_DIR/ruleset-build.json" <<'PY'
import json
import sys
from pathlib import Path

document = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(
    document["ruleset_version"],
    document["ruleset_sha256"],
    document["rule_count"],
    document["excluded_count"],
    document["event_type_count"],
)
PY
)

[[ "$RULESET_VERSION" == "$LOCKED_RULESET_VERSION" ]] || die "built ruleset_version drifted: $RULESET_VERSION"
[[ "$RULESET_SHA256" =~ ^[0-9a-f]{64}$ ]] || die "built ruleset sha256 is invalid: $RULESET_SHA256"
[[ "$RULE_COUNT" == "$EXPECTED_RULE_COUNT" ]] || die "built rule count drifted: $RULE_COUNT"
[[ "$EXCLUDED_COUNT" == "$EXPECTED_EXCLUDED_COUNT" ]] || die "built excluded count drifted: $EXCLUDED_COUNT"
[[ "$EVENT_TYPE_COUNT" == "$EXPECTED_EVENT_TYPE_COUNT" ]] || die "built event type count drifted: $EVENT_TYPE_COUNT"

python3 -B "$SCRIPT_DIR/verify_ruleset.py" \
  --package-dir "$RULESET_DIR" \
  --source-tarball "$SOURCE" \
  > "$OUTPUT_DIR/verify.json"
cat "$OUTPUT_DIR/verify.json"

python3 -B "$SCRIPT_DIR/validate_deploy.py" \
  --config "$SCRIPT_DIR/deploy/suricata-rules.yaml" \
  --rules "$RULESET_DIR/xbits.rules" \
  > "$OUTPUT_DIR/validate-deploy.json"
cat "$OUTPUT_DIR/validate-deploy.json"

python3 -B "$SCRIPT_DIR/package_release.py" \
  --package-dir "$RULESET_DIR" \
  --output-dir "$RELEASE_DIR" \
  --source-tarball "$SOURCE" \
  > "$OUTPUT_DIR/package.json"
cat "$OUTPUT_DIR/package.json"

(
  cd "$RELEASE_DIR"
  sha256sum -c SHA256SUMS
) > "$OUTPUT_DIR/release-sha256-check.log"
cat "$OUTPUT_DIR/release-sha256-check.log"

mkdir -p "$CONTEXT_DIR/runtime" "$CONTEXT_DIR/ruleset"
for runtime_file in \
  rulesctl.py \
  rules_manager.py \
  ruleset_common.py \
  ruleset_builder.py \
  ruleset_verifier.py \
  verify_ruleset.py \
  source-baseline.json \
  exclusion-policy-v1.json \
  event-types.zh.json; do
  cp -- "$SCRIPT_DIR/$runtime_file" "$CONTEXT_DIR/runtime/$runtime_file"
done
tar -xzf "$RELEASE_DIR/xbits-suricata-ruleset.tar.gz" -C "$CONTEXT_DIR/ruleset"
python3 -B "$SCRIPT_DIR/verify_ruleset.py" \
  --package-dir "$CONTEXT_DIR/ruleset" \
  > "$OUTPUT_DIR/context-verify.json"
cat "$OUTPUT_DIR/context-verify.json"
diff -qr "$RULESET_DIR" "$CONTEXT_DIR/ruleset" > "$OUTPUT_DIR/context-diff.log"
[[ ! -s "$OUTPUT_DIR/context-diff.log" ]] || die "extracted release archive differs from the verified ruleset"

docker buildx build \
  --platform linux/amd64 \
  --build-arg "SOURCE_COMMIT=$SOURCE_COMMIT" \
  --build-arg "RULESET_VERSION=$RULESET_VERSION" \
  --build-arg "RULESET_SHA256=$RULESET_SHA256" \
  --file "$SCRIPT_DIR/image/Dockerfile" \
  --tag "$IMAGE_TAG" \
  --provenance=false \
  --sbom=false \
  --output "type=oci,dest=$OCI_ARCHIVE" \
  "$CONTEXT_DIR" 2>&1 | tee "$OUTPUT_DIR/logs/docker-build.log"

python3 -B "$SCRIPT_DIR/oci_metadata.py" \
  --oci-archive "$OCI_ARCHIVE" \
  --release-manifest "$RELEASE_DIR/release-manifest.json" \
  --source-commit "$SOURCE_COMMIT" \
  --image-tag "$IMAGE_TAG" \
  --output "$OUTPUT_DIR/build-manifest.json" \
  > "$OUTPUT_DIR/oci-inspect.json"
cat "$OUTPUT_DIR/oci-inspect.json"

docker load -i "$OCI_ARCHIVE" 2>&1 | tee "$OUTPUT_DIR/logs/docker-load.log"
docker image inspect "$IMAGE_TAG" > "$OUTPUT_DIR/image-inspect.json"

IMAGE_ID="$(python3 -B - "$OUTPUT_DIR/image-inspect.json" <<'PY'
import json
import sys
from pathlib import Path

document = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
if not isinstance(document, list) or len(document) != 1:
    raise SystemExit("docker image inspect did not return exactly one image")
print(document[0]["Id"])
PY
)"

docker run --rm --entrypoint python3 "$IMAGE_TAG" \
  -B /opt/xbits/suricata-rules/rulesctl.py verify \
  --root /tmp/xbits-rules-verify \
  --source /opt/xbits/suricata-rules/ruleset \
  > "$OUTPUT_DIR/image-verify.json"
cat "$OUTPUT_DIR/image-verify.json"

docker run --rm --entrypoint sha256sum "$IMAGE_TAG" \
  /opt/xbits/suricata-rules/ruleset/license/LICENSE \
  /opt/xbits/suricata-rules/ruleset/license/BSD-License.txt \
  > "$OUTPUT_DIR/image-license-sha256.txt"
cat "$OUTPUT_DIR/image-license-sha256.txt"

python3 -B - \
  "$OUTPUT_DIR/build-local.json" \
  "$OUTPUT_DIR/build-manifest.json" \
  "$OUTPUT_DIR/ruleset-build.json" \
  "$OUTPUT_DIR/verify.json" \
  "$OUTPUT_DIR/package.json" \
  "$OUTPUT_DIR/image-inspect.json" \
  "$OUTPUT_DIR/image-verify.json" \
  "$OUTPUT_DIR/image-license-sha256.txt" \
  "$SCRIPT_DIR/source-baseline.json" \
  "$SOURCE_COMMIT" \
  "$SOURCE_TREE_DIRTY" \
  "$SOURCE" \
  "$IMAGE_TAG" \
  "$OLD_IMAGE_ID" \
  "$DOCKER_VERSION" \
  "$BUILDX_VERSION" <<'PY'
import datetime as dt
import json
import sys
from pathlib import Path

(
    output_path,
    build_manifest_path,
    ruleset_build_path,
    verify_path,
    package_path,
    image_inspect_path,
    image_verify_path,
    license_hash_path,
    baseline_path,
    source_commit,
    dirty_text,
    source_path,
    image_tag,
    replaced_image_id,
    docker_version,
    buildx_version,
) = sys.argv[1:]

def read_json(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))

build_manifest = read_json(build_manifest_path)
ruleset_build = read_json(ruleset_build_path)
verify = read_json(verify_path)
package = read_json(package_path)
image_inspect = read_json(image_inspect_path)
image_verify = read_json(image_verify_path)
baseline = read_json(baseline_path)

if not isinstance(image_inspect, list) or len(image_inspect) != 1:
    raise SystemExit("image inspect record is invalid")
image = image_inspect[0]
if verify.get("status") != "pass" or image_verify.get("status") != "pass":
    raise SystemExit("ruleset verification did not pass")
for record in (ruleset_build, verify, package, image_verify):
    if record.get("rule_count") != baseline["expected"]["included_rules"]:
        raise SystemExit("rule_count does not match the locked baseline")
    if record.get("ruleset_sha256") != build_manifest["ruleset_sha256"]:
        raise SystemExit("ruleset_sha256 does not match the build manifest")
    if record.get("event_type_count") != baseline["expected"]["event_types"]:
        raise SystemExit("event_type_count does not match the locked baseline")

expected_labels = build_manifest["image"]["labels"]
actual_labels = (image.get("Config") or {}).get("Labels") or {}
for key, value in expected_labels.items():
    if actual_labels.get(key) != value:
        raise SystemExit(f"loaded image label mismatch for {key}")

license_hashes: dict[str, str] = {}
for line in Path(license_hash_path).read_text(encoding="utf-8").splitlines():
    digest, path = line.split(maxsplit=1)
    license_hashes[path.strip()] = digest
expected_license_hashes = {
    "/opt/xbits/suricata-rules/ruleset/" + entry["output_path"]: entry["sha256"]
    for entry in baseline["license"]["files"]
}
if license_hashes != expected_license_hashes:
    raise SystemExit("embedded license file hashes do not match the locked baseline")

document = {
    "schema": "xbits.suricata-rules-local-build/v1",
    "built_at": dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
    "source_commit": source_commit,
    "source_tree_dirty": dirty_text == "true",
    "source_tarball": {
        "path": source_path,
        "bytes": baseline["source"]["tarball_bytes"],
        "sha256": baseline["source"]["tarball_sha256"],
    },
    "ruleset_version": build_manifest["ruleset_version"],
    "ruleset_sha256": build_manifest["ruleset_sha256"],
    "rule_count": verify["rule_count"],
    "excluded_count": verify["excluded_count"],
    "event_type_count": verify["event_type_count"],
    "license_files": {
        path.removeprefix("/opt/xbits/suricata-rules/ruleset/"): {"sha256": digest}
        for path, digest in sorted(license_hashes.items())
    },
    "image": {
        "tag": image_tag,
        "docker_image_id": image["Id"],
        "replaced_image_id": replaced_image_id or None,
        "oci_root_descriptor_digest": build_manifest["image"][
            "root_descriptor_digest"
        ],
        "oci_manifest_digest": build_manifest["image"]["manifest_digest"],
        "oci_config_digest": build_manifest["image"]["config_digest"],
        "oci_archive": {
            "path": "image/" + build_manifest["oci_archive"]["filename"],
            "bytes": build_manifest["oci_archive"]["bytes"],
            "sha256": build_manifest["oci_archive"]["sha256"],
        },
        "platform": build_manifest["image"]["platform"],
        "labels": expected_labels,
    },
    "toolchain": {
        "docker_server": docker_version,
        "docker_buildx": buildx_version,
    },
    "byte_reproducibility_claimed": False,
    "artifacts": {
        "build_manifest": "build-manifest.json",
        "ruleset_build": "ruleset-build.json",
        "verify": "verify.json",
        "package": "package.json",
        "image_verify": "image-verify.json",
        "image_inspect": "image-inspect.json",
        "docker_build_log": "logs/docker-build.log",
        "build_log": "logs/build.log",
    },
}
Path(output_path).write_text(
    json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
PY

python3 -B - "$OUTPUT_DIR" <<'PY'
import hashlib
import sys
from pathlib import Path

root = Path(sys.argv[1])
relative_paths = (
    "image/xbits-suricata-rules-linux-amd64.oci.tar",
    "release/xbits-suricata-ruleset.tar.gz",
    "release/release-manifest.json",
    "build-manifest.json",
    "build-local.json",
)
lines = []
for relative in relative_paths:
    path = root / relative
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    lines.append(f"{digest}  {relative}\n")
(root / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
PY

rm -rf -- "$CONTEXT_DIR"

cat "$OUTPUT_DIR/build-local.json"
printf 'build record: %s\n' "$OUTPUT_DIR"
printf 'build log: %s\n' "$LOG_FILE"
printf 'image: %s\n' "$IMAGE_TAG"
printf 'image ID: %s\n' "$IMAGE_ID"
printf 'ruleset sha256: %s\n' "$RULESET_SHA256"
printf 'rules: %s loaded in manifest; licenses verified\n' "$RULE_COUNT"
