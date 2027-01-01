#!/usr/bin/env bash
# Run every step of .github/workflows/ci.yml that can run locally, plus a
# gitleaks secret scan, on a clean checkout of a specific commit.
#
# Usage:
#   scripts/ci-local.sh [COMMIT] [--allow-dirty]
#
# COMMIT defaults to HEAD. When checking HEAD, the script refuses to run if
# the working tree has uncommitted changes unless --allow-dirty is given (and
# even then it checks out COMMIT cleanly, never uncommitted files).
#
# Environment variables:
#   KEYRING_CI_TEST_THREADS   Threads for `cargo test` (default: 6)
#   TF_PLUGIN_CACHE_DIR       Shared Terraform plugin cache
#                             (default: $HOME/.cache/keyring-ci-tf-plugins)
#   DOCKER_HOST / DOCKER_CONTEXT  Honoured as-is by docker.

set -euo pipefail

usage() {
  sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
}

TARGET_REF="HEAD"
ALLOW_DIRTY=0
for arg in "$@"; do
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    --allow-dirty)
      ALLOW_DIRTY=1
      ;;
    -*)
      echo "Unknown option: $arg" >&2
      usage >&2
      exit 2
      ;;
    *)
      TARGET_REF="$arg"
      ;;
  esac
done

REPO_ROOT="$(git rev-parse --show-toplevel)"
SHA="$(git -C "$REPO_ROOT" rev-parse --verify "${TARGET_REF}^{commit}")"
SHORT_SHA="${SHA:0:8}"

if [ "$TARGET_REF" = "HEAD" ] && [ "$ALLOW_DIRTY" -ne 1 ]; then
  if [ -n "$(git -C "$REPO_ROOT" status --porcelain)" ]; then
    echo "ERROR: working tree has uncommitted changes. Commit or stash before running the CI gate on HEAD (or pass a specific COMMIT / --allow-dirty)." >&2
    exit 1
  fi
fi

# Resolve bicep CLI directly when available (much faster than `az bicep`
# spawning Python for every template).
BICEP_BIN=""
if [ -x "${HOME}/.azure/bin/bicep" ]; then
  BICEP_BIN="${HOME}/.azure/bin/bicep"
elif command -v bicep >/dev/null 2>&1; then
  BICEP_BIN="$(command -v bicep)"
fi

bicep_build() {
  if [ -n "$BICEP_BIN" ]; then
    "$BICEP_BIN" build "$1" --stdout > /dev/null
  else
    az bicep build --file "$1" --stdout > /dev/null
  fi
}

bicep_build_params() {
  if [ -n "$BICEP_BIN" ]; then
    "$BICEP_BIN" build-params "$1" --stdout > /dev/null
  else
    az bicep build-params --file "$1" --stdout > /dev/null
  fi
}

# Verify required local tools upfront so a missing tool fails immediately.
# `az` is required because tools/sentinel/validate.py uses it for Bicep-to-ARM
# parity checks and silently skips them if `az` is absent.
for req in git cargo rustc node npm python3 jq cargo-deny cargo-audit gitleaks terraform az docker curl; do
  if ! command -v "$req" >/dev/null 2>&1; then
    echo "ERROR: required tool '$req' is not installed on PATH." >&2
    exit 1
  fi
done
if ! docker info >/dev/null 2>&1; then
  echo "ERROR: docker daemon is not reachable (check DOCKER_HOST / DOCKER_CONTEXT)." >&2
  exit 1
fi

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/keyring-ci-local.XXXXXX")"
CHECKOUT="${TMP_WORK}/src"
IMAGE_TAG="keyring:ci-local-${SHORT_SHA}-$$"
CONTAINER_NAME="keyring-ci-local-${SHORT_SHA}-$$"
SBOM_FILE="${TMP_WORK}/keyring-sbom.cdx.json"

PASSED=()
SKIPPED=()

cleanup() {
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  docker rmi -f "$IMAGE_TAG" >/dev/null 2>&1 || true
  rm -rf "$TMP_WORK"
}
trap cleanup EXIT

step() {
  echo
  echo "=================================================================="
  echo "==> $1"
  echo "=================================================================="
}

echo "Keyring local CI gate"
echo "  Commit : ${SHA} (${TARGET_REF})"
echo "  Host   : $(uname -s) $(uname -m)"
echo "  Node   : $(node --version)"
echo "  Docker : $(docker info --format '{{.Name}} ({{.OSType}}/{{.Architecture}}, server {{.ServerVersion}})')"
echo "  Temp   : ${TMP_WORK}"

step "0. Clean checkout of ${SHORT_SHA}"
git clone --quiet --no-checkout "$REPO_ROOT" "$CHECKOUT"
git -C "$CHECKOUT" checkout --quiet --detach "$SHA"
cd "$CHECKOUT"
test "$(git rev-parse HEAD)" = "$SHA"
echo "  Rust   : $(rustc --version)"
PASSED+=("clean-checkout")

# Keep Rust build artefacts inside the temporary directory so the working tree
# stays clean and disk space is reclaimed on exit.
export CARGO_TARGET_DIR="${TMP_WORK}/target"
export CARGO_INCREMENTAL="0"
export RUSTFLAGS="-D warnings"

# Build the same SwiftPM target that CodeQL discovers. Never run the film.
if [ "$(uname -s)" = Darwin ]; then
  step "Build the Swift film renderer for CodeQL"
  swift build --scratch-path "${TMP_WORK}/swift"
  PASSED+=("swift-build")
else
  SKIPPED+=("Swift film renderer requires macOS with AppKit and Metal")
fi

step "1. Docs point at real source files"
rc=0
tick='`'
for path in $(grep -rhoE "${tick}src/[A-Za-z0-9_./-]+${tick}" README.md SECURITY.md docs | tr -d "$tick" | sort -u); do
  test -e "$path" || { echo "ERROR: docs name $path, which doesn't exist" >&2; rc=1; }
done
test "$rc" -eq 0
PASSED+=("docs-source-paths")

python3 tools/release/test_evidence.py
PASSED+=("release-evidence")

step "2. Rust format (cargo fmt --all --check)"
cargo fmt --all --check
PASSED+=("cargo-fmt")

step "3. Rust lint (cargo clippy --locked --all-targets -- -D warnings)"
cargo clippy --locked --all-targets -- -D warnings
PASSED+=("cargo-clippy")

step "4. Rust test suite (cargo test --locked)"
cargo test --locked -- --test-threads="${KEYRING_CI_TEST_THREADS:-6}"
PASSED+=("cargo-test")

step "5. Browser script tests (node --test tests/js/*.test.mjs)"
node --test tests/js/*.test.mjs
PASSED+=("js-tests")

step "6. Secret scan (gitleaks)"
# Run before `npm ci` so the scan covers the exact committed tree without node_modules.
if [ -f .gitleaks.toml ]; then
  gitleaks dir --no-banner --redact --config .gitleaks.toml .
else
  gitleaks dir --no-banner --redact .
fi
PASSED+=("gitleaks")

step "7. Oracle lint and gap check (npm ci, lint:oracles, test:oracles)"
npm ci --ignore-scripts
npm run lint:oracles
npm run test:oracles
PASSED+=("oracles")

step "8. Supply chain (cargo deny, cargo audit, crate SBOM)"
cargo deny --locked check
cargo audit --deny warnings
PASSED+=("cargo-deny" "cargo-audit")
if command -v cargo-cyclonedx >/dev/null 2>&1; then
  cargo cyclonedx --format json --target x86_64-unknown-linux-musl --no-build-deps --override-filename keyring-crates.cdx
  test "$(jq '.components | length' keyring-crates.cdx.json)" -gt 50
  PASSED+=("cargo-cyclonedx")
else
  echo "SKIP: cargo-cyclonedx not installed locally (runs in GitHub Actions supply-chain job)."
  SKIPPED+=("supply-chain: cargo-cyclonedx crate SBOM (cargo-cyclonedx not installed locally)")
fi

step "9. Bicep template builds and rule checks"
(
  cd infra
  rc=0
  for f in $(find . -name '*.bicep' -not -path './modules/*') $(find . -name '*.bicepparam'); do
    case "$f" in
      *.bicepparam) bicep_build_params "$f" || { echo "FAIL: $f" >&2; rc=1; } ;;
      *) bicep_build "$f" || { echo "FAIL: $f" >&2; rc=1; } ;;
    esac
  done
  for f in modules/*.bicep; do
    bicep_build "$f" || { echo "FAIL: $f" >&2; rc=1; }
  done
  for f in */*.example.bicepparam; do
    copy="${f%.example.bicepparam}.bicepparam"
    cp "$f" "$copy"
    bicep_build_params "$copy" || { echo "FAIL: $copy" >&2; rc=1; }
    rm -f "$copy"
  done
  for t in app-service container-apps vm; do
    p="$t/audit-ci.bicepparam"
    { sed -e '/^param auditWorkspaceId/d' -e '/^param auditRequired/d' "$t/main.example.bicepparam"
      echo "param auditWorkspaceId = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-sentinel/providers/Microsoft.OperationalInsights/workspaces/law-sentinel'"
      echo "param auditRequired = true"
    } > "$p"
    bicep_build_params "$p" || { echo "FAIL: $p" >&2; rc=1; }
    rm -f "$p"
  done
  for t in app-service container-apps vm; do
    for d in AzureManaged mail.example.com; do
      p="$t/notify-ci.bicepparam"
      { sed -e '/^param notify/d' "$t/main.example.bicepparam"
        echo "param notifyDomain = '$d'"
        echo "param notifyTypes = 'access-requests,health'"
        echo "param notifyAdmins = 'ops@example.com'"
        echo "param notifyAllowedDomains = 'example.com'"
      } > "$p"
      bicep_build_params "$p" || { echo "FAIL: $p ($d)" >&2; rc=1; }
      rm -f "$p"
    done
  done
  p="vm/cvm-ci.bicepparam"
  { sed -e '/^param securityType/d' -e '/^param galleryImageId/d' vm/main.example.bicepparam
    echo "param securityType = 'ConfidentialVM'"
    echo "param galleryImageId = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-images/providers/Microsoft.Compute/galleries/sig_keyring/images/keyring/versions/1.0.0'"
  } > "$p"
  bicep_build_params "$p" || { echo "FAIL: $p" >&2; rc=1; }
  rm -f "$p"
  p="alerts/keyring-ci.bicepparam"
  { sed -e '/^param deadLetterContainerId/d' -e '/^param existingSystemTopicName/d' alerts/keyring.example.bicepparam
    echo "param deadLetterContainerId = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st/blobServices/default/containers/deadletter'"
    echo "param existingSystemTopicName = 'kv-app-prod-events'"
  } > "$p"
  bicep_build_params "$p" || { echo "FAIL: $p" >&2; rc=1; }
  rm -f "$p"
  for table in AzureDiagnostics AZKVAuditLogs; do
    p="sentinel/all-ci.bicepparam"
    { sed -e '/^param enable/d' -e '/^param keyVaultTable/d' sentinel/main.example.bicepparam
      for e in $(sed -n 's/^param \(enable[A-Za-z]*\) bool.*/\1/p' sentinel/main.bicep); do
        echo "param $e = true"
      done
      echo "param keyVaultTable = '$table'"
    } > "$p"
    bicep_build_params "$p" || { echo "FAIL: $p ($table)" >&2; rc=1; }
    rm -f "$p"
  done
  exit "$rc"
)
python3 tools/bicep/check.py
PASSED+=("bicep-build" "bicep-check")

step "10. Terraform format, validate, and plan tests"
terraform fmt -check -recursive -diff infra/terraform
export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$HOME/.cache/keyring-ci-tf-plugins}"
mkdir -p "$TF_PLUGIN_CACHE_DIR"
rc=0
for dir in infra/terraform/modules/* infra/terraform/stacks/*; do
  echo "--- $dir ---"
  (cd "$dir" && terraform init -backend=false -input=false -lockfile=readonly && terraform validate && { [ ! -d tests ] || terraform test; }) || rc=1
done
test "$rc" -eq 0
PASSED+=("terraform")

step "11. Sentinel packaging and validation"
python3 tools/sentinel/package.py --check
python3 tools/sentinel/validate.py
PASSED+=("sentinel")

step "12. Container build, hardening checks, smoke test, and SBOM"
want="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
grep -q "FROM rust:${want}-" Dockerfile || { echo "ERROR: Dockerfile builder isn't Rust ${want}" >&2; exit 1; }
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
test -n "$version"
DOCKER_BUILDKIT=1 docker build \
  --build-arg "VERSION=${version}" \
  --build-arg "VCS_REF=${SHA}" \
  -t "$IMAGE_TAG" \
  .
test "$(docker inspect "$IMAGE_TAG" --format '{{.Config.User}}')" = "65532:65532"
test "$(docker inspect "$IMAGE_TAG" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}')" = "$SHA"
test "$(docker inspect "$IMAGE_TAG" --format '{{index .Config.Labels "org.opencontainers.image.version"}}')" = "$version"
if docker run --rm --entrypoint /bin/sh "$IMAGE_TAG" -c true 2>/dev/null; then
  echo "ERROR: runtime image has a shell" >&2
  exit 1
fi
size="$(docker image inspect "$IMAGE_TAG" --format '{{.Size}}')"
echo "Image size: $((size / 1024 / 1024)) MB (${size} bytes)"
test "$size" -lt $((30 * 1024 * 1024))
test "$size" -gt $((5 * 1024 * 1024))

docker run -d --name "$CONTAINER_NAME" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1::3000 \
  -e ENTRA_TENANT_ID=00000000-0000-0000-0000-000000000000 \
  -e ENTRA_CLIENT_ID=00000000-0000-0000-0000-000000000000 \
  -e ENTRA_CLIENT_SECRET=ci-placeholder \
  -e APP_BASE_URL=http://localhost:3000 \
  -e SESSION_SECRET=ci-placeholder-ci-placeholder-ci-placeholder \
  "$IMAGE_TAG" >/dev/null
port="$(docker port "$CONTAINER_NAME" 3000/tcp 2>/dev/null | head -n 1 | awk -F: '{print $NF}')" || port=""
if [ -z "$port" ]; then
  echo "ERROR: container exited before exposing port 3000" >&2
  docker logs "$CONTAINER_NAME" >&2 || true
  exit 1
fi
ok=0
for _ in $(seq 1 20); do
  if curl -fsS "http://127.0.0.1:${port}/healthz" >/dev/null 2>&1; then
    test "$(curl -fsS "http://127.0.0.1:${port}/healthz")" = "ok"
    test "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${port}/")" = "303"
    ok=1
    break
  fi
  sleep 1
done
if [ "$ok" -ne 1 ]; then
  docker logs "$CONTAINER_NAME" >&2
  exit 1
fi
PASSED+=("docker-build-and-smoke")

if command -v syft >/dev/null 2>&1; then
  # syft reads DOCKER_HOST rather than DOCKER_CONTEXT; resolve the active
  # context endpoint when DOCKER_HOST is unset so non-default local daemons work.
  syft_docker_host="${DOCKER_HOST:-}"
  if [ -z "$syft_docker_host" ]; then
    syft_docker_host="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null || true)"
  fi
  DOCKER_HOST="$syft_docker_host" syft "docker:${IMAGE_TAG}" -o "cyclonedx-json=${SBOM_FILE}" >/dev/null
  test -s "$SBOM_FILE"
  jq -e '.bomFormat == "CycloneDX"' "$SBOM_FILE" >/dev/null
  PASSED+=("image-sbom")
else
  echo "SKIP: syft not installed locally (image SBOM runs in GitHub Actions docker job)."
  SKIPPED+=("docker: image SBOM (syft not installed locally)")
fi

SKIPPED+=("ci.yml: actions/upload-artifact uploads and weekly cron schedule (GitHub Actions only)")

echo
echo "=================================================================="
echo "LOCAL CI GATE PASSED for ${SHA}"
echo "  Passed (${#PASSED[@]}): ${PASSED[*]}"
if [ "${#SKIPPED[@]}" -gt 0 ]; then
  echo "  Skipped / CI-only (${#SKIPPED[@]}):"
  for s in "${SKIPPED[@]}"; do
    echo "    - $s"
  done
fi
echo "=================================================================="
