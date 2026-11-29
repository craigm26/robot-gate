#!/usr/bin/env bash
# Graft Robotics — Local & Docker Reproducible Wheel Builder (Zero GitHub Actions)
#
# Builds release wheels for:
#   1. `graft-core` (Rust PyO3 spatial safety kernel + `graft-watchdog`) via `maturin build --release`
#   2. `robot-gate` (Python wheel + sdist) via `uv build`
#
# Usage:
#   ./scripts/build_wheels.sh                    # Build graft-core + robot-gate into ./dist
#   ./scripts/build_wheels.sh --skip-rust        # Build robot-gate wheel/sdist only
#   ./scripts/build_wheels.sh --out-dir ./wheels # Custom output directory
#   ./scripts/build_wheels.sh --docker-cmd       # Print reproducible manylinux Docker build command
#
# Zero GitHub Actions policy: all wheel builds, SHA-256 manifests, and PyPI dry-run
# checks execute deterministically on your local workstation or inside a local container.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROBOT_GATE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${ROBOT_GATE_DIR}/.." && pwd)"
GRAFT_CORE_DIR="${REPO_ROOT}/graft-core"

OUT_DIR="${ROBOT_GATE_DIR}/dist"
SKIP_RUST=0
SHOW_DOCKER=0
VERIFY_TWINE=1

usage() {
  cat <<'EOF'
Usage: build_wheels.sh [OPTIONS]

Build reproducible release wheels for `graft-core` (Rust PyO3) and `robot-gate` (Python)
locally or via Docker — Zero GitHub Actions required.

Options:
  --out-dir DIR    Output directory for wheels, sdist, and SHA256SUMS.txt (default: robot-gate/dist)
  --skip-rust      Skip `maturin build --release` for `graft-core` (build `robot-gate` only)
  --docker-cmd     Print reproducible manylinux Docker command for Linux x86_64/aarch64 wheels and exit
  --no-verify      Skip optional `twine check` verification
  -h, --help       Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --out-dir)
      if [ "$#" -lt 2 ]; then
        echo "error: --out-dir requires a directory argument" >&2
        exit 2
      fi
      OUT_DIR="$2"
      shift 2
      ;;
    --skip-rust)
      SKIP_RUST=1
      shift
      ;;
    --docker-cmd)
      SHOW_DOCKER=1
      shift
      ;;
    --no-verify)
      VERIFY_TWINE=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "${SHOW_DOCKER}" -eq 1 ]; then
  cat <<EOF
# Reproducible manylinux wheel build for graft-core (Zero GitHub Actions):
docker run --rm \\
  -v "${GRAFT_CORE_DIR}:/io" \\
  -v "${OUT_DIR}:/out" \\
  ghcr.io/pyo3/maturin:latest \\
  build --release --features python --manifest-path /io/Cargo.toml --out /out

# Reproducible Python wheel + sdist build for robot-gate:
uv build --out-dir "${OUT_DIR}" "${ROBOT_GATE_DIR}"
EOF
  exit 0
fi

mkdir -p "${OUT_DIR}"
OUT_DIR="$(cd "${OUT_DIR}" && pwd)"

echo "========================================================================"
echo " Graft Robotics — Local Release Wheel Builder (Zero GitHub Actions)"
echo " Output directory : ${OUT_DIR}"
echo "========================================================================"

# 1. Build Rust PyO3 `graft-core` wheel with `maturin build --release`
if [ "${SKIP_RUST}" -eq 0 ]; then
  if [ ! -f "${GRAFT_CORE_DIR}/Cargo.toml" ]; then
    echo "warning: ${GRAFT_CORE_DIR}/Cargo.toml not found; skipping Rust graft-core wheel." >&2
  else
    echo "[1/3] Building Rust PyO3 kernel (`graft-core`) via maturin build --release..."
    if command -v maturin >/dev/null 2>&1; then
      maturin build --release --features python --manifest-path "${GRAFT_CORE_DIR}/Cargo.toml" --out "${OUT_DIR}"
    elif command -v uvx >/dev/null 2>&1; then
      uvx maturin build --release --features python --manifest-path "${GRAFT_CORE_DIR}/Cargo.toml" --out "${OUT_DIR}"
    else
      echo "error: neither 'maturin' nor 'uvx' is installed. Install maturin or pass --skip-rust." >&2
      exit 1
    fi
  fi
else
  echo "[1/3] Skipping Rust `graft-core` wheel (--skip-rust)."
fi

# 2. Build `robot-gate` wheel + sdist with `uv build`
echo "[2/3] Building `robot-gate` wheel and sdist via uv build..."
if command -v uv >/dev/null 2>&1; then
  uv build --out-dir "${OUT_DIR}" "${ROBOT_GATE_DIR}"
else
  echo "error: 'uv' is required for reproducible builds (https://docs.astral.sh/uv/)." >&2
  exit 1
fi

# 3. Checksums + metadata validation
echo "[3/3] Generating SHA-256 manifest and validating package metadata..."
(
  cd "${OUT_DIR}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum *.whl *.tar.gz > SHA256SUMS.txt 2>/dev/null || sha256sum *.whl > SHA256SUMS.txt
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 *.whl *.tar.gz > SHA256SUMS.txt 2>/dev/null || shasum -a 256 *.whl > SHA256SUMS.txt
  fi
)

if [ "${VERIFY_TWINE}" -eq 1 ]; then
  if command -v twine >/dev/null 2>&1; then
    twine check "${OUT_DIR}"/*.whl "${OUT_DIR}"/*.tar.gz
  elif command -v uvx >/dev/null 2>&1; then
    echo "Tip: run 'uvx twine check ${OUT_DIR}/*' to validate long_description & metadata."
  fi
fi

echo ""
echo "Built artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
echo ""
echo "Next steps (Local Publish / Dry-Run — Zero GitHub Actions):"
echo "  1. Metadata check (twine):"
echo "     uvx twine check \"${OUT_DIR}\"/*"
echo "  2. Dry-run upload to TestPyPI (recommended before production PyPI):"
echo "     uv publish --dry-run --publish-url https://test.pypi.org/legacy/ \"${OUT_DIR}\"/*"
echo "     # Or with twine:"
echo "     uvx twine upload --repository testpypi \"${OUT_DIR}\"/*"
echo "  3. Production PyPI release (requires UV_PUBLISH_TOKEN or TWINE_PASSWORD):"
echo "     uv publish --dry-run \"${OUT_DIR}\"/*"
echo "     uv publish \"${OUT_DIR}\"/*"
