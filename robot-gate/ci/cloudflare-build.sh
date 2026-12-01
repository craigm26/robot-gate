#!/usr/bin/env bash
# Graft Robotics — Cloudflare-Native CI Gate & Local Pre-Commit Runner
#
# Zero GitHub Actions policy: runs cleanly inside Cloudflare Workers/Pages Builds,
# local git pre-commit hooks (`robot-gate install-hook`), or offline `systemd`
# pre-flight jobs.
#
# Environment variables (all optional):
#   WORKSPACE_DIR             Path to robot-gate workspace (default: ".")
#   COMPLIANCE_OUTPUT_DIR     Output dir for compliance pack (default: ".robot-gate/compliance_pack")
#   SUMMARY_OUT               Path for Markdown CI summary (default: ".robot-gate/ci_summary.md")
#   JSON_OUT                  Path for JSON CI report (default: ".robot-gate/ci_report.json")
#   GENERATE_COMPLIANCE_PACK  "true" or "false" (default: "true")
#   VERIFY_COMPLIANCE_PACK    "true" or "false" (default: "true")
#   GRAFT_VAULT_API_KEY       Optional Bearer token (grv_...) for Cloudflare D1 Fleet Vault;
#                             when set, automatically passes `--push-vault` to POST /api/vault/receipts.
#                             When unset, remains 100% offline with zero network calls.
#   GRAFT_VAULT_URL           Optional override for Fleet Vault endpoint.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROBOT_GATE_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RUNNER="${SCRIPT_DIR}/run_ci_gate.py"

WORKSPACE_DIR="${WORKSPACE_DIR:-.}"
COMPLIANCE_OUTPUT_DIR="${COMPLIANCE_OUTPUT_DIR:-.robot-gate/compliance_pack}"
SUMMARY_OUT="${SUMMARY_OUT:-.robot-gate/ci_summary.md}"
JSON_OUT="${JSON_OUT:-.robot-gate/ci_report.json}"
GENERATE_COMPLIANCE_PACK="${GENERATE_COMPLIANCE_PACK:-true}"
VERIFY_COMPLIANCE_PACK="${VERIFY_COMPLIANCE_PACK:-true}"

is_truthy() {
  case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
    1|true|yes|y|on) return 0 ;;
    *) return 1 ;;
  esac
}

CMD_ARGS=(
  "--workspace-dir" "${WORKSPACE_DIR}"
  "--compliance-output-dir" "${COMPLIANCE_OUTPUT_DIR}"
  "--summary-out" "${SUMMARY_OUT}"
  "--json-out" "${JSON_OUT}"
)

if is_truthy "${GENERATE_COMPLIANCE_PACK}"; then
  CMD_ARGS+=("--generate-compliance-pack")
else
  CMD_ARGS+=("--no-generate-compliance-pack")
fi

if is_truthy "${VERIFY_COMPLIANCE_PACK}"; then
  CMD_ARGS+=("--verify-compliance-pack")
else
  CMD_ARGS+=("--no-verify-compliance-pack")
fi

if [ -n "${GRAFT_VAULT_API_KEY:-}" ]; then
  CMD_ARGS+=("--push-vault")
fi

if [ "$#" -gt 0 ]; then
  CMD_ARGS+=("$@")
fi

export PYTHONDONTWRITEBYTECODE=1

if [ -n "${PYTHON_BIN:-}" ]; then
  exec "${PYTHON_BIN}" "${RUNNER}" "${CMD_ARGS[@]}"
elif [ -x "${ROBOT_GATE_ROOT}/.venv/bin/python" ]; then
  exec "${ROBOT_GATE_ROOT}/.venv/bin/python" "${RUNNER}" "${CMD_ARGS[@]}"
elif command -v uv >/dev/null 2>&1 && [ -f "${ROBOT_GATE_ROOT}/pyproject.toml" ]; then
  exec uv run --project "${ROBOT_GATE_ROOT}" --no-sync python "${RUNNER}" "${CMD_ARGS[@]}"
elif command -v python3 >/dev/null 2>&1; then
  exec python3 "${RUNNER}" "${CMD_ARGS[@]}"
else
  exec python "${RUNNER}" "${CMD_ARGS[@]}"
fi
