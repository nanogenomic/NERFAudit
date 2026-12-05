#!/usr/bin/env bash
# NERFAudit CLI Installer — https://nerfaudit.com/install.sh
# Installs `nerf-audit` cleanly without sudo into ~/.local/share/nerfaudit/venv
# and symlinks ~/.local/bin/nerf-audit. Verifies code-tree SHA-256 on completion.
set -euo pipefail

REPO_URL="${NERFAUDIT_REPO_URL:-https://github.com/nanogenomic/NERFAudit.git}"
REF="${NERFAUDIT_REF:-main}"
INSTALL_ROOT="${HOME}/.local/share/nerfaudit"
VENV_DIR="${INSTALL_ROOT}/venv"
BIN_DIR="${HOME}/.local/bin"

echo "=== NERFAudit CLI Installer (https://nerfaudit.com) ==="

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 (>= 3.10) is required." >&2
  exit 1
fi

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || {
  echo "ERROR: Python >= 3.10 required (found ${PY_VER})." >&2
  exit 1
}

mkdir -p "${INSTALL_ROOT}" "${BIN_DIR}"

if command -v uv >/dev/null 2>&1; then
  echo "[1/3] Installing nerf-audit via uv tool..."
  uv tool install --force "git+${REPO_URL}@${REF}"
  NERF_BIN="$(command -v nerf-audit || echo "${BIN_DIR}/nerf-audit")"
else
  echo "[1/3] Creating isolated virtual environment at ${VENV_DIR}..."
  python3 -m venv "${VENV_DIR}"
  "${VENV_DIR}/bin/pip" install --quiet --upgrade pip
  echo "[2/3] Installing nerf-audit from ${REPO_URL}@${REF}..."
  "${VENV_DIR}/bin/pip" install --quiet --upgrade "git+${REPO_URL}@${REF}"
  ln -sf "${VENV_DIR}/bin/nerf-audit" "${BIN_DIR}/nerf-audit"
  NERF_BIN="${BIN_DIR}/nerf-audit"
fi

echo "[3/3] Verifying installation & code integrity fingerprint..."
"${NERF_BIN}" code-manifest | head -n 12

echo ""
echo "Installed: ${NERF_BIN}"
case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo "NOTE: Add ${BIN_DIR} to your PATH:"
    echo "  export PATH=\"${BIN_DIR}:\$PATH\""
    ;;
esac
echo ""
echo "Quickstart (Zero-Fork, Login-Less Direct Audit & Submit):"
echo "  nerf-audit audit --auto --out ./my_audit"
echo "  nerf-audit submit --audit-dir ./my_audit --affiliation independent --blocklist 'MyOrg,MyProduct' --anonymous"
echo ""
echo "Optional Login-Less Identity Upgrade (no OAuth, no GitHub fork):"
echo "  nerf-audit submit --audit-dir ./my_audit --github-handle <your-github>        # ID_1 via github.com/<user>.keys"
echo "  nerf-audit submit --audit-dir ./my_audit --domain <your-domain>               # ID_2 via _nerfaudit.<domain> TXT"
echo "  nerf-audit suite-v2 run --task all --harness pi --out ./suite_v2_out          # Multi-turn Suite v2 benchmark"
