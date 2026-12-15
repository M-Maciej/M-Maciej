#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VAULT_GITHUB_PATH="${VAULT_GITHUB_PATH:-secret/github/pat}"
REMOTE_URL="${GITHUB_REMOTE_URL:-https://github.com/M-Maciej/M-Maciej.git}"

if [[ -n "${VAULT_ENV_FILE:-}" && -f "${VAULT_ENV_FILE}" ]]; then
  # shellcheck disable=SC1090
  source "${VAULT_ENV_FILE}"
fi

cd "${REPO_DIR}"

# 1. Regenerate SVGs & aggregate snapshot ONLY if live metrics/heatmap changed
python3 "${REPO_DIR}/scripts/generate_profile.py"

# 2. Check for tracked/untracked changes in generated telemetry assets & README
if [[ -z "$(git status --porcelain assets/ data/ README.md)" ]]; then
  echo "github-profile-sync: no telemetry changes to commit or push."
  exit 0
fi

# 3. Extract aggregate counts for clean commit message (strictly public totals)
COMMIT_SUMMARY="$(python3 - <<'PY'
import json
from pathlib import Path
snap = json.loads(Path("data/telemetry_snapshot.json").read_text(encoding="utf-8"))
m = snap["metrics"]
print(f"{m['all_time_events']:,} events, {m['repos_total']:,} repos, {snap['total_size_gb']:.2f} GB")
PY
)"

git add assets/hero.svg assets/cta.svg assets/telemetry.svg assets/systems.svg data/telemetry_snapshot.json README.md
git commit -m "chore(telemetry): sync live forge stats (${COMMIT_SUMMARY})"

# 4. Push via ephemeral GIT_ASKPASS pulling Vault PAT into memory only (zero token on disk)
if [[ -z "${VAULT_ADDR:-}" || -z "${VAULT_TOKEN:-}" ]]; then
  echo "github-profile-sync: VAULT_ADDR/VAULT_TOKEN missing — cannot fetch GitHub push token" >&2
  exit 1
fi

GH_PUSH_TOKEN="$(vault kv get -field=token "${VAULT_GITHUB_PATH}")"
if [[ -z "${GH_PUSH_TOKEN}" ]]; then
  echo "github-profile-sync: empty GitHub token from Vault ${VAULT_GITHUB_PATH}" >&2
  exit 1
fi

ASKPASS_SCRIPT="$(mktemp /tmp/gh-askpass-XXXXXX.sh)"
trap 'rm -f "${ASKPASS_SCRIPT}"; unset GH_PUSH_TOKEN' EXIT
chmod 700 "${ASKPASS_SCRIPT}"
cat > "${ASKPASS_SCRIPT}" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  *Username*) printf '%s\n' "x-access-token" ;;
  *Password*) printf '%s\n' "${GH_PUSH_TOKEN}" ;;
  *) printf '\n' ;;
esac
EOF

export GH_PUSH_TOKEN
export GIT_ASKPASS="${ASKPASS_SCRIPT}"
export GIT_TERMINAL_PROMPT=0

git -c credential.helper= push "${REMOTE_URL}" HEAD:main
echo "github-profile-sync: pushed updated telemetry (${COMMIT_SUMMARY}) to main."
