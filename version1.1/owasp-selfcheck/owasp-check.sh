#!/usr/bin/env bash
# SkillMap OWASP Top 10 self-check (macOS / Linux / WSL / Git Bash)
#   ./owasp-check.sh                      scan current folder with your .owasp-check.json profile
#   ./owasp-check.sh ../p2-learner-svc -p p2-learner
#   ./owasp-check.sh --list-profiles
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="$(command -v python3 || command -v python || true)"
[ -z "$PY" ] && { echo "Python 3.8+ is required" >&2; exit 2; }
exec "$PY" "$DIR/owasp_check.py" "$@"
