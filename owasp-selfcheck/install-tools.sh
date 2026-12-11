#!/usr/bin/env bash
# Installs the free scanners the self-check uses. Safe to re-run. Docker users can skip this:
# the script runs any missing scanner from its official Docker image.
set -euo pipefail
have() { command -v "$1" >/dev/null 2>&1; }
PIP="pip3"; have pipx && PIP="pipx"
if ! have semgrep; then echo "Installing semgrep";  $PIP install semgrep; fi
if ! have checkov; then echo "Installing checkov";  $PIP install checkov; fi
if have brew; then
  have gitleaks || brew install gitleaks
  have trivy    || brew install trivy
else
  if ! have gitleaks; then
    echo "Installing gitleaks to ~/.local/bin"
    mkdir -p ~/.local/bin
    V=8.24.2; OS=$(uname -s | tr A-Z a-z); ARCH=$(uname -m); [ "$ARCH" = "x86_64" ] && ARCH=x64; [ "$ARCH" = "aarch64" ] && ARCH=arm64
    curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${V}/gitleaks_${V}_${OS}_${ARCH}.tar.gz" | tar xz -C ~/.local/bin gitleaks
  fi
  if ! have trivy; then
    echo "Installing trivy to ~/.local/bin"
    curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b ~/.local/bin
  fi
fi
echo; for t in semgrep gitleaks trivy checkov docker; do printf "%-9s %s\n" "$t" "$(command -v $t || echo 'not found')"; done
echo "Make sure ~/.local/bin is on your PATH."
