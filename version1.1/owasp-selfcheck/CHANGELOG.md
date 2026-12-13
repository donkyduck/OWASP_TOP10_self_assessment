# Changelog

## 1.1.0 (2026-12-13) - fixes from the P1 / P4 pilot

Must-fix
- Docker fallback: Semgrep now runs (the image needs `semgrep` before the arguments); its repo mount is
  writable so `--changed-since` works in Docker; git inside containers trusts the mounted repo.
- Docker fallback: Trivy cache moved to `/trivy-cache` (mounted from `~/.cache/trivy`) so it works when the
  container runs as your own user instead of root. Every container gets `HOME=/tmp`.
- `--require-all` is now the default: the gate FAILS when a scanner that should run was skipped or failed.
  `--allow-skipped` turns it off, and the report then warns that PASS does not prove every scanner ran.

Should-fix
- Code findings in test and local-only files are excluded by default (`--include-tests` to scan them;
  `"exclude_paths"` in `.owasp-check.json` to add more). Secrets and Thai IDs are still scanned everywhere.
  gitleaks ignores credentials that point at localhost / compose hosts and placeholder values.
- Keycloak replaces Cognito / SAML / Verified Permissions in profiles, checklist and rule messages.
  New `skillmap-keycloak.yml`: realm-export checks (sslRequired none, password grant on public clients,
  implicit flow, wildcard redirect/web origins, public clients without PKCE, access tokens over 15 minutes,
  trustEmail on IdPs, brute-force off) and Keycloak container checks (start-dev, bootstrap admin password,
  hostname-strict off). New gitleaks rule for Keycloak client secrets.
- Scanner images pinned (no `:latest`) to the CI versions in `config/versions.json`.
- Reports never show any character of a secret (only its length).
- New: `--image` scans a built image with Trivy (base image CVEs). New consent rules
  (`skillmap-consent.yml`) flag Bedrock calls and share links in functions that never check P7 consent.
- README lists the remaining gaps (realm settings only from exports, BOLA patterns the rules miss).

## 1.0.x (2026-12-11)
- Pre-commit hook and `--changed-since` fix: Semgrep's baseline mode found nothing when given an absolute
  path or when run inside a git hook (relative GIT_INDEX_FILE). Hook output shows all ten categories.
- Usage policy (`USAGE-POLICY-TH.md`) and the 90-day / no-secret rules for exceptions.

## 1.0.0 (2026-12-09)
- First release.
