# SkillMap OWASP Top 10 self-check

One command each developer runs on their own service before opening a merge request. It runs free
scanners, sorts every finding under the **OWASP Top 10:2025** category it belongs to (with the 2021
category, **OWASP API Security Top 10:2023** and **OWASP LLM Top 10:2025** tags where they apply), and
adds the manual checks for your team that no scanner can do. The same command runs in GitLab CI.

```
./owasp-check.sh . --profile p5-portfolio
```

```
OWASP Top 10:2025 self-check · portfolio-service · profile p5-portfolio
------------------------------------------------------------------------
 .. A01 Broken Access Control                      4 medium
 ok A02 Security Misconfiguration
 !! A03 Software Supply Chain Failures             2 high
 ...
 Report: .owasp-check/report.md  (also report.html, report.json, junit.xml)
 Gate (fail on high+): FAIL
```

## Usage conditions (summary)

The full policy, in Thai, is in [USAGE-POLICY-TH.md](USAGE-POLICY-TH.md). In short:

- **Dev stage only.** Run it locally and through the pre-commit hook; GitLab CI re-runs it on every merge
  request and after every merge to `main`, plus a weekly schedule. Staging DAST, Bedrock red-teaming,
  pentests and AWS runtime checks are separate and still required.
- **Blocks a merge:** any secret or real Thai national ID, any critical or high finding, and any scanner that
  was skipped or failed in CI. Medium findings need a fix or a ticket with a due date.
- **Fix times for findings already on `main`:** secrets rotated within 24 hours, critical 7 days, high 30
  days, medium 90 days.
- **Exceptions:** `--no-verify` only for WIP on your own branch. `nosemgrep` needs a reason the reviewer
  accepts. An `ignore` entry needs `reason`, `owner` and `expires` at most 90 days ahead, approved by the team
  lead and the security champion. The script rejects entries that break these rules, and it never lets a
  secret be suppressed.
- Do not loosen `OWASP_FAIL_ON`, disable the job or set `allow_failure` without the security team.

## 1. Set up (once, about 5 minutes)

You need Python 3.8+ and either the scanners or Docker.

| Option | Command |
|---|---|
| Install the scanners | `./install-tools.sh` (semgrep, checkov via pip; gitleaks, trivy via brew or release download) |
| Use Docker instead | Nothing to install: any missing scanner runs from its official image |
| Windows | `pip install semgrep checkov`, `winget install gitleaks trivy` (or use WSL / Docker Desktop), then `.\owasp-check.ps1` |

Put this folder in your repo at `tools/owasp-selfcheck/` (or keep one shared clone and point to it), then copy
`.owasp-check.example.json` to your repo root as `.owasp-check.json` and set your profile.

## 2. Pick your profile

Each profile turns on the rules and manual checks for what that team builds. Combine with commas
(`-p p6-ai-advisory,frontend`).

| Profile | Team | Extra focus |
|---|---|---|
| `p1-identity` | P1 Identity & Access | Keycloak realm/client settings, ThaiID brokering, token verification, roles |
| `p2-learner` | P2 Learner | BOLA on learner ids, PII in logs, consent records |
| `p3-competency` | P3 Competency | BOLA, event input validation |
| `p4-recommendation` | P4 Recommendation | BOLA, sensitive attributes in ML features |
| `p5-portfolio` | P5 Portfolio | BOLA, presigned URL expiry, file path traversal, share-link revocation |
| `p6-ai-advisory` | P6 AI Advisory | Bedrock Guardrails, prompt injection, model output handling, excessive agency |
| `p7-data-governance` | P7 Data Governance | Fail-closed consent checks, PII handling |
| `p8-labour-market` | P8 Labour Market | Batch/data integrity |
| `p9-platform` | P9 Platform & Integration | Terraform/Docker/CI config (Checkov), gateway auth, events |
| `frontend` | Web front end | XSS, token storage, OAuth flow |
| `all` | Security team / nightly | Everything |

`./owasp-check.sh --list-profiles` shows the list. Profiles live in `config/profiles.json`.

## 3. Run it

| When | Command |
|---|---|
| Before an MR (fast, only what you changed) | `./owasp-check.sh . --changed-since origin/main` |
| Full check of the service | `./owasp-check.sh .` |
| Secrets in all past commits too | `./owasp-check.sh . --git-history` |
| Against the running dev app (passive ZAP) | `./owasp-check.sh . --target-url https://dev.example` |
| No internet (bundled rules only) | `./owasp-check.sh . --offline` |
| Also scan the built image (base image CVEs) | `./owasp-check.sh . --image registry.example/p2-learner:1.4.0` |
| Include test and local-only files | `./owasp-check.sh . --include-tests` |
| Block bad commits automatically | `cp tools/owasp-selfcheck/hooks/pre-commit .git/hooks/ && chmod +x .git/hooks/pre-commit` |

Exit code is 1 when there is an open finding at or above `--fail-on` (default `high`), **or when a scanner
that should have run was skipped or failed** (since v1.1; `--allow-skipped` turns that off and the report
then warns that a PASS does not prove every scanner ran).

Code findings (Semgrep) in test and local-only files (`tests/`, `*.spec.*`, `src/test/`, `docker-compose.local.yml`,
`*.local.*`, ...) are left out by default; secrets and Thai IDs are still scanned in every file. Add more paths
with `"exclude_paths"` in `.owasp-check.json`, and list images to scan with `"images"`.
Reports go to `.owasp-check/` (it git-ignores itself): `report.html` to read, `report.md` to paste in the
MR, `report.json` for tooling, `junit.xml` for the GitLab test widget.

## 4. What is checked

| OWASP Top 10:2025 | Automated by | SkillMap-specific rules (in `rules/`) |
|---|---|---|
| A01 Broken Access Control | Semgrep, Checkov | BOLA heuristics for Express, NestJS, FastAPI/Flask, Spring; mass assignment; presigned URL expiry; SSRF; path traversal; LLM excessive agency |
| A02 Security Misconfiguration | Semgrep, Checkov/Trivy, ZAP | CORS any-origin + credentials; debug mode; IaC (public S3/RDS, open SGs, Dockerfile) |
| A03 Software Supply Chain Failures | Trivy | Known CVEs in npm, pip, Maven, Go, etc. lock files |
| A04 Cryptographic Failures | Semgrep, gitleaks, Checkov | TLS checks off; MD5/SHA-1; weak random for tokens/OTP; **real Thai national IDs in code** (checksum validated) |
| A05 Injection | Semgrep, ZAP | SQL/command injection; XSS; **learner text in the Bedrock system prompt**; **model output into eval/SQL/HTML** |
| A06 Insecure Design | Semgrep (partly) | Bedrock calls without Guardrails or token limits. Mostly manual checks |
| A07 Authentication Failures | Semgrep, gitleaks | `jwt.decode` without verify; missing issuer/audience; HS256/none; implicit flow; PKCE plain; tokens in localStorage; hard-coded secrets, Keycloak/ThaiID client secrets; **Keycloak realm exports** (sslRequired none, password grant on public clients, wildcard redirects, no PKCE, long tokens, trustEmail, brute-force off) and Keycloak containers (start-dev, bootstrap admin password) |
| A08 Software or Data Integrity Failures | Semgrep, Checkov | Unsafe deserialisation (pickle, yaml.load, Java); unpinned images |
| A09 Security Logging and Alerting Failures | Semgrep, Checkov | National ID, tokens, email, phone or the whole request in logs |
| A10 Mishandling of Exceptional Conditions | Semgrep | Stack traces to clients; swallowed exceptions; **auth/consent checks that fail open** |

When the Semgrep Registry is reachable the script also runs `p/owasp-top-ten`, `p/secrets` and the
language packs for what it finds in your repo (Python, JS/TS, Java, Go, C#, PHP). Behind a proxy that blocks
semgrep.dev it falls back to the bundled rules and says so in the report.

### What scanners cannot tell you

Access control and design are where SkillMap's top risks sit (BOLA across P2/P5/P6, the ThaiID/Keycloak
flow, prompt injection), and scanners only catch the obvious cases. Every report ends with the
**manual checks for your profile**, each with a "how to verify" step. The full list is in
`checklists/DEVELOPER-CHECKLIST.md`. Tick them in the MR description.

## 5. False positives and accepted risk

The BOLA rules are heuristics: they flag a lookup by URL id in a handler that never touches the caller's
identity. If your ownership check lives in middleware the rule cannot see:

- one line: add `// nosemgrep: skillmap-bola-express-lookup-without-caller` with a short reason, or
- in `.owasp-check.json`, add an `ignore` entry with the finding's `fingerprint` (shown in the report),
  a `reason`, an `owner` and an `expires` date no more than 90 days ahead. Entries missing any of these,
  or that try to suppress a secret, are not applied and are listed in the report; expired entries make
  the finding active again.

## 6. GitLab CI

```yaml
include:
  - project: 'skillmap/security/owasp-selfcheck'
    file: 'ci/owasp-selfcheck.gitlab-ci.yml'
variables:
  OWASP_PROFILE: "p2-learner"
```

Merge requests get only new findings (Semgrep baseline against the target branch) plus secrets,
dependencies and IaC; the default branch gets a full scan including git history. One JUnit test per
OWASP category shows in the MR widget. Tool versions are pinned in the template.

## 7. Try it on the sample

`sample-vulnerable/` holds small Node, Python, Java, React and Terraform files that each break one rule
(all data is fake). `./owasp-check.sh sample-vulnerable -p all` should report findings in every category.
`examples/sample-report.html` is the output.

## Files

```
CHANGELOG.md              what changed in each version
USAGE-POLICY-TH.md        when it must run, what blocks a merge, exceptions, what it does not cover (Thai)
owasp_check.py            the runner (Python standard library only)
owasp-check.sh / .ps1     wrappers for macOS/Linux and Windows
install-tools.sh          installs semgrep, gitleaks, trivy, checkov
config/profiles.json      team profiles
config/manual-checks.json manual checks (source of the checklist)
rules/semgrep/*.yml       SkillMap rules: access control, auth, Keycloak, consent, Bedrock/LLM, data/logging/errors, offline core
config/versions.json      pinned scanner versions (Docker fallback and CI)
rules/gitleaks/*.toml     secrets + Thai national ID + Keycloak/ThaiID/DB credentials
ci/                       GitLab CI template
hooks/pre-commit          git hook
checklists/               developer checklist (Markdown)
```

## Known gaps (from the P1/P4 pilot)

| Gap | Status in v1.1 | What to do meanwhile |
|---|---|---|
| Keycloak realm configuration | Covered **only when the realm is exported to the repo** (`realm-export.json` or the Terraform keycloak provider) | Export each realm to the repo; settings changed only in the admin console are invisible |
| Vulnerabilities in base images | `--image` (or `"images"` in `.owasp-check.json`) runs `trivy image` on a built image | Run it in CI after the image build job |
| Some BOLA patterns | Rules catch lookups by URL id in a handler that never reads the caller. They miss checks done in another layer, ids taken from the body or query, GraphQL resolvers and batch endpoints | Keep the A01-01 manual test (user A's token, user B's id) for every endpoint |
| PDPA consent | New heuristic rules flag Bedrock calls and share links in functions that never mention consent (LOW confidence) | The manual consent checks (A06-03, A01-04) stay required |

## Limits

- Semgrep OSS taint tracking works inside one function. Data that flows through helpers across files may be
  missed; the manual checks cover the rest.
- The ZAP run is the passive baseline. It does not log in or attack the app; run authenticated active scans
  in the security team's pentest window.
- Checkov's free edition has no severities; the script rates public exposure, missing encryption and
  hard-coded secrets as high and the rest as medium.
