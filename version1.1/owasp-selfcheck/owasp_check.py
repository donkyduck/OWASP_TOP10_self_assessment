#!/usr/bin/env python3
"""
SkillMap OWASP Top 10 self-check
================================

Runs free scanners on your code and groups every finding under the OWASP Top 10:2025
category it belongs to (with the 2021 category, OWASP API Security Top 10:2023 and
OWASP LLM Top 10:2025 tags where they apply), then adds the manual checks for your team
that no scanner can do.

    python3 owasp_check.py .                         # uses .owasp-check.json or the 'base' profile
    python3 owasp_check.py . --profile p5-portfolio  # pick your team's profile
    python3 owasp_check.py . --changed-since origin/main   # only new findings vs main (fast, for MRs)
    python3 owasp_check.py --list-profiles

Scanners (each is optional; a missing one is reported as a coverage gap):
    semgrep   code (SAST)              A01 A02 A04 A05 A07 A08 A09 A10 + custom SkillMap rules
    gitleaks  secrets and Thai IDs     A07 / A04 (PDPA)
    trivy     vulnerable dependencies  A03
    checkov   infrastructure as code   A02 / A04 / A09
    zap       running app (optional)   all, with --target-url

A scanner that is not installed is run through Docker when Docker is available.
Python 3.8+ standard library only. Exit code 1 when findings at or above --fail-on exist.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional
from xml.sax.saxutils import escape as xml_escape

HERE = Path(__file__).resolve().parent
RULES_DIR = HERE / "rules"
CONFIG_DIR = HERE / "config"
VERSION = "1.1.0"

# --------------------------------------------------------------------------------------
# OWASP taxonomy
# --------------------------------------------------------------------------------------
TOP10_2025 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
# 2021 category -> 2025 category
MAP_2021_TO_2025 = {
    "A01": "A01", "A02": "A04", "A03": "A05", "A04": "A06", "A05": "A02",
    "A06": "A03", "A07": "A07", "A08": "A08", "A09": "A09", "A10": "A01",
}
TOP10_2021 = {
    "A01": "Broken Access Control", "A02": "Cryptographic Failures", "A03": "Injection",
    "A04": "Insecure Design", "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures", "A10": "Server-Side Request Forgery",
}
MAP_2025_TO_2021 = {"A01": "A01", "A02": "A05", "A03": "A06", "A04": "A02", "A05": "A03",
                    "A06": "A04", "A07": "A07", "A08": "A08", "A09": "A09", "A10": "A04"}

# CWE -> 2025 category, used when a finding carries a CWE but no OWASP tag.
_CWE_GROUPS = {
    "A01": "22 23 35 59 200 201 219 264 275 276 284 285 352 359 377 402 425 441 497 538 540 548 "
           "552 566 601 639 651 668 706 862 863 913 918 922 1275",
    "A02": "2 11 13 15 16 260 315 489 520 526 537 541 547 611 614 756 776 942 1004 1032 1174",
    "A03": "937 1035 1104 1329 1357 1395",
    "A04": "261 296 310 311 312 319 321 322 323 324 325 326 327 328 329 330 331 335 336 337 338 340 "
           "347 523 720 757 759 760 780 818 916",
    "A05": "20 74 75 77 78 79 80 83 87 88 89 90 91 93 94 95 96 97 98 99 113 116 138 184 470 471 564 "
           "610 643 644 652 917 1336 1427",
    "A06": "73 183 213 235 256 257 266 269 280 313 316 419 430 434 444 451 472 501 522 525 539 579 "
           "598 602 642 646 650 653 656 657 770 799 807 840 841 927 1021 1173",
    "A07": "255 259 287 288 290 294 295 297 300 302 304 306 307 346 384 521 613 620 640 798 940 1216",
    "A08": "345 353 426 494 502 565 784 829 830 915",
    "A09": "117 223 532 778",
    "A10": "209 248 252 390 391 396 397 460 476 636 703 754 755",
}
CWE_TO_2025 = {int(c): cat for cat, cwes in _CWE_GROUPS.items() for c in cwes.split()}

SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

def _load_versions() -> Dict[str, str]:
    v = json.loads((CONFIG_DIR / "versions.json").read_text(encoding="utf-8"))
    return {k: os.environ.get(f"OWASP_{k.upper()}_VERSION", v[k]) for k in v if not k.startswith("_")}


VERSIONS = _load_versions()
# Pinned to the same versions as the GitLab CI template (config/versions.json), never :latest.
DOCKER_IMAGES = {
    "semgrep": f"semgrep/semgrep:{VERSIONS['semgrep']}",
    "gitleaks": f"zricethezav/gitleaks:v{VERSIONS['gitleaks']}",
    "trivy": f"aquasec/trivy:{VERSIONS['trivy']}",
    "checkov": f"bridgecrew/checkov:{VERSIONS['checkov']}",
    "zap": f"ghcr.io/zaproxy/zaproxy:{VERSIONS['zap']}",
}
# Images whose entrypoint is not the tool itself: the command name must lead the arguments.
DOCKER_NEEDS_COMMAND = {"semgrep": "semgrep"}

# Test code and local-only files: excluded from code (Semgrep) findings by default, because the
# pilot showed most false positives there. Secrets and Thai IDs are still scanned everywhere.
TEST_AND_LOCAL_GLOBS = [
    "test", "tests", "__tests__", "spec", "e2e", "cypress", "testdata", "fixtures", "mocks", "__mocks__",
    "src/test", "*.test.*", "*.spec.*", "*_test.py", "test_*.py", "*_test.go", "*Test.java", "*Tests.java",
    "*IT.java", "conftest.py", "docker-compose.override.yml", "docker-compose.local.yml",
    "*.local.*", "local", "scripts/dev", "dev-scripts",
]

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "target",
             ".owasp-check", "__pycache__", ".terraform", "coverage", ".next"}


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
def log(msg: str) -> None:
    print(f"[owasp-check] {msg}", file=sys.stderr, flush=True)


def category_from_owasp_tags(tags) -> Optional[str]:
    """Return a 2025 category id from strings like 'A01:2021 - Broken Access Control'."""
    if not tags:
        return None
    if isinstance(tags, str):
        tags = [tags]
    found_2025 = found_2021 = None
    for t in tags:
        m = re.match(r"\s*(A\d{2})\s*:\s*(\d{4})", str(t))
        if not m:
            continue
        cat, year = m.group(1), m.group(2)
        if year == "2025" and cat in TOP10_2025:
            found_2025 = found_2025 or cat
        elif year in ("2021", "2017") and cat in MAP_2021_TO_2025:
            found_2021 = found_2021 or MAP_2021_TO_2025[cat]
    return found_2025 or found_2021


def category_from_cwes(cwes) -> Optional[str]:
    if not cwes:
        return None
    if isinstance(cwes, (str, int)):
        cwes = [cwes]
    for c in cwes:
        m = re.search(r"(\d+)", str(c))
        if m and int(m.group(1)) in CWE_TO_2025:
            return CWE_TO_2025[int(m.group(1))]
    return None


def thai_id_checksum_ok(raw: str) -> bool:
    d = re.sub(r"\D", "", raw or "")
    if len(d) != 13:
        return False
    total = sum(int(d[i]) * (13 - i) for i in range(12))
    return (11 - total % 11) % 10 == int(d[12])


def redact(s: str, keep: int = 4) -> str:
    s = s or ""
    if len(s) <= keep:
        return "*" * len(s)
    return s[:keep] + "*" * min(12, len(s) - keep)


def fingerprint(tool: str, rule: str, path: str, anchor: str) -> str:
    norm = re.sub(r"\s+", " ", anchor or "").strip()
    return hashlib.sha1(f"{tool}|{rule}|{path}|{norm}".encode()).hexdigest()[:16]


def norm_sev(s: str) -> str:
    s = (s or "").strip().lower()
    return {"error": "high", "warning": "medium", "info": "low", "note": "low",
            "moderate": "medium", "unknown": "medium", "negligible": "info",
            "informational": "info"}.get(s, s if s in SEV_ORDER else "medium")


class Finding(dict):
    """A normalised finding. Keys: tool, rule, title, severity, category, category_2021,
    api, llm, cwe, path, line, message, fix, fingerprint."""


def make_finding(tool, rule, title, severity, category, path, line, message,
                 cwe=None, api=None, llm=None, fix=None, anchor=None, extra=None) -> Finding:
    cat = category or "A06"
    f = Finding(
        tool=tool, rule=rule, title=title.strip() if title else rule, severity=norm_sev(severity),
        category=cat, category_2021=MAP_2025_TO_2021.get(cat), api=api, llm=llm,
        cwe=cwe if isinstance(cwe, list) else ([cwe] if cwe else []),
        path=path, line=line, message=(message or "").strip(), fix=fix,
    )
    f["fingerprint"] = fingerprint(tool, rule, path or "", anchor if anchor is not None else str(line))
    if extra:
        f.update(extra)
    return f


# --------------------------------------------------------------------------------------
# Tool runner (local binary first, then Docker)
# --------------------------------------------------------------------------------------
class Runner:
    def __init__(self, src: Path, work: Path, use_docker: bool):
        self.src, self.work, self.use_docker = src, work, use_docker
        self.docker = shutil.which("docker") if use_docker else None
        if self.docker:
            try:  # docker CLI present but daemon not running (common on laptops)
                ok = subprocess.run([self.docker, "info", "--format", "{{.ServerVersion}}"],
                                    capture_output=True, text=True, timeout=10).returncode == 0
            except Exception:
                ok = False
            if not ok:
                log("Docker is installed but not running; scanners missing locally will be skipped")
                self.docker = None
        # When this tool is vendored inside the scanned repo, keep its own rules and the
        # deliberately vulnerable sample out of the results.
        try:
            self.tool_rel = HERE.relative_to(src).as_posix() if HERE != src else None
        except ValueError:
            self.tool_rel = None

    def mode(self, tool: str, binary: Optional[str] = None) -> Optional[str]:
        if tool != "zap" and shutil.which(binary or tool):
            return "local"
        if self.docker:
            return "docker"
        return None

    def run(self, tool: str, args: List[str], mode: str, binary: Optional[str] = None,
            extra_docker: Optional[List[str]] = None, timeout: int = 1800,
            env: Optional[dict] = None) -> subprocess.CompletedProcess:
        """args may contain {SRC}, {WORK} and {RULES}; they are rewritten for Docker mounts."""
        if mode == "local":
            m = {"{SRC}": str(self.src), "{WORK}": str(self.work), "{RULES}": str(RULES_DIR)}
            cmd = [binary or tool] + [_sub(a, m) for a in args]
        else:
            m = {"{SRC}": "/src", "{WORK}": "/work", "{RULES}": "/rules"}
            # Semgrep's --baseline-commit creates a git worktree under .git, so it needs a writable mount.
            src_mode = "rw" if tool == "semgrep" else "ro"
            cmd = [self.docker, "run", "--rm",
                   "-v", f"{self.src}:/src:{src_mode}", "-v", f"{self.work}:/work",
                   "-v", f"{RULES_DIR}:/rules:ro", "-w", "/src"]
            if hasattr(os, "getuid"):
                cmd += ["-u", f"{os.getuid()}:{os.getgid()}"]
            # Running as the host user (not root): give the tool a writable HOME for its caches.
            cmd += ["-e", "HOME=/tmp",
                    # the repo is owned by another uid inside the container: let git read it
                    "-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory",
                    "-e", "GIT_CONFIG_VALUE_0=*"]
            for k, v in (env or {}).items():
                cmd += ["-e", f"{k}={v}"]
            cmd += (extra_docker or []) + [DOCKER_IMAGES[tool]]
            if tool in DOCKER_NEEDS_COMMAND:
                cmd.append(DOCKER_NEEDS_COMMAND[tool])
            cmd += [_sub(a, m) for a in args]
        log(f"running {tool} ({mode})")
        full_env = dict(os.environ, **(env or {}))
        # Inside a git hook, git exports a relative GIT_INDEX_FILE. Semgrep's baseline mode runs git
        # from other folders, where that path is wrong and the diff silently comes back empty.
        full_env.pop("GIT_INDEX_FILE", None)
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              env=full_env, errors="replace", cwd=str(self.src))


def _sub(a: str, m: Dict[str, str]) -> str:
    for k, v in m.items():
        a = a.replace(k, v)
    return a


# --------------------------------------------------------------------------------------
# Scanners
# --------------------------------------------------------------------------------------
def detect_stack(src: Path) -> Dict[str, bool]:
    exts, names = set(), set()
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and Path(root, d).resolve() != HERE]
        for f in files:
            names.add(f)
            exts.add(Path(f).suffix.lower())
        if len(names) > 20000:
            break
    return {
        "python": ".py" in exts,
        "javascript": bool(exts & {".js", ".jsx", ".mjs", ".cjs"}),
        "typescript": bool(exts & {".ts", ".tsx"}),
        "java": bool(exts & {".java", ".kt"}),
        "go": ".go" in exts,
        "csharp": ".cs" in exts,
        "php": ".php" in exts,
        "iac": bool(exts & {".tf", ".bicep"}) or any(
            n == "Dockerfile" or n.startswith("Dockerfile.") or n.endswith((".template.yaml", ".template.json"))
            or n in ("serverless.yml", "docker-compose.yml", "cdk.json", "Chart.yaml", ".gitlab-ci.yml")
            for n in names),
    }


def scan_semgrep(r: Runner, profile: dict, stack: dict, args, status: dict) -> List[Finding]:
    mode = r.mode("semgrep")
    if not mode:
        status["semgrep"] = "SKIPPED: not installed (pip install semgrep) and no Docker"
        return []
    local = [f"{{RULES}}/semgrep/{f}" for f in profile["rules"]]
    registry: List[str] = []
    if not args.offline:
        registry = list(profile["registry"])
        lang_packs = {"python": "p/python", "javascript": "p/javascript", "typescript": "p/typescript",
                      "java": "p/java", "go": "p/golang", "csharp": "p/csharp", "php": "p/php"}
        registry += [p for k, p in lang_packs.items() if stack.get(k)]
        registry = list(dict.fromkeys(registry))

    def build(configs):
        a = ["scan", "--json", "--output", "{WORK}/semgrep.json", "--metrics=off",
             "--disable-version-check", "--timeout", "30", "--max-target-bytes", "2000000"]
        for c in configs:
            a += ["--config", c]
        for d in sorted(SKIP_DIRS):
            a += ["--exclude", d]
        if r.tool_rel:
            a += ["--exclude", r.tool_rel]
        for g in args.code_excludes:
            a += ["--exclude", g]
        if args.changed_since:
            a += ["--baseline-commit", args.changed_since]
        # Target "." with the repo as working dir: Semgrep's --baseline-commit runs git in the
        # current directory and silently scans nothing when given an absolute path from elsewhere.
        return a + ["."]

    env = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"}
    out = r.work / "semgrep.json"
    # Semgrep's built-in ignore list skips test folders. For --include-tests, give it a minimal
    # .semgrepignore for this run only (removed afterwards; an existing one is left untouched).
    temp_ignore = None
    if args.include_tests and not (r.src / ".semgrepignore").exists():
        temp_ignore = r.src / ".semgrepignore"
        try:
            temp_ignore.write_text("# temporary, written by owasp_check.py --include-tests\n"
                                   + "\n".join(f"{d}/" for d in sorted(SKIP_DIRS)) + "\n", encoding="utf-8")
        except OSError:
            temp_ignore = None
    configs = local + registry
    proc = r.run("semgrep", build(configs), mode, env=env)
    if registry and (not out.exists() or _semgrep_registry_failed(out)):
        # Registry unreachable (proxy / air-gapped CI): retry with the bundled rules only.
        log("Semgrep Registry unreachable, retrying with the bundled SkillMap rules only")
        out.unlink(missing_ok=True)
        configs = local
        proc = r.run("semgrep", build(configs), mode, env=env)
        status["semgrep (note)"] = "Semgrep Registry unreachable: bundled SkillMap rules only. Use network for full coverage."
    if temp_ignore:
        temp_ignore.unlink(missing_ok=True)
    if not out.exists():
        status["semgrep"] = f"FAILED (exit {proc.returncode}): {proc.stderr.strip()[-400:]}"
        return []
    data = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
    errs = [e for e in data.get("errors", []) if e.get("level") == "error"]
    status["semgrep"] = f"OK ({mode}, {len(configs)} rule sets" + (f", {len(errs)} parse errors" if errs else "") + ")"
    findings = []
    for res in data.get("results", []):
        ex = res.get("extra", {})
        md = ex.get("metadata", {}) or {}
        cwe = md.get("cwe") or []
        cat = category_from_owasp_tags(md.get("owasp")) or category_from_cwes(cwe)
        rule = res.get("check_id", "")
        short = rule.split(".")[-1]
        sev = ex.get("severity", "WARNING")
        if str(md.get("impact", "")).upper() == "HIGH" and sev == "WARNING":
            sev = "high"
        path = _rel(res.get("path", ""), r.src)
        findings.append(make_finding(
            "semgrep", short, short.replace("-", " "), sev, cat, path,
            res.get("start", {}).get("line"), ex.get("message", ""), cwe=cwe,
            api=md.get("owasp-api"), llm=md.get("owasp-llm"), fix=ex.get("fix"),
            anchor=ex.get("lines") if ex.get("lines") and ex.get("lines") != "requires login" else None,
            extra={"confidence": md.get("confidence")}))
    return findings


def _semgrep_registry_failed(out: Path) -> bool:
    try:
        d = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
    except json.JSONDecodeError:
        return True
    return not d.get("results") and any("semgrep.dev" in str(e.get("message", "")) or
                                        "registry" in str(e.get("message", "")).lower()
                                        for e in d.get("errors", []))


def scan_gitleaks(r: Runner, args, status: dict) -> List[Finding]:
    mode = r.mode("gitleaks")
    if not mode:
        status["gitleaks"] = "SKIPPED: not installed (https://github.com/gitleaks/gitleaks) and no Docker"
        return []
    # Raw report holds unredacted matches so Thai IDs can be checksum-validated. It stays in a
    # private temp dir and is deleted right after parsing; only redacted values reach the reports.
    tmp = Path(tempfile.mkdtemp(prefix="owaspchk-gl-", dir=r.work))
    raw = tmp / "gitleaks-raw.json"
    rel_raw = raw.relative_to(r.work).as_posix()
    if args.git_history and (r.src / ".git").exists():
        a = ["git", "{SRC}"]
    else:
        a = ["dir", "{SRC}"]
    a += ["--config", "{RULES}/gitleaks/skillmap-gitleaks.toml", "--report-format", "json",
          "--report-path", "{WORK}/" + rel_raw, "--exit-code", "0", "--no-banner", "--log-level", "error"]
    proc = r.run("gitleaks", a, mode)
    if not raw.exists():
        # gitleaks < 8.19 has no 'dir'/'git' subcommands
        legacy = ["detect", "--source", "{SRC}"] + ([] if args.git_history else ["--no-git"]) + a[2:]
        proc = r.run("gitleaks", legacy, mode)
    if not raw.exists():
        status["gitleaks"] = f"FAILED (exit {proc.returncode}): {proc.stderr.strip()[-400:]}"
        shutil.rmtree(tmp, ignore_errors=True)
        return []
    try:
        data = json.loads(raw.read_text(encoding="utf-8", errors="replace") or "[]")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    findings, dropped = [], 0
    for g in data or []:
        rid = g.get("RuleID", "")
        secret = g.get("Secret", "") or g.get("Match", "")
        if r.tool_rel and _rel(g.get("File", ""), r.src).startswith(r.tool_rel + "/"):
            continue
        if rid == "skillmap-thai-national-id":
            if not thai_id_checksum_ok(secret):
                dropped += 1
                continue
            cat, cwe, title, sev = "A04", ["CWE-359"], "Thai national ID in source", "high"
            msg = ("A valid Thai national ID number is committed to the repository. This is personal data "
                   "under PDPA. Replace with synthetic IDs (fail the checksum on purpose) and purge it from "
                   "git history if it is real.")
        else:
            cat, cwe, title, sev = "A07", ["CWE-798"], g.get("Description") or rid, "high"
            msg = (f"Secret found ({rid}). Revoke/rotate it now, remove it from the code and history, and load "
                   "it from AWS Secrets Manager or a masked CI variable.")
        path = _rel(g.get("File", ""), r.src)
        if g.get("Commit"):
            msg += f" Commit {g['Commit'][:10]}."
        # No part of the secret is kept in any report (not even a prefix or a plain hash).
        anchor = f"{rid}|{g.get('StartLine')}|{g.get('Commit') or ''}"
        findings.append(make_finding("gitleaks", rid, title, sev, cat, path, g.get("StartLine"), msg,
                                     cwe=cwe, anchor=anchor,
                                     extra={"evidence": f"[hidden: {len(secret)} characters]"}))
    status["gitleaks"] = f"OK ({mode}" + (f", {dropped} non-ID 13-digit numbers ignored" if dropped else "") + ")"
    return findings


def scan_trivy(r: Runner, args, status: dict, include_misconfig: bool) -> List[Finding]:
    mode = r.mode("trivy")
    if not mode:
        status["trivy"] = "SKIPPED: not installed (https://trivy.dev) and no Docker"
        return []
    scanners = "vuln,misconfig" if include_misconfig else "vuln"
    a = ["fs", "--scanners", scanners, "--format", "json", "--output", "{WORK}/trivy.json",
         "--quiet", "--skip-dirs", "node_modules/.cache"]
    if r.tool_rel:
        a += ["--skip-dirs", r.tool_rel]
    a += ["{SRC}"]
    if args.offline:
        a[1:1] = ["--skip-db-update", "--offline-scan"]
    extra = []
    if mode == "docker":
        # The container runs as the host user, who cannot write /root/.cache: use a mounted cache
        # owned by that user at a path that does not depend on HOME.
        cache = Path.home() / ".cache" / "trivy"
        cache.mkdir(parents=True, exist_ok=True)
        extra = ["-v", f"{cache}:/trivy-cache", "-e", "TRIVY_CACHE_DIR=/trivy-cache"]
    proc = r.run("trivy", a, mode, extra_docker=extra)
    out = r.work / "trivy.json"
    if not out.exists():
        status["trivy"] = f"FAILED (exit {proc.returncode}): {proc.stderr.strip()[-400:]}"
        return []
    data = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
    findings = []
    for res in data.get("Results", []) or []:
        target = _rel(res.get("Target", ""), r.src)
        for v in res.get("Vulnerabilities", []) or []:
            fixed = v.get("FixedVersion")
            msg = (f"{v.get('PkgName')} {v.get('InstalledVersion')} has {v.get('VulnerabilityID')}: "
                   f"{(v.get('Title') or '').strip()}. "
                   + (f"Upgrade to {fixed}." if fixed else "No fixed version yet: assess exposure, add a dated exception or replace the package."))
            findings.append(make_finding(
                "trivy", v.get("VulnerabilityID", ""), f"{v.get('PkgName')} {v.get('VulnerabilityID')}",
                v.get("Severity", "medium"), "A03", target, None, msg,
                cwe=v.get("CweIDs") or [], anchor=f"{v.get('PkgName')}@{v.get('InstalledVersion')}",
                extra={"package": v.get("PkgName"), "installed": v.get("InstalledVersion"), "fixed": fixed}))
        for m in res.get("Misconfigurations", []) or []:
            if m.get("Status") == "PASS":
                continue
            findings.append(_iac_finding("trivy", m.get("ID") or m.get("AVDID", ""), m.get("Title", ""),
                                         m.get("Severity", "medium"), target,
                                         (m.get("CauseMetadata") or {}).get("StartLine"),
                                         f"{m.get('Message', '')} {m.get('Resolution', '')}".strip()))
    status["trivy"] = f"OK ({mode}{', misconfig' if include_misconfig else ''})"
    return findings


def scan_trivy_images(r: Runner, args, status: dict) -> List[Finding]:
    """Base-image and OS-package CVEs of built images (A03). Needs the image locally or a registry login."""
    mode = r.mode("trivy")
    if not mode:
        status["trivy image"] = "SKIPPED: trivy not installed and no Docker"
        return []
    findings = []
    for i, image in enumerate(args.image):
        out_name = f"trivy-image-{i}.json"
        a = ["image", "--scanners", "vuln", "--format", "json", "--output", "{WORK}/" + out_name, "--quiet"]
        if args.offline:
            a += ["--skip-db-update", "--offline-scan"]
        a.append(image)
        extra = []
        if mode == "docker":
            cache = Path.home() / ".cache" / "trivy"
            cache.mkdir(parents=True, exist_ok=True)
            extra = ["-v", f"{cache}:/trivy-cache", "-e", "TRIVY_CACHE_DIR=/trivy-cache",
                     "-v", "/var/run/docker.sock:/var/run/docker.sock"]
        proc = r.run("trivy", a, mode, extra_docker=extra)
        out = r.work / out_name
        if not out.exists():
            status["trivy image"] = f"FAILED on {image} (exit {proc.returncode}): {proc.stderr.strip()[-300:]}"
            return findings
        data = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
        for res in data.get("Results", []) or []:
            for v in res.get("Vulnerabilities", []) or []:
                fixed = v.get("FixedVersion")
                msg = (f"Image {image}: {v.get('PkgName')} {v.get('InstalledVersion')} has {v.get('VulnerabilityID')}: "
                       f"{(v.get('Title') or '').strip()}. "
                       + (f"Rebuild on a base image with {fixed} or later." if fixed else "No fix yet: consider a slimmer or distroless base image."))
                findings.append(make_finding(
                    "trivy", v.get("VulnerabilityID", ""), f"{image}: {v.get('PkgName')} {v.get('VulnerabilityID')}",
                    v.get("Severity", "medium"), "A03", f"image:{image}", None, msg,
                    cwe=v.get("CweIDs") or [], anchor=f"{image}|{v.get('PkgName')}@{v.get('InstalledVersion')}"))
    status["trivy image"] = f"OK ({mode}, {len(args.image)} image(s))"
    return findings


def _iac_finding(tool, rid, title, sev, path, line, msg):
    t = (title or "").lower()
    cat = "A02"
    if any(k in t for k in ("encrypt", "kms", "tls", "ssl", "https", "cmk")):
        cat = "A04"
    elif any(k in t for k in ("log", "trail", "monitor", "flow log", "audit")):
        cat = "A09"
    elif any(k in t for k in ("public", "iam", "privilege", "policy", "wildcard", "\"*\"", "root", "admin")):
        cat = "A01"
    elif any(k in t for k in ("image tag", "latest", "pinned", "digest", "integrity", "signature")):
        cat = "A08"
    if not sev or str(sev).lower() in ("medium", "unknown", "none"):
        # Checkov OSS has no severities: raise the ones that expose data directly.
        if any(k in t for k in ("publicly accessible", "public read", "public write", "public access",
                                "0.0.0.0", "storage_encrypted", "is encrypted", "hardcoded", "secret")):
            sev = "high"
    return make_finding(tool, rid, title or rid, sev or "medium", cat, path, line, msg, anchor=f"{rid}|{line}")


def scan_checkov(r: Runner, args, status: dict) -> List[Finding]:
    mode = r.mode("checkov")
    if not mode:
        status["checkov"] = "SKIPPED: not installed (pip install checkov) and no Docker"
        return []
    a = ["-d", "{SRC}", "-o", "json", "--quiet", "--compact", "--soft-fail",
         "--skip-path", "node_modules", "--skip-path", ".owasp-check", "--skip-path", "vendor"]
    if r.tool_rel:
        a += ["--skip-path", r.tool_rel]
    if args.offline:
        a += ["--skip-download"]
    proc = r.run("checkov", a, mode, env={"BC_SKIP_MAPPING": "TRUE", "CHECKOV_RUN_SCA_PACKAGE_SCAN_V2": "false"})
    txt = proc.stdout.strip()
    if not txt:
        status["checkov"] = f"FAILED (exit {proc.returncode}): {proc.stderr.strip()[-400:]}"
        return []
    try:
        data = json.loads(txt)
    except json.JSONDecodeError:
        start = txt.find("[") if txt.find("[") != -1 and (txt.find("{") == -1 or txt.find("[") < txt.find("{")) else txt.find("{")
        try:
            data = json.loads(txt[start:])
        except Exception:
            status["checkov"] = "FAILED: could not parse output"
            return []
    reports = data if isinstance(data, list) else [data]
    findings = []
    for rep in reports:
        for c in (rep.get("results", {}) or {}).get("failed_checks", []) or []:
            lines = c.get("file_line_range") or [None]
            path = _rel(c.get("file_path") or c.get("repo_file_path") or "", r.src)
            msg = f"{c.get('check_name')} (resource {c.get('resource')})."
            if c.get("guideline"):
                msg += f" Guide: {c['guideline']}"
            findings.append(_iac_finding("checkov", c.get("check_id", ""), c.get("check_name", ""),
                                         c.get("severity") or "medium", path, lines[0], msg))
    status["checkov"] = f"OK ({mode})"
    return findings


def scan_zap(r: Runner, args, status: dict) -> List[Finding]:
    if not args.target_url:
        status["zap"] = "not run (pass --target-url https://dev.skillmap... to scan a running app)"
        return []
    if not r.docker:
        status["zap"] = "SKIPPED: needs Docker"
        return []
    extra = ["-v", f"{r.work}:/zap/wrk:rw"]
    if re.search(r"//(localhost|127\.0\.0\.1)", args.target_url) and sys.platform.startswith("linux"):
        extra += ["--network", "host"]
    target = re.sub(r"//(localhost|127\.0\.0\.1)", "//host.docker.internal", args.target_url) \
        if not sys.platform.startswith("linux") else args.target_url
    cmd_args = ["zap-baseline.py", "-t", target, "-J", "zap.json", "-I"]
    proc = r.run("zap", cmd_args, "docker", extra_docker=extra, timeout=3600)
    out = r.work / "zap.json"
    if not out.exists():
        status["zap"] = f"FAILED (exit {proc.returncode}): {proc.stderr.strip()[-300:]}"
        return []
    data = json.loads(out.read_text(encoding="utf-8", errors="replace") or "{}")
    risk = {"3": "high", "2": "medium", "1": "low", "0": "info"}
    findings = []
    for site in data.get("site", []) or []:
        for al in site.get("alerts", []) or []:
            cwe = al.get("cweid")
            inst = (al.get("instances") or [{}])[0]
            cat = category_from_cwes([cwe]) if cwe and cwe != "-1" else "A02"
            msg = re.sub(r"<[^>]+>", "", (al.get("desc") or "")).strip()
            sol = re.sub(r"<[^>]+>", "", (al.get("solution") or "")).strip()
            findings.append(make_finding("zap", f"zap-{al.get('pluginid')}", al.get("name", ""),
                                         risk.get(str(al.get("riskcode")), "medium"), cat,
                                         inst.get("uri", args.target_url), None,
                                         f"{msg} Fix: {sol}"[:800], cwe=[f"CWE-{cwe}"] if cwe else [],
                                         anchor=str(al.get("pluginid"))))
    status["zap"] = "OK (docker, baseline/passive)"
    return findings


def _rel(p: str, src: Path) -> str:
    """Make a scanner path relative to the scanned folder (works for local and Docker runs)."""
    p = (p or "").replace("\\", "/")
    if p.startswith("/src/"):
        return p[5:]
    if (src / p.lstrip("/")).exists():
        return p.lstrip("/")
    for cand in (Path(p), Path.cwd() / p.lstrip("/")):
        try:
            return cand.resolve().relative_to(src).as_posix()
        except (ValueError, OSError):
            continue
    return p.lstrip("/")


# --------------------------------------------------------------------------------------
# Config, profiles, suppressions
# --------------------------------------------------------------------------------------
def load_profiles() -> dict:
    return json.loads((CONFIG_DIR / "profiles.json").read_text(encoding="utf-8"))


def resolve_profile(names: str, profiles: dict) -> dict:
    merged = {"name": names, "description": [], "rules": [], "registry": [], "manual_tags": [], "domains": []}
    for name in [n.strip() for n in names.split(",") if n.strip()]:
        if name not in profiles or name.startswith("_"):
            raise SystemExit(f"Unknown profile '{name}'. Run with --list-profiles.")
        chain, cur = [], name
        while cur:
            chain.insert(0, profiles[cur])
            cur = profiles[cur].get("extends")
        for p in chain:
            for k in ("rules", "registry", "manual_tags", "domains"):
                merged[k] += [x for x in p.get(k, []) if x not in merged[k]]
        merged["description"].append(profiles[name].get("description", name))
    merged["description"] = "; ".join(merged["description"])
    return merged


def load_repo_config(src: Path) -> dict:
    f = src / ".owasp-check.json"
    if f.exists():
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise SystemExit(f".owasp-check.json is not valid JSON: {e}")
    return {}


MAX_SUPPRESSION_DAYS = 90          # usage policy: an accepted risk is reviewed at least every 90 days
UNSUPPRESSIBLE_TOOLS = {"gitleaks"}  # usage policy: secrets and Thai IDs are rotated/removed, never accepted


def apply_suppressions(findings: List[Finding], cfg: dict, full_run: bool = True) -> List[dict]:
    """Suppression entries: {fingerprint | rule [+ path], reason, owner, expires: YYYY-MM-DD}.
    Enforces the usage policy: reason, owner and an expiry no more than 90 days ahead are required,
    and secrets / Thai national IDs can never be suppressed."""
    today = dt.date.today()
    notes = []
    for s in cfg.get("ignore", []) or []:
        missing = [k for k in ("reason", "owner", "expires") if not s.get(k)]
        if missing:
            notes.append({"entry": s, "problem": f"not applied: missing {', '.join(missing)} (policy needs reason, owner and expires)"})
            continue
        if not (s.get("fingerprint") or s.get("rule")):
            notes.append({"entry": s, "problem": "not applied: needs a 'fingerprint' or a 'rule'"})
            continue
        try:
            exp = dt.date.fromisoformat(s["expires"])
        except ValueError:
            notes.append({"entry": s, "problem": "not applied: bad 'expires' date, use YYYY-MM-DD"})
            continue
        if (exp - today).days > MAX_SUPPRESSION_DAYS:
            notes.append({"entry": s, "problem": f"not applied: 'expires' is more than {MAX_SUPPRESSION_DAYS} days ahead (policy limit)"})
            continue
        expired = exp < today
        hits = blocked = 0
        for f in findings:
            if s.get("fingerprint") and s["fingerprint"] != f["fingerprint"]:
                continue
            if s.get("rule") and s["rule"] != f["rule"]:
                continue
            if s.get("path") and not re.search(s["path"], f.get("path") or ""):
                continue
            if f["tool"] in UNSUPPRESSIBLE_TOOLS:
                blocked += 1
                continue
            hits += 1
            if expired:
                f["suppression_expired"] = s.get("expires")
            else:
                f["suppressed"] = {"reason": s["reason"], "owner": s.get("owner"), "expires": s.get("expires")}
        if blocked:
            notes.append({"entry": s, "problem": f"not applied to {blocked} secret/Thai-ID finding(s): policy says rotate or remove, never accept"})
        if expired:
            notes.append({"entry": s, "problem": f"expired on {s['expires']}: findings are active again"})
        elif hits == 0 and not blocked and full_run:
            notes.append({"entry": s, "problem": "matches nothing any more: remove it"})
    return notes


# --------------------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------------------
def manual_checks_for(profile: dict) -> List[dict]:
    checks = json.loads((CONFIG_DIR / "manual-checks.json").read_text(encoding="utf-8"))
    tags = set(profile["manual_tags"])
    return [c for c in checks if "all" in c["tags"] or tags & set(c["tags"])]


def summarise(findings: List[Finding]) -> dict:
    active = [f for f in findings if not f.get("suppressed")]
    by_cat = {c: {s: 0 for s in SEV_ORDER} for c in TOP10_2025}
    for f in active:
        by_cat[f["category"]][f["severity"]] += 1
    return {"total": len(active), "suppressed": len(findings) - len(active), "by_category": by_cat,
            "by_severity": {s: sum(1 for f in active if f["severity"] == s) for s in SEV_ORDER}}


def write_markdown(path: Path, meta: dict, findings: List[Finding], summ: dict, manual: List[dict],
                   status: dict, notes: List[dict]) -> None:
    L = []
    L.append(f"# OWASP Top 10 self-check: {meta['project']}")
    L.append("")
    L.append(f"Profile **{meta['profile']}** ({meta['profile_description']}) · {meta['time']} · "
             f"commit `{meta.get('commit') or 'n/a'}` · gate: fail on **{meta['fail_on']}** and above")
    L.append("")
    verdict = "FAIL" if meta["gate_failed"] else "PASS"
    L.append(f"**Result: {verdict}.** {summ['total']} open findings "
             f"({', '.join(f'{v} {k}' for k, v in summ['by_severity'].items() if v) or 'none'})"
             + (f", {summ['suppressed']} suppressed" if summ["suppressed"] else "") + ".")
    if meta.get("changed_since"):
        L.append(f"Only findings new since `{meta['changed_since']}` are shown for code (Semgrep).")
    L.append(f"Code findings excluded from: {meta['code_excluded']}. Secrets are scanned in every file.")
    if not meta.get("require_all"):
        L.append("**Warning:** run with --allow-skipped, so a PASS does not prove every scanner ran.")
    L.append("")
    L.append("## Scanner coverage")
    L.append("")
    L.append("| Scanner | Status |")
    L.append("|---|---|")
    for k, v in status.items():
        L.append(f"| {k} | {v} |")
    L.append("")
    L.append("## Summary by OWASP Top 10:2025")
    L.append("")
    L.append("| 2025 | Category | 2021 | Critical | High | Medium | Low | Info | Manual checks |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for c, name in TOP10_2025.items():
        b = summ["by_category"][c]
        mc = sum(1 for m in manual if m["category"] == c)
        L.append(f"| {c} | {name} | {MAP_2025_TO_2021[c]} | {b['critical']} | {b['high']} | {b['medium']} "
                 f"| {b['low']} | {b['info']} | {mc} |")
    L.append("")
    L.append("## Findings")
    active = sorted([f for f in findings if not f.get("suppressed")],
                    key=lambda f: (f["category"], -SEV_ORDER[f["severity"]], f.get("path") or ""))
    if not active:
        L.append("")
        L.append("No open scanner findings. Scanners cannot prove access control or design are right: "
                 "do the manual checks below.")
    cur = None
    for f in active:
        if f["category"] != cur:
            cur = f["category"]
            L.append("")
            L.append(f"### {cur} {TOP10_2025[cur]}")
            L.append("")
        loc = f"{f.get('path') or ''}" + (f":{f['line']}" if f.get("line") else "")
        tags = " ".join(t for t in [f.get("api") and f"`{f['api'].split(' - ')[0]}`",
                                    f.get("llm") and f"`{f['llm'].split(' - ')[0]}`"] if t)
        L.append(f"- **[{f['severity'].upper()}] {f['title']}** · `{loc}` · {f['tool']} {tags}".rstrip())
        L.append(f"  {f['message']}")
        if f.get("evidence"):
            L.append(f"  Value: {f['evidence']}")
        if f.get("suppression_expired"):
            L.append(f"  Suppression expired {f['suppression_expired']}.")
        L.append(f"  Fingerprint `{f['fingerprint']}`")
    sup = [f for f in findings if f.get("suppressed")]
    if sup:
        L.append("")
        L.append("## Suppressed (accepted risk)")
        L.append("")
        for f in sup:
            s = f["suppressed"]
            L.append(f"- {f['category']} {f['title']} · `{f.get('path')}` · {s['reason']} "
                     f"(owner {s.get('owner') or '?'}, until {s.get('expires') or 'no date'})")
    if notes:
        L.append("")
        L.append("## Suppression file problems")
        L.append("")
        for n in notes:
            L.append(f"- {n['problem']}: `{json.dumps(n['entry'], ensure_ascii=False)}`")
    L.append("")
    L.append("## Manual checks for your team")
    L.append("")
    L.append("Scanners miss most access-control and design flaws. Tick these in your merge request.")
    cur = None
    for m in manual:
        if m["category"] != cur:
            cur = m["category"]
            L.append("")
            L.append(f"### {cur} {TOP10_2025[cur]}")
            L.append("")
        ref = f" _({m['ref']})_" if m.get("ref") else ""
        L.append(f"- [ ] **{m['id']}** {m['check']}{ref}")
        L.append(f"  How to verify: {m['how_to_verify']}")
    L.append("")
    path.write_text("\n".join(L) + "\n", encoding="utf-8")


def write_junit(path: Path, findings: List[Finding], fail_on: str) -> None:
    """One test case per OWASP category so GitLab MR widgets show which category failed."""
    thr = SEV_ORDER.get(fail_on, 99)
    cases, failures = [], 0
    for c, name in TOP10_2025.items():
        fs = [f for f in findings if f["category"] == c and not f.get("suppressed")]
        gating = [f for f in fs if SEV_ORDER[f["severity"]] >= thr]
        body = ""
        if gating:
            failures += 1
            txt = "\n".join(f"[{f['severity']}] {f['title']} {f.get('path')}:{f.get('line') or ''} - {f['message']}"
                            for f in gating)
            body = f'<failure message="{len(gating)} finding(s) at or above {fail_on}">{xml_escape(txt)}</failure>'
        elif fs:
            body = f"<system-out>{xml_escape(str(len(fs)) + ' finding(s) below the gate')}</system-out>"
        cases.append(f'<testcase classname="OWASP-Top10-2025" name="{c} {xml_escape(name)}">{body}</testcase>')
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n'
           f'<testsuite name="owasp-top10-selfcheck" tests="{len(cases)}" failures="{failures}">'
           + "".join(cases) + "</testsuite>\n")
    path.write_text(xml, encoding="utf-8")


def write_html(path: Path, md_path: Path, meta: dict) -> None:
    """Small standalone HTML view of the Markdown report (no external assets)."""
    md = md_path.read_text(encoding="utf-8")
    out, in_list, in_table = [], False, False
    for line in md.splitlines():
        esc = html.escape(line)
        esc = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", esc)
        esc = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)
        esc = re.sub(r"_\((.+?)\)_", r"<i>(\1)</i>", esc)
        if line.startswith("|"):
            if re.match(r"^\|[-| ]+\|$", line):
                continue
            cells = [c.strip() for c in esc.strip("|").split("|")]
            tag = "th" if not in_table else "td"
            if not in_table:
                out.append("<table>")
                in_table = True
            out.append("<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if line.startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            item = esc[2:].replace("[ ] ", '<input type="checkbox"> ')
            cls = ""
            m = re.search(r"\[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]", item)
            if m:
                cls = f' class="sev-{m.group(1).lower()}"'
            out.append(f"<li{cls}>{item}")
            continue
        if line.startswith("  ") and in_list:
            out.append(f"<div class='sub'>{esc.strip()}</div>")
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        if line.startswith("### "):
            out.append(f"<h3>{esc[4:]}</h3>")
        elif line.startswith("## "):
            out.append(f"<h2>{esc[3:]}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{esc[2:]}</h1>")
        elif line.strip():
            out.append(f"<p>{esc}</p>")
    if in_list:
        out.append("</ul>")
    if in_table:
        out.append("</table>")
    css = """body{font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:24px auto;padding:0 16px;color:#1d2330}
h1{font-size:22px}h2{font-size:18px;margin-top:28px;border-bottom:1px solid #dde}h3{font-size:15px;margin-top:18px}
table{border-collapse:collapse;margin:8px 0}td,th{border:1px solid #dde;padding:4px 8px;text-align:left}
th{background:#f3f4f8}code{background:#f3f4f8;padding:1px 4px;border-radius:3px;font-size:12px}
li{margin:6px 0}.sub{color:#444;margin-left:4px}.sev-critical b,.sev-high b{color:#b42318}
.sev-medium b{color:#b54708}.sev-low b{color:#175cd3}"""
    path.write_text(f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>OWASP self-check · "
                    f"{html.escape(meta['project'])}</title><style>{css}</style></head><body>"
                    + "\n".join(out) + "</body></html>\n", encoding="utf-8")


def checklist_markdown(profiles: dict) -> str:
    checks = json.loads((CONFIG_DIR / "manual-checks.json").read_text(encoding="utf-8"))
    L = ["# SkillMap developer checklist: OWASP Top 10:2025", "",
         "Generated from `config/manual-checks.json`. The self-check report shows the subset for your profile.",
         "Tags say which teams each item applies to (`all` = everyone).",
         "Usage conditions (when to run, what blocks a merge, exceptions): see `USAGE-POLICY-TH.md`.",
         "Every item that applies to your profile is ticked in the merge request description; the reviewer checks them.", ""]
    team_tags = {k: set(v.get("manual_tags", [])) for k, v in profiles.items() if not k.startswith("_")}
    for c, name in TOP10_2025.items():
        L += [f"## {c}:2025 {name} (2021: {MAP_2025_TO_2021[c]} {TOP10_2021[MAP_2025_TO_2021[c]]})", ""]
        for m in [m for m in checks if m["category"] == c]:
            teams = sorted(k for k, t in team_tags.items() if k not in ("base", "all") and
                           ("all" in m["tags"] or t & set(m["tags"])))
            ref = f" _({m['ref']})_" if m.get("ref") else ""
            L.append(f"- [ ] **{m['id']}** {m['check']}{ref}")
            L.append(f"  - How to verify: {m['how_to_verify']}")
            L.append(f"  - Teams: {'all' if 'all' in m['tags'] else ', '.join(teams)}")
        L.append("")
    return "\n".join(L)


# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------
def git(src: Path, *a) -> Optional[str]:
    try:
        return subprocess.run(["git", "-C", str(src), *a], capture_output=True, text=True,
                              timeout=20).stdout.strip() or None
    except Exception:
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SkillMap OWASP Top 10 self-check for developers",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("path", nargs="?", default=".", help="project folder to scan (default: .)")
    ap.add_argument("-p", "--profile", help="team profile(s), comma separated, e.g. p2-learner or p6-ai-advisory,frontend")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"],
                    help="exit 1 if open findings at or above this severity (default: high)")
    ap.add_argument("--only", help="run only these scanners: semgrep,gitleaks,trivy,checkov,zap")
    ap.add_argument("--changed-since", metavar="GIT_REF", help="Semgrep reports only findings new since this ref (e.g. origin/main)")
    ap.add_argument("--git-history", action="store_true", help="gitleaks scans all commits, not just the working tree")
    ap.add_argument("--target-url", help="also run an OWASP ZAP baseline (passive) scan on a running dev/staging URL")
    ap.add_argument("--offline", action="store_true", help="no network: bundled rules only, no registry/DB downloads")
    ap.add_argument("--no-docker", action="store_true", help="never fall back to Docker images")
    ap.add_argument("--require-all", action="store_true", default=True,
                    help="(default) the gate fails if a scanner that should run was skipped or failed")
    ap.add_argument("--allow-skipped", dest="require_all", action="store_false",
                    help="let the gate PASS even if a scanner was skipped (the report still says so)")
    ap.add_argument("--include-tests", action="store_true",
                    help="also report code findings in test and local-only files (excluded by default)")
    ap.add_argument("--image", action="append", metavar="IMAGE",
                    help="also scan a built container image (base image + OS packages) with Trivy; repeatable")
    ap.add_argument("--out", help="report folder (default: <path>/.owasp-check)")
    ap.add_argument("--list-profiles", action="store_true")
    ap.add_argument("--checklist-md", metavar="FILE", help="write the full developer checklist as Markdown and exit")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)

    profiles = load_profiles()
    if args.list_profiles:
        for k, v in profiles.items():
            if not k.startswith("_"):
                print(f"{k:20} {v.get('description', '')}")
        return 0
    if args.checklist_md:
        Path(args.checklist_md).write_text(checklist_markdown(profiles), encoding="utf-8")
        log(f"wrote {args.checklist_md}")
        return 0

    src = Path(args.path).resolve()
    if not src.is_dir():
        raise SystemExit(f"{src} is not a folder")
    cfg = load_repo_config(src)
    profile = resolve_profile(args.profile or cfg.get("profile", "base"), profiles)
    fail_on = args.fail_on or cfg.get("fail_on", "high")
    out = Path(args.out).resolve() if args.out else src / ".owasp-check"
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="raw-", dir=out))
    only = set((args.only or cfg.get("only") or "semgrep,gitleaks,trivy,checkov,zap").replace(" ", "").split(","))

    args.include_tests = args.include_tests or bool(cfg.get("include_tests"))
    args.code_excludes = ([] if args.include_tests else list(TEST_AND_LOCAL_GLOBS)) + list(cfg.get("exclude_paths", []))
    args.image = (args.image or []) + list(cfg.get("images", []))
    stack = detect_stack(src)
    log(f"profile {profile['name']} · stack: {', '.join(k for k, v in stack.items() if v) or 'unknown'}")
    runner = Runner(src, work, use_docker=not args.no_docker)
    status: Dict[str, str] = {}
    findings: List[Finding] = []
    try:
        if "semgrep" in only:
            findings += scan_semgrep(runner, profile, stack, args, status)
        if "gitleaks" in only:
            findings += scan_gitleaks(runner, args, status)
        checkov_ran = False
        if "checkov" in only:
            if stack["iac"]:
                findings += scan_checkov(runner, args, status)
                checkov_ran = status.get("checkov", "").startswith("OK")
            else:
                status["checkov"] = "not needed (no Terraform/Dockerfile/CloudFormation/K8s files)"
        if "trivy" in only:
            findings += scan_trivy(runner, args, status, include_misconfig=stack["iac"] and not checkov_ran)
        if "trivy" in only and args.image:
            findings += scan_trivy_images(runner, args, status)
        if "zap" in only:
            findings += scan_zap(runner, args, status)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    # de-duplicate (same tool/rule/location)
    seen, uniq = set(), []
    for f in findings:
        if f["fingerprint"] not in seen:
            seen.add(f["fingerprint"])
            uniq.append(f)
    findings = uniq
    notes = apply_suppressions(findings, cfg, full_run=not (args.only or args.changed_since))
    summ = summarise(findings)
    thr = SEV_ORDER.get(fail_on, 99)
    gate_failed = any(SEV_ORDER[f["severity"]] >= thr for f in findings if not f.get("suppressed"))
    skipped = [k for k, v in status.items() if v.startswith(("SKIPPED", "FAILED"))]
    if args.require_all and skipped:
        gate_failed = True

    meta = {"tool": "skillmap-owasp-selfcheck", "version": VERSION, "project": src.name,
            "profile": profile["name"], "profile_description": profile["description"],
            "domains": profile["domains"], "time": dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z"),
            "commit": git(src, "rev-parse", "--short", "HEAD"), "branch": git(src, "rev-parse", "--abbrev-ref", "HEAD"),
            "fail_on": fail_on, "gate_failed": gate_failed, "changed_since": args.changed_since,
            "stack": [k for k, v in stack.items() if v], "scanners": status,
            "code_excluded": "none" if args.include_tests else "test and local-only files (use --include-tests to scan them)",
            "require_all": args.require_all, "scanner_versions": VERSIONS}
    manual = manual_checks_for(profile)
    (out / "report.json").write_text(json.dumps(
        {"meta": meta, "summary": summ, "findings": findings, "manual_checks": manual,
         "suppression_notes": notes, "taxonomy": {"top10_2025": TOP10_2025, "top10_2021": TOP10_2021}},
        indent=2, ensure_ascii=False), encoding="utf-8")
    write_markdown(out / "report.md", meta, findings, summ, manual, status, notes)
    write_junit(out / "junit.xml", findings, fail_on)
    write_html(out / "report.html", out / "report.md", meta)
    gi = out / ".gitignore"
    if not gi.exists():
        gi.write_text("*\n", encoding="utf-8")

    # console summary
    print()
    print(f"OWASP Top 10:2025 self-check · {src.name} · profile {profile['name']}")
    print("-" * 72)
    for c, name in TOP10_2025.items():
        b = summ["by_category"][c]
        n = sum(b.values())
        mark = "!!" if any(b[s] for s in SEV_ORDER if SEV_ORDER[s] >= thr) else ("..") if n else "ok"
        detail = ", ".join(f"{v} {k}" for k, v in b.items() if v)
        print(f" {mark} {c} {name:42} {detail}")
    print("-" * 72)
    for k, v in status.items():
        print(f" {k:9} {v}")
    print("-" * 72)
    print(f" {summ['total']} open finding(s), {summ['suppressed']} suppressed, "
          f"{len(manual)} manual checks for this profile")
    print(f" Report: {out / 'report.md'}  (also report.html, report.json, junit.xml)")
    print(f" Gate (fail on {fail_on}+): {'FAIL' if gate_failed else 'PASS'}"
          + (f"  [skipped scanners: {', '.join(skipped)}]" if skipped else ""))
    return 1 if gate_failed else 0


if __name__ == "__main__":
    sys.exit(main())
