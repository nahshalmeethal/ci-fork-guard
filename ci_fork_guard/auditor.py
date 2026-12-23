"""Core auditor. Read-only, stdlib only, never executes scanned code."""
from __future__ import annotations
import json, re
from dataclasses import dataclass, asdict
from pathlib import Path

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_POINTS = {"info": 1, "low": 4, "medium": 10, "high": 22, "critical": 40}

FORK_TRIGGERS = ("pull_request_target", "workflow_run")
CHATOPS_TRIGGERS = ("issue_comment", "pull_request_review", "pull_request_review_comment")
INSTALL_RE = re.compile(r"\b(npm\s+(ci|install|run)|yarn(\s+install|\s+run)?|pnpm\s+(install|run)|pip3?\s+install|poetry\s+install|make\b|cargo\s+(build|test|run)|go\s+(build|test|run)|gradle|mvn\b|bundle\s+install|composer\s+install|python3?\s+setup\.py|bash\s+\S+\.sh|sh\s+\S+\.sh|\./\S+\.sh)\b")
SECRET_RE = re.compile(r"secrets\.([A-Za-z0-9_]+)")
HEAD_RE = re.compile(r"(pull_request\.head|head\.sha|head\.ref|head_branch|head_sha|github\.event\.workflow_run\.head)")
UNPINNED_RE = re.compile(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([^\s#]+)")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
INJECTION_RE = re.compile(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|discussion)\.(title|body|head\.ref|head\.label)")
CURL_PIPE_RE = re.compile(r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(bash|sh)\b")
DANGEROUS_DIFF_FILES = {
    "package.json": "npm install/build scripts (preinstall/postinstall/prepare) run automatically in CI and preview builds",
    "package-lock.json": "lockfile changes can pull new install scripts into CI",
    "pyproject.toml": "Python build backend/hooks run during pip install in CI",
    "setup.py": "setup.py executes arbitrary code during pip install",
    "setup.cfg": "setup.cfg can change build behaviour",
    "Makefile": "make targets run in CI with whatever secrets are in env",
    "vercel.json": "Vercel preview build command runs on fork PRs",
    "netlify.toml": "Netlify deploy-preview build command runs on fork PRs",
    "Dockerfile": "Docker build steps run in CI/preview environments",
    ".github/workflows": "workflow changes alter what runs with secrets",
}

@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    file: str
    line: int
    evidence: str
    fix: str
    def to_dict(self): return asdict(self)

def _lines(text): return text.splitlines()

def _trigger_of(text):
    triggers = []
    for t in ("pull_request_target", "workflow_run", "pull_request", "push", "release", "schedule", "workflow_dispatch",
              "issue_comment", "pull_request_review", "pull_request_review_comment"):
        if re.search(rf"(^|\s|\[|,){t}(\s|:|,|\]|$)", text, re.M):
            triggers.append(t)
    return triggers

def audit_workflow(path: Path, root: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    lines = _lines(text)
    triggers = _trigger_of(text)
    fork_privileged = any(t in triggers for t in FORK_TRIGGERS)
    has_secrets = bool(SECRET_RE.search(text))
    findings: list[Finding] = []

    def add(rule, sev, title, idx, fix):
        findings.append(Finding(rule, sev, title, rel, idx + 1,
                                lines[idx].strip()[:160] if idx < len(lines) else "", fix))

    for i, line in enumerate(lines):
        low = line.lower()
        # CFG001 privileged trigger checks out fork/PR-head code
        if fork_privileged and HEAD_RE.search(line) and ("ref" in low or "checkout" in low or "sha" in low):
            add("CFG001", "critical",
                "Privileged trigger (pull_request_target/workflow_run) checks out fork PR-head code",
                i, "Never check out PR-head code in a privileged workflow. Split jobs: unprivileged pull_request job builds/tests fork code with no secrets; a separate workflow_run job only reads artifacts/metadata and never executes fork code.")
        # CFG003 secrets + install/build execution
        if SECRET_RE.search(line) and INSTALL_RE.search(text):
            sev = "critical" if fork_privileged else "high"
            add("CFG003", sev,
                "Secrets in environment while install/build scripts can run",
                i, "Scope secrets to the exact step that needs them, after install/build of untrusted code. Better: build fork code with zero secrets, deploy from a trusted branch/tag only.")
        # CFG004 unpinned actions
        m = UNPINNED_RE.search(line)
        if m and not SHA_RE.match(m.group(2)):
            sev = "high" if m.group(2) in ("main", "master", "latest", "HEAD") else "medium"
            add("CFG004", sev, f"Action {m.group(1)}@{m.group(2)} is not pinned to a full commit SHA",
                i, "Pin actions to a full 40-character commit SHA (uses: owner/action@<sha> # vX.Y.Z) so a moved tag cannot inject code into your CI.")
        # CFG005 artifacts across trust boundary
        if "upload-artifact" in low and fork_privileged:
            add("CFG005", "high", "Artifact uploaded from a privileged fork-triggered workflow",
                i, "Treat artifacts from fork runs as untrusted. Do not execute or deploy them in a later privileged job without verification.")
        if "download-artifact" in low and "workflow_run" in triggers:
            add("CFG005", "high", "workflow_run job downloads artifacts produced by another (possibly fork) run",
                i, "Never run code/binaries from downloaded fork artifacts with secrets present. Inspect metadata only, or rebuild from a trusted ref.")
        # CFG006 broad permissions
        if re.search(r"permissions:\s*write-all", low) or (fork_privileged and re.search(r"(contents|pull-requests|actions|packages):\s*write", low)):
            add("CFG006", "high", "Broad write permissions in a workflow that can be triggered by forks",
                i, "Set top-level permissions: contents: read and grant write only to the specific job/step that needs it, never in fork-triggered jobs.")
        # CFG007 curl | bash
        if CURL_PIPE_RE.search(line):
            add("CFG007", "high", "Remote script piped straight into a shell in CI",
                i, "Download, pin by hash/version, review, then run. Never pipe the internet into bash where secrets live.")
        # CFG009 persist-credentials with fork code
        if "persist-credentials: true" in low and fork_privileged:
            add("CFG009", "medium", "Checkout persists git credentials alongside fork code",
                i, "Set persist-credentials: false on checkouts in fork-triggered workflows so fork code cannot read the token from .git/config.")
        # CFG010 script injection
        if INJECTION_RE.search(line) and "run:" in "\n".join(lines[max(0,i-8):i+1]):
            add("CFG010", "high", "Untrusted event text interpolated directly into a run: shell command",
                i, "Pass event values through env: variables and quote them; never inline ${{ github.event...title/body }} into shell.")
        # CFG011 self-hosted runner + PR
        if "self-hosted" in low and any(t in triggers for t in ("pull_request", "pull_request_target")):
            add("CFG011", "critical", "Self-hosted runner can execute fork PR code",
                i, "Never run fork PRs on self-hosted runners. Use GitHub-hosted ephemeral runners for PRs, or require maintainer approval + isolated disposable runners.")
        # CFG015 OIDC id-token minting in fork-triggered workflow
        if re.search(r"id-token:\s*write", low) and any(t in triggers for t in ("pull_request", "pull_request_target", "workflow_run")):
            add("CFG015", "critical" if fork_privileged else "high",
                "OIDC id-token: write in a fork-triggered workflow (cloud credential minting)",
                i, "Fork code that can request an OIDC token can exchange it for cloud credentials. Grant id-token: write only in trusted-branch/tag deploy jobs, never in jobs a fork PR can trigger; scope cloud trust policies to exact repo+ref+environment.")
        # CFG012 cache in privileged workflow
        if "actions/cache" in low and fork_privileged:
            add("CFG012", "medium", "Cache used in privileged fork-triggered workflow (cache-poisoning path)",
                i, "Do not restore caches written by fork runs into privileged jobs. Scope cache keys by trust level or disable cache for fork triggers.")
    # CFG002 privileged trigger + any install/build at all (even without explicit head checkout line)
    if fork_privileged and INSTALL_RE.search(text) and not any(f.rule == "CFG001" for f in findings):
        idx = next((i for i, l in enumerate(lines) if INSTALL_RE.search(l)), 0)
        add("CFG002", "high",
            "Privileged fork trigger runs install/build commands",
            idx, "pull_request_target/workflow_run run in the base-repo context with secrets. Do not install dependencies or run build scripts from the PR there; move that to a plain pull_request job with no secrets.")
    # CFG016 ChatOps-style privileged trigger running PR-head / install code.
    # issue_comment / pull_request_review(_comment) run in the base-repo
    # context with secrets (like pull_request_target), so checking out the
    # PR head or installing/building there is the same pwn-request class.
    if any(t in triggers for t in CHATOPS_TRIGGERS):
        head_idx = next((i for i, l in enumerate(lines)
                         if HEAD_RE.search(l) and ("ref" in l.lower() or "checkout" in l.lower() or "sha" in l.lower())), None)
        install_idx = next((i for i, l in enumerate(lines) if INSTALL_RE.search(l)), None)
        if head_idx is not None or install_idx is not None:
            add("CFG016", "critical" if head_idx is not None else "high",
                "ChatOps trigger (issue_comment/pull_request_review) runs PR-head or install/build code with base-repo secrets",
                head_idx if head_idx is not None else install_idx,
                "issue_comment and pull_request_review(_comment) workflows run in the base-repo context with secrets. Never check out PR-head code or run install/build commands there; keep ChatOps jobs to commenting/labelling, and build fork code in a plain pull_request job with no secrets.")
    # CFG008 secrets available but no permissions block at all in privileged workflow
    if fork_privileged and has_secrets and "permissions:" not in text:
        add("CFG008", "medium", "Privileged workflow uses secrets with no explicit permissions block",
            0, "Add permissions: contents: read at the top and elevate only where required.")
    return findings

def audit_preview_configs(root: Path) -> list[Finding]:
    findings = []
    for name, label in (("vercel.json", "Vercel"), ("netlify.toml", "Netlify")):
        p = root / name
        if not p.exists(): continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for i, line in enumerate(text.splitlines()):
            if re.search(r"(buildCommand|command)\s*[:=]", line) and re.search(r"(curl|wget|bash|sh\s|node\s+\S+\.js|python)", line):
                findings.append(Finding("CFG013", "medium",
                    f"{label} preview build command runs custom scripts on fork PRs",
                    name, i + 1, line.strip()[:160],
                    "Preview builds execute fork code. Keep production secrets out of preview environments; use preview-scoped, low-privilege keys only."))
            if re.search(r"(SECRET|TOKEN|PRIVATE|PASSWORD)", line):
                findings.append(Finding("CFG013", "high",
                    f"{label} config references secret-like env for previews",
                    name, i + 1, line.strip()[:160],
                    "Remove production secrets from preview scope. Fork preview builds must be treated as attacker-controlled."))
    return findings

def audit_diff(changed_files: list[str], root: Path, has_fork_workflow: bool) -> list[Finding]:
    findings = []
    for cf in changed_files:
        base = Path(cf).name
        key = cf if cf.startswith(".github/workflows") else base
        reason = DANGEROUS_DIFF_FILES.get(key) or DANGEROUS_DIFF_FILES.get(base)
        if reason:
            sev = "critical" if has_fork_workflow else "high"
            findings.append(Finding("CFG014", sev,
                f"PR changes {cf} — {reason}",
                cf, 0, cf,
                "Review this diff line-by-line before CI/preview runs. Changing install/build scripts is enough to steal CI secrets — no workflow edit needed."))
    return findings

def load_allowlist(root: Path) -> set[str]:
    cfg = root / ".ci-fork-guard.toml"
    allowed = set()
    if cfg.exists():
        for m in re.finditer(r'"(CFG\d+)(?::([^"]+))?"', cfg.read_text(encoding="utf-8", errors="ignore")):
            allowed.add(m.group(1) + (":" + m.group(2) if m.group(2) else ""))
    return allowed

def scan(root: Path, changed_files: list[str] | None = None) -> dict:
    root = root.resolve()
    wf_dir = root / ".github" / "workflows"
    workflows = sorted([*wf_dir.glob("*.yml"), *wf_dir.glob("*.yaml")]) if wf_dir.exists() else []
    findings: list[Finding] = []
    has_fork = False
    for wf in workflows:
        if any(t in _trigger_of(wf.read_text(encoding="utf-8", errors="ignore")) for t in FORK_TRIGGERS):
            has_fork = True
        findings += audit_workflow(wf, root)
    findings += audit_preview_configs(root)
    if changed_files:
        findings += audit_diff(changed_files, root, has_fork)
    allowed = load_allowlist(root)
    kept, suppressed = [], 0
    for f in findings:
        if f.rule in allowed or f"{f.rule}:{f.file}" in allowed:
            suppressed += 1
        else:
            kept.append(f)
    # de-dupe identical rule+file+line
    seen, unique = set(), []
    for f in kept:
        k = (f.rule, f.file, f.line, f.title)
        if k not in seen:
            seen.add(k); unique.append(f)
    unique.sort(key=lambda f: -SEVERITY_ORDER[f.severity])
    score = min(100, sum(SEVERITY_POINTS[f.severity] for f in unique))
    counts = {s: sum(1 for f in unique if f.severity == s) for s in SEVERITY_ORDER}
    return {
        "tool": "ci-fork-guard", "version": "1.2.0", "root": str(root),
        "workflows_scanned": [str(w.relative_to(root)) for w in workflows],
        "risk_score": score,
        "risk_level": ("critical" if score >= 70 else "high" if score >= 40 else
                       "medium" if score >= 15 else "low" if score > 0 else "clean"),
        "counts": counts, "suppressed_by_allowlist": suppressed,
        "findings": [f.to_dict() for f in unique],
    }
