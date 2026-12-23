# 🛡️ CI Fork Guard

![Version](https://img.shields.io/badge/version-1.2.0-d4af37)
![Python](https://img.shields.io/badge/python-3.10%2B-black)
![Dependencies](https://img.shields.io/badge/dependencies-zero-d4af37)
![License](https://img.shields.io/badge/license-MIT-black)

> **Fork code and secrets must never be in the same job.**
> A local, read-only auditor that finds fork-PR CI / preview-build patterns
> that let attacker code steal your secrets — before a fork does.

## 📑 Table of Contents
- [About](#-about)
- [Features](#-features)
- [Tech Stack](#-tech-stack)
- [Architecture](#-architecture)
- [Security Design](#-security-design)
- [Installation](#-installation)
- [How It Works](#-how-it-works)
- [Usage](#-usage)
- [Project Structure](#-project-structure)
- [Future Enhancements](#-future-enhancements)
- [Changelog](#-changelog)

## 🔍 About
Public repos run CI on pull requests from forks. The dangerous setups:
`pull_request_target` / `workflow_run` jobs (which run in the **base repo
context, with secrets**) checking out and building **fork code**, and
Vercel/Netlify preview builds executing fork install/build scripts while
production secrets sit in the environment. Changing `package.json` or
`pyproject.toml` scripts is enough — no workflow edit needed.

Evidence:
- https://www.stepsecurity.io/blog/massimotest2028-pull-request-ci-attack
- https://corgea.com/research/massimotest2028-fork-pull-request-ci-preview-secret-theft-december-2026

CI Fork Guard scans **your own repo locally**, flags these patterns with a
plain-English fix for each, and never executes any of the code.

## ✨ Features
- 🔴 **16 rules (CFG001–CFG016)** — privileged-trigger head checkout, ChatOps
  (`issue_comment`/review) triggers running PR code, secrets
  + install/build, unpinned actions, artifact trust-boundary crossing,
  write-all permissions, `curl | bash`, script injection, self-hosted
  runners on PRs, cache poisoning, persisted credentials, preview secrets, OIDC `id-token: write` cloud-credential minting on fork triggers
- 🗺️ **Pipeline Map report** — Fork PR → CI/Preview → Secrets → Theft,
  danger nodes highlighted, black + gold cinematic dashboard
- 📊 **Risk score 0–100** with critical/high/medium/low counts
- 🔀 **PR-diff mode** — flags changed `package.json`, `pyproject.toml`,
  `setup.py`, `Makefile`, preview configs before CI runs them
- 📄 Human, **JSON**, and single-file **HTML** output
- 🚦 CI-ready exit codes (`--fail-on high`)
- 🙈 Allowlist config (`.ci-fork-guard.toml`) for accepted risks
- 🧪 Vulnerable + safe example repos included
- 🔒 Zero dependencies, 100% local, read-only

## 🧰 Tech Stack
- Python 3.10+ standard library only
- Static HTML/CSS report (no JavaScript, no external assets)

## 🏗️ Architecture
```
ci_fork_guard/
  auditor.py   # rules CFG001-CFG016, scoring, allowlist, diff mode
  report.py    # black+gold dashboard + pipeline-map HTML
  cli.py       # argument parsing, output, exit codes
examples/      # vulnerable/ and safe/ fixture repos
tests/         # unittest suite (27 tests)
```

## 🔐 Security Design
- **Read-only:** opens workflow/config files as text; never runs builds,
  installs, or scripts from the scanned repo
- **No network:** nothing is uploaded; secret *names* may appear in evidence
  lines, secret *values* are never read (they are not in your repo)
- **Defensive only:** built to audit your own repositories

## 📦 Installation
```bash
git clone https://github.com/nahshalmeethal/ci-fork-guard.git
cd ci-fork-guard
python3 -m ci_fork_guard --help
```
No dependencies to install.

## ⚙️ How It Works
1. Finds `.github/workflows/*.yml|yaml`, `vercel.json`, `netlify.toml`
2. Detects triggers (`pull_request_target`, `workflow_run`, …)
3. Applies 16 rules, escalating severity when a privileged fork trigger
   meets fork code + secrets
4. Scores risk, prints findings with fixes, exits non-zero for CI gating

## 🚀 Usage
```bash
# Scan your repo
python3 -m ci_fork_guard /path/to/repo

# JSON for tooling
python3 -m ci_fork_guard . --json

# Black+gold dashboard + pipeline map
python3 -m ci_fork_guard . --html report.html

# PR-diff mode: flag dangerous changed files
python3 -m ci_fork_guard . --changed package.json src/app.py
python3 -m ci_fork_guard . --diff-base origin/main

# Try the examples
python3 -m ci_fork_guard examples/vulnerable   # risk 100, exit 1
python3 -m ci_fork_guard examples/safe         # clean, exit 0
```

Allowlist accepted findings in `.ci-fork-guard.toml`:
```toml
allow = ["CFG004", "CFG013:vercel.json"]
```

## 📁 Project Structure
```
ci-fork-guard/
├── ci_fork_guard/   # auditor, report, cli
├── examples/        # vulnerable + safe fixtures
├── tests/           # 27 unittest tests
├── screenshots/     # dashboard screenshot + sample report
├── LICENSE          # MIT
└── README.md
```

## 🔮 Future Enhancements
- GitLab CI / CircleCI / Azure Pipelines rules
- Full YAML AST parsing for job-level secret scoping
- SARIF output for GitHub code scanning
- Auto-fix suggestions as diffs (opt-in, never applied silently)

## 📝 Changelog
### v1.2.0 — 2026-12-23
- New rule CFG016: ChatOps-style privileged triggers (`issue_comment`,
  `pull_request_review`, `pull_request_review_comment`) that check out
  PR-head code (critical) or run install/build commands (high) in the
  base-repo context with secrets. 27 tests (was 24).
### v1.1.0 — 2026-12-22
- New rule CFG015: `id-token: write` (OIDC cloud-credential minting) in
  fork-triggered workflows. 24 tests (was 22).
### v1.0.0 — 2026-12-21
- First release: 14 rules, risk scoring, PR-diff mode, allowlist,
  JSON + black/gold dashboard/pipeline-map HTML report, 22 tests.
