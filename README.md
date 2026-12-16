# repo-hygiene-scanner

[![CI](https://github.com/iamumarmushtaq/repo-hygiene-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/repo-hygiene-scanner/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/repo-hygiene-scanner/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/repo-hygiene-scanner) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Audit a local git repository for leaked secrets, risky workflows and missing hygiene files, and grade it A to F.**

One command that answers "is this repo safe to make public, and what should I fix first?". It lists the files git would commit (`git ls-files`, or a `.gitignore`-aware walk when there is no `.git`), then looks for committed credentials and private keys, sensitive files such as `id_rsa` or `.env.production`, GitHub Actions that are not pinned to a commit SHA, workflows with `write-all` or no `permissions:` block, `pull_request_target` workflows that check out pull request code, untrusted event fields pasted into `run:` scripts, `.gitignore` gaps, missing LICENSE / SECURITY.md / README / Dependabot config, large binaries and world-writable files. Every finding has a severity, the score is 100 minus weighted findings, and the report comes out as text, JSON or SARIF 2.1.0 ready for GitHub code scanning.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 repo_hygiene_scanner.py examples/demo-repo
```

More ways to use it:

```bash
python3 repo_hygiene_scanner.py                          # audit the current repo
python3 repo_hygiene_scanner.py ~/code/app --json        # machine-readable report
python3 repo_hygiene_scanner.py . --sarif -o hygiene.sarif   # upload with github/codeql-action/upload-sarif
python3 repo_hygiene_scanner.py . --fail-under B         # CI gate: fail only below grade B
python3 repo_hygiene_scanner.py --list-rules
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/repo-hygiene-scanner` and run `repo-hygiene-scanner`.

## Sample output

```console
$ python3 repo_hygiene_scanner.py examples/demo-repo
Repo hygiene for examples/demo-repo: grade F (0/100), 10 files via walk

HIGH (5)
  RH011 workflow-write-all           .github/workflows/triage.yml:7  permissions: write-all gives the token every write scope
  RH013 workflow-pr-target-checkout  .github/workflows/triage.yml:15  pull_request_target workflow checks out the PR head
  RH010 action-on-branch             .github/workflows/triage.yml:16  example-org/auto-labeler@main follows a branch
  RH003 high-entropy-secret          app/settings.py:6  SESSION_SECRET = q7Lm… (25 chars) (entropy 4.6 bits/char)
  RH004 sensitive-file               deploy/id_rsa  SSH private key is committed

MEDIUM (5)
  RH012 workflow-missing-permissions .github/workflows/ci.yml:5  no top-level permissions and job(s) test set none, so the token gets the repo default (often read/write)
  RH009 unpinned-action              .github/workflows/ci.yml:8  actions/checkout@v4 is a tag, not a commit SHA
  RH014 workflow-script-injection    .github/workflows/triage.yml:19  `${{ github.event.issue.title }}` is pasted into a shell script
  RH015 gitignore-gap                .gitignore  would not ignore `.env`, `.env.local`, `certs/server.pem`, `certs/server.key`, `id_rsa`, `.ssh/id_ed25519`; add `.env` `.env.*` `*.pem` `*.key` `id_rsa` `id_ed25519`
  RH005 missing-license              LICENSE  no LICENSE, LICENCE or COPYING file at the top level

LOW (2)
  RH008 no-dependency-updates        .github/dependabot.yml  dependencies or actions are used but nothing updates them automatically
  RH006 missing-security-policy      SECURITY.md  no SECURITY.md in the root, .github/ or docs/

5 high, 5 medium, 2 low
1 item(s) suppressed by .hygieneignore or rule settings
```

## What it checks

- Credentials with a known format (AWS key IDs, GitHub `ghp_`/`github_pat_`, GitLab, Slack tokens and webhooks, Stripe live keys, Google, npm, PyPI, Anthropic and OpenAI project keys) and `PRIVATE KEY` blocks. AWS's documented example key is ignored
- High-entropy values assigned to names like `*_SECRET`, `*_TOKEN`, `password`, `api_key` (placeholders, `${VAR}` and env lookups are skipped; lockfiles are skipped for this check)
- Committed sensitive files: SSH private keys, `.env.*` (not `.env.example`), `.key`, `.p12`/`.pfx`, keystores, `.htpasswd`
- GitHub Actions: `uses:` refs that are not a 40-character SHA (tags are medium, branches like `@main` are high), `write-all`, workflows with no top-level `permissions:` where a job also sets none, `pull_request_target` workflows that check out the PR head, and `${{ github.event.*.title/body/... }}` or `github.head_ref` inside `run:` scripts
- `.gitignore` that would not ignore `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519` (real gitignore matching, including `**` and negation)
- Missing LICENSE, SECURITY.md (root, `.github/` or `docs/`), README, and Dependabot/Renovate config
- Binaries over `--max-binary-kb` (default 1024) and world-writable files or non-sticky folders
- Allowlist with `.hygieneignore`: path globs, `rule:<name>` to turn a rule off, and `fingerprint:<sha256>` to accept one specific value without writing it down. A `hygiene:ignore` comment skips a single line
- Scoring: critical 30, high 15, medium 6, low 2 points, each rule capped at three findings' worth. A = 90+, B = 80+, C = 70+, D = 60+, F below; any committed credential caps the grade at D

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No findings (or the grade meets `--fail-under`) |
| `1` | Findings were reported (or the grade is below `--fail-under`) |
| `2` | The path is not a folder, or conflicting options |

## Scope

Reads the working tree on your machine and sends nothing anywhere. It checks the current files, not old commits, so a secret that was committed and later deleted is still in git history: rotate it either way. Secret values are never printed, only the first 4 characters, the length and a SHA-256 fingerprint. The demo repo's credential and `id_rsa` are harmless placeholders.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
