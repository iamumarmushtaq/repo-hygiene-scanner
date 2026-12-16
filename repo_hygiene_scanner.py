"""repo-hygiene-scanner: audit a local git repository and grade it A to F, with text, JSON and SARIF 2.1.0 output."""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
from collections import Counter

__version__ = "0.1.0"
INFO_URI = "https://github.com/iamumarmushtaq/repo-hygiene-scanner"

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             ".pytest_cache", ".ruff_cache", ".terraform", "dist", "build", ".eggs"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "go.sum",
             "Cargo.lock", "composer.lock", "Gemfile.lock", "uv.lock"}
SEVERITY_WEIGHT = {"critical": 30, "high": 15, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
GRADES = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]
AWS_DOC_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"  # AWS's own documentation key, never valid

# id -> (severity, title, help)
RULES = {
    "secret-token": ("critical", "Credential with a known token format",
                     "Revoke the credential at the provider, then remove it from the code and the git history."),
    "private-key": ("critical", "Private key block committed",
                    "Treat the key as compromised: rotate it and purge it from history."),
    "high-entropy-secret": ("high", "High-entropy value assigned to a secret-looking name",
                            "Move the value to a secret store or environment variable and rotate it."),
    "sensitive-file": ("high", "Sensitive file committed (.env, private key, keystore)",
                       "Delete it from the repository and history, rotate what it holds, and ignore it."),
    "missing-license": ("medium", "No LICENSE file", "Add a LICENSE so others know how they may use the code."),
    "missing-security-policy": ("low", "No SECURITY.md", "Add SECURITY.md with a private way to report vulnerabilities."),
    "missing-readme": ("low", "No README", "Add a README that explains what the project is and how to run it."),
    "no-dependency-updates": ("low", "No Dependabot or Renovate config",
                              "Add .github/dependabot.yml (or renovate.json) so dependency fixes arrive automatically."),
    "unpinned-action": ("medium", "GitHub Action not pinned to a full commit SHA",
                        "Pin third-party actions to a 40-character commit SHA and keep the tag in a comment."),
    "action-on-branch": ("high", "GitHub Action follows a moving branch",
                         "A branch ref runs whatever is pushed to it next. Pin to a commit SHA."),
    "workflow-write-all": ("high", "Workflow grants write-all permissions",
                           "Replace write-all with the narrow scopes the job needs."),
    "workflow-missing-permissions": ("medium", "Workflow does not declare permissions",
                                     "Add `permissions: contents: read` at the top and widen per job only where needed."),
    "workflow-pr-target-checkout": ("high", "pull_request_target checks out the pull request's code",
                                    "Untrusted PR code runs with a write token and secrets. Use pull_request instead, "
                                    "or never check out the head ref in that workflow."),
    "workflow-script-injection": ("medium", "Untrusted event data expanded inside a run: script",
                                  "Pass the value through an env: variable and quote it in the script."),
    "gitignore-gap": ("low", ".gitignore does not cover a common secret file",
                      "Add the pattern to .gitignore so the file cannot be committed by accident."),
    "large-binary": ("low", "Large binary file in the repository",
                     "Store release artifacts and datasets outside git (releases, Git LFS, object storage)."),
    "world-writable": ("medium", "World-writable file or folder",
                       "Remove the other-write bit (chmod o-w)."),
}
RULE_IDS = {rid: f"RH{n:03d}" for n, rid in enumerate(RULES, 1)}

TOKEN_PATTERNS = [
    ("AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b")),
    ("GitHub fine-grained token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})")),
    ("Slack token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})")),
    ("Slack webhook", re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,})")),
    ("Stripe live key", re.compile(r"\b([sr]k_live_[A-Za-z0-9]{20,})")),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])")),
    ("npm token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("Anthropic API key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})")),
    ("OpenAI project key", re.compile(r"\b(sk-proj-[A-Za-z0-9_-]{20,})")),
    ("PyPI upload token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,})")),
]
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
SECRET_NAME = re.compile(r"(?i)(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|access[_-]?key|private[_-]?key|"
                         r"auth[_-]?(?:key|token|secret)|authorization|credential|client[_-]?secret)")
ASSIGN = re.compile(r"""(?P<name>[A-Za-z_][\w.-]*)["']?\s*(?:=|:|:=|=>)\s*(?P<q>["']?)(?P<val>[^\s"'`,;#]{8,})(?P=q)""")
PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|\.+|changeme|change_me|example|sample|dummy|test|password|secret|"
                         r"your[_-].*|<.*>|\$\{.*\}|\$[A-Z_]+|%\(.*\)s|\{\{.*\}\}|none|null|true|false|"
                         r"process\.env\..*|os\.environ.*|env\(.*\)|getenv.*|secrets\..*)$")
INLINE_IGNORE = "hygiene:ignore"

SENSITIVE_NAMES = {"id_rsa": "SSH private key", "id_dsa": "SSH private key", "id_ecdsa": "SSH private key",
                   "id_ed25519": "SSH private key", ".htpasswd": "htpasswd file", ".pgpass": "PostgreSQL password file"}
SENSITIVE_EXT = {".pem": "PEM file", ".key": "key file", ".p12": "PKCS#12 keystore", ".pfx": "PKCS#12 keystore",
                 ".jks": "Java keystore", ".keystore": "keystore", ".ppk": "PuTTY private key"}
ENV_TEMPLATES = (".example", ".sample", ".template", ".dist", ".defaults")
GITIGNORE_PROBES = [(".env", ".env"), (".env.local", ".env.*"), ("certs/server.pem", "*.pem"),
                    ("certs/server.key", "*.key"), ("id_rsa", "id_rsa"), (".ssh/id_ed25519", "id_ed25519")]

USES = re.compile(r"""^\s*(?:-\s+)?uses:\s*["']?([^"'\s#]+)""")
SHA40 = re.compile(r"^[0-9a-f]{40}$")
BRANCH_REFS = {"main", "master", "develop", "dev", "trunk", "latest", "HEAD", "next", "stable"}
INJECTABLE = re.compile(
    r"\$\{\{\s*(github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|pages|"
    r"commits|workflow_run)[\w.\[\]*]*\.(?:title|body|message|name|email|label|ref|head_ref|default_branch|"
    r"page_name)|github\.head_ref)\s*\}\}")


# ---------------------------------------------------------------- helpers
def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def mask(value: str) -> str:
    return f"{value[:4]}… ({len(value)} chars)"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()


def gitignore_regex(pattern: str) -> tuple[re.Pattern, bool, bool] | None:
    """Turn one .gitignore line into (regex, negate, dir_only). Root .gitignore semantics."""
    line = pattern.rstrip("\n")
    if not line.strip() or line.startswith("#"):
        return None
    line = re.sub(r"(?<!\\)\s+$", "", line)
    negate = line.startswith("!")
    if negate:
        line = line[1:]
    dir_only = line.endswith("/")
    line = line.rstrip("/")
    anchored = "/" in line
    line = line.lstrip("/")
    out, i = [], 0
    while i < len(line):
        c = line[i]
        if line.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif line.startswith("/**", i) and i + 3 == len(line):
            out.append("/.*")
            i += 3
        elif line.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = line.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
                i += 1
            else:
                body = line[i + 1:j].replace("\\", "\\\\")
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                i = j + 1
        elif c == "\\" and i + 1 < len(line):
            out.append(re.escape(line[i + 1]))
            i += 2
        else:
            out.append(re.escape(c))
            i += 1
    body = "".join(out)
    prefix = "" if anchored else "(?:.*/)?"
    # a match on a folder also ignores everything inside it
    return re.compile(f"^{prefix}{body}(?:/.*)?$"), negate, dir_only


class GitIgnore:
    def __init__(self, text: str = ""):
        self.rules = [r for r in (gitignore_regex(ln) for ln in text.splitlines()) if r]

    def ignored(self, path: str, is_dir: bool = False) -> bool:
        hit = False
        for rx, negate, dir_only in self.rules:
            if dir_only and not is_dir and "/" not in path:
                continue
            m = rx.match(path)
            if not m:
                continue
            if dir_only and not is_dir and not self._dir_hit(rx, path):
                continue
            hit = not negate
        return hit

    @staticmethod
    def _dir_hit(rx: re.Pattern, path: str) -> bool:
        parts = path.split("/")
        return any(rx.match("/".join(parts[:i])) for i in range(1, len(parts)))


class Allowlist:
    """`.hygieneignore`: path globs, `rule:<id>` lines and `fingerprint:<sha256>` lines."""

    def __init__(self, text: str = ""):
        self.paths, self.rules, self.prints = [], set(), set()
        for raw in text.splitlines():
            line = raw.split(" #", 1)[0].strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("rule:"):
                self.rules.add(line[5:].strip())
            elif line.startswith("fingerprint:"):
                self.prints.add(line[12:].strip().lower())
            else:
                self.paths.append(line.rstrip("/"))

    def path_ok(self, rel: str) -> bool:
        for p in self.paths:
            if fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(rel.rsplit("/", 1)[-1], p) or rel.startswith(p + "/"):
                return True
        return False


# ---------------------------------------------------------------- file listing
def list_files(root: str, use_git: bool = True) -> tuple[list[str], str]:
    """Paths relative to root. Uses `git ls-files` when root is a git work tree, else walks it."""
    if use_git and os.path.isdir(os.path.join(root, ".git")) and shutil.which("git"):
        try:
            out = subprocess.run(["git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                                 capture_output=True, check=True, timeout=60).stdout
            files = sorted({p for p in out.decode("utf-8", "surrogateescape").split("\0") if p})
            return [f for f in files if os.path.lexists(os.path.join(root, f))], "git"
        except (OSError, subprocess.SubprocessError):
            pass
    ign = GitIgnore(_read(os.path.join(root, ".gitignore")) or "")
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in sorted(dirnames):
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if d in SKIP_DIRS or ign.ignored(rel, True) or os.path.islink(os.path.join(dirpath, d)):
                continue
            keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            rel = f"{rel_dir}/{f}" if rel_dir else f
            if not ign.ignored(rel):
                files.append(rel)
    return sorted(files), "walk"


def _read(path: str, limit: int | None = None) -> str | None:
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit) if limit else fh.read()
    except OSError:
        return None
    return data.decode("utf-8", "replace")


def is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\0" in fh.read(8000)
    except OSError:
        return False


# ---------------------------------------------------------------- scanner
class Scanner:
    def __init__(self, root: str, allow: Allowlist, max_text_bytes: int = 2_000_000, max_binary_kb: int = 1024,
                 use_git: bool = True):
        self.root = root
        self.allow = allow
        self.max_text = max_text_bytes
        self.max_binary = max_binary_kb * 1024
        self.use_git = use_git
        self.findings: list[dict] = []
        self.suppressed = 0

    def add(self, rule: str, path: str, message: str, line: int | None = None, severity: str | None = None, **extra):
        if rule in self.allow.rules:
            self.suppressed += 1
            return
        f = {"rule": rule, "id": RULE_IDS[rule], "severity": severity or RULES[rule][0], "path": path,
             "line": line, "message": message}
        f.update(extra)
        self.findings.append(f)

    # -- content
    def scan_text(self, rel: str, text: str) -> None:
        name = rel.rsplit("/", 1)[-1]
        entropy_ok = name not in LOCKFILES and not name.endswith((".min.js", ".map", ".svg", ".lock"))
        for no, line in enumerate(text.splitlines(), 1):
            if INLINE_IGNORE in line or len(line) > 4000:
                continue
            spans = []
            for label, rx in TOKEN_PATTERNS:
                for m in rx.finditer(line):
                    val = m.group(1)
                    if val == AWS_DOC_EXAMPLE:
                        continue
                    spans.append(m.span(1))
                    self._secret("secret-token", rel, no, val, f"{label} {mask(val)}")
            if PRIVATE_KEY.search(line):
                self._secret("private-key", rel, no, line.strip(), "private key block")
            if not entropy_ok:
                continue
            for m in ASSIGN.finditer(line):
                if any(a <= m.start("val") < b for a, b in spans):
                    continue
                name_, val = m.group("name"), m.group("val")
                if not SECRET_NAME.search(name_) or PLACEHOLDER.match(val) or "://" in val:
                    continue
                if re.fullmatch(r"[\d.]+|[a-z_.-]+|[A-Z_]+", val) or val.startswith(("/", "./", "../", "~")):
                    continue
                e = entropy(val)
                classes = sum(bool(re.search(p, val)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
                if len(val) >= 16 and ((e >= 3.5 and classes >= 3) or (e >= 4.0 and classes >= 2 and
                                                                         re.search(r"\d", val))):
                    self._secret("high-entropy-secret", rel, no, val,
                                 f"{name_} = {mask(val)} (entropy {e:.1f} bits/char)")

    def _secret(self, rule, rel, line, value, message):
        fp = fingerprint(value)
        if fp in self.allow.prints:
            self.suppressed += 1
            return
        self.add(rule, rel, message, line, fingerprint=fp)

    # -- per-file metadata checks
    def scan_file(self, rel: str) -> None:
        full = os.path.join(self.root, rel)
        try:
            st = os.lstat(full)
        except OSError:
            return
        if stat.S_ISLNK(st.st_mode):
            return
        if st.st_mode & stat.S_IWOTH:
            self.add("world-writable", rel, f"mode {stat.S_IMODE(st.st_mode):04o} lets any local user change it")
        name = rel.rsplit("/", 1)[-1]
        if self.allow.path_ok(rel):
            self.suppressed += 1
            return
        low = name.lower()
        ext = os.path.splitext(low)[1]
        if low == ".env" or (low.startswith(".env.") and not low.endswith(ENV_TEMPLATES)):
            self.add("sensitive-file", rel, ".env file is committed")
        elif low in SENSITIVE_NAMES:
            self.add("sensitive-file", rel, f"{SENSITIVE_NAMES[low]} is committed")
        elif ext in SENSITIVE_EXT and ext != ".pem":
            self.add("sensitive-file", rel, f"{SENSITIVE_EXT[ext]} is committed")
        binary = is_binary(full)
        if binary:
            if st.st_size > self.max_binary:
                self.add("large-binary", rel, f"{st.st_size / 1048576:.1f} MiB binary", size=st.st_size)
            return
        if st.st_size <= self.max_text:
            text = _read(full)
            if text is not None:
                self.scan_text(rel, text)

    def walk_dirs(self) -> None:
        for dirpath, dirnames, _ in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))]
            for d in dirnames:
                full = os.path.join(dirpath, d)
                try:
                    mode = os.lstat(full).st_mode
                except OSError:
                    continue
                if mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
                    rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                    self.add("world-writable", rel + "/", f"folder mode {stat.S_IMODE(mode):04o} without the sticky bit")

    # -- repository-level checks
    def repo_files(self, files: list[str]) -> None:
        tops = {f.split("/", 1)[0].lower() if "/" not in f else None for f in files} - {None}
        lowered = {f.lower() for f in files}
        if not any(t.startswith(("license", "licence", "copying", "unlicense")) for t in tops):
            self.add("missing-license", "LICENSE", "no LICENSE, LICENCE or COPYING file at the top level")
        if not lowered & {"security.md", ".github/security.md", "docs/security.md"}:
            self.add("missing-security-policy", "SECURITY.md", "no SECURITY.md in the root, .github/ or docs/")
        if not any(t.startswith("readme") for t in tops):
            self.add("missing-readme", "README.md", "no README at the top level")
        has_workflows = any(f.startswith(".github/workflows/") for f in files)
        has_manifests = any(f.rsplit("/", 1)[-1] in LOCKFILES | {"requirements.txt", "package.json", "pyproject.toml",
                                                                 "go.mod", "Cargo.toml", "Gemfile"} for f in files)
        if (has_workflows or has_manifests) and not lowered & {".github/dependabot.yml", ".github/dependabot.yaml",
                                                                "renovate.json", ".github/renovate.json",
                                                                "renovate.json5", ".renovaterc"}:
            self.add("no-dependency-updates", ".github/dependabot.yml",
                     "dependencies or actions are used but nothing updates them automatically")

    def gitignore(self) -> None:
        text = _read(os.path.join(self.root, ".gitignore"))
        if text is None:
            self.add("gitignore-gap", ".gitignore", "no .gitignore at all, so .env files and keys are one `git add .` away")
            return
        ign = GitIgnore(text)
        gaps = [(probe, pattern) for probe, pattern in GITIGNORE_PROBES if not ign.ignored(probe)]
        if gaps:
            self.add("gitignore-gap", ".gitignore",
                     "would not ignore " + ", ".join(f"`{probe}`" for probe, _ in gaps)
                     + "; add " + " ".join(f"`{pattern}`" for _, pattern in gaps),
                     severity="medium" if any(probe == ".env" for probe, _ in gaps) else None,
                     missing=[pattern for _, pattern in gaps])

    def workflows(self, files: list[str]) -> None:
        for rel in files:
            if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
                continue
            text = _read(os.path.join(self.root, rel))
            if text is not None and not self.allow.path_ok(rel):
                self.workflow(rel, text)

    def workflow(self, rel: str, text: str) -> None:
        lines = text.splitlines()
        for no, line in enumerate(lines, 1):
            if INLINE_IGNORE in line:
                continue
            m = USES.match(line)
            if m:
                self._uses(rel, no, m.group(1))
            if re.search(r"permissions:\s*write-all\b", line):
                self.add("workflow-write-all", rel, "permissions: write-all gives the token every write scope", no)
            im = INJECTABLE.search(line)
            if im and self._in_run_block(lines, no - 1):
                self.add("workflow-script-injection", rel, f"`${{{{ {im.group(1)} }}}}` is pasted into a shell script", no)
        self._permissions(rel, lines)
        self._pr_target(rel, lines)

    def _uses(self, rel: str, no: int, ref: str) -> None:
        if ref.startswith("./"):
            return
        if ref.startswith("docker://"):
            if "@sha256:" not in ref:
                self.add("unpinned-action", rel, f"{ref} is not pinned to an image digest", no)
            return
        if "@" not in ref:
            self.add("unpinned-action", rel, f"{ref} has no ref at all", no)
            return
        action, version = ref.rsplit("@", 1)
        if SHA40.match(version):
            return
        if version in BRANCH_REFS:
            self.add("action-on-branch", rel, f"{action}@{version} follows a branch", no)
        else:
            self.add("unpinned-action", rel, f"{action}@{version} is a tag, not a commit SHA", no)

    @staticmethod
    def _in_run_block(lines: list[str], idx: int) -> bool:
        line = lines[idx]
        if re.match(r"^\s*(?:-\s+)?run:", line):
            return True
        indent = len(line) - len(line.lstrip())
        for j in range(idx - 1, -1, -1):
            prev = lines[j]
            if not prev.strip():
                continue
            pind = len(prev) - len(prev.lstrip())
            if pind < indent:
                return bool(re.match(r"^\s*(?:-\s+)?run:\s*[|>]", prev))
        return False

    def _permissions(self, rel: str, lines: list[str]) -> None:
        if any(re.match(r"^permissions:", ln) for ln in lines):
            return
        jobs_at = next((i for i, ln in enumerate(lines) if re.match(r"^jobs:\s*$", ln)), None)
        if jobs_at is None:
            return
        job_indent, jobs, current = None, {}, None
        child_indent = None
        for i in range(jobs_at + 1, len(lines)):
            ln = lines[i]
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            ind = len(ln) - len(ln.lstrip())
            if ind == 0:
                break
            if job_indent is None:
                job_indent = ind
            if ind == job_indent:
                current = ln.strip().rstrip(":")
                jobs[current] = (i + 1, False)
                child_indent = None
            elif current is not None:
                if child_indent is None:
                    child_indent = ind
                if ind == child_indent and ln.strip().startswith("permissions:"):
                    jobs[current] = (jobs[current][0], True)
        missing = [(name, line) for name, (line, has) in jobs.items() if not has]
        if missing:
            names = ", ".join(n for n, _ in missing)
            self.add("workflow-missing-permissions", rel,
                     f"no top-level permissions and job(s) {names} set none, so the token gets the repo default "
                     f"(often read/write)", missing[0][1])

    def _pr_target(self, rel: str, lines: list[str]) -> None:
        text = "\n".join(lines)
        if not re.search(r"(?m)^on:.*pull_request_target|^\s+pull_request_target\s*:|^\s*-\s*pull_request_target\b|"
                         r"^on:\s*\[[^\]]*pull_request_target", text):
            return
        for no, ln in enumerate(lines, 1):
            if re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)|"
                         r"github\.event\.pull_request\.head\.repo\.full_name|refs/pull/", ln):
                self.add("workflow-pr-target-checkout", rel, "pull_request_target workflow checks out the PR head", no)
                return

    def run(self) -> dict:
        files, mode = list_files(self.root, self.use_git)
        for rel in files:
            self.scan_file(rel)
        self.walk_dirs()
        self.repo_files(files)
        self.gitignore()
        self.workflows(files)
        self.findings.sort(key=lambda f: (SEVERITY_ORDER.index(f["severity"]), f["path"], f["line"] or 0, f["rule"]))
        return report(self.root, self.findings, len(files), mode, self.suppressed)


# ---------------------------------------------------------------- scoring and output
def score(findings: list[dict]) -> tuple[int, str]:
    """100 minus severity weights, with each rule's total capped at three findings' worth."""
    per_rule: dict[str, int] = {}
    for f in findings:
        w = SEVERITY_WEIGHT[f["severity"]]
        per_rule[f["rule"]] = min(per_rule.get(f["rule"], 0) + w, max(SEVERITY_WEIGHT[RULES[f["rule"]][0]], w) * 3)
    total = max(0, 100 - sum(per_rule.values()))
    grade = next(g for floor, g in GRADES if total >= floor)
    if any(f["severity"] == "critical" for f in findings) and grade in "ABC":
        grade = "D"  # a live credential in the repo is never a passing grade
    return total, grade


def report(root: str, findings: list[dict], files: int, mode: str, suppressed: int) -> dict:
    total, grade = score(findings)
    counts = Counter(f["severity"] for f in findings)
    return {"root": root, "files_scanned": files, "file_source": mode, "score": total, "grade": grade,
            "counts": {s: counts.get(s, 0) for s in SEVERITY_ORDER}, "suppressed": suppressed, "findings": findings}


def render_text(rep: dict) -> str:
    out = [f"Repo hygiene for {rep['root']}: grade {rep['grade']} ({rep['score']}/100), "
           f"{rep['files_scanned']} files via {rep['file_source']}"]
    if not rep["findings"]:
        out.append("No findings.")
    for sev in SEVERITY_ORDER:
        group = [f for f in rep["findings"] if f["severity"] == sev]
        if not group:
            continue
        out.append(f"\n{sev.upper()} ({len(group)})")
        for f in group:
            loc = f["path"] + (f":{f['line']}" if f["line"] else "")
            out.append(f"  {f['id']} {f['rule']:<28} {loc}  {f['message']}")
    c = rep["counts"]
    out.append("\n" + ", ".join(f"{c[s]} {s}" for s in SEVERITY_ORDER if c[s]) if rep["findings"] else "")
    if rep["suppressed"]:
        out.append(f"{rep['suppressed']} item(s) suppressed by .hygieneignore or rule settings")
    return "\n".join(x for x in out if x != "")


def to_sarif(rep: dict) -> dict:
    used = sorted({f["rule"] for f in rep["findings"]}, key=list(RULES).index)
    rules = [{
        "id": RULE_IDS[r], "name": r, "shortDescription": {"text": RULES[r][1]},
        "fullDescription": {"text": RULES[r][1]}, "help": {"text": RULES[r][2]},
        "defaultConfiguration": {"level": SARIF_LEVEL[RULES[r][0]]},
        "properties": {"tags": ["security", "hygiene"],
                       "security-severity": {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0",
                                             "info": "0.0"}[RULES[r][0]]},
    } for r in used]
    results = []
    for f in rep["findings"]:
        loc = {"artifactLocation": {"uri": f["path"].rstrip("/") or "."}}
        if f["line"]:
            loc["region"] = {"startLine": f["line"]}
        res = {"ruleId": RULE_IDS[f["rule"]], "ruleIndex": used.index(f["rule"]), "level": SARIF_LEVEL[f["severity"]],
               "message": {"text": f["message"]}, "locations": [{"physicalLocation": loc}]}
        if f.get("fingerprint"):
            res["partialFingerprints"] = {"secretSha256/v1": f["fingerprint"]}
        results.append(res)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "repo-hygiene-scanner", "version": __version__, "informationUri": INFO_URI,
                                "rules": rules}},
            "results": results,
            "properties": {"grade": rep["grade"], "score": rep["score"]},
        }],
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="repo-hygiene-scanner", description=__doc__)
    p.add_argument("path", nargs="?", default=".", help="repository folder (default: current folder)")
    p.add_argument("--json", action="store_true", help="JSON report")
    p.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 for GitHub code scanning")
    p.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    p.add_argument("--fail-under", choices=list("ABCDF"),
                   help="exit 1 only when the grade is worse than this (default: exit 1 on any finding)")
    p.add_argument("--max-binary-kb", type=int, default=1024, help="flag binaries bigger than this (default 1024)")
    p.add_argument("--no-git", action="store_true", help="walk the folder even if it is a git work tree")
    p.add_argument("--ignore-file", help="allowlist file (default: <path>/.hygieneignore)")
    p.add_argument("--list-rules", action="store_true", help="print the rules and exit")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    if a.list_rules:
        for rid, (sev, title, _) in RULES.items():
            print(f"{RULE_IDS[rid]}  {rid:<30} {sev:<9} {title}")
        return 0
    if a.json and a.sarif:
        print("repo-hygiene-scanner: choose one of --json and --sarif", file=sys.stderr)
        return 2
    if not os.path.isdir(a.path):
        print(f"repo-hygiene-scanner: {a.path}: not a folder", file=sys.stderr)
        return 2
    ignore_path = a.ignore_file or os.path.join(a.path, ".hygieneignore")
    if a.ignore_file and not os.path.isfile(a.ignore_file):
        print(f"repo-hygiene-scanner: {a.ignore_file}: no such file", file=sys.stderr)
        return 2
    allow = Allowlist(_read(ignore_path) or "")
    rep = Scanner(a.path, allow, max_binary_kb=a.max_binary_kb, use_git=not a.no_git).run()
    if a.sarif:
        text = json.dumps(to_sarif(rep), indent=2)
    elif a.json:
        text = json.dumps(rep, indent=2)
    else:
        text = render_text(rep)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"Grade {rep['grade']} ({rep['score']}/100), {len(rep['findings'])} finding(s); report written to {a.output}")
    else:
        print(text)
    if a.fail_under:
        return 1 if "ABCDF".index(rep["grade"]) > "ABCDF".index(a.fail_under) else 0
    return 1 if rep["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
