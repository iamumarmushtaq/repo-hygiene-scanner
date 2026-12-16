import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import repo_hygiene_scanner as rhs

EX = os.path.join(os.path.dirname(__file__), "..", "examples", "demo-repo")

# Fake tokens are assembled at runtime so no literal in this repo looks like a real credential.
FAKE_GITHUB = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0" * 2
FAKE_SLACK = "xo" + "xb-" + "1234567890-abcdefghijkl"
FAKE_STRIPE = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
FAKE_AWS = "AK" + "IA" + "Z7Q2X9W4V6T1R8Y3"
FAKE_PEM = "-----BEGIN " + "OPENSSH PRIVATE" + " KEY-----"
PINNED = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
GOOD_GITIGNORE = ".env\n.env.*\n*.pem\n*.key\nid_rsa\nid_ed25519\n"


def make(root, files):
    for rel, text in files.items():
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(text)


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = rhs.main(argv)
    return code, out.getvalue()


def clean_repo(root):
    make(root, {
        "README.md": "# ok\n", "LICENSE": "MIT\n", "SECURITY.md": "report privately\n",
        ".gitignore": GOOD_GITIGNORE, ".github/dependabot.yml": "version: 2\n",
        ".github/workflows/ci.yml": f"name: CI\non: push\npermissions:\n  contents: read\njobs:\n  t:\n"
                                    f"    runs-on: ubuntu-latest\n    steps:\n      - uses: {PINNED}\n"
                                    f"      - run: echo hi\n",
        "src/app.py": "import os\nTOKEN = os.environ['TOKEN']\npassword = 'changeme'\n",
    })


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        clean_repo(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, allow=""):
        return rhs.Scanner(self.root, rhs.Allowlist(allow), use_git=os.path.isdir(os.path.join(self.root, ".git"))).run()

    def rules(self, rep=None):
        return sorted(f["rule"] for f in (rep or self.scan())["findings"])


class CleanTests(Base):
    def test_clean_repo_is_grade_a_and_exit_zero(self):
        rep = self.scan()
        self.assertEqual(rep["findings"], [])
        self.assertEqual((rep["score"], rep["grade"]), (100, "A"))
        self.assertEqual(run([self.root, "--no-git"])[0], 0)


class SecretTests(Base):
    def test_known_token_formats(self):
        make(self.root, {"src/keys.py": f"GH = '{FAKE_GITHUB}'\nSLACK = '{FAKE_SLACK}'\n"
                                        f"STRIPE = '{FAKE_STRIPE}'\nAWS = '{FAKE_AWS}'\n{FAKE_PEM}\n"})
        rep = self.scan()
        self.assertEqual(self.rules(rep), ["private-key"] + ["secret-token"] * 4)
        self.assertEqual(rep["grade"], "F")

    def test_secret_values_are_masked_everywhere(self):
        make(self.root, {"src/keys.py": f"GH = '{FAKE_GITHUB}'\n"})
        rep = self.scan()
        for blob in (json.dumps(rep), json.dumps(rhs.to_sarif(rep)), rhs.render_text(rep)):
            self.assertNotIn(FAKE_GITHUB, blob)
        self.assertIn(FAKE_GITHUB[:4] + "…", rep["findings"][0]["message"])

    def test_aws_documentation_example_is_not_reported(self):
        make(self.root, {"docs/aws.md": "key: AKIAIOSFODNN7EXAMPLE\n"})
        self.assertEqual(self.rules(), [])

    def test_high_entropy_needs_secret_name_and_skips_placeholders(self):
        make(self.root, {"src/conf.py": 'DB_PASSWORD = "q7Lm2Xv9Rz4Tp8Kw3Nd6"\n'})
        self.assertEqual(self.rules(), ["high-entropy-secret"])
        make(self.root, {"src/conf.py": 'commit = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"\n'
                                        'secret_key = "${SECRET_KEY}"\napi_key: <your-api-key>\n'
                                        'author_email = "someone@example.org"\n'})
        self.assertEqual(self.rules(), [])

    def test_lockfiles_skip_entropy_but_not_token_rules(self):
        make(self.root, {"package-lock.json": '{"integrity_token": "sha512-Zx9Q2Lm8Pq7Rk3Nd6Yb1HcWv"}\n'})
        self.assertEqual(self.rules(), [])
        make(self.root, {"package-lock.json": f'{{"x": "{FAKE_GITHUB}"}}\n'})
        self.assertEqual(self.rules(), ["secret-token"])

    def test_allowlist_paths_fingerprints_rules_and_inline(self):
        make(self.root, {"tests/fixtures/k.py": f"T = '{FAKE_GITHUB}'\n",
                         "src/k.py": f"T = '{FAKE_SLACK}'\n",
                         "src/inline.py": f"T = '{FAKE_STRIPE}'  # hygiene:ignore\n"})
        rep = self.scan()
        self.assertEqual(self.rules(rep), ["secret-token"] * 2)
        fp = next(f["fingerprint"] for f in rep["findings"] if f["path"] == "src/k.py")
        rep = self.scan(f"tests/fixtures/\nfingerprint:{fp}\n")
        self.assertEqual(self.rules(rep), [])
        self.assertEqual(rep["suppressed"], 2)
        clean_repo(self.root)
        os.remove(os.path.join(self.root, "LICENSE"))
        self.assertEqual(self.rules(self.scan("rule:missing-license\n")), ["secret-token"] * 2)

    def test_sensitive_files(self):
        make(self.root, {"deploy/id_rsa": "x\n", "config/.env.production": "A=1\n", ".env.example": "A=\n",
                         "keys/store.p12": "x\n", ".gitignore": "*.log\n"})
        found = sorted(f["path"] for f in self.scan()["findings"] if f["rule"] == "sensitive-file")
        self.assertEqual(found, ["config/.env.production", "deploy/id_rsa", "keys/store.p12"])
        # files the repo's .gitignore excludes were never committed, so they are not reported
        make(self.root, {".gitignore": GOOD_GITIGNORE + "*.p12\n"})
        self.assertEqual(self.rules(), [])


class RepoFileTests(Base):
    def test_missing_docs(self):
        for f in ("LICENSE", "SECURITY.md", "README.md"):
            os.remove(os.path.join(self.root, f))
        self.assertEqual(self.rules(), ["missing-license", "missing-readme", "missing-security-policy"])

    def test_security_md_in_github_folder_counts(self):
        os.rename(os.path.join(self.root, "SECURITY.md"), os.path.join(self.root, ".github", "SECURITY.md"))
        self.assertEqual(self.rules(), [])

    def test_gitignore_gaps(self):
        make(self.root, {".gitignore": "*.pem\n"})
        (f,) = self.scan()["findings"]
        self.assertEqual((f["rule"], f["severity"]), ("gitignore-gap", "medium"))
        self.assertIn("id_rsa", f["missing"])
        self.assertNotIn("*.pem", f["missing"])
        make(self.root, {".gitignore": "**/.env*\nsecrets/\n*.pem\n*.key\nid_*\n"})
        self.assertEqual(self.rules(), [])

    def test_gitignore_matcher(self):
        g = rhs.GitIgnore("build/\n/root-only.txt\n*.log\n!keep.log\ndocs/**/draft.md\n")
        self.assertTrue(g.ignored("build/out.bin"))
        self.assertFalse(g.ignored("build"))  # build/ only matches folders
        self.assertTrue(g.ignored("root-only.txt"))
        self.assertFalse(g.ignored("sub/root-only.txt"))
        self.assertTrue(g.ignored("a/b/c.log"))
        self.assertFalse(g.ignored("keep.log"))
        self.assertTrue(g.ignored("docs/x/y/draft.md"))

    def test_large_binary_and_world_writable(self):
        big = os.path.join(self.root, "data.bin")
        with open(big, "wb") as fh:
            fh.write(b"\0" * (2 * 1024 * 1024))
        open(os.path.join(self.root, "tmp.txt"), "w").close()
        os.chmod(os.path.join(self.root, "tmp.txt"), 0o666)
        os.makedirs(os.path.join(self.root, "shared"))
        os.chmod(os.path.join(self.root, "shared"), 0o777)
        rep = self.scan()
        self.assertEqual(self.rules(rep), ["large-binary", "world-writable", "world-writable"])
        os.chmod(os.path.join(self.root, "shared"), 0o1777)  # sticky folders like /tmp are fine
        self.assertEqual(self.rules(), ["large-binary", "world-writable"])


class GitModeTests(Base):
    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_ls_files_is_used_when_root_is_a_work_tree(self):
        subprocess.run(["git", "init", "-q", self.root], check=True)
        make(self.root, {"build/out.txt": "x\n", ".gitignore": GOOD_GITIGNORE + "build/\n"})
        rep = self.scan()
        self.assertEqual(rep["file_source"], "git")
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rhs.list_files(self.root, use_git=True)[0].count("build/out.txt"), 0)


class WorkflowTests(Base):
    def wf(self, text, name="w.yml"):
        make(self.root, {f".github/workflows/{name}": text})
        return [f for f in self.scan()["findings"]]

    def test_unpinned_and_branch_refs(self):
        fs = self.wf("on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n"
                     "      - uses: actions/checkout@v4\n      - uses: org/act@main\n      - uses: ./local\n"
                     "      - uses: docker://alpine:3.20\n      - uses: " + PINNED + "\n")
        got = sorted((f["rule"], f["line"]) for f in fs)
        self.assertEqual(got, [("action-on-branch", 8), ("unpinned-action", 7), ("unpinned-action", 10)])

    def test_permissions(self):
        fs = self.wf("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n"
                     "  b:\n    runs-on: x\n    permissions:\n      contents: read\n    steps:\n      - run: echo\n")
        (f,) = fs
        self.assertEqual(f["rule"], "workflow-missing-permissions")
        self.assertIn("job(s) a set none", f["message"])
        self.assertEqual([f["rule"] for f in self.wf("on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: x\n")],
                         ["workflow-write-all"])

    def test_pull_request_target_checkout_and_injection(self):
        fs = self.wf("on:\n  pull_request_target:\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n"
                     "    steps:\n      - uses: " + PINNED + "\n        with:\n"
                     "          ref: ${{ github.event.pull_request.head.sha }}\n"
                     "      - run: |\n          echo \"${{ github.event.pull_request.title }}\"\n"
                     "      - if: ${{ github.event.issue.title == 'x' }}\n        run: echo ok\n"
                     "      - run: echo ${{ github.head_ref }}\n")
        got = sorted((f["rule"], f["line"]) for f in fs)
        self.assertEqual(got, [("workflow-pr-target-checkout", 11), ("workflow-script-injection", 13),
                               ("workflow-script-injection", 16)])


class OutputTests(Base):
    def test_scoring_and_grade_caps(self):
        f = lambda rule, sev=None: {"rule": rule, "severity": sev or rhs.RULES[rule][0]}
        self.assertEqual(rhs.score([]), (100, "A"))
        self.assertEqual(rhs.score([f("missing-license")]), (94, "A"))
        self.assertEqual(rhs.score([f("missing-readme")] * 10), (94, "A"))  # capped at three findings' worth
        self.assertEqual(rhs.score([f("secret-token")])[1], "D")  # 70 would be C, but a live credential caps at D

    def test_sarif_is_valid_shape(self):
        os.remove(os.path.join(self.root, "LICENSE"))
        make(self.root, {"src/k.py": f"\n\nT = '{FAKE_GITHUB}'\n"})
        code, out = run([self.root, "--no-git", "--sarif"])
        s = json.loads(out)
        self.assertEqual((code, s["version"]), (1, "2.1.0"))
        run_ = s["runs"][0]
        ids = [r["id"] for r in run_["tool"]["driver"]["rules"]]
        for res in run_["results"]:
            self.assertEqual(ids[res["ruleIndex"]], res["ruleId"])
            self.assertIn(res["level"], ("error", "warning", "note"))
        tok = next(r for r in run_["results"] if r["ruleId"] == rhs.RULE_IDS["secret-token"])
        self.assertEqual(tok["locations"][0]["physicalLocation"]["region"]["startLine"], 3)
        self.assertIn("security-severity", run_["tool"]["driver"]["rules"][0]["properties"])

    def test_fail_under_json_and_usage(self):
        os.remove(os.path.join(self.root, "SECURITY.md"))
        self.assertEqual(run([self.root, "--no-git"])[0], 1)
        self.assertEqual(run([self.root, "--no-git", "--fail-under", "B"])[0], 0)
        code, out = run([self.root, "--no-git", "--json"])
        self.assertEqual(json.loads(out)["counts"]["low"], 1)
        self.assertEqual(run([os.path.join(self.root, "nope")])[0], 2)
        self.assertEqual(run([self.root, "--json", "--sarif"])[0], 2)

    def test_shipped_example(self):
        code, out = run([EX, "--no-git", "--json"])
        rep = json.loads(out)
        rules = {f["rule"] for f in rep["findings"]}
        self.assertEqual(code, 1)
        self.assertTrue({"high-entropy-secret", "sensitive-file", "workflow-write-all", "workflow-pr-target-checkout",
                         "action-on-branch", "unpinned-action", "workflow-missing-permissions",
                         "workflow-script-injection", "gitignore-gap", "missing-license"} <= rules)
        self.assertEqual(rep["suppressed"], 1)
        self.assertEqual(rep["grade"], "F")


if __name__ == "__main__":
    unittest.main()
