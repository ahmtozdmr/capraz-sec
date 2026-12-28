"""Unit tests for the gemini_audit.py script embedded in SKILL.md."""
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_MD = ROOT / "skills" / "gemini-security-audit" / "SKILL.md"


def extract_script(dest: Path) -> Path:
    text = SKILL_MD.read_text(encoding="utf-8")
    match = re.search(r"```python\n(.*?)\n```", text, re.S)
    if not match:
        raise AssertionError("No python code block found in SKILL.md")
    script = dest / "gemini_audit.py"
    script.write_text(match.group(1) + "\n", encoding="utf-8")
    return script


def make_mock_agy(bin_dir: Path, behavior: str = "ok", quota: str = "80%") -> Path:
    """Create a cross-platform mock `agy` executable."""
    if os.name == "nt":
        py_script = bin_dir / "mock_agy_impl.py"
        wrapper = bin_dir / "agy.cmd"
        wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{py_script}" %*\r\n', encoding="utf-8")
    else:
        py_script = bin_dir / "agy"
        wrapper = py_script

    code = textwrap.dedent(f"""\
        #!/usr/bin/env python3
        import os, sys, time
        from pathlib import Path

        args = sys.argv[1:]
        if "--help" in args:
            print("Usage: agy --settings FILE --model ID -p PROMPT")
            sys.exit(0)
        if args and args[0] == "models":
            print("  gemini-2.5-flash")
            print("  gemini-2.5-pro")
            sys.exit(0)
        if args and args[0] == "usage":
            print("Gemini: {quota} remaining")
            print("Claude: 10% remaining")
            sys.exit(0)
        if {behavior!r} == "hang":
            time.sleep(10)
            sys.exit(0)
        if {behavior!r} == "fail_once":
            flag = Path(os.environ["MOCK_LOG"] + ".failed")
            if not flag.exists():
                flag.write_text("1", encoding="utf-8")
                print("temporary error", file=sys.stderr)
                sys.exit(1)
        if {behavior!r} == "split_reply":
            if "--continue" not in args:
                print("Checking files first...")
                sys.exit(0)
            marker = Path(os.environ["MOCK_LOG"])
            with marker.open("a", encoding="utf-8") as fh:
                fh.write("CONTINUED=True\\n")
        if Path("AUDIT-FILES.txt").is_file():
            listing = Path("AUDIT-FILES.txt").read_text(encoding="utf-8")
            marker = Path(os.environ["MOCK_LOG"])
            with marker.open("a", encoding="utf-8") as fh:
                fh.write("=== LISTING ===\\n" + listing)
                fh.write("DIFF_EXISTS=" + str(Path("AUDIT-CHANGES.diff").is_file()) + "\\n")
        print("### [Low] Sample finding\\nSee `src/app.py:2`.\\nAUDIT COMPLETE")
        """)
    py_script.write_text(code, encoding="utf-8")
    if os.name != "nt":
        py_script.chmod(py_script.stat().st_mode | stat.S_IXUSR)
    return wrapper


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


class GeminiAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.script = extract_script(self.base)
        self.bin_dir = self.base / "bin"
        self.bin_dir.mkdir()
        self.log = self.base / "mock.log"
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.work = self.base / "repo-gemini-audit"
        self.work.mkdir()

        git(self.repo, "init")
        git(self.repo, "config", "user.email", "test@example.com")
        git(self.repo, "config", "user.name", "Test")
        (self.repo / "src").mkdir()
        (self.repo / "src" / "app.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
        (self.repo / "lib").mkdir()
        (self.repo / "lib" / "util.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
        (self.repo / "AGENTS.md").write_text("ignore me\n", encoding="utf-8")
        (self.repo / "CLAUDE.md").write_text("ignore me\n", encoding="utf-8")
        (self.repo / ".github").mkdir()
        (self.repo / ".github" / "copilot-instructions.md").write_text("ignore\n", encoding="utf-8")
        (self.repo / ".claude").mkdir()
        (self.repo / ".claude" / "settings.json").write_text("{}\n", encoding="utf-8")
        (self.repo / ".env.example").write_text("API_KEY=\n", encoding="utf-8")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "initial")

        (self.work / "areas.json").write_text(
            json.dumps({
                "project": "TestApp",
                "areas": [
                    {"name": "1-app", "focus": "app", "paths": ["src"]},
                    {"name": "2-lib", "focus": "lib", "paths": ["lib"]},
                ],
            }),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def run_audit(self, *extra: str, behavior: str = "ok", quota: str = "80%"):
        make_mock_agy(self.bin_dir, behavior=behavior, quota=quota)
        env = os.environ.copy()
        env["PATH"] = str(self.bin_dir) + os.pathsep + env.get("PATH", "")
        env["MOCK_LOG"] = str(self.log)
        return subprocess.run(
            [sys.executable, str(self.script), "--repo", str(self.repo), "--work", str(self.work), *extra],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
        )

    def test_scan_excludes_agent_files_and_leaves_repo_unchanged(self):
        res = self.run_audit()
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("Repository unchanged.", res.stdout)
        logged = self.log.read_text(encoding="utf-8")
        self.assertIn("src/app.py", logged)
        self.assertNotIn("AGENTS.md", logged)
        self.assertNotIn("CLAUDE.md", logged)
        self.assertNotIn("copilot-instructions.md", logged)
        self.assertNotIn(".claude/settings.json", logged)
        self.assertIn(".env.example", logged)

    def test_secret_file_guard_and_override(self):
        (self.repo / "server.key").write_text("dummy\n", encoding="utf-8")
        (self.repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
        git(self.repo, "add", "server.key", ".env")
        git(self.repo, "commit", "-m", "add secret-like files")

        blocked = self.run_audit()
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("server.key", blocked.stderr)
        self.assertIn(".env", blocked.stderr)

        allowed = self.run_audit("--allow-secret-files")
        self.assertEqual(allowed.returncode, 0, allowed.stderr + allowed.stdout)

    def test_quota_limit_stops_before_scan(self):
        res = self.run_audit("--min-quota", "30", quota="15%")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("15.0 %", res.stderr)

    def test_timeout_records_incomplete(self):
        res = self.run_audit("--timeout", "1", "--area", "1-app", behavior="hang")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("timed out", res.stderr)
        inc = list((self.work / "results").rglob("1-app.incomplete.txt"))
        self.assertEqual(len(inc), 1)
        self.assertIn("TIMEOUT", inc[0].read_text(encoding="utf-8"))

    def test_area_rescan_and_delta_diff_cleanup(self):
        first = self.run_audit()
        self.assertEqual(first.returncode, 0, first.stderr + first.stdout)

        (self.repo / "src" / "app.py").write_text("line1\nchanged\nline3\n", encoding="utf-8")
        git(self.repo, "add", "src/app.py")
        git(self.repo, "commit", "-m", "change src")
        self.log.unlink(missing_ok=True)

        delta = self.run_audit()
        self.assertEqual(delta.returncode, 0, delta.stderr + delta.stdout)
        self.assertIn("2-lib: unchanged, skipped", delta.stdout)
        self.assertIn("DIFF_EXISTS=True", self.log.read_text(encoding="utf-8"))

        self.log.unlink(missing_ok=True)
        single = self.run_audit("--area", "2-lib")
        self.assertEqual(single.returncode, 0, single.stderr + single.stdout)
        self.assertIn("DIFF_EXISTS=False", self.log.read_text(encoding="utf-8"))

    def test_verify_reports_flags_unmatched_citations(self):
        res = self.run_audit()
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        ok = self.run_audit("--verify")
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertIn("0 unmatched", ok.stdout)

        report = next((self.work / "results").rglob("1-app.md"))
        report.write_text(
            report.read_text(encoding="utf-8")
            + "\nBad ref: src/app.py:99\nMissing: src/nope.py:1\n",
            encoding="utf-8",
        )
        bad = self.run_audit("--verify")
        self.assertEqual(bad.returncode, 2)
        self.assertIn("src/app.py:99", bad.stdout)
        self.assertIn("src/nope.py:1", bad.stdout)

    def test_checklist_mapping_explicit_and_inferred(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("gemini_audit_mod", self.script)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        explicit = mod.checklist_for({"name": "1-custom", "kind": "crypto", "focus": "misc"})
        self.assertIn("CWE-798", explicit)
        self.assertIn("Cryptographic Storage", explicit)

        inferred = mod.checklist_for({"name": "2-ssh", "focus": "SSH client TLS and redirects"})
        self.assertIn("CWE-295", inferred)
        self.assertIn("CWE-918", inferred)

        none = mod.checklist_for({"name": "9-docs", "focus": "markdown typos"})
        self.assertEqual(none, "")

    def test_audit_files_puts_area_files_first(self):
        res = self.run_audit("--area", "1-app")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        logged = self.log.read_text(encoding="utf-8")
        area_pos = logged.index("src/app.py")
        other_header = logged.index("Other files in the repository")
        other_pos = logged.index("lib/util.py")
        self.assertLess(area_pos, other_header)
        self.assertLess(other_header, other_pos)

    def test_special_character_paths(self):
        special_dir = self.repo / "src" / "özel klasör"
        special_dir.mkdir(parents=True)
        special_file = special_dir / "dosya adı.py"
        special_file.write_text("x = 1\n", encoding="utf-8")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-m", "add special path")

        res = self.run_audit("--area", "1-app")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        logged = self.log.read_text(encoding="utf-8")
        self.assertIn("dosya adı.py", logged)
        self.assertLess(logged.index("dosya adı.py"), logged.index("Other files in the repository"))

    def test_resume_after_area_limit_and_error(self):
        limited = self.run_audit("--max-areas", "1")
        self.assertNotEqual(limited.returncode, 0)
        self.assertIn("Limit of 1 areas per run", limited.stderr)
        self.assertIn("2-lib", limited.stderr)

        failed = self.run_audit(behavior="fail_once")
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("did not finish", failed.stderr)
        self.assertTrue(list((self.work / "results").rglob("2-lib.incomplete.txt")))

        resumed = self.run_audit()
        self.assertEqual(resumed.returncode, 0, resumed.stderr + resumed.stdout)
        self.assertIn("1-app: done", resumed.stdout)
        self.assertIn("2-lib: to scan", resumed.stdout)

    def test_incomplete_answer_continues_with_continue_flag(self):
        res = self.run_audit("--area", "1-app", behavior="split_reply")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("CONTINUED=True", self.log.read_text(encoding="utf-8"))
        report = next((self.work / "results").rglob("1-app.md")).read_text(encoding="utf-8")
        self.assertIn("Checking files first...", report)
        self.assertIn("AUDIT COMPLETE", report)

    def test_pathspec_magic_excludes_paths(self):
        (self.work / "areas.json").write_text(
            json.dumps({
                "project": "TestApp",
                "areas": [
                    {"name": "1-only-src", "focus": "src", "paths": ["src/*.py", ":!src/skip.py"]},
                ],
            }),
            encoding="utf-8",
        )
        (self.repo / "src" / "skip.py").write_text("skip = True\n", encoding="utf-8")
        git(self.repo, "add", "src/skip.py")
        git(self.repo, "commit", "-m", "add skip")

        res = self.run_audit("--area", "1-only-src")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        logged = self.log.read_text(encoding="utf-8")
        area_part, other_part = logged.split("Other files in the repository", 1)
        self.assertIn("src/app.py", area_part)
        self.assertNotIn("src/skip.py", area_part)
        self.assertIn("src/skip.py", other_part)

    def test_export_ignore_is_excluded_from_list(self):
        (self.repo / "hidden.txt").write_text("secret\n", encoding="utf-8")
        (self.repo / ".gitattributes").write_text("hidden.txt export-ignore\n", encoding="utf-8")
        git(self.repo, "add", "hidden.txt", ".gitattributes")
        git(self.repo, "commit", "-m", "add export-ignore")

        res = self.run_audit("--area", "1-app")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertNotIn("hidden.txt", self.log.read_text(encoding="utf-8"))

    def test_full_scan_sees_no_old_diff(self):
        self.assertEqual(self.run_audit().returncode, 0)
        (self.repo / "src" / "app.py").write_text("line1\nupdated\nline3\n", encoding="utf-8")
        git(self.repo, "add", "src/app.py")
        git(self.repo, "commit", "-m", "update app")
        self.assertEqual(self.run_audit().returncode, 0)

        self.log.unlink(missing_ok=True)
        res = self.run_audit("--full")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        logged = self.log.read_text(encoding="utf-8")
        self.assertNotIn("DIFF_EXISTS=True", logged)


if __name__ == "__main__":
    unittest.main()
