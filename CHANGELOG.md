# Changelog

## Unreleased

- Added compact OWASP ASVS / Cheat Sheet Series / MITRE CWE checklists per area (`crypto`, `auth`, `input`, `network`, `interface`, `exec`, `memory`), selected via optional `areas.json` `"kind"` or inferred from area name/focus. Prompts now ask for `CWE-XXX` IDs and relevant OWASP references.
- Added `--timeout` (default 900s) so a hung `agy` call stops cleanly and writes `<area>.incomplete.txt`.
- Added committed secret-file pre-check (`.env`, `*.key`, `*.pem`, `id_rsa`, etc.; `.env.example` allowed, `--allow-secret-files` overrides).
- Expanded `AGENT_FILES` to exclude `.claude`, `.cursor`, `.cursorrules`, `CLAUDE.md` and `copilot-instructions.md` from the copy.
- Added `--area NAME` to rescan selected areas without editing `state.json`.
- Added `--verify` to check `path:line` citations in saved reports against `source/<commit>/` without spending quota.
- Added mock-`agy` `unittest` suite (`tests/test_gemini_audit.py`) and GitHub Actions CI across Linux, Windows and macOS.
- The script gives Gemini a list of the files, those of the area first. In the first real scan Gemini reported that it could not list folders and guessed file names. The refused permissions stay the same.
- The diff for a scan of only what changed is no longer left in the copy for the next area.
- README: first scan with the real Antigravity CLI on Windows completed.

## 0.1.0-beta.1 - 2026-12-28

First public beta.

- Skill `gemini-security-audit`: plan the areas, scan with Gemini, check every finding, report.
- Script with a small model by default, limits for areas and quota, continuing, and scans of only what changed.
- Not yet tried with the real Antigravity CLI, only with a stand-in on Linux.
