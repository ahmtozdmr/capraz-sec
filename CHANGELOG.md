# Changelog

## Unreleased

- The script gives Gemini a list of the files, those of the area first. In the first real scan Gemini reported that it could not list folders and guessed file names. The refused permissions stay the same.
- The diff for a scan of only what changed is no longer left in the copy for the next area.
- README: first scan with the real Antigravity CLI on Windows completed.

## 0.1.0-beta.1 - 2026-12-28

First public beta.

- Skill `gemini-security-audit`: plan the areas, scan with Gemini, check every finding, report.
- Script with a small model by default, limits for areas and quota, continuing, and scans of only what changed.
- Not yet tried with the real Antigravity CLI, only with a stand-in on Linux.
