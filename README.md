# ÇaprazSec (`capraz-sec`)

**Let a rival AI look for the holes in your code, then check every claim it makes.**

`v0.1.0-beta.1` · [Türkçe](#türkçe)

ÇaprazSec (`capraz-sec`) is an agent skill for an independent security audit of a git repository. Gemini reads the code through [Antigravity CLI](https://antigravity.google/docs/cli/reference) (`agy`). Your own agent, for example Claude Code, then opens every reported place in the code, removes the false alarms and gives you a short list in order of priority.

A second model sees things the first one misses. It also reports a lot that is not true, so the check is half of the skill.

## What it does

1. Splits the repository into 3 to 8 areas along its trust boundaries.
2. Lets Gemini audit one area at a time, on a copy of the committed files.
3. Checks each finding against the code: is it real, who could use it, is there a protection that the report missed?
4. Reports the real findings by priority, and the rejected ones with the reason. Nothing is fixed before you choose.

## Safe by design

- **Your repository is not changed.** Gemini gets a copy, and the script's settings for `agy` refuse writing, commands, URLs and MCP. Agent instruction files (`.agents`, `.claude`, `.cursor`, `.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `copilot-instructions.md`) are excluded from the copy. After each run the script compares the repository with its state before.
- **Secret-file pre-check.** Before copying anything, the script checks committed file names for `.env`, `.env.*`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.jks`, and SSH private keys (`.env.example`/`.sample`/`.template`/`.dist` are allowed). Use `--allow-secret-files` only after verifying they hold no real secrets.
- **The reports stay outside the repository**, in `<repo>-gemini-audit/`, so that open weaknesses are not committed by accident.
- **It is careful with your quota.** It takes a small Gemini model, at most three areas a run, stops when less than 30 % is left, and enforces a per-call timeout (`--timeout`, default `900` s). The same command goes on later, and the next scan reads only what changed.
- **Automatic citation check (`--verify`).** Checks every `path:line` reference in `results/<commit>/*.md` against `source/<commit>/` without calling `agy` or spending quota, flagging missing files and out-of-range line numbers.
- **Standards-backed checklists.** Each area automatically receives a compact checklist mapped from **OWASP ASVS**, **OWASP Cheat Sheet Series**, and **MITRE CWE** (`crypto`, `auth`, `input`, `network`, `interface`, `exec`, `memory`), and findings are asked to include `CWE-XXX` IDs. Override inference with an optional `"kind"` field in `areas.json`.

## Options

| Flag | Purpose |
|------|---------|
| `--dry-run` | Show the chosen model, remaining quota, and what would be scanned. |
| `--rev REF` | Scan a specific tag, branch, or commit. |
| `--area NAME` | Scan only the named area(s) again (repeatable) without editing `state.json`. |
| `--full` | Re-scan everything from scratch instead of only what changed. |
| `--model ID` | Use a specific model from `agy models`. |
| `--max-areas N` | Maximum areas per run (default `3`). |
| `--min-quota P` | Stop when remaining Gemini quota is below `P` % (default `30`). |
| `--timeout SEC` | Stop a hung `agy` call after `SEC` seconds (default `900`). |
| `--allow-secret-files` | Proceed even if committed file names look like secrets. |
| `--verify` | Verify `path:line` citations in saved reports against the source copy (0 quota). |

> [!IMPORTANT]
> The committed source code of the scanned repository is sent to Google's Gemini service under your own account. Use it only on code that you may share that way.

## Install

You need Python 3.9 or newer, `git`, and Antigravity CLI, signed in.

Copy the folder [`skills/gemini-security-audit`](skills/gemini-security-audit) into your agent's skills folder. For Claude Code that is `~/.claude/skills/`, or `.claude/skills/` inside one project:

```sh
git clone https://github.com/ahmtozdmr/capraz-sec
mkdir -p ~/.claude/skills
cp -r capraz-sec/skills/gemini-security-audit ~/.claude/skills/
```

Then ask your agent:

> Get an independent security audit of this repository from Gemini.

The skill is a single file, [`SKILL.md`](skills/gemini-security-audit/SKILL.md), with the Python script inside. The script needs no packages.

## State of the beta

- The method comes from a real audit, done with an earlier PowerShell script and the real `agy` on Windows.
- The Python script has completed its first scan with the real `agy` on Windows: one small area of a Rust project. Choosing the model, reading the quota and saving the report worked, and the repository was unchanged. Gemini reported that it could not list folders and had to guess file names. The script now gives it a list of the files. This has been tested only with a stand-in for `agy`, on Linux.
- Continuing an interrupted scan, stopping at the quota limit and scanning only what changed have so far been tested **only with a stand-in for `agy`, on Linux**.
- Not yet tried: macOS, and Linux with the real `agy`.
- Whether the quota is read correctly depends on the output of `agy usage`. If it cannot be read, only the limit of three areas a run applies.

If something does not work, please open an issue with the output of `--dry-run` and your `agy` version. Do not post findings about your own code there.

An audit by a language model does not replace a professional penetration test. A clean report does not mean that the code is secure.

## Türkçe

ÇaprazSec (`capraz-sec`), git deponuz için bağımsız bir güvenlik denetimi yaptıran bir ajan skill'idir. Kodu Antigravity CLI (`agy`) üzerinden Gemini okur. Kendi ajanınız, örneğin Claude Code, her bulguyu kodda tek tek doğrular, yanlış alarmları ayıklar ve size öncelik sırasına konmuş kısa bir rapor sunar.

- Gemini deponun bir kopyasında çalışır; yazma, komut çalıştırma, URL ve MCP erişimi kapalıdır. Ajan talimat dosyaları (`.agents`, `.claude`, `.cursor`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `copilot-instructions.md`) kopyaya alınmaz.
- Taramadan önce commit edilmiş dosya adlarında `.env`, `*.key`, `*.pem`, `*.p12`, `*.pfx` ve SSH özel anahtarları aranır; bulunursa tarama durur (`--allow-secret-files` ile bilinçli geçilebilir).
- `--timeout` (varsayılan `900` sn) takılan çağrıları durdurur; `--area <ad>` tek alanı yeniden tarar; `--verify` raporlardaki `dosya:satır` referanslarını kota harcamadan kaynak kopyada doğrular.
- Siz seçmeden hiçbir düzeltme yapılmaz.
- Commit edilmiş kaynak kod, kendi hesabınızla Google'ın Gemini hizmetine gönderilir.
- Bu bir beta sürümüdür. Python betiği gerçek `agy` ile Windows'ta küçük bir bölümü başarıyla taradı. Mock `agy` birim testleri GitHub Actions ile Linux, Windows ve macOS üzerinde çalışır.

Kurmak için `skills/gemini-security-audit` klasörünü `~/.claude/skills/` içine kopyalayın.

## License

[MIT](LICENSE). Not affiliated with Google or Anthropic. Gemini and Antigravity are names of Google, Claude is a name of Anthropic.
