# Suite Play Scanner

**Suite Play** is an open source, local security scanner for agent skills, prompts, and text files. It examines Markdown, configuration files, and scripts for suspicious links, prompt injection, credential access, obfuscation, and risky commands. The scanner reads files locally, does not run scanned content, and does not contact URLs found inside files.

Created by **Marcelo A Dias (Marcelo Augusto Dias)**. Project and author credit: **suiteplay.app**. Distributed under the MIT license; retain the copyright and license notices when redistributing.

Findings are heuristic indicators for human review. An alert does not prove a file is malicious, and a clean result cannot guarantee safety.

## Requirements and installation

Python 3.10 or newer is required. Core dependencies are `rich>=13.7.0` and `PyYAML>=6.0.1`. The optional `mcp` extra installs the MCP SDK. The `dev` extra installs `pytest`, `pyinstaller`, and Textual for legacy UI tests. `git` is needed only to clone the project. Installation needs internet access; scanning remains offline.

### Windows PowerShell with uv

```powershell
git clone https://github.com/marceloadias/suite-play.git
Set-Location suite-play
$env:UV_CACHE_DIR = Join-Path (Get-Location) '.uv-cache'
uv sync --extra mcp --extra dev
uv run --offline --extra mcp --extra dev python -m suiteplay --version
uv run --offline --extra mcp --extra dev python -m suiteplay
```

### Windows PowerShell with pip

```powershell
git clone https://github.com/marceloadias/suite-play.git
Set-Location suite-play
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[mcp,dev]"
.\.venv\Scripts\suiteplay.exe --version
.\.venv\Scripts\suiteplay.exe
```

If your Python environment does not include pip, use the uv installation above.

### Linux or macOS with pip

```bash
git clone https://github.com/marceloadias/suite-play.git
cd suite-play
python3 -m venv .venv
./.venv/bin/python -m pip install -e '.[mcp,dev]'
./.venv/bin/suiteplay --version
./.venv/bin/suiteplay
```

To install without MCP or test tools, replace `.[mcp,dev]` with `.`.

### Make the command available in any terminal

From the repository root, use:

```powershell
uv tool install --editable '.[mcp]'
uv tool update-shell
```

Open a new PowerShell, CMD, or agent terminal and run `suiteplay --version`. The editable installation uses this repository, so keep it in place. For a GitHub installation independent of a local checkout:

```powershell
uv tool install 'suite-play[mcp] @ git+https://github.com/marceloadias/suite-play.git'
```

## Command menu

Run `suiteplay` in an interactive terminal. The menu accepts typed commands and uses American English throughout:

| Command | Action |
| --- | --- |
| `/scan` | Scan the system, or a file or directory after the baseline |
| `/blacklist` | Manage blocked domains and URLs |
| `/rules` | View built in rules and manage custom link indicators |
| `/freezer` | List or restore frozen files |
| `/report` | Save the most recent findings table |
| `/watch` | Configure continuous file monitoring |
| `/sponsor` | Show the official GitHub Sponsors link |
| `/help` | Show commands |
| `/cls` | Clear the terminal |
| `/exit` | Exit silently |

`suiteplay menu` also accepts commands from standard input. When `suiteplay` runs without an interactive terminal, it prints CLI help. Pressing Esc during a scan stops it without requiring a menu command. Progress lines show file names and percentages without an Esc label.

## Direct CLI commands

Complete one full system scan before scanning individual files or folders. A cancelled full scan does not unlock individual scans. You can audit without moving files by using `--no-freeze`.

```text
suiteplay scan --full-system --no-freeze
suiteplay scan ./my-skills --save-table findings.csv
suiteplay scan ./my-skills --json report.json --csv report.csv
suiteplay scan ./my-skills --severity high --fail-on-alerts
suiteplay scan ./my-skills --no-recursive --max-size-mb 5 --max-depth 8
suiteplay scan ./my-skills --no-freeze
suiteplay freezer list
suiteplay freezer thaw
suiteplay freezer thaw FRZ-ID
suiteplay rules list
suiteplay about
suiteplay about --open-sponsor
```

The scan displays stage progress, totals, a spinner beside the active file, and a consolidated table of alerted or frozen items. Terminal redraws are limited to keep the display steady. Only findings are written as individual entries to the progress log. Use `--progress-log path.jsonl` to save progress and summary events. Findings can be exported as CSV, JSON, Markdown, or text from the menu; `--save-table` saves CSV from the CLI. CSV column names and output text use American English.

The scanner normally freezes a user file only when its heuristic finds a sufficient combination of signals. Freezing stores a verified copy in the local freezer and removes the original after validating it. Built in guards prevent freezing operating system files and Suite Play files. In the text menu, `/freezer` → `2` lists frozen items by number; select one and confirm its original path to restore it. In an interactive terminal, `suiteplay freezer thaw` offers the same numbered selection. For scripts, use `suiteplay freezer thaw FRZ-ID`; `--to PATH` selects another destination. Restoration verifies SHA-256 and never overwrites an existing destination. A link match alone does not trigger automatic freezing.

## Blocklist and exceptions

```text
suiteplay blacklist add example.invalid
suiteplay blacklist add https://example.invalid/suspicious-path
suiteplay blacklist import ./links.txt
suiteplay blacklist list
suiteplay blacklist list --all
suiteplay blacklist check ./SKILL.md
suiteplay blacklist remove example.invalid
suiteplay exceptions add domain example.com --reason "Reviewed false positive"
suiteplay exceptions list
suiteplay exceptions remove EXC-ID
```

Local imports accept CSV, JSON, Markdown, TXT, and YAML lists. The terminal displays loading progress and a preview of included links. The active watcher reloads the blocklist after changes. Exceptions apply only to the exact URL or domain and never disable built in prompt injection rules. A blocklist match is an indicator for review, not proof of malware. The blocklist does not change DNS or network traffic.

User supplied campaign indicator snapshots and derived indexes are documented in [threat-intel/README.md](threat-intel/README.md). They are not loaded automatically.

## Continuous monitoring

After the full system baseline, the watcher can audit files in Downloads, existing skill directories, and folders you add:

```text
suiteplay watch list
suiteplay watch add ./my-skills
suiteplay watch run
suiteplay watch status
suiteplay watch stop
```

`watch run` remains in the current terminal until Ctrl+C or `watch stop` is sent from another terminal. It audits existing files at startup without freezing them, then checks stable new or changed supported text files. The default is audit only; `watch run --freeze` enables freezing for later changes. The watcher does not analyze closed ZIP archives or binary installers, and it does not register itself for operating system startup. Its JSONL log records counts and findings rather than every clean file.

## MCP integration

Install the `mcp` extra, then configure an MCP client to launch the local server over stdio:

```json
{
  "mcpServers": {
    "suiteplay": {
      "command": "suiteplay",
      "args": ["mcp"]
    }
  }
}
```

`suiteplay mcp` waits for client messages on standard input. It does not open a window or print the menu. To select a data directory, place `"--data-dir", "PATH"` before `"mcp"` in the arguments. The MCP tools can start audits, poll progress, list findings and frozen items, and read watcher status. MCP scans are audit only and cannot freeze or restore files. The same baseline requirement applies. Each MCP client needs its own configuration; installing the command does not configure other applications automatically.

To run the local MCP smoke test from the repository root:

```powershell
$env:UV_CACHE_DIR = Join-Path (Get-Location) '.uv-cache'
uv run --offline --extra mcp python scripts/test_mcp_local.py
```

The smoke test uses temporary data and does not scan your real operating system.

## Threat intelligence sources

Built in rules detect several common instruction override, secret access, encoded execution, hidden Markdown, and invisible Unicode patterns. `SP-PIJ-010` also recognizes a forged primary directive when it is followed by an instruction. Network feeds are not downloaded during scanning. URLhaus and PhishTank require application credentials or impose download limits, OpenPhish has separate usage terms, and OSV is a package vulnerability service rather than a malicious URL list. Review a feed's license and provenance before importing it locally. Large hosts lists need an indexed matcher before they can be imported efficiently as individual rules.

## Tests

From the repository root:

```powershell
$env:UV_CACHE_DIR = Join-Path (Get-Location) '.uv-cache'
uv sync --extra mcp --extra dev
$testRoot = Join-Path (Get-Location) ('.suiteplay-test-' + [guid]::NewGuid().ToString('N'))
uv run --offline --extra mcp --extra dev python -m pytest -q -p no:cacheprovider --basetemp $testRoot
```

On Linux or macOS, use `./.venv/bin/python -m pytest -q -p no:cacheprovider --basetemp .suiteplay-test` after installing `.[mcp,dev]`.

## License and credits

Suite Play is licensed under MIT. Copyright and project credit belong to **Marcelo A Dias (Marcelo Augusto Dias)** and **suiteplay.app**. See [LICENSE](LICENSE) for the full license text.

## Support the project

Sponsor Marcelo A Dias through [GitHub Sponsors](https://github.com/sponsors/marceloadias). The same destination appears through `/sponsor`, `suiteplay about`, and `suiteplay about --open-sponsor`. GitHub's repository Sponsor button is configured in `.github/FUNDING.yml`. The legacy `--open-donate` option also opens the GitHub Sponsors page. The PayPal link remains available in the `about` information as an alternative.
