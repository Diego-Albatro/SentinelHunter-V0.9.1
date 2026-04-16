# SentinelHunter

Enterprise web security scanner focused on validated findings and low false positives.

## Key Features

- Passive, active, and enrichment scanning
- Validation-first detection aimed at reducing false-positive noise
- Interactive CLI launcher for guided scan setup
- Direct CLI usage for scripting and repeatable workflows
- Conservative WAF-aware adaptive retry on selected validation paths
- Clean terminal findings output with JSON and HTML reporting

## Installation

Requires Python 3.9 or newer.
SentinelHunter is distributed for source installation or private package delivery; it is not published on public PyPI.
For private package installs, see `PRIVATE_INSTALL.md`.

### Option A: HTTPS

```bash
git clone https://github.com/Diego-Albatro/SentinelHunter-V0.9.1.git
cd SentinelHunter-V0.9.1
python -m pip install -e .
```

If prompted for a password, use a GitHub Personal Access Token instead of your account password.

### Option B: SSH (recommended)

```bash
git clone git@github.com:Diego-Albatro/SentinelHunter-V0.9.1.git
cd SentinelHunter-V0.9.1
python -m pip install -e .
```

SSH avoids repeated authentication prompts and is recommended for regular use.

## Usage

### Interactive Mode

```powershell
sentinelhunter
```

### CLI Mode

```powershell
sentinelhunter scan -u https://example.com -m balanced
```

### Desktop GUI

The optional desktop GUI exposes the main SentinelHunter workflows without replacing the CLI backend. The supported source entrypoint is:

```powershell
python -m pip install -r requirements-gui.txt
python -m sentinelhunter.gui
```

The supported Windows package is built with:

```powershell
powershell -ExecutionPolicy Bypass -File tools\build_windows_gui.ps1
```

Run or distribute only the full `dist\sentinelhunter-gui\` folder. Do not run PyInstaller intermediates from `build\` or obsolete standalone GUI artifacts. See `docs/desktop_gui.md` for GUI pages, packaging notes, and smoke checks.

### Example Commands

Balanced scan:

```powershell
sentinelhunter scan -u https://example.com -m balanced
```

No-crawl scan:

```powershell
sentinelhunter scan -u https://example.com -m balanced --no-crawl --print-findings
```

Deep scan with reports:

```powershell
sentinelhunter scan -u https://example.com -m deep --report-formats json,html
```

Compatibility path:

```powershell
python -m core.scanner scan -u https://example.com -m balanced
```

## Output

- Terminal findings are shown in a compact, readable format.
- JSON and HTML reports can be generated with `--report-formats json,html`.
- Use `--verbose` to show detailed validation logs and rejection reasons.

## Safety Notice

Only scan assets you are authorized to test.

## Project Status

SentinelHunter is currently in the `v0.9.1 beta` private distribution line and is actively evolving.
