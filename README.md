# SentinelHunter

Terminal-first web security scanner with an interactive launcher and a direct CLI command.

## Requirements

- Python 3.9 or newer

## Install

For local development, use an editable install:

```powershell
python -m pip install -e .
```

For a normal local install, use:

```powershell
python -m pip install .
```

## Launch

After installation, the primary CLI command is `sentinelhunter`:

```powershell
sentinelhunter
sentinelhunter --help
sentinelhunter scan --help
sentinelhunter scan -u https://example.com -m balanced
```

## Compatibility

The direct module entry path remains available:

```powershell
python -m core.scanner
python -m core.scanner --help
```
