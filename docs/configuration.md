# SentinelHunter Configuration

SentinelHunter supports repeatable scan settings through a JSON config file passed to `scan --config`.

```powershell
python -m core.scanner scan --config configs/example_scan.json
```

Explicit CLI values override config values where practical. For example, an operator can use the same config but change the output folder:

```powershell
python -m core.scanner scan --config configs/example_scan.json --out-dir reports/client_a
```

## Config Schema

The config root may be either the scan object directly or an object with a `scan` key.

```json
{
  "scan": {
    "target": "https://api.example.test",
    "mode": "balanced",
    "crawl": true,
    "max_urls": 20,
    "features": ["default"],
    "report": true,
    "report_formats": ["json", "html"],
    "out_dir": "reports",
    "print_findings": false,
    "verbose": false,
    "auth_context_files": {
      "user_a": "auth_context_user_a.example.json",
      "user_b": "auth_context_user_b.example.json"
    }
  }
}
```

## Supported Fields

- `target` or `url`: Target URL.
- `mode`: `quick`, `balanced`, or `deep`.
- `crawl`: `true` to use same-origin crawl discovery.
- `no_crawl`: `true` to scan only the exact target.
- `max_urls`: Optional URL cap override.
- `features`: Feature group string or list.
- `enable_modules`: Enables the optional module layer.
- `report`: `true` to generate reports.
- `report_formats`: `json`, `html`, `both`, or a list such as `["json", "html"]`.
- `out_dir`: Report output directory.
- `print_findings`: Print terminal findings.
- `verbose`: Show detailed detector diagnostics.
- `auth_headers`: Dict or list of headers for a single authenticated context.
- `auth_cookies`: Dict or list of cookies for a single authenticated context.
- `auth_label`: Label for a single authenticated context.
- `auth_context_files`: User A/User B auth profile files for multi-context auth-diff scans.
- `auth_contexts`: Inline User A/User B auth profiles.

## Auth Context Files

Auth context files are JSON objects. Example:

```json
{
  "authorization": "Bearer <USER_A_TOKEN>",
  "cookies": {
    "session": "<USER_A_SESSION_COOKIE>"
  }
}
```

Supported auth profile fields:

- `authorization`: Full Authorization header value.
- `token`: Token value that will be converted to `Bearer <token>`.
- `headers`: Additional headers.
- `cookies`: Cookie mapping or browser-style cookie list.
- `cookie`: Raw cookie header string.

Do not commit real client tokens or session cookies. Keep real auth files outside version control or use temporary operator-only paths.

## Included Example Configs

- `configs/example_scan.json`: Template for a balanced authenticated API scan.
- `configs/demo_localhost_scan.json`: Runnable local smoke-test config for `http://localhost:3000` with no secrets.
- `configs/auth_context_user_a.example.json`: Placeholder User A auth profile.
- `configs/auth_context_user_b.example.json`: Placeholder User B auth profile.

## Validation Command

Use this command to verify config loading without real auth material:

```powershell
python -m core.scanner scan --config configs/demo_localhost_scan.json
```

Expected result:

- Config load log appears.
- Scan completes.
- JSON and HTML reports are generated under `reports/config_demo`.
