# Phase 8 Service Packaging

Phase 8 turns a completed SentinelHunter run into a repeatable service-delivery workflow. It adds engagement presets, delivery bundle generation, run metadata, and concise operator handoff output while preserving the Phase 6 safe-mode guardrails and Phase 7 client-ready reports.

## Recommended Order

1. Review the CLI contract: [cli_contract.md](cli_contract.md)
2. Choose a preset and config style: [configuration.md](configuration.md)
3. Run the service workflow: [service_delivery_workflow.md](service_delivery_workflow.md)
4. Review the generated bundle: [findings_bundle.md](findings_bundle.md)
5. Use the broader handoff material when needed: [operator_handoff.md](operator_handoff.md)
6. For monetized service discipline, continue to [README_phase9.md](README_phase9.md)

## Presets

- `client-delivery`: endpoint-only, real-target-safe, quick, no crawl, JSON/HTML reports, delivery bundle enabled.
- `api-endpoint-review`: endpoint-only, real-target-safe, quick, no crawl, focused core/misconfig coverage, delivery bundle enabled.
- `auth-validation`: balanced multi-context auth validation, JSON/HTML reports, delivery bundle enabled.
- `local-lab`: quick local smoke workflow, no crawl, JSON/HTML reports, bundle disabled by default.

## Example Commands

```powershell
python -m core.scanner scan -u https://api.example.com/v1/users/123 --preset client-delivery
```

```powershell
python -m core.scanner scan --config configs/client_delivery_endpoint.json
```

```powershell
python -m core.scanner scan -u http://localhost:3000/api/Users?id=2 --preset api-endpoint-review --out-dir reports/phase8_demo --bundle-dir delivery_bundles/phase8_demo
```

## Output

Bundle-capable presets write a directory under `delivery_bundles/` with:

- `reports/`
- `evidence/`
- `summaries/`
- `run_metadata/`
- `README.md`

The HTML report is the primary review artifact when generated. The JSON report and bundle metadata are intended for reproducibility and operator review.
