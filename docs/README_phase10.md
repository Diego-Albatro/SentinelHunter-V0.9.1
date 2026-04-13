# Phase 10 Productization Index

Phase 10 turns SentinelHunter delivery bundles into a local product-operations workflow for managing many runs.

Use these assets in order:

1. Review the product operations guide: `docs/product_operations.md`.
2. Choose or edit a product profile: `configs/product_profiles.json`.
3. Run a bundle-capable scan with `--product-profile` or an existing `--preset`.
4. Confirm the run was written to `.sentinelhunter/run_registry.json`.
5. Use `python -m core.scanner runs list` and `python -m core.scanner runs detail <run_id>` to navigate runs.
6. Use `python -m core.scanner bundle inspect <bundle_path>` to verify handoff package integrity.
7. Export safe catalog metadata with `python -m core.scanner runs export <file>`.
8. Generate a local run index with `python -m core.scanner runs dashboard`.
9. Review cleanup candidates with `python -m core.scanner runs cleanup --older-than-days 30`.

Phase 10 does not change detection logic, auth-diff validation, report schema, or Phase 9 handoff discipline.
