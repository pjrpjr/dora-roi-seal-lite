# Handoff — MAINLINE-M16-DORA-ROI-SEAL (`dora-roi-seal-lite`)

- **Git Branch**: `cloud/mainline-m16-dora-roi-seal`
- **Mission**: EU DORA (EU) 2022/2554 & ITS (EU) 2024/2956 Register of Information cross-table integrity, malformed CSV/JSON negative controls, and deterministic bilateral Ed25519 + RFC 3161 sealing.
- **External Pip Dependencies**: `0` (Python 3.12 stdlib + OpenSSL 3.0.13)

## Files Changed / Added
- `sovereign_core/cosign.py`: Added optional `issued_at` / `signed_at` / `created_at` determinism parameters to `build_rfc3161_tsq`, `initiate_cosign`, `countersign_attestation`, and `cosign_attestation` (preserving default wall-clock behavior).
- `adapters/eu_dora_ict_roi/loaders.py`: Added strict JSON (`parse_dora_json`, `load_dora_json`) and multi-table CSV (`parse_dora_csv_tables`, `load_dora_csv_dir`, `export_dora_csv_tables`) loaders with `DORAPackageFormatError` negative controls (UTF-8, BOM, NUL bytes, duplicate JSON keys, `NaN`/`Infinity`, ragged CSV rows, duplicate/missing/empty headers, invalid booleans/integers, `b_01` row count).
- `adapters/eu_dora_ict_roi/dora_roi_seal.py`: Upgraded `evaluate_dora_package` with fail-closed type validation, ISO-8601 date & ISO-3166-1 alpha-2 country checks, B_01/B_05/B_02/B_07/B_05_02 cross-table LEI/ID/contract/provider consistency, Art. 30(2)/(3) strict boolean enforcement, subcontractor chain rank/continuity/cycle/CIF prior-approval checks, strengthened `verify_dora_bundle(..., package=...)`, and `--csv-dir` / `--verify` / `--out-cert` / `--issued-at` CLI flags.
- `adapters/eu_dora_ict_roi/__init__.py`: Exported new loader APIs and `DORAPackageFormatError`.
- `tests/__init__.py`, `tests/test_cross_table_integrity.py`, `tests/test_malformed_inputs.py`, `tests/test_deterministic_seal.py`: 27 new tests alongside `test_standalone.py`.
- `SOTA_SCOREBOARD.json`, `HANDOFF.md`: Mission done-proof artifacts.

## Verification & Measured Results
- **Test Command**: `python3 -m unittest discover -v`
- **Test Result**: `28/28` passed (`0` failures, `0` skipped, `1.382s`).
- **Live CLI Smoke**: Sealed built-in demo (`--issued-at 2026-12-07T06:21:58Z`) and verified via `--verify`:
  - `verdict`: `PASS_EU_DORA_ROI_SEALED` (`exit_code=0`)
  - `reason`: `VERIFIED_BILATERAL_ED25519_RFC3161`
  - `cert_id`: `EU_DORA_ICT_ROI-4E647707AF38`
  - `roi_merkle_root`: `12da9e86bd5b5561007ac18d7d577df9d3f5859db35045d5cc82a7095dcffe09`
  - `external_receipts_sha256`: `2b4a62f874865a23899225fb0fdc5f3216137fd1f7601cda76d2cf6ea47684bb`

## Wave+1 Follow-Up (Owning Foreman)
- Add full EBA ITS (EU) 2024/2956 xBRL-CSV ZIP archive ingestion/packaging (`META-INF/reports.json` + `parameters.csv`) and optional live RFC 3161 TSA responder `.tsr` verification tests.
