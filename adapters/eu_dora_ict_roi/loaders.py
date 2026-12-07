"""Strict JSON and multi-table xBRL-CSV ingestion & export for EU DORA Register of Information.

Zero external dependencies: uses Python 3.10+ stdlib (`csv`, `io`, `json`, `pathlib`, `re`).
Enforces fail-closed negative controls on malformed encodings, NUL bytes, malformed JSON
(syntax errors, non-finite NaN/Infinity constants, duplicate object keys, non-object roots),
and malformed CSVs (missing tables, missing/empty/duplicate headers, unclosed quotes, ragged rows,
invalid boolean/integer literals, and invalid B_01 cardinality).
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
import re
from typing import Any, Mapping

ART30_STANDARD_CLAUSES: tuple[str, ...] = (
    "service_description",
    "data_processing_locations",
    "data_protection_availability",
    "sla_quantitative_targets",
    "incident_assistance",
    "authority_cooperation",
    "termination_rights",
)

ART30_CIF_CLAUSES: tuple[str, ...] = (
    "unrestricted_audit_access_rights",
    "exit_strategy_transition_period",
    "subcontracting_prior_approval",
    "tlpt_participation_obligation",
    "business_contingency_testing",
)

REQUIRED_CSV_TABLES: tuple[str, ...] = ("b_01.csv", "b_02.csv", "b_05.csv", "b_07.csv")
OPTIONAL_CSV_TABLES: tuple[str, ...] = ("b_05_02.csv",)

B01_REQUIRED_HEADERS: tuple[str, ...] = ("lei", "legal_name", "entity_type", "country_iso")
B05_REQUIRED_HEADERS: tuple[str, ...] = ("provider_id", "lei", "name", "hq_country_iso")
B02_REQUIRED_HEADERS: tuple[str, ...] = (
    "contract_ref",
    "provider_id",
    "supports_critical_or_important_function",
    "data_storage_country_iso",
    *ART30_STANDARD_CLAUSES,
    *ART30_CIF_CLAUSES,
)
B07_REQUIRED_HEADERS: tuple[str, ...] = (
    "function_id",
    "name",
    "critical_or_important",
    "contract_ref",
    "exit_plan_tested",
)
B05_02_REQUIRED_HEADERS: tuple[str, ...] = (
    "subcontractor_id",
    "lei",
    "name",
    "contract_ref",
    "parent_id",
    "rank",
)

_TRUE_TOKENS = frozenset({"true", "1", "yes"})
_FALSE_TOKENS = frozenset({"false", "0", "no"})
_INT_RE = re.compile(r"^[+-]?[0-9]+$")


class DORAPackageFormatError(ValueError):
    """Fail-closed format/parsing error raised for malformed DORA JSON or CSV inputs."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def _decode_strict_utf8(raw: str | bytes, *, source: str) -> str:
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise DORAPackageFormatError("INVALID_UTF8", f"{source}: {exc}") from exc
    elif isinstance(raw, str):
        text = raw
    else:
        raise DORAPackageFormatError("INVALID_INPUT_TYPE", f"{source}: expected str or bytes")
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _reject_non_finite_constant(token: str) -> Any:
    raise DORAPackageFormatError(
        "JSON_NON_FINITE_CONSTANT",
        f"Non-standard JSON constant {token!r} is forbidden",
    )


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise DORAPackageFormatError(
                "JSON_DUPLICATE_KEY",
                f"Duplicate JSON object key {key!r}",
            )
        obj[key] = val
    return obj


def parse_dora_json(raw: str | bytes) -> dict[str, Any]:
    """Strictly parse a DORA RoI JSON payload, rejecting duplicate keys and non-finite constants."""
    text = _decode_strict_utf8(raw, source="json")
    if not text.strip():
        raise DORAPackageFormatError("EMPTY_JSON", "JSON input is empty")
    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_non_finite_constant,
            object_pairs_hook=_no_duplicate_keys_hook,
        )
    except DORAPackageFormatError:
        raise
    except json.JSONDecodeError as exc:
        raise DORAPackageFormatError("MALFORMED_JSON", f"Line {exc.lineno} col {exc.colno}: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise DORAPackageFormatError(
            "INVALID_ROOT_TYPE",
            f"JSON root must be an object, got {type(parsed).__name__}",
        )
    return parsed


def load_dora_json(path: Path | str) -> dict[str, Any]:
    """Read and strictly parse a DORA RoI JSON file from disk."""
    p = Path(path)
    if not p.is_file():
        raise DORAPackageFormatError("FILE_NOT_FOUND", f"JSON file does not exist: {p}")
    return parse_dora_json(p.read_bytes())


def _parse_strict_bool(raw_val: str, *, table: str, row_num: int, field: str) -> bool:
    norm = raw_val.strip().lower()
    if norm in _TRUE_TOKENS:
        return True
    if norm in _FALSE_TOKENS:
        return False
    raise DORAPackageFormatError(
        "CSV_INVALID_BOOLEAN",
        f"{table} row {row_num} column {field!r}: invalid boolean {raw_val!r}",
    )


def _parse_strict_int(raw_val: str, *, table: str, row_num: int, field: str) -> int:
    norm = raw_val.strip()
    if not _INT_RE.match(norm):
        raise DORAPackageFormatError(
            "CSV_INVALID_INTEGER",
            f"{table} row {row_num} column {field!r}: invalid integer {raw_val!r}",
        )
    return int(norm, 10)


def _read_csv_rows(
    raw: str | bytes,
    *,
    table: str,
    required_headers: tuple[str, ...],
) -> list[dict[str, str]]:
    text = _decode_strict_utf8(raw, source=table)
    if "\x00" in text:
        raise DORAPackageFormatError("CSV_NULL_BYTE", f"{table}: contains forbidden NUL byte")
    if not text.strip():
        raise DORAPackageFormatError("CSV_EMPTY_FILE", f"{table}: file is empty")

    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    try:
        rows = list(reader)
    except csv.Error as exc:
        raise DORAPackageFormatError("CSV_MALFORMED_SYNTAX", f"{table}: {exc}") from exc

    if not rows:
        raise DORAPackageFormatError("CSV_EMPTY_FILE", f"{table}: missing header row")

    headers = [h.strip() for h in rows[0]]
    if not headers or any(h == "" for h in headers):
        raise DORAPackageFormatError("CSV_EMPTY_HEADER", f"{table}: header row contains empty column name")

    seen_headers: set[str] = set()
    for h in headers:
        if h in seen_headers:
            raise DORAPackageFormatError("CSV_DUPLICATE_HEADER", f"{table}: duplicate column {h!r}")
        seen_headers.add(h)

    missing_cols = [col for col in required_headers if col not in seen_headers]
    if missing_cols:
        raise DORAPackageFormatError(
            "CSV_MISSING_HEADERS",
            f"{table}: missing required columns {', '.join(missing_cols)}",
        )

    parsed_rows: list[dict[str, str]] = []
    for row_idx, row in enumerate(rows[1:], start=2):
        if len(row) != len(headers):
            raise DORAPackageFormatError(
                "CSV_COLUMN_MISMATCH",
                f"{table} row {row_idx}: expected {len(headers)} columns, got {len(row)}",
            )
        parsed_rows.append(dict(zip(headers, row)))
    return parsed_rows


def parse_dora_csv_tables(
    tables: Mapping[str, str | bytes],
    *,
    reporting_reference_date: str | None = None,
) -> dict[str, Any]:
    """Parse strict multi-table DORA RoI CSV files into a canonical DORA package dictionary."""
    if not isinstance(tables, Mapping):
        raise DORAPackageFormatError("INVALID_TABLES_MAP", "tables must be a mapping of filename to CSV content")

    normalized_tables: dict[str, str | bytes] = {}
    for name, content in tables.items():
        key = str(name).strip().lower()
        if key in normalized_tables:
            raise DORAPackageFormatError("CSV_DUPLICATE_TABLE", f"Duplicate CSV table key {name!r}")
        normalized_tables[key] = content

    for req_tbl in REQUIRED_CSV_TABLES:
        if req_tbl not in normalized_tables:
            raise DORAPackageFormatError("CSV_MISSING_TABLE", f"Missing required CSV table {req_tbl!r}")

    b01_rows = _read_csv_rows(normalized_tables["b_01.csv"], table="b_01.csv", required_headers=B01_REQUIRED_HEADERS)
    if len(b01_rows) != 1:
        raise DORAPackageFormatError(
            "CSV_B01_ROW_COUNT",
            f"b_01.csv must contain exactly 1 entity row, got {len(b01_rows)}",
        )
    b01_row = b01_rows[0]
    ref_date = reporting_reference_date
    if ref_date is None:
        raw_ref = b01_row.get("reporting_reference_date", "").strip()
        ref_date = raw_ref if raw_ref else "2026-12-31"

    b01_entity = {
        "lei": b01_row["lei"].strip(),
        "legal_name": b01_row["legal_name"].strip(),
        "entity_type": b01_row["entity_type"].strip(),
        "country_iso": b01_row["country_iso"].strip(),
    }

    b05_rows = _read_csv_rows(normalized_tables["b_05.csv"], table="b_05.csv", required_headers=B05_REQUIRED_HEADERS)
    b05_providers = [
        {
            "provider_id": row["provider_id"].strip(),
            "lei": row["lei"].strip(),
            "name": row["name"].strip(),
            "hq_country_iso": row["hq_country_iso"].strip(),
        }
        for row in b05_rows
    ]

    b02_rows = _read_csv_rows(normalized_tables["b_02.csv"], table="b_02.csv", required_headers=B02_REQUIRED_HEADERS)
    b02_contracts: list[dict[str, Any]] = []
    for row_idx, row in enumerate(b02_rows, start=2):
        clauses: dict[str, bool] = {}
        for clause_name in (*ART30_STANDARD_CLAUSES, *ART30_CIF_CLAUSES):
            clauses[clause_name] = _parse_strict_bool(
                row[clause_name],
                table="b_02.csv",
                row_num=row_idx,
                field=clause_name,
            )
        ctr: dict[str, Any] = {
            "contract_ref": row["contract_ref"].strip(),
            "provider_id": row["provider_id"].strip(),
            "supports_critical_or_important_function": _parse_strict_bool(
                row["supports_critical_or_important_function"],
                table="b_02.csv",
                row_num=row_idx,
                field="supports_critical_or_important_function",
            ),
            "data_storage_country_iso": row["data_storage_country_iso"].strip(),
            "art30_clauses": clauses,
        }
        if row.get("entity_lei", "").strip():
            ctr["entity_lei"] = row["entity_lei"].strip()
        if row.get("provider_lei", "").strip():
            ctr["provider_lei"] = row["provider_lei"].strip()
        b02_contracts.append(ctr)

    b07_rows = _read_csv_rows(normalized_tables["b_07.csv"], table="b_07.csv", required_headers=B07_REQUIRED_HEADERS)
    b07_functions: list[dict[str, Any]] = []
    for row_idx, row in enumerate(b07_rows, start=2):
        fn: dict[str, Any] = {
            "function_id": row["function_id"].strip(),
            "name": row["name"].strip(),
            "critical_or_important": _parse_strict_bool(
                row["critical_or_important"],
                table="b_07.csv",
                row_num=row_idx,
                field="critical_or_important",
            ),
            "contract_ref": row["contract_ref"].strip(),
            "exit_plan_tested": _parse_strict_bool(
                row["exit_plan_tested"],
                table="b_07.csv",
                row_num=row_idx,
                field="exit_plan_tested",
            ),
        }
        if row.get("entity_lei", "").strip():
            fn["entity_lei"] = row["entity_lei"].strip()
        if row.get("provider_id", "").strip():
            fn["provider_id"] = row["provider_id"].strip()
        if row.get("provider_lei", "").strip():
            fn["provider_lei"] = row["provider_lei"].strip()
        b07_functions.append(fn)

    package: dict[str, Any] = {
        "reporting_reference_date": ref_date,
        "b01_financial_entity": b01_entity,
        "b05_ict_providers": b05_providers,
        "b02_contractual_arrangements": b02_contracts,
        "b07_functions": b07_functions,
    }

    if "b_05_02.csv" in normalized_tables:
        b05_02_rows = _read_csv_rows(
            normalized_tables["b_05_02.csv"],
            table="b_05_02.csv",
            required_headers=B05_02_REQUIRED_HEADERS,
        )
        b05_02_subs: list[dict[str, Any]] = []
        for row_idx, row in enumerate(b05_02_rows, start=2):
            sub: dict[str, Any] = {
                "subcontractor_id": row["subcontractor_id"].strip(),
                "lei": row["lei"].strip(),
                "name": row["name"].strip(),
                "contract_ref": row["contract_ref"].strip(),
                "parent_id": row["parent_id"].strip(),
                "rank": _parse_strict_int(
                    row["rank"],
                    table="b_05_02.csv",
                    row_num=row_idx,
                    field="rank",
                ),
            }
            if row.get("parent_lei", "").strip():
                sub["parent_lei"] = row["parent_lei"].strip()
            if "prior_approval_documented" in row and row["prior_approval_documented"].strip():
                sub["prior_approval_documented"] = _parse_strict_bool(
                    row["prior_approval_documented"],
                    table="b_05_02.csv",
                    row_num=row_idx,
                    field="prior_approval_documented",
                )
            b05_02_subs.append(sub)
        package["b05_02_subcontractors"] = b05_02_subs

    return package


def load_dora_csv_dir(
    directory: Path | str,
    *,
    reporting_reference_date: str | None = None,
) -> dict[str, Any]:
    """Load `b_01.csv`, `b_02.csv`, `b_05.csv`, `b_07.csv` (and optional `b_05_02.csv`) from a directory."""
    base = Path(directory)
    if not base.is_dir():
        raise DORAPackageFormatError("DIR_NOT_FOUND", f"CSV directory does not exist: {base}")

    tables: dict[str, bytes] = {}
    for fname in (*REQUIRED_CSV_TABLES, *OPTIONAL_CSV_TABLES):
        fpath = base / fname
        if fpath.is_file():
            tables[fname] = fpath.read_bytes()
    return parse_dora_csv_tables(tables, reporting_reference_date=reporting_reference_date)


def _render_csv(headers: list[str], rows: list[list[Any]]) -> str:
    buf = io.StringIO(newline="")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    writer.writerows(rows)
    return buf.getvalue()


def _fmt_bool(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def export_dora_csv_tables(package: Mapping[str, Any]) -> dict[str, str]:
    """Export a canonical DORA package dictionary to multi-table CSV strings."""
    b01 = package.get("b01_financial_entity") or {}
    b01_headers = [*B01_REQUIRED_HEADERS, "reporting_reference_date"]
    b01_row = [
        b01.get("lei", ""),
        b01.get("legal_name", ""),
        b01.get("entity_type", ""),
        b01.get("country_iso", ""),
        package.get("reporting_reference_date", "2026-12-31"),
    ]

    providers = package.get("b05_ict_providers") or []
    b05_rows = [
        [p.get("provider_id", ""), p.get("lei", ""), p.get("name", ""), p.get("hq_country_iso", "")]
        for p in providers
    ]

    contracts = package.get("b02_contractual_arrangements") or []
    b02_opt = [col for col in ("entity_lei", "provider_lei") if any(col in c for c in contracts)]
    b02_headers = [*B02_REQUIRED_HEADERS, *b02_opt]
    b02_rows: list[list[Any]] = []
    for c in contracts:
        clauses = c.get("art30_clauses") or {}
        row = [
            c.get("contract_ref", ""),
            c.get("provider_id", ""),
            _fmt_bool(c.get("supports_critical_or_important_function", False)),
            c.get("data_storage_country_iso", ""),
            *[_fmt_bool(clauses.get(cl, False)) for cl in (*ART30_STANDARD_CLAUSES, *ART30_CIF_CLAUSES)],
            *[c.get(col, "") for col in b02_opt],
        ]
        b02_rows.append(row)

    functions = package.get("b07_functions") or []
    b07_opt = [col for col in ("entity_lei", "provider_id", "provider_lei") if any(col in fn for fn in functions)]
    b07_headers = [*B07_REQUIRED_HEADERS, *b07_opt]
    b07_rows: list[list[Any]] = []
    for fn in functions:
        row = [
            fn.get("function_id", ""),
            fn.get("name", ""),
            _fmt_bool(fn.get("critical_or_important", False)),
            fn.get("contract_ref", ""),
            _fmt_bool(fn.get("exit_plan_tested", False)),
            *[fn.get(col, "") for col in b07_opt],
        ]
        b07_rows.append(row)

    out: dict[str, str] = {
        "b_01.csv": _render_csv(b01_headers, [b01_row]),
        "b_05.csv": _render_csv(list(B05_REQUIRED_HEADERS), b05_rows),
        "b_02.csv": _render_csv(b02_headers, b02_rows),
        "b_07.csv": _render_csv(b07_headers, b07_rows),
    }

    subs = package.get("b05_02_subcontractors")
    if subs is None:
        subs = package.get("b05_subcontractors")
    if subs:
        sub_opt = [
            col
            for col in ("parent_lei", "prior_approval_documented")
            if any(col in s for s in subs)
        ]
        b05_02_headers = [*B05_02_REQUIRED_HEADERS, *sub_opt]
        b05_02_rows: list[list[Any]] = []
        for s in subs:
            row = [
                s.get("subcontractor_id", ""),
                s.get("lei", ""),
                s.get("name", ""),
                s.get("contract_ref", ""),
                s.get("parent_id", ""),
                s.get("rank", ""),
            ]
            for col in sub_opt:
                if col == "prior_approval_documented" and col in s:
                    row.append(_fmt_bool(s[col]))
                else:
                    row.append(s.get(col, ""))
            b05_02_rows.append(row)
        out["b_05_02.csv"] = _render_csv(b05_02_headers, b05_02_rows)

    return out
