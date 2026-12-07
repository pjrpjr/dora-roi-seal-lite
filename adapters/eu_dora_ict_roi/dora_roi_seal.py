"""Adapter #15 (Gen-8): EU DORA (EU) 2022/2554 & ITS (EU) 2024/2956 Register of Information Sealer.

Zero external Python dependencies: Python 3 stdlib + OpenSSL Ed25519 / RFC 3161 TSA.
Covers:
  - Exact ISO 17442 Legal Entity Identifier (LEI) 20-char ISO 7064 Mod-97-10 checksum validation
  - ITS (EU) 2024/2956 Register of Information (B_01 Entity, B_02 Contracts, B_05 ICT Providers,
    B_05_02 Subcontractors, B_07 Critical or Important Functions) cross-table referential integrity
  - DORA Article 30(2) mandatory standard ICT contractual provisions & Article 30(3) mandatory
    Critical/Important Function (CIF) clauses (unrestricted audit rights, exit strategy, TLPT)
  - Concentration risk & subcontracting chain depth / cycle / prior-approval monitoring
  - Deterministic RoI relational Merkle root + Financial Entity ICT Officer & Compliance Auditor
    bilateral distinct-key Ed25519 + RFC 3161 sealing.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
import datetime as dt
import json
from pathlib import Path
import re
import sys
from typing import Any

from adapters.eu_dora_ict_roi.loaders import (
    DORAPackageFormatError,
    load_dora_csv_dir,
    load_dora_json,
)
from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

ADAPTER_NAME = "eu_dora_ict_roi"
SCHEMA_VERSION = "eu.dora.2024_2956.roi.v1"
PRIMARY_ROLE = "financial_entity_ict_officer"
COUNTERPARTY_ROLE = "ict_compliance_auditor"

ART30_STANDARD_REQUIRED_CLAUSES = (
    "service_description",
    "data_processing_locations",
    "data_protection_availability",
    "sla_quantitative_targets",
    "incident_assistance",
    "authority_cooperation",
    "termination_rights",
)

ART30_CIF_REQUIRED_CLAUSES = (
    "unrestricted_audit_access_rights",
    "exit_strategy_transition_period",
    "subcontracting_prior_approval",
    "tlpt_participation_obligation",
    "business_contingency_testing",
)

_LEI_RE = re.compile(r"^[A-Z0-9]{18}[0-9]{2}$")
_COUNTRY_ISO_RE = re.compile(r"^[A-Z]{2}$")
_DATE_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _lei_to_digits(s: str) -> str:
    out: list[str] = []
    for ch in s.upper():
        if "0" <= ch <= "9":
            out.append(ch)
        elif "A" <= ch <= "Z":
            out.append(str(ord(ch) - ord("A") + 10))
        else:
            raise ValueError(f"Invalid LEI char: {ch!r}")
    return "".join(out)


def compute_lei_check_digits(prefix18: str) -> str:
    """Compute exact ISO 7064 Mod-97-10 2-digit checksum for an 18-char LEI stem."""
    stem = prefix18.strip().upper()
    if not re.match(r"^[A-Z0-9]{18}$", stem):
        raise ValueError(f"LEI stem must be 18 alphanumeric chars, got {stem!r}")
    rem = int(_lei_to_digits(stem + "00")) % 97
    return f"{98 - rem:02d}"


def validate_iso17442_lei(lei: str) -> bool:
    """Verify 20-char ISO 17442 LEI syntax and exact ISO 7064 Mod-97-10 checksum."""
    if not isinstance(lei, str):
        return False
    s = lei.strip().upper()
    if not _LEI_RE.match(s):
        return False
    return int(_lei_to_digits(s)) % 97 == 1


def _is_valid_iso_date(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not _DATE_ISO_RE.match(s):
        return False
    try:
        dt.date.fromisoformat(s)
    except ValueError:
        return False
    return True


def _is_valid_country_iso(val: Any) -> bool:
    return isinstance(val, str) and bool(_COUNTRY_ISO_RE.match(val.strip()))


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_row_sequence(val: Any) -> bool:
    return isinstance(val, Sequence) and not isinstance(val, (str, bytes, bytearray, Mapping))


def _norm_str(val: Any) -> str:
    return val.strip() if isinstance(val, str) else ""


def _norm_lei(val: Any) -> str:
    return val.strip().upper() if isinstance(val, str) else ""


def _extract_table_rows(
    raw_table: Any,
    *,
    table_code: str,
    blockers: list[str],
) -> list[Mapping[str, Any]]:
    if raw_table is None:
        return []
    if not _is_row_sequence(raw_table):
        blockers.append(f"{table_code}_INVALID_TABLE_TYPE")
        return []
    rows: list[Mapping[str, Any]] = []
    for idx, row in enumerate(raw_table):
        if not isinstance(row, Mapping):
            blockers.append(f"{table_code}_INVALID_ROW_TYPE:{idx}")
        else:
            rows.append(row)
    return rows


def evaluate_dora_package(package: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate DORA ITS (EU) 2024/2956 RoI & Article 30 compliance."""
    blockers: list[str] = []
    warnings: list[str] = []

    if not isinstance(package, Mapping):
        blockers.append("ROI_INVALID_PACKAGE_TYPE")
        empty_root = merkle_root_hex([])
        payload = {
            "schema_version": SCHEMA_VERSION,
            "regulation": "Regulation (EU) 2022/2554 (DORA) & ITS (EU) 2024/2956",
            "financial_entity_lei": "",
            "financial_entity_type": "CREDIT_INSTITUTION",
            "reporting_reference_date": "",
            "ict_providers_count": 0,
            "contracts_count": 0,
            "cif_contracts_count": 0,
            "cif_functions_count": 0,
            "subcontractors_count": 0,
            "max_subcontracting_depth": 0,
            "max_cif_concentration_pct": 0.0,
            "roi_merkle_root": empty_root,
            "retention_years": 5,
            "dora_pass": False,
        }
        return {
            "adapter": ADAPTER_NAME,
            "subject": "lei:|ref:|type:CREDIT_INSTITUTION",
            "dora_pass": False,
            "verdict": "BLOCK_EU_DORA_ROI_NONCOMPLIANT",
            "exit_code": 2,
            "blockers": blockers,
            "warnings": warnings,
            "payload": payload,
        }

    # Reporting reference date validation
    if "reporting_reference_date" in package and package["reporting_reference_date"] is not None:
        raw_ref_date = package["reporting_reference_date"]
        if not _is_valid_iso_date(raw_ref_date):
            blockers.append(f"ROI_INVALID_REPORTING_DATE:{raw_ref_date!r}")
            reporting_ref_date = str(raw_ref_date).strip()
        else:
            reporting_ref_date = raw_ref_date.strip()
    else:
        reporting_ref_date = "2026-12-31"

    # B_01: Financial Entity
    raw_entity = package.get("b01_financial_entity")
    if raw_entity is None:
        entity: Mapping[str, Any] = {}
    elif not isinstance(raw_entity, Mapping):
        blockers.append("B01_INVALID_TABLE_TYPE")
        entity = {}
    else:
        entity = raw_entity

    entity_lei = _norm_lei(entity.get("lei"))
    entity_name = _norm_str(entity.get("legal_name"))
    raw_entity_type = entity.get("entity_type")
    entity_type = (
        raw_entity_type.strip().upper()
        if isinstance(raw_entity_type, str) and raw_entity_type.strip()
        else "CREDIT_INSTITUTION"
    )

    entity_lei_valid = validate_iso17442_lei(entity_lei)
    if not entity_lei_valid:
        blockers.append(f"B01_INVALID_FINANCIAL_ENTITY_LEI:{entity.get('lei')!r}")
    if not entity_name:
        blockers.append("B01_MISSING_FINANCIAL_ENTITY_NAME")
    if "country_iso" in entity and entity["country_iso"] is not None:
        if not _is_valid_country_iso(entity["country_iso"]):
            blockers.append(f"B01_INVALID_COUNTRY_ISO:{entity['country_iso']!r}")

    # B_05: ICT Third-Party Providers
    providers = _extract_table_rows(
        package.get("b05_ict_providers"),
        table_code="B05",
        blockers=blockers,
    )
    provider_by_id: dict[str, Mapping[str, Any]] = {}
    provider_id_by_lei: dict[str, str] = {}
    if not providers and "B05_INVALID_TABLE_TYPE" not in blockers:
        blockers.append("B05_EMPTY_ICT_PROVIDERS")

    for idx, p in enumerate(providers):
        raw_pid = p.get("provider_id")
        pid = _norm_str(raw_pid)
        if not pid:
            blockers.append(f"B05_MISSING_PROVIDER_ID:{idx}")
            pid_label = f"IDX-{idx+1}"
        else:
            pid_label = pid
            if pid in provider_by_id:
                blockers.append(f"B05_DUPLICATE_PROVIDER_ID:{pid}")
            else:
                provider_by_id[pid] = p

        plei = _norm_lei(p.get("lei"))
        if not validate_iso17442_lei(plei):
            blockers.append(f"B05_INVALID_PROVIDER_LEI:{pid_label}:{p.get('lei')!r}")
        else:
            if entity_lei_valid and plei == entity_lei:
                blockers.append(f"B05_PROVIDER_SELF_LEI:{pid_label}:{plei}")
            if pid and plei in provider_id_by_lei and provider_id_by_lei[plei] != pid:
                blockers.append(f"B05_DUPLICATE_PROVIDER_LEI:{plei}:{provider_id_by_lei[plei]}:{pid}")
            elif pid:
                provider_id_by_lei[plei] = pid

        if "hq_country_iso" in p and p["hq_country_iso"] is not None:
            if not _is_valid_country_iso(p["hq_country_iso"]):
                blockers.append(f"B05_INVALID_COUNTRY_ISO:{pid_label}:{p['hq_country_iso']!r}")

    # B_02: Contractual Arrangements + Article 30(2)/(3) clause verification
    contracts = _extract_table_rows(
        package.get("b02_contractual_arrangements"),
        table_code="B02",
        blockers=blockers,
    )
    contract_by_id: dict[str, Mapping[str, Any]] = {}
    if not contracts and "B02_INVALID_TABLE_TYPE" not in blockers:
        blockers.append("B02_EMPTY_CONTRACTUAL_ARRANGEMENTS")

    cif_contracts_cnt = 0
    for idx, c in enumerate(contracts):
        raw_cid = c.get("contract_ref")
        cid = _norm_str(raw_cid)
        if not cid:
            blockers.append(f"B02_MISSING_CONTRACT_REF:{idx}")
            cid_label = f"IDX-{idx+1}"
        else:
            cid_label = cid
            if cid in contract_by_id:
                blockers.append(f"B02_DUPLICATE_CONTRACT_REF:{cid}")
            else:
                contract_by_id[cid] = c

        pid = _norm_str(c.get("provider_id"))
        if pid not in provider_by_id:
            blockers.append(f"B02_ORPHAN_PROVIDER_REF:{cid_label}:{pid!r}")

        if "entity_lei" in c and c["entity_lei"] is not None and _norm_str(c["entity_lei"]) != "":
            c_elei = _norm_lei(c["entity_lei"])
            if not validate_iso17442_lei(c_elei):
                blockers.append(f"B02_INVALID_ENTITY_LEI:{cid_label}:{c['entity_lei']!r}")
            elif entity_lei_valid and c_elei != entity_lei:
                blockers.append(f"B02_ENTITY_LEI_MISMATCH:{cid_label}:{c_elei}:{entity_lei}")

        if "provider_lei" in c and c["provider_lei"] is not None and _norm_str(c["provider_lei"]) != "":
            c_plei = _norm_lei(c["provider_lei"])
            if not validate_iso17442_lei(c_plei):
                blockers.append(f"B02_INVALID_PROVIDER_LEI:{cid_label}:{c['provider_lei']!r}")
            elif pid in provider_by_id:
                expected_plei = _norm_lei(provider_by_id[pid].get("lei"))
                if expected_plei and c_plei != expected_plei:
                    blockers.append(f"B02_PROVIDER_LEI_MISMATCH:{cid_label}:{pid}:{c_plei}:{expected_plei}")

        raw_storage_iso = c.get("data_storage_country_iso")
        if raw_storage_iso is None or _norm_str(raw_storage_iso) == "":
            blockers.append(f"B02_MISSING_DATA_STORAGE_LOCATION:{cid_label}")
        elif not _is_valid_country_iso(raw_storage_iso):
            blockers.append(f"B02_INVALID_DATA_STORAGE_COUNTRY_ISO:{cid_label}:{raw_storage_iso!r}")

        raw_supports_cif = c.get("supports_critical_or_important_function", False)
        if "supports_critical_or_important_function" in c and not isinstance(raw_supports_cif, bool):
            blockers.append(f"B02_INVALID_BOOL_FIELD:{cid_label}:supports_critical_or_important_function")
            supports_cif = False
        else:
            supports_cif = bool(raw_supports_cif)

        raw_clauses = c.get("art30_clauses")
        if raw_clauses is None:
            clauses: Mapping[str, Any] = {}
        elif not isinstance(raw_clauses, Mapping):
            blockers.append(f"B02_INVALID_ART30_CLAUSES_TYPE:{cid_label}")
            clauses = {}
        else:
            clauses = raw_clauses

        for req_cl in ART30_STANDARD_REQUIRED_CLAUSES:
            if req_cl in clauses:
                val = clauses[req_cl]
                if not isinstance(val, bool):
                    blockers.append(f"ART30_INVALID_CLAUSE_TYPE:{cid_label}:{req_cl}")
                elif val is not True:
                    blockers.append(f"ART30_2_MISSING_CLAUSE:{cid_label}:{req_cl}")
            else:
                blockers.append(f"ART30_2_MISSING_CLAUSE:{cid_label}:{req_cl}")

        for req_cif in ART30_CIF_REQUIRED_CLAUSES:
            if req_cif in clauses and not isinstance(clauses[req_cif], bool):
                blockers.append(f"ART30_INVALID_CLAUSE_TYPE:{cid_label}:{req_cif}")
                if supports_cif:
                    continue
            if supports_cif and clauses.get(req_cif) is not True:
                if req_cif not in clauses or isinstance(clauses[req_cif], bool):
                    blockers.append(f"ART30_3_CIF_MISSING_CLAUSE:{cid_label}:{req_cif}")

        if supports_cif:
            cif_contracts_cnt += 1

    # B_07: Critical or Important Functions & Concentration checks
    functions = _extract_table_rows(
        package.get("b07_functions"),
        table_code="B07",
        blockers=blockers,
    )
    seen_function_ids: set[str] = set()
    cif_contracts_referenced: set[str] = set()
    cif_count = 0
    provider_cif_load: dict[str, int] = {}

    for idx, fn in enumerate(functions):
        fid = _norm_str(fn.get("function_id"))
        if not fid:
            blockers.append(f"B07_MISSING_FUNCTION_ID:{idx}")
            fid_label = f"IDX-{idx+1}"
        else:
            fid_label = fid
            if fid in seen_function_ids:
                blockers.append(f"B07_DUPLICATE_FUNCTION_ID:{fid}")
            else:
                seen_function_ids.add(fid)

        raw_is_cif = fn.get("critical_or_important", False)
        if "critical_or_important" in fn and not isinstance(raw_is_cif, bool):
            blockers.append(f"B07_INVALID_BOOL_FIELD:{fid_label}:critical_or_important")
            is_cif = False
        else:
            is_cif = bool(raw_is_cif)

        raw_exit_tested = fn.get("exit_plan_tested", False)
        if "exit_plan_tested" in fn and not isinstance(raw_exit_tested, bool):
            blockers.append(f"B07_INVALID_BOOL_FIELD:{fid_label}:exit_plan_tested")
            exit_tested = False
        else:
            exit_tested = bool(raw_exit_tested)

        if "entity_lei" in fn and fn["entity_lei"] is not None and _norm_str(fn["entity_lei"]) != "":
            fn_elei = _norm_lei(fn["entity_lei"])
            if not validate_iso17442_lei(fn_elei):
                blockers.append(f"B07_INVALID_ENTITY_LEI:{fid_label}:{fn['entity_lei']!r}")
            elif entity_lei_valid and fn_elei != entity_lei:
                blockers.append(f"B07_ENTITY_LEI_MISMATCH:{fid_label}:{fn_elei}:{entity_lei}")

        cid = _norm_str(fn.get("contract_ref"))
        if cid not in contract_by_id:
            blockers.append(f"B07_ORPHAN_CONTRACT_REF:{fid_label}:{cid!r}")
            continue

        ctr = contract_by_id[cid]
        ctr_pid = _norm_str(ctr.get("provider_id"))

        if "provider_id" in fn and fn["provider_id"] is not None and _norm_str(fn["provider_id"]) != "":
            fn_pid = _norm_str(fn["provider_id"])
            if fn_pid != ctr_pid:
                blockers.append(f"B07_PROVIDER_CONTRACT_MISMATCH:{fid_label}:{fn_pid}:{ctr_pid}")

        if "provider_lei" in fn and fn["provider_lei"] is not None and _norm_str(fn["provider_lei"]) != "":
            fn_plei = _norm_lei(fn["provider_lei"])
            if not validate_iso17442_lei(fn_plei):
                blockers.append(f"B07_INVALID_PROVIDER_LEI:{fid_label}:{fn['provider_lei']!r}")
            elif ctr_pid in provider_by_id:
                expected_plei = _norm_lei(provider_by_id[ctr_pid].get("lei"))
                if expected_plei and fn_plei != expected_plei:
                    blockers.append(f"B07_PROVIDER_LEI_MISMATCH:{fid_label}:{ctr_pid}:{fn_plei}:{expected_plei}")

        if is_cif:
            cif_count += 1
            cif_contracts_referenced.add(cid)
            if ctr.get("supports_critical_or_important_function") is not True:
                blockers.append(f"B07_CIF_BOUND_TO_NON_CIF_CONTRACT:{fid_label}:{cid}")
            if not exit_tested:
                blockers.append(f"B07_CIF_UNTESTED_EXIT_PLAN:{fid_label}")
            provider_cif_load[ctr_pid] = provider_cif_load.get(ctr_pid, 0) + 1

    # Unreferenced CIF contract warning
    for cid, ctr in contract_by_id.items():
        if ctr.get("supports_critical_or_important_function") is True and cid not in cif_contracts_referenced:
            warnings.append(f"B02_UNREFERENCED_CIF_CONTRACT:{cid}")

    # B_05_02: ICT Subcontractors & Chain Integrity
    has_b05_02 = "b05_02_subcontractors" in package and package["b05_02_subcontractors"] is not None
    has_b05_alias = "b05_subcontractors" in package and package["b05_subcontractors"] is not None
    if has_b05_02 and has_b05_alias and package["b05_02_subcontractors"] != package["b05_subcontractors"]:
        blockers.append("B05_02_CONFLICTING_TABLE_ALIASES")

    raw_subs = (
        package.get("b05_02_subcontractors")
        if has_b05_02
        else (package.get("b05_subcontractors") if has_b05_alias else None)
    )
    subcontractors = _extract_table_rows(
        raw_subs,
        table_code="B05_02",
        blockers=blockers,
    )

    subcontractor_by_id: dict[str, Mapping[str, Any]] = {}
    sub_parent_map: dict[str, str] = {}
    for idx, s in enumerate(subcontractors):
        sid = _norm_str(s.get("subcontractor_id"))
        if not sid:
            blockers.append(f"B05_02_MISSING_SUBCONTRACTOR_ID:{idx}")
        elif sid in subcontractor_by_id:
            blockers.append(f"B05_02_DUPLICATE_SUBCONTRACTOR_ID:{sid}")
        else:
            if sid in provider_by_id:
                blockers.append(f"B05_02_ID_COLLIDES_WITH_PROVIDER:{sid}")
            subcontractor_by_id[sid] = s
            raw_parent = s.get("parent_id") if s.get("parent_id") is not None else s.get("parent_provider_id")
            sub_parent_map[sid] = _norm_str(raw_parent)

    max_subcontracting_depth = 0
    for idx, s in enumerate(subcontractors):
        sid = _norm_str(s.get("subcontractor_id"))
        sid_label = sid if sid else f"IDX-{idx+1}"

        slei = _norm_lei(s.get("lei"))
        slei_valid = validate_iso17442_lei(slei)
        if not slei_valid:
            blockers.append(f"B05_02_INVALID_SUBCONTRACTOR_LEI:{sid_label}:{s.get('lei')!r}")
        elif entity_lei_valid and slei == entity_lei:
            blockers.append(f"B05_02_SUBCONTRACTOR_SELF_LEI:{sid_label}:{slei}")

        cid = _norm_str(s.get("contract_ref"))
        if cid not in contract_by_id:
            blockers.append(f"B05_02_ORPHAN_CONTRACT_REF:{sid_label}:{cid!r}")

        raw_rank = s.get("rank")
        rank_valid = _is_strict_int(raw_rank) and int(raw_rank) >= 1
        if not rank_valid:
            blockers.append(f"B05_02_INVALID_CHAIN_RANK:{sid_label}:{raw_rank!r}")

        raw_parent = s.get("parent_id") if s.get("parent_id") is not None else s.get("parent_provider_id")
        parent_id = _norm_str(raw_parent)
        if not parent_id:
            blockers.append(f"B05_02_MISSING_PARENT_REF:{sid_label}")

        parent_lei_given = _norm_lei(s.get("parent_lei")) if _norm_str(s.get("parent_lei")) else ""
        if parent_lei_given and not validate_iso17442_lei(parent_lei_given):
            blockers.append(f"B05_02_INVALID_PARENT_LEI:{sid_label}:{s.get('parent_lei')!r}")

        if rank_valid and parent_id:
            rank = int(raw_rank)
            if rank == 1:
                if parent_id not in provider_by_id:
                    blockers.append(f"B05_02_ORPHAN_PARENT_REF:{sid_label}:{parent_id!r}")
                else:
                    parent_row = provider_by_id[parent_id]
                    if cid in contract_by_id:
                        ctr_pid = _norm_str(contract_by_id[cid].get("provider_id"))
                        if parent_id != ctr_pid:
                            blockers.append(
                                f"B05_02_CONTRACT_PROVIDER_MISMATCH:{sid_label}:{cid}:{parent_id}:{ctr_pid}"
                            )
                    parent_lei_actual = _norm_lei(parent_row.get("lei"))
                    if parent_lei_given and parent_lei_actual and parent_lei_given != parent_lei_actual:
                        blockers.append(
                            f"B05_02_PARENT_LEI_MISMATCH:{sid_label}:{parent_lei_given}:{parent_lei_actual}"
                        )
                    if slei_valid and parent_lei_actual and slei == parent_lei_actual:
                        blockers.append(f"B05_02_SELF_SUBCONTRACTING_LEI:{sid_label}:{slei}")
            else:
                if parent_id not in subcontractor_by_id:
                    blockers.append(f"B05_02_ORPHAN_PARENT_REF:{sid_label}:{parent_id!r}")
                else:
                    parent_sub = subcontractor_by_id[parent_id]
                    parent_cid = _norm_str(parent_sub.get("contract_ref"))
                    if cid and parent_cid != cid:
                        blockers.append(
                            f"B05_02_CROSS_CONTRACT_PARENT_MISMATCH:{sid_label}:{cid}:{parent_cid}"
                        )
                    parent_rank = parent_sub.get("rank")
                    if _is_strict_int(parent_rank) and int(parent_rank) != rank - 1:
                        blockers.append(
                            f"B05_02_RANK_CONTINUITY_BROKEN:{sid_label}:{rank}:{parent_rank}"
                        )
                    parent_lei_actual = _norm_lei(parent_sub.get("lei"))
                    if parent_lei_given and parent_lei_actual and parent_lei_given != parent_lei_actual:
                        blockers.append(
                            f"B05_02_PARENT_LEI_MISMATCH:{sid_label}:{parent_lei_given}:{parent_lei_actual}"
                        )
                    if slei_valid and parent_lei_actual and slei == parent_lei_actual:
                        blockers.append(f"B05_02_SELF_SUBCONTRACTING_LEI:{sid_label}:{slei}")

        if cid in contract_by_id and contract_by_id[cid].get("supports_critical_or_important_function") is True:
            if "prior_approval_documented" in s and not isinstance(s["prior_approval_documented"], bool):
                blockers.append(f"B05_02_INVALID_BOOL_FIELD:{sid_label}:prior_approval_documented")
            elif s.get("prior_approval_documented") is not True:
                blockers.append(f"B05_02_CIF_SUBCONTRACTOR_UNAPPROVED:{sid_label}:{cid}")

    # Cycle detection & depth measurement across subcontractor parent_id graph
    for sid in subcontractor_by_id:
        visited: set[str] = {sid}
        curr = sub_parent_map.get(sid, "")
        depth = 1
        cycle_detected = False
        while curr in subcontractor_by_id:
            if curr in visited:
                blockers.append(f"B05_02_SUBCONTRACTING_CYCLE:{sid}")
                cycle_detected = True
                break
            visited.add(curr)
            depth += 1
            curr = sub_parent_map.get(curr, "")
        if not cycle_detected:
            raw_r = subcontractor_by_id[sid].get("rank")
            effective_depth = max(depth, int(raw_r)) if _is_strict_int(raw_r) and int(raw_r) >= 1 else depth
            if effective_depth > max_subcontracting_depth:
                max_subcontracting_depth = effective_depth
            if effective_depth >= 3:
                warnings.append(f"DEEP_SUBCONTRACTING_CHAIN:{sid}:depth={effective_depth}")

    # Concentration risk warning (single provider >= 60% of CIFs when >= 2 CIFs)
    max_concentration_pct = 0.0
    if cif_count >= 2 and provider_cif_load:
        top_pid, top_cnt = max(provider_cif_load.items(), key=lambda kv: kv[1])
        max_concentration_pct = round(100.0 * top_cnt / cif_count, 2)
        if max_concentration_pct >= 60.0:
            warnings.append(f"HIGH_CIF_PROVIDER_CONCENTRATION:{top_pid}:{max_concentration_pct}%")

    # Deterministic relational RoI Merkle root across B_01, B_02, B_05, B_05_02, B_07
    leaves: list[tuple[str, str]] = [("B_01:entity", sha256_hex(canonical_json(dict(entity))))]
    for p in providers:
        leaves.append((f"B_05:{p.get('provider_id')}", sha256_hex(canonical_json(dict(p)))))
    for c in contracts:
        leaves.append((f"B_02:{c.get('contract_ref')}", sha256_hex(canonical_json(dict(c)))))
    for s in subcontractors:
        leaves.append((f"B_05_02:{s.get('subcontractor_id')}", sha256_hex(canonical_json(dict(s)))))
    for fn in functions:
        leaves.append((f"B_07:{fn.get('function_id')}", sha256_hex(canonical_json(dict(fn)))))
    roi_merkle_root = merkle_root_hex(leaves)

    dora_pass = len(blockers) == 0
    payload = {
        "schema_version": SCHEMA_VERSION,
        "regulation": "Regulation (EU) 2022/2554 (DORA) & ITS (EU) 2024/2956",
        "financial_entity_lei": entity_lei,
        "financial_entity_type": entity_type,
        "reporting_reference_date": reporting_ref_date,
        "ict_providers_count": len(providers),
        "contracts_count": len(contracts),
        "cif_contracts_count": cif_contracts_cnt,
        "cif_functions_count": cif_count,
        "subcontractors_count": len(subcontractors),
        "max_subcontracting_depth": max_subcontracting_depth,
        "max_cif_concentration_pct": max_concentration_pct,
        "roi_merkle_root": roi_merkle_root,
        "retention_years": 5,
        "dora_pass": dora_pass,
    }

    return {
        "adapter": ADAPTER_NAME,
        "subject": f"lei:{entity_lei}|ref:{reporting_ref_date}|type:{entity_type}",
        "dora_pass": dora_pass,
        "verdict": "PASS_EU_DORA_ROI_SEALED" if dora_pass else "BLOCK_EU_DORA_ROI_NONCOMPLIANT",
        "exit_code": 0 if dora_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "payload": payload,
    }


def seal_dora_attestation(
    package: Mapping[str, Any],
    *,
    entity_key_dir: Path = DEFAULT_KEY_DIR / "dora_entity",
    auditor_key_dir: Path = DEFAULT_KEY_DIR / "dora_auditor",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """Evaluate EU DORA RoI package and bilaterally dual-sign on strict PASS."""
    ev = evaluate_dora_package(package)
    cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None

    if ev["dora_pass"]:
        cert = cosign_attestation(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=entity_key_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=auditor_key_dir,
            nonce=nonce or f"DORA-{ev['payload']['financial_entity_lei']}-{ev['payload']['reporting_reference_date']}",
            deterministic_tsq=deterministic_tsq,
            issued_at=issued_at,
        )
        if ledger_path is not None:
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "cert_id": cert["cert_id"],
                    "subject": ev["subject"],
                    "roi_merkle_root": ev["payload"]["roi_merkle_root"],
                    "payload_sha256": cert["payload_sha256"],
                },
                ledger_path=ledger_path,
            )

    p = ev["payload"]
    md, html_doc = render_cosigned_dossier(
        cert,
        title="EU DORA (EU) 2022/2554 & ITS (EU) 2024/2956 Register of Information Seal",
        subject=ev["subject"],
        headline_metrics=[
            ("Verdict", ev["verdict"]),
            ("Entity LEI", p["financial_entity_lei"]),
            ("ICT Providers", str(p["ict_providers_count"])),
            ("CIF Functions", str(p["cif_functions_count"])),
            ("Subcontractors", str(p["subcontractors_count"])),
            ("RoI Merkle", p["roi_merkle_root"][:16] + "..."),
        ],
        sections=[
            (
                "ESA ITS (EU) 2024/2956 Relational Binding",
                f"- Financial Entity LEI (ISO 17442 Mod-97 Verified): `{p['financial_entity_lei']}`\n"
                f"- Contracts Audited (`B_02`): `{p['contracts_count']}` (`{p['cif_contracts_count']}` CIF)\n"
                f"- Subcontractors (`B_05_02`): `{p['subcontractors_count']}` (max depth `{p['max_subcontracting_depth']}`)\n"
                f"- RoI Relational Merkle Root: `{p['roi_merkle_root']}`",
            ),
            (
                "Blockers & Warnings",
                "\n".join(f"- BLOCKER: `{b}`" for b in ev["blockers"])
                if ev["blockers"]
                else "None — Register of Information ready for ESA/NCA xBRL-CSV submission.",
            ),
        ],
        badge_text="EU DORA (EU) 2022/2554 · ITS 2024/2956 ROI · DUAL-KEY ED25519",
        status_tone="ok" if ev["dora_pass"] else "fail",
    )
    return {
        "dora_pass": ev["dora_pass"],
        "verdict": ev["verdict"],
        "exit_code": ev["exit_code"],
        "evaluation": ev,
        "certificate": cert,
        "ledger_record": ledger_record,
        "dossier_md": md,
        "dossier_html": html_doc,
    }


def verify_dora_bundle(
    cert: Mapping[str, Any],
    *,
    ca_file: Path | None = None,
    package: Mapping[str, Any] | None = None,
) -> tuple[bool, str]:
    """Verify bilateral Financial Entity + ICT Compliance Auditor Ed25519 + RFC 3161 bundle."""
    if not isinstance(cert, Mapping):
        return False, "invalid_certificate_type"
    if cert.get("adapter") != ADAPTER_NAME:
        return False, "unexpected_adapter"

    ok, reason = verify_cosigned_attestation(
        dict(cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason

    payload = cert.get("payload")
    if not isinstance(payload, Mapping):
        return False, "invalid_dora_payload_state"
    if payload.get("schema_version") != SCHEMA_VERSION or payload.get("dora_pass") is not True:
        return False, "invalid_dora_payload_state"
    if not validate_iso17442_lei(str(payload.get("financial_entity_lei") or "")):
        return False, "invalid_payload_entity_lei"
    roi_root = str(payload.get("roi_merkle_root") or "")
    if not _HEX64_RE.match(roi_root):
        return False, "invalid_roi_merkle_root"

    if package is not None:
        ev = evaluate_dora_package(package)
        if not ev["dora_pass"]:
            return False, "package_noncompliant"
        if ev["payload"]["roi_merkle_root"] != roi_root:
            return False, "package_merkle_mismatch"
        if ev["payload"] != dict(payload):
            return False, "package_payload_mismatch"

    return True, reason


def build_sample_dora_package(*, fail_mode: str | None = None) -> dict[str, Any]:
    """Build realistic EU bank DORA Register of Information with mathematically valid ISO 17442 LEIs."""
    def _mk_lei(stem18: str) -> str:
        return stem18 + compute_lei_check_digits(stem18)

    all_std = {k: True for k in ART30_STANDARD_REQUIRED_CLAUSES}
    all_cif = {**all_std, **{k: True for k in ART30_CIF_REQUIRED_CLAUSES}}

    pkg: dict[str, Any] = {
        "reporting_reference_date": "2026-12-31",
        "b01_financial_entity": {
            "lei": _mk_lei("529900EUROBANKDE01"),
            "legal_name": "EuroBank Digital Clearing AG",
            "entity_type": "CREDIT_INSTITUTION",
            "country_iso": "DE",
        },
        "b05_ict_providers": [
            {"provider_id": "PRV-CLOUD-EU", "lei": _mk_lei("549300EUCLOUDSVC01"), "name": "SovereignCloud EU GmbH", "hq_country_iso": "DE"},
            {"provider_id": "PRV-CORE-PAY", "lei": _mk_lei("549300COREPAYNET02"), "name": "NordPay Core Rail AB", "hq_country_iso": "SE"},
        ],
        "b02_contractual_arrangements": [
            {
                "contract_ref": "CTR-2026-CLD-01",
                "provider_id": "PRV-CLOUD-EU",
                "supports_critical_or_important_function": True,
                "data_storage_country_iso": "DE",
                "art30_clauses": dict(all_cif),
            },
            {
                "contract_ref": "CTR-2026-PAY-02",
                "provider_id": "PRV-CORE-PAY",
                "supports_critical_or_important_function": True,
                "data_storage_country_iso": "SE",
                "art30_clauses": dict(all_cif),
            },
        ],
        "b05_02_subcontractors": [
            {
                "subcontractor_id": "SUB-EU-DC-01",
                "lei": _mk_lei("549300EUDATACTR001"),
                "name": "Frankfurt Tier-4 Colocation GmbH",
                "contract_ref": "CTR-2026-CLD-01",
                "parent_id": "PRV-CLOUD-EU",
                "rank": 1,
                "prior_approval_documented": True,
            },
            {
                "subcontractor_id": "SUB-HSM-02",
                "lei": _mk_lei("549300EUHSMCRYPTO2"),
                "name": "EuroHSM Hardware Security AG",
                "contract_ref": "CTR-2026-CLD-01",
                "parent_id": "SUB-EU-DC-01",
                "rank": 2,
                "prior_approval_documented": True,
            },
        ],
        "b07_functions": [
            {"function_id": "FN-SEPA-INSTANT", "name": "SEPA Instant Settlement", "critical_or_important": True, "contract_ref": "CTR-2026-PAY-02", "exit_plan_tested": True},
            {"function_id": "FN-LEDGER-HOST", "name": "Core Banking Ledger Cloud", "critical_or_important": True, "contract_ref": "CTR-2026-CLD-01", "exit_plan_tested": True},
        ],
    }

    if fail_mode == "bad_lei_checksum":
        bad = pkg["b05_ict_providers"][0]["lei"]
        pkg["b05_ict_providers"][0]["lei"] = bad[:-2] + ("00" if bad[-2:] != "00" else "01")
    elif fail_mode == "missing_art30_cif_audit":
        pkg["b02_contractual_arrangements"][0]["art30_clauses"]["unrestricted_audit_access_rights"] = False
    elif fail_mode == "untested_exit_plan":
        pkg["b07_functions"][0]["exit_plan_tested"] = False
    elif fail_mode == "orphan_provider":
        pkg["b02_contractual_arrangements"][1]["provider_id"] = "PRV-GHOST-999"
    elif fail_mode == "subcontractor_cycle":
        pkg["b05_02_subcontractors"][0]["parent_id"] = "SUB-HSM-02"
        pkg["b05_02_subcontractors"][0]["rank"] = 2
    elif fail_mode == "subcontractor_orphan_parent":
        pkg["b05_02_subcontractors"][1]["parent_id"] = "SUB-GHOST-404"
    elif fail_mode == "subcontractor_bad_lei":
        bad_s = pkg["b05_02_subcontractors"][0]["lei"]
        pkg["b05_02_subcontractors"][0]["lei"] = bad_s[:-2] + ("00" if bad_s[-2:] != "00" else "01")
    elif fail_mode == "provider_lei_mismatch":
        pkg["b02_contractual_arrangements"][0]["provider_lei"] = pkg["b05_ict_providers"][1]["lei"]
    elif fail_mode == "duplicate_provider_id":
        dup = dict(pkg["b05_ict_providers"][0])
        dup["lei"] = _mk_lei("549300DUPPROVLEI03")
        pkg["b05_ict_providers"].append(dup)
    elif fail_mode == "self_lei_provider":
        pkg["b05_ict_providers"][0]["lei"] = pkg["b01_financial_entity"]["lei"]
    return pkg


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EU DORA (EU) 2022/2554 & ITS (EU) 2024/2956 RoI Sealer")
    parser.add_argument("--input", type=Path, help="Path to DORA RoI JSON package (omit for built-in demo)")
    parser.add_argument("--csv-dir", type=Path, help="Directory containing b_01.csv, b_02.csv, b_05.csv, b_07.csv")
    parser.add_argument("--fail-mode", default=None)
    parser.add_argument("--entity-key-dir", type=Path, default=DEFAULT_KEY_DIR / "dora_entity")
    parser.add_argument("--auditor-key-dir", type=Path, default=DEFAULT_KEY_DIR / "dora_auditor")
    parser.add_argument("--out-cert", type=Path, help="Optional output path for sealed bilateral certificate JSON")
    parser.add_argument("--issued-at", default=None, help="Optional UTC ISO-8601 timestamp for deterministic sealing")
    parser.add_argument("--verify", type=Path, help="Verify an existing sealed DORA certificate JSON file")
    args = parser.parse_args(argv)

    if args.input and args.csv_dir:
        print(
            json.dumps(
                {
                    "verdict": "BLOCK_EU_DORA_ROI_MALFORMED_INPUT",
                    "dora_pass": False,
                    "error_code": "AMBIGUOUS_INPUT",
                    "error": "Provide at most one of --input or --csv-dir",
                },
                indent=2,
            )
        )
        return 2

    try:
        pkg: dict[str, Any] | None = None
        if args.input:
            pkg = load_dora_json(args.input)
        elif args.csv_dir:
            pkg = load_dora_csv_dir(args.csv_dir)

        if args.verify:
            cert = load_dora_json(args.verify)
            ok, reason = verify_dora_bundle(cert, package=pkg)
            print(
                json.dumps(
                    {
                        "verified": ok,
                        "reason": reason,
                        "cert_id": cert.get("cert_id"),
                        "roi_merkle_root": (cert.get("payload") or {}).get("roi_merkle_root"),
                    },
                    indent=2,
                )
            )
            return 0 if ok else 2

        if pkg is None:
            pkg = build_sample_dora_package(fail_mode=args.fail_mode)
    except DORAPackageFormatError as err:
        print(
            json.dumps(
                {
                    "verdict": "BLOCK_EU_DORA_ROI_MALFORMED_INPUT",
                    "dora_pass": False,
                    "error_code": err.code,
                    "error": err.detail,
                },
                indent=2,
            )
        )
        return 2

    res = seal_dora_attestation(
        pkg,
        entity_key_dir=args.entity_key_dir,
        auditor_key_dir=args.auditor_key_dir,
        deterministic_tsq=True,
        issued_at=args.issued_at,
    )
    if args.out_cert and res["certificate"] is not None:
        args.out_cert.parent.mkdir(parents=True, exist_ok=True)
        args.out_cert.write_text(json.dumps(res["certificate"], indent=2, sort_keys=True), encoding="utf-8")

    print(
        json.dumps(
            {
                "verdict": res["verdict"],
                "dora_pass": res["dora_pass"],
                "blockers": res["evaluation"]["blockers"],
                "warnings": res["evaluation"]["warnings"],
                "payload": res["evaluation"]["payload"],
            },
            indent=2,
        )
    )
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
