"""Cross-table LEI, contract, function, and subcontractor referential integrity tests."""

from __future__ import annotations

import copy
import unittest

from adapters.eu_dora_ict_roi import (
    ART30_CIF_REQUIRED_CLAUSES,
    ART30_STANDARD_REQUIRED_CLAUSES,
    build_sample_dora_package,
    compute_lei_check_digits,
    evaluate_dora_package,
    validate_iso17442_lei,
)


def _lei(stem18: str) -> str:
    return stem18 + compute_lei_check_digits(stem18)


class TestLEIAndCrossTableIntegrity(unittest.TestCase):
    def test_valid_sample_package_passes_cleanly(self) -> None:
        pkg = build_sample_dora_package()
        ev = evaluate_dora_package(pkg)
        self.assertTrue(ev["dora_pass"], ev["blockers"])
        self.assertEqual(ev["exit_code"], 0)
        self.assertEqual(ev["verdict"], "PASS_EU_DORA_ROI_SEALED")
        self.assertEqual(ev["blockers"], [])
        self.assertEqual(ev["payload"]["subcontractors_count"], 2)
        self.assertEqual(ev["payload"]["max_subcontracting_depth"], 2)

    def test_package_without_subcontractors_passes(self) -> None:
        pkg = build_sample_dora_package()
        del pkg["b05_02_subcontractors"]
        ev = evaluate_dora_package(pkg)
        self.assertTrue(ev["dora_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["subcontractors_count"], 0)
        self.assertEqual(ev["payload"]["max_subcontracting_depth"], 0)

    def test_iso17442_mod97_lei_validation_edges(self) -> None:
        valid = _lei("529900EUROBANKDE01")
        self.assertTrue(validate_iso17442_lei(valid))
        self.assertTrue(validate_iso17442_lei(f"  {valid.lower()}  "))
        self.assertFalse(validate_iso17442_lei(valid[:-1] + ("0" if valid[-1] != "0" else "1")))
        self.assertFalse(validate_iso17442_lei(valid[:-1]))
        self.assertFalse(validate_iso17442_lei(valid + "0"))
        self.assertFalse(validate_iso17442_lei("529900EUROBANKDE01XX"))
        self.assertFalse(validate_iso17442_lei(""))

    def test_b01_invalid_date_and_country_iso_blocked(self) -> None:
        pkg = build_sample_dora_package()
        pkg["reporting_reference_date"] = "2026-02-30"
        pkg["b01_financial_entity"]["country_iso"] = "de"
        pkg["b01_financial_entity"]["legal_name"] = "   "
        ev = evaluate_dora_package(pkg)
        self.assertFalse(ev["dora_pass"])
        self.assertTrue(any(b.startswith("ROI_INVALID_REPORTING_DATE:") for b in ev["blockers"]))
        self.assertTrue(any(b.startswith("B01_INVALID_COUNTRY_ISO:") for b in ev["blockers"]))
        self.assertIn("B01_MISSING_FINANCIAL_ENTITY_NAME", ev["blockers"])

    def test_b05_duplicate_provider_id_duplicate_lei_and_self_lei(self) -> None:
        ev_dup = evaluate_dora_package(build_sample_dora_package(fail_mode="duplicate_provider_id"))
        self.assertFalse(ev_dup["dora_pass"])
        self.assertIn("B05_DUPLICATE_PROVIDER_ID:PRV-CLOUD-EU", ev_dup["blockers"])

        ev_self = evaluate_dora_package(build_sample_dora_package(fail_mode="self_lei_provider"))
        self.assertFalse(ev_self["dora_pass"])
        self.assertTrue(any(b.startswith("B05_PROVIDER_SELF_LEI:PRV-CLOUD-EU:") for b in ev_self["blockers"]))

        pkg_dup_lei = build_sample_dora_package()
        pkg_dup_lei["b05_ict_providers"][1]["lei"] = pkg_dup_lei["b05_ict_providers"][0]["lei"]
        ev_dup_lei = evaluate_dora_package(pkg_dup_lei)
        self.assertFalse(ev_dup_lei["dora_pass"])
        self.assertTrue(any(b.startswith("B05_DUPLICATE_PROVIDER_LEI:") for b in ev_dup_lei["blockers"]))

    def test_b02_cross_table_lei_and_country_and_art30_string_bypass(self) -> None:
        pkg = build_sample_dora_package()
        pkg["b02_contractual_arrangements"][0]["entity_lei"] = pkg["b05_ict_providers"][0]["lei"]
        pkg["b02_contractual_arrangements"][0]["provider_lei"] = pkg["b05_ict_providers"][1]["lei"]
        pkg["b02_contractual_arrangements"][0]["data_storage_country_iso"] = "GER"
        pkg["b02_contractual_arrangements"][0]["art30_clauses"]["service_description"] = "false"
        pkg["b02_contractual_arrangements"][0]["art30_clauses"]["unrestricted_audit_access_rights"] = "true"
        ev = evaluate_dora_package(pkg)
        self.assertFalse(ev["dora_pass"])
        self.assertTrue(any(b.startswith("B02_ENTITY_LEI_MISMATCH:CTR-2026-CLD-01:") for b in ev["blockers"]))
        self.assertTrue(any(b.startswith("B02_PROVIDER_LEI_MISMATCH:CTR-2026-CLD-01:") for b in ev["blockers"]))
        self.assertTrue(any(b.startswith("B02_INVALID_DATA_STORAGE_COUNTRY_ISO:CTR-2026-CLD-01:") for b in ev["blockers"]))
        self.assertIn("ART30_INVALID_CLAUSE_TYPE:CTR-2026-CLD-01:service_description", ev["blockers"])
        self.assertIn("ART30_INVALID_CLAUSE_TYPE:CTR-2026-CLD-01:unrestricted_audit_access_rights", ev["blockers"])

    def test_b02_matching_optional_entity_and_provider_lei_passes(self) -> None:
        pkg = build_sample_dora_package()
        pkg["b02_contractual_arrangements"][0]["entity_lei"] = pkg["b01_financial_entity"]["lei"]
        pkg["b02_contractual_arrangements"][0]["provider_lei"] = pkg["b05_ict_providers"][0]["lei"]
        pkg["b07_functions"][0]["entity_lei"] = pkg["b01_financial_entity"]["lei"]
        pkg["b07_functions"][0]["provider_id"] = "PRV-CORE-PAY"
        pkg["b07_functions"][0]["provider_lei"] = pkg["b05_ict_providers"][1]["lei"]
        ev = evaluate_dora_package(pkg)
        self.assertTrue(ev["dora_pass"], ev["blockers"])

    def test_art30_standard_and_cif_clauses_all_enforced(self) -> None:
        for clause in ART30_STANDARD_REQUIRED_CLAUSES:
            pkg = build_sample_dora_package()
            pkg["b02_contractual_arrangements"][0]["art30_clauses"][clause] = False
            ev = evaluate_dora_package(pkg)
            self.assertFalse(ev["dora_pass"])
            self.assertIn(f"ART30_2_MISSING_CLAUSE:CTR-2026-CLD-01:{clause}", ev["blockers"])

        for clause in ART30_CIF_REQUIRED_CLAUSES:
            pkg = build_sample_dora_package()
            pkg["b02_contractual_arrangements"][1]["art30_clauses"][clause] = False
            ev = evaluate_dora_package(pkg)
            self.assertFalse(ev["dora_pass"])
            self.assertIn(f"ART30_3_CIF_MISSING_CLAUSE:CTR-2026-PAY-02:{clause}", ev["blockers"])

    def test_b07_cross_table_contract_provider_and_cif_bindings(self) -> None:
        pkg = build_sample_dora_package()
        pkg["b07_functions"][0]["provider_id"] = "PRV-CLOUD-EU"  # mismatches CTR-2026-PAY-02 -> PRV-CORE-PAY
        pkg["b07_functions"][0]["provider_lei"] = pkg["b05_ict_providers"][0]["lei"]
        pkg["b07_functions"][0]["entity_lei"] = pkg["b05_ict_providers"][1]["lei"]
        ev = evaluate_dora_package(pkg)
        self.assertFalse(ev["dora_pass"])
        self.assertIn("B07_PROVIDER_CONTRACT_MISMATCH:FN-SEPA-INSTANT:PRV-CLOUD-EU:PRV-CORE-PAY", ev["blockers"])
        self.assertTrue(any(b.startswith("B07_PROVIDER_LEI_MISMATCH:FN-SEPA-INSTANT:") for b in ev["blockers"]))
        self.assertTrue(any(b.startswith("B07_ENTITY_LEI_MISMATCH:FN-SEPA-INSTANT:") for b in ev["blockers"]))

        pkg_non_cif = build_sample_dora_package()
        pkg_non_cif["b02_contractual_arrangements"][1]["supports_critical_or_important_function"] = False
        ev_non_cif = evaluate_dora_package(pkg_non_cif)
        self.assertFalse(ev_non_cif["dora_pass"])
        self.assertIn("B07_CIF_BOUND_TO_NON_CIF_CONTRACT:FN-SEPA-INSTANT:CTR-2026-PAY-02", ev_non_cif["blockers"])

    def test_b07_duplicate_and_orphan_contract_ref(self) -> None:
        pkg = build_sample_dora_package()
        dup = copy.deepcopy(pkg["b07_functions"][0])
        dup["contract_ref"] = "CTR-MISSING-404"
        pkg["b07_functions"].append(dup)
        ev = evaluate_dora_package(pkg)
        self.assertFalse(ev["dora_pass"])
        self.assertIn("B07_DUPLICATE_FUNCTION_ID:FN-SEPA-INSTANT", ev["blockers"])
        self.assertIn("B07_ORPHAN_CONTRACT_REF:FN-SEPA-INSTANT:'CTR-MISSING-404'", ev["blockers"])

    def test_b05_02_subcontractor_chain_failures(self) -> None:
        # Cycle
        ev_cyc = evaluate_dora_package(build_sample_dora_package(fail_mode="subcontractor_cycle"))
        self.assertFalse(ev_cyc["dora_pass"])
        self.assertTrue(any(b.startswith("B05_02_SUBCONTRACTING_CYCLE:") for b in ev_cyc["blockers"]))

        # Self-loop
        pkg_self_loop = build_sample_dora_package()
        pkg_self_loop["b05_02_subcontractors"][1]["parent_id"] = "SUB-HSM-02"
        ev_sl = evaluate_dora_package(pkg_self_loop)
        self.assertFalse(ev_sl["dora_pass"])
        self.assertIn("B05_02_SUBCONTRACTING_CYCLE:SUB-HSM-02", ev_sl["blockers"])

        # Orphan parent
        ev_orp = evaluate_dora_package(build_sample_dora_package(fail_mode="subcontractor_orphan_parent"))
        self.assertFalse(ev_orp["dora_pass"])
        self.assertIn("B05_02_ORPHAN_PARENT_REF:SUB-HSM-02:'SUB-GHOST-404'", ev_orp["blockers"])

        # Cross-contract parent mismatch & rank continuity break
        pkg_x = build_sample_dora_package()
        pkg_x["b05_02_subcontractors"][1]["contract_ref"] = "CTR-2026-PAY-02"
        pkg_x["b05_02_subcontractors"][1]["rank"] = 3
        ev_x = evaluate_dora_package(pkg_x)
        self.assertFalse(ev_x["dora_pass"])
        self.assertIn("B05_02_CROSS_CONTRACT_PARENT_MISMATCH:SUB-HSM-02:CTR-2026-PAY-02:CTR-2026-CLD-01", ev_x["blockers"])
        self.assertIn("B05_02_RANK_CONTINUITY_BROKEN:SUB-HSM-02:3:1", ev_x["blockers"])

        # Rank 1 contract provider mismatch & unapproved CIF subcontractor & ID collision
        pkg_m = build_sample_dora_package()
        pkg_m["b05_02_subcontractors"][0]["parent_id"] = "PRV-CORE-PAY"  # CTR-2026-CLD-01 belongs to PRV-CLOUD-EU
        pkg_m["b05_02_subcontractors"][0]["prior_approval_documented"] = False
        pkg_m["b05_02_subcontractors"][0]["lei"] = pkg_m["b05_ict_providers"][1]["lei"]  # self-subcontracting LEI
        ev_m = evaluate_dora_package(pkg_m)
        self.assertFalse(ev_m["dora_pass"])
        self.assertIn("B05_02_CONTRACT_PROVIDER_MISMATCH:SUB-EU-DC-01:CTR-2026-CLD-01:PRV-CORE-PAY:PRV-CLOUD-EU", ev_m["blockers"])
        self.assertIn("B05_02_CIF_SUBCONTRACTOR_UNAPPROVED:SUB-EU-DC-01:CTR-2026-CLD-01", ev_m["blockers"])
        self.assertTrue(any(b.startswith("B05_02_SELF_SUBCONTRACTING_LEI:SUB-EU-DC-01:") for b in ev_m["blockers"]))

    def test_deep_subcontracting_concentration_and_unreferenced_cif_warnings(self) -> None:
        pkg = build_sample_dora_package()
        # Add 3rd tier subcontractor (depth=3 -> warning, still passes!)
        pkg["b05_02_subcontractors"].append(
            {
                "subcontractor_id": "SUB-KMS-03",
                "lei": _lei("549300EUKMSTIER003"),
                "name": "EuroKMS Firmware Labs GmbH",
                "contract_ref": "CTR-2026-CLD-01",
                "parent_id": "SUB-HSM-02",
                "rank": 3,
                "prior_approval_documented": True,
            }
        )
        # Rebind FN-SEPA-INSTANT to CTR-2026-CLD-01 -> 100% CIF concentration on PRV-CLOUD-EU + CTR-2026-PAY-02 unreferenced
        pkg["b07_functions"][0]["contract_ref"] = "CTR-2026-CLD-01"
        ev = evaluate_dora_package(pkg)
        self.assertTrue(ev["dora_pass"], ev["blockers"])
        self.assertEqual(ev["payload"]["max_subcontracting_depth"], 3)
        self.assertEqual(ev["payload"]["max_cif_concentration_pct"], 100.0)
        self.assertIn("DEEP_SUBCONTRACTING_CHAIN:SUB-KMS-03:depth=3", ev["warnings"])
        self.assertIn("HIGH_CIF_PROVIDER_CONCENTRATION:PRV-CLOUD-EU:100.0%", ev["warnings"])
        self.assertIn("B02_UNREFERENCED_CIF_CONTRACT:CTR-2026-PAY-02", ev["warnings"])


if __name__ == "__main__":
    unittest.main()
