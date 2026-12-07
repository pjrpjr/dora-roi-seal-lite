"""Deterministic bilateral Ed25519 + RFC 3161 seal, tamper, ledger, and CLI tests."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from adapters.eu_dora_ict_roi import (
    build_sample_dora_package,
    evaluate_dora_package,
    export_dora_csv_tables,
    parse_dora_csv_tables,
    seal_dora_attestation,
    verify_dora_bundle,
)
from sovereign_core.cosign import (
    ensure_named_ed25519_keypair,
    initiate_cosign,
    verify_ledger_chain,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
FIXED_TS = "2026-12-07T06:00:00Z"


class TestDeterministicSealAndVerification(unittest.TestCase):
    def test_byte_for_byte_deterministic_seal_with_fixed_timestamp(self) -> None:
        pkg = build_sample_dora_package()
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            res1 = seal_dora_attestation(
                pkg,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            res2 = seal_dora_attestation(
                pkg,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            self.assertTrue(res1["dora_pass"])
            self.assertEqual(res1["certificate"], res2["certificate"])
            ok, reason = verify_dora_bundle(res1["certificate"], package=pkg)
            self.assertTrue(ok, reason)
            self.assertEqual(reason, "VERIFIED_BILATERAL_ED25519_RFC3161")

    def test_row_order_and_key_order_invariance(self) -> None:
        pkg1 = build_sample_dora_package()
        pkg2 = copy.deepcopy(pkg1)
        pkg2["b05_ict_providers"].reverse()
        pkg2["b02_contractual_arrangements"].reverse()
        pkg2["b05_02_subcontractors"].reverse()
        pkg2["b07_functions"].reverse()
        # Re-insert entity dict keys in reverse order
        pkg2["b01_financial_entity"] = dict(reversed(list(pkg2["b01_financial_entity"].items())))

        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            r1 = seal_dora_attestation(
                pkg1,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            r2 = seal_dora_attestation(
                pkg2,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            self.assertEqual(r1["evaluation"]["payload"], r2["evaluation"]["payload"])
            self.assertEqual(r1["certificate"]["cert_id"], r2["certificate"]["cert_id"])
            self.assertEqual(r1["certificate"]["payload_sha256"], r2["certificate"]["payload_sha256"])
            self.assertEqual(
                r1["certificate"]["rfc3161_tsa"]["tsq_sha256"],
                r2["certificate"]["rfc3161_tsa"]["tsq_sha256"],
            )
            self.assertEqual(r1["certificate"], r2["certificate"])

    def test_json_and_csv_produce_identical_seal(self) -> None:
        pkg_json = build_sample_dora_package()
        pkg_csv = parse_dora_csv_tables(export_dora_csv_tables(pkg_json))
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            r_json = seal_dora_attestation(
                pkg_json,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            r_csv = seal_dora_attestation(
                pkg_csv,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            self.assertEqual(r_json["certificate"], r_csv["certificate"])

    def test_verify_dora_bundle_package_binding_and_tamper_suite(self) -> None:
        pkg = build_sample_dora_package()
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            res = seal_dora_attestation(
                pkg,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            cert = res["certificate"]

            # Post-seal package mutation detection
            mutated_pkg = copy.deepcopy(pkg)
            mutated_pkg["b07_functions"][0]["name"] = "Tampered Function Name"
            ok_mut, reason_mut = verify_dora_bundle(cert, package=mutated_pkg)
            self.assertFalse(ok_mut)
            self.assertEqual(reason_mut, "package_merkle_mismatch")

            # Payload tamper
            tampered_payload = copy.deepcopy(cert)
            tampered_payload["payload"]["ict_providers_count"] = 999
            ok_p, reason_p = verify_dora_bundle(tampered_payload)
            self.assertFalse(ok_p)
            self.assertEqual(reason_p, "payload_sha256_mismatch")

            # Primary signature tamper
            tampered_psig = copy.deepcopy(cert)
            sig = tampered_psig["primary"]["signature_b64"]
            tampered_psig["primary"]["signature_b64"] = ("A" if sig[0] != "A" else "B") + sig[1:]
            ok_ps, reason_ps = verify_dora_bundle(tampered_psig)
            self.assertFalse(ok_ps)
            self.assertEqual(reason_ps, "primary_ed25519_signature_invalid")

            # Counterparty signature tamper
            tampered_csig = copy.deepcopy(cert)
            csig = tampered_csig["counterparty"]["signature_b64"]
            tampered_csig["counterparty"]["signature_b64"] = ("A" if csig[0] != "A" else "B") + csig[1:]
            ok_cs, reason_cs = verify_dora_bundle(tampered_csig)
            self.assertFalse(ok_cs)
            self.assertEqual(reason_cs, "counterparty_ed25519_signature_invalid")

            # RFC 3161 TSQ tamper
            tampered_tsq = copy.deepcopy(cert)
            tampered_tsq["rfc3161_tsa"]["message_imprint_sha256"] = "0" * 64
            ok_tsq, reason_tsq = verify_dora_bundle(tampered_tsq)
            self.assertFalse(ok_tsq)
            self.assertEqual(reason_tsq, "rfc3161_digest_mismatch")

            # Role swap / mismatch
            swapped = copy.deepcopy(cert)
            swapped["primary"]["role"] = "ict_compliance_auditor"
            ok_role, reason_role = verify_dora_bundle(swapped)
            self.assertFalse(ok_role)
            self.assertEqual(reason_role, "primary_envelope_sha256_mismatch")

            # Wrong adapter
            wrong_adapter = copy.deepcopy(cert)
            wrong_adapter["adapter"] = "other_adapter"
            ok_adp, reason_adp = verify_dora_bundle(wrong_adapter)
            self.assertFalse(ok_adp)
            self.assertEqual(reason_adp, "unexpected_adapter")

            # Pending countersign rejected
            ev = evaluate_dora_package(pkg)
            pending = initiate_cosign(
                "eu_dora_ict_roi",
                ev["subject"],
                ev["payload"],
                primary_role="financial_entity_ict_officer",
                primary_key_dir=tp / "e",
                counterparty_role="ict_compliance_auditor",
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            ok_pend, reason_pend = verify_dora_bundle(pending)
            self.assertFalse(ok_pend)
            self.assertEqual(reason_pend, "not_bilateral_cosigned")

            # Self-cosign with identical key rejected
            same_key_dir = tp / "shared"
            ensure_named_ed25519_keypair(same_key_dir, "financial_entity_ict_officer")
            # Copy identical keypair to counterparty role filename in same_key_dir
            priv_src = (same_key_dir / "financial_entity_ict_officer_ed25519.key.pem").read_bytes()
            pub_src = (same_key_dir / "financial_entity_ict_officer_ed25519.pub.pem").read_bytes()
            (same_key_dir / "ict_compliance_auditor_ed25519.key.pem").write_bytes(priv_src)
            (same_key_dir / "ict_compliance_auditor_ed25519.pub.pem").write_bytes(pub_src)
            with self.assertRaises(ValueError) as ctx:
                seal_dora_attestation(
                    pkg,
                    entity_key_dir=same_key_dir,
                    auditor_key_dir=same_key_dir,
                    deterministic_tsq=True,
                    issued_at=FIXED_TS,
                )
            self.assertIn("same_key_self_cosign_forbidden", str(ctx.exception))

    def test_hash_chained_ledger_verification_and_tamper(self) -> None:
        pkg1 = build_sample_dora_package()
        pkg2 = build_sample_dora_package()
        pkg2["reporting_reference_date"] = "2027-03-31"
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ledger = tp / "roi_ledger.jsonl"
            seal_dora_attestation(
                pkg1,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                ledger_path=ledger,
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            seal_dora_attestation(
                pkg2,
                entity_key_dir=tp / "e",
                auditor_key_dir=tp / "a",
                ledger_path=ledger,
                deterministic_tsq=True,
                issued_at=FIXED_TS,
            )
            ok, reason, count = verify_ledger_chain(ledger)
            self.assertTrue(ok, reason)
            self.assertEqual(count, 2)

            # Tamper line 1
            lines = ledger.read_text(encoding="utf-8").splitlines()
            rec1 = json.loads(lines[0])
            rec1["subject"] = "lei:TAMPERED"
            lines[0] = json.dumps(rec1)
            ledger.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok_t, reason_t, _ = verify_ledger_chain(ledger)
            self.assertFalse(ok_t)
            self.assertEqual(reason_t, "entry_hash_mismatch_line:1")

    def test_cli_json_csv_verify_and_negative_controls(self) -> None:
        pkg = build_sample_dora_package()
        tables = export_dora_csv_tables(pkg)
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ekey = tp / "ekey"
            akey = tp / "akey"
            json_in = tp / "roi.json"
            json_in.write_text(json.dumps(pkg), encoding="utf-8")
            csv_dir = tp / "csv_roi"
            csv_dir.mkdir()
            for fname, content in tables.items():
                (csv_dir / fname).write_text(content, encoding="utf-8")

            cert_json = tp / "cert_json.json"
            cert_csv = tp / "cert_csv.json"

            # Seal via --input JSON
            p1 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_dora_ict_roi.dora_roi_seal",
                    "--input",
                    str(json_in),
                    "--entity-key-dir",
                    str(ekey),
                    "--auditor-key-dir",
                    str(akey),
                    "--issued-at",
                    FIXED_TS,
                    "--out-cert",
                    str(cert_json),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            out1 = json.loads(p1.stdout)
            self.assertTrue(out1["dora_pass"])

            # Seal via --csv-dir
            p2 = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_dora_ict_roi.dora_roi_seal",
                    "--csv-dir",
                    str(csv_dir),
                    "--entity-key-dir",
                    str(ekey),
                    "--auditor-key-dir",
                    str(akey),
                    "--issued-at",
                    FIXED_TS,
                    "--out-cert",
                    str(cert_csv),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            self.assertEqual(cert_json.read_text(encoding="utf-8"), cert_csv.read_text(encoding="utf-8"))

            # Verify via --verify + --csv-dir
            p_v = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_dora_ict_roi.dora_roi_seal",
                    "--verify",
                    str(cert_json),
                    "--csv-dir",
                    str(csv_dir),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_v.returncode, 0, p_v.stderr)
            self.assertTrue(json.loads(p_v.stdout)["verified"])

            # Fail mode exit code 2
            p_fail = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_dora_ict_roi.dora_roi_seal",
                    "--fail-mode",
                    "subcontractor_cycle",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_fail.returncode, 2)
            self.assertFalse(json.loads(p_fail.stdout)["dora_pass"])

            # Malformed JSON exit code 2
            bad_json = tp / "bad.json"
            bad_json.write_text('{"x": NaN}', encoding="utf-8")
            p_bad = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_dora_ict_roi.dora_roi_seal",
                    "--input",
                    str(bad_json),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_bad.returncode, 2)
            self.assertEqual(json.loads(p_bad.stdout)["error_code"], "JSON_NON_FINITE_CONSTANT")


if __name__ == "__main__":
    unittest.main()
