"""Malformed CSV, malformed JSON, and malformed Python-structure negative controls."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from adapters.eu_dora_ict_roi import (
    DORAPackageFormatError,
    build_sample_dora_package,
    evaluate_dora_package,
    export_dora_csv_tables,
    load_dora_csv_dir,
    load_dora_json,
    parse_dora_csv_tables,
    parse_dora_json,
)


class TestMalformedJSONControls(unittest.TestCase):
    def test_malformed_json_syntax_empty_and_utf8(self) -> None:
        for bad_raw, expected_code in (
            ("", "EMPTY_JSON"),
            ("   \n\t ", "EMPTY_JSON"),
            ("{bad json", "MALFORMED_JSON"),
            ('{"a": 1,}', "MALFORMED_JSON"),
            (b"\xff\xfe\x00\x00", "INVALID_UTF8"),
            ("[]", "INVALID_ROOT_TYPE"),
            ('"just a string"', "INVALID_ROOT_TYPE"),
            ("12345", "INVALID_ROOT_TYPE"),
            ("null", "INVALID_ROOT_TYPE"),
        ):
            with self.subTest(expected_code=expected_code, bad_raw=bad_raw):
                with self.assertRaises(DORAPackageFormatError) as ctx:
                    parse_dora_json(bad_raw)
                self.assertEqual(ctx.exception.code, expected_code)

    def test_json_rejects_non_finite_constants_and_duplicate_keys(self) -> None:
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                with self.assertRaises(DORAPackageFormatError) as ctx:
                    parse_dora_json(f'{{"x": {token}}}')
                self.assertEqual(ctx.exception.code, "JSON_NON_FINITE_CONSTANT")

        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_json('{"b01_financial_entity": {"lei": "A", "lei": "B"}}')
        self.assertEqual(ctx.exception.code, "JSON_DUPLICATE_KEY")

    def test_load_dora_json_missing_file_and_valid_bom(self) -> None:
        with self.assertRaises(DORAPackageFormatError) as ctx:
            load_dora_json(Path("/nonexistent/path/dora_missing.json"))
        self.assertEqual(ctx.exception.code, "FILE_NOT_FOUND")

        sample = build_sample_dora_package()
        bom_bytes = ("\ufeff" + json.dumps(sample)).encode("utf-8")
        parsed = parse_dora_json(bom_bytes)
        self.assertEqual(parsed, sample)


class TestMalformedPythonStructureControls(unittest.TestCase):
    def test_evaluate_never_crashes_on_malformed_python_structures(self) -> None:
        ev_non_dict = evaluate_dora_package(["not", "a", "dict"])  # type: ignore[arg-type]
        self.assertFalse(ev_non_dict["dora_pass"])
        self.assertIn("ROI_INVALID_PACKAGE_TYPE", ev_non_dict["blockers"])

        ev_bad_tables = evaluate_dora_package(
            {
                "reporting_reference_date": 20261231,
                "b01_financial_entity": ["bad"],
                "b05_ict_providers": "not-a-list",
                "b02_contractual_arrangements": [123, {"contract_ref": "C1", "art30_clauses": "not-dict"}],
                "b07_functions": {"bad": True},
                "b05_02_subcontractors": [{"subcontractor_id": "S1", "rank": True}],
                "b05_subcontractors": [],
            }
        )
        self.assertFalse(ev_bad_tables["dora_pass"])
        self.assertIn("B01_INVALID_TABLE_TYPE", ev_bad_tables["blockers"])
        self.assertIn("B05_INVALID_TABLE_TYPE", ev_bad_tables["blockers"])
        self.assertIn("B02_INVALID_ROW_TYPE:0", ev_bad_tables["blockers"])
        self.assertIn("B02_INVALID_ART30_CLAUSES_TYPE:C1", ev_bad_tables["blockers"])
        self.assertIn("B07_INVALID_TABLE_TYPE", ev_bad_tables["blockers"])
        self.assertIn("B05_02_CONFLICTING_TABLE_ALIASES", ev_bad_tables["blockers"])
        self.assertIn("B05_02_INVALID_CHAIN_RANK:S1:True", ev_bad_tables["blockers"])


class TestMalformedCSVControls(unittest.TestCase):
    def setUp(self) -> None:
        self.valid_pkg = build_sample_dora_package()
        self.valid_tables = export_dora_csv_tables(self.valid_pkg)

    def test_valid_csv_round_trip_and_utf8_bom_equivalence(self) -> None:
        tables_with_bom = {
            k: ("\ufeff" + v).encode("utf-8") if k == "b_01.csv" else v
            for k, v in self.valid_tables.items()
        }
        parsed = parse_dora_csv_tables(tables_with_bom)
        self.assertEqual(parsed, self.valid_pkg)
        self.assertEqual(
            evaluate_dora_package(parsed)["payload"]["roi_merkle_root"],
            evaluate_dora_package(self.valid_pkg)["payload"]["roi_merkle_root"],
        )

    def test_csv_dir_round_trip_and_missing_dir(self) -> None:
        with self.assertRaises(DORAPackageFormatError) as ctx:
            load_dora_csv_dir(Path("/nonexistent/csv_dir_404"))
        self.assertEqual(ctx.exception.code, "DIR_NOT_FOUND")

        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            for fname, content in self.valid_tables.items():
                (tp / fname).write_text(content, encoding="utf-8")
            loaded = load_dora_csv_dir(tp)
            self.assertEqual(loaded, self.valid_pkg)

    def test_missing_table_empty_file_and_null_byte(self) -> None:
        missing = dict(self.valid_tables)
        del missing["b_07.csv"]
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(missing)
        self.assertEqual(ctx.exception.code, "CSV_MISSING_TABLE")

        empty = dict(self.valid_tables)
        empty["b_05.csv"] = "   \n"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(empty)
        self.assertEqual(ctx.exception.code, "CSV_EMPTY_FILE")

        nul = dict(self.valid_tables)
        nul["b_05.csv"] = nul["b_05.csv"].replace("PRV-CLOUD-EU", "PRV\x00CLOUD")
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(nul)
        self.assertEqual(ctx.exception.code, "CSV_NULL_BYTE")

        bad_utf8 = dict(self.valid_tables)
        bad_utf8["b_02.csv"] = b"\x80\x81\xfe"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(bad_utf8)
        self.assertEqual(ctx.exception.code, "INVALID_UTF8")

    def test_malformed_csv_syntax_headers_and_ragged_rows(self) -> None:
        # Unclosed quote
        bad_quote = dict(self.valid_tables)
        bad_quote["b_05.csv"] = 'provider_id,lei,name,hq_country_iso\nPRV-1,"unclosed,DE\n'
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(bad_quote)
        self.assertEqual(ctx.exception.code, "CSV_MALFORMED_SYNTAX")

        # Missing required header
        missing_hdr = dict(self.valid_tables)
        missing_hdr["b_05.csv"] = "provider_id,lei,name\nPRV-1,549300EUCLOUDSVC0100,Cloud\n"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(missing_hdr)
        self.assertEqual(ctx.exception.code, "CSV_MISSING_HEADERS")

        # Duplicate header
        dup_hdr = dict(self.valid_tables)
        dup_hdr["b_05.csv"] = "provider_id,lei,name,hq_country_iso,lei\nPRV-1,L1,N,DE,L1\n"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(dup_hdr)
        self.assertEqual(ctx.exception.code, "CSV_DUPLICATE_HEADER")

        # Empty header cell
        empty_hdr = dict(self.valid_tables)
        empty_hdr["b_05.csv"] = "provider_id,lei,,hq_country_iso\nPRV-1,L1,N,DE\n"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(empty_hdr)
        self.assertEqual(ctx.exception.code, "CSV_EMPTY_HEADER")

        # Ragged short row
        short_row = dict(self.valid_tables)
        short_row["b_05.csv"] = "provider_id,lei,name,hq_country_iso\nPRV-1,L1,OnlyThree\n"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(short_row)
        self.assertEqual(ctx.exception.code, "CSV_COLUMN_MISMATCH")

        # Ragged long row
        long_row = dict(self.valid_tables)
        long_row["b_05.csv"] = "provider_id,lei,name,hq_country_iso\nPRV-1,L1,N,DE,EXTRA\n"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(long_row)
        self.assertEqual(ctx.exception.code, "CSV_COLUMN_MISMATCH")

    def test_csv_cardinality_and_strict_type_errors(self) -> None:
        # b_01 with 2 rows
        two_b01 = dict(self.valid_tables)
        lines = two_b01["b_01.csv"].splitlines()
        two_b01["b_01.csv"] = "\n".join([lines[0], lines[1], lines[1]]) + "\n"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(two_b01)
        self.assertEqual(ctx.exception.code, "CSV_B01_ROW_COUNT")

        # b_01 with 0 data rows
        zero_b01 = dict(self.valid_tables)
        zero_b01["b_01.csv"] = lines[0] + "\n"
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(zero_b01)
        self.assertEqual(ctx.exception.code, "CSV_B01_ROW_COUNT")

        # Invalid boolean
        bad_bool = dict(self.valid_tables)
        bad_bool["b_07.csv"] = bad_bool["b_07.csv"].replace("true", "maybe", 1)
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(bad_bool)
        self.assertEqual(ctx.exception.code, "CSV_INVALID_BOOLEAN")

        # Invalid integer rank
        bad_int = dict(self.valid_tables)
        bad_int["b_05_02.csv"] = bad_int["b_05_02.csv"].replace(",1,", ",1.5,", 1)
        with self.assertRaises(DORAPackageFormatError) as ctx:
            parse_dora_csv_tables(bad_int)
        self.assertEqual(ctx.exception.code, "CSV_INVALID_INTEGER")


if __name__ == "__main__":
    unittest.main()
