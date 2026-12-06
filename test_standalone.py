import tempfile, unittest
from pathlib import Path
from adapters.eu_dora_ict_roi import build_sample_dora_package, seal_dora_attestation, verify_dora_bundle

class TestDORAStandalone(unittest.TestCase):
    def test_pass_and_lei_block(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ok_res = seal_dora_attestation(build_sample_dora_package(), entity_key_dir=tp/"e", auditor_key_dir=tp/"a", deterministic_tsq=True)
            self.assertTrue(ok_res["dora_pass"])
            v_ok, reason = verify_dora_bundle(ok_res["certificate"])
            self.assertTrue(v_ok, reason)
            bad = seal_dora_attestation(build_sample_dora_package(fail_mode="bad_lei_checksum"), entity_key_dir=tp/"e", auditor_key_dir=tp/"a", deterministic_tsq=True)
            self.assertFalse(bad["dora_pass"])
            self.assertIsNone(bad["certificate"])

if __name__ == "__main__":
    unittest.main()
