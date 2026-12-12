"""
Unit tests for GST state codes, GSTIN checksum verification, and GSTR-2B ITC totals.
"""

import os
import sys
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from compliance_rules import (
    GSTIN_CHECKSUM_CHARS,
    STATE_CODES,
    _compute_gstin_checksum,
    match_gstr2b,
    validate_gstin,
)

EXPECTED_ACTIVE_STATE_CODES = {
    "01", "02", "03", "04", "05", "06", "07", "08", "09", "10",
    "11", "12", "13", "14", "15", "16", "17", "18", "19", "20",
    "21", "22", "23", "24", "26", "27", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "97",
}


def _make_valid_gstin(state_code: str, pan: str = "AAAAA0000A", entity: str = "1") -> str:
    prefix = f"{state_code}{pan}{entity}Z"
    return prefix + _compute_gstin_checksum(prefix)


class TestComplianceRules(unittest.TestCase):
    def test_all_37_active_gst_state_codes_supported(self):
        self.assertEqual(len(STATE_CODES), 37)
        self.assertEqual(set(STATE_CODES.keys()), EXPECTED_ACTIVE_STATE_CODES)

        for code in sorted(EXPECTED_ACTIVE_STATE_CODES):
            gstin = _make_valid_gstin(code)
            res = validate_gstin(gstin)
            self.assertTrue(res["valid"], f"Expected valid GSTIN for state code {code}: {res}")
            self.assertEqual(res["state_code"], code)
            self.assertEqual(res["state_name"], STATE_CODES[code])

    def test_retired_and_unknown_state_codes_rejected(self):
        for retired_or_unknown in ("00", "25", "28", "39", "99"):
            self.assertNotIn(retired_or_unknown, STATE_CODES)
            gstin = _make_valid_gstin(retired_or_unknown)
            res = validate_gstin(gstin)
            self.assertFalse(res["valid"])
            self.assertIn(retired_or_unknown, res["error"])

    def test_gstin_checksum_validation(self):
        # Format example and real-format valid GSTINs
        for valid_gstin in ("22AAAAA0000A1ZC", "27AAPFU0939F1ZV", "  22aaaaa0000a1zc  "):
            res = validate_gstin(valid_gstin)
            self.assertTrue(res["valid"], f"Expected valid GSTIN for {valid_gstin}: {res}")

        # Mistyped 15th checksum character must fail
        invalid_res = validate_gstin("22AAAAA0000A1Z5")
        self.assertFalse(invalid_res["valid"])
        self.assertIn("checksum", invalid_res["error"].lower())

        # Flipping checksum on a valid GSTIN must fail
        valid = "27AAPFU0939F1ZV"
        wrong_char = GSTIN_CHECKSUM_CHARS[(GSTIN_CHECKSUM_CHARS.index(valid[14]) + 1) % 36]
        flipped = valid[:14] + wrong_char
        flipped_res = validate_gstin(flipped)
        self.assertFalse(flipped_res["valid"])
        self.assertIn("checksum", flipped_res["error"].lower())

    def test_format_error_mentions_checksum_valid_example(self):
        res = validate_gstin("INVALID")
        self.assertFalse(res["valid"])
        self.assertIn("22AAAAA0000A1ZC", res["error"])
        self.assertNotIn("22AAAAA0000A1Z5", res["error"])

    def test_match_gstr2b_eligible_itc_totals(self):
        purchase_register = [
            # Exact match: eligible ITC = 900.0
            {
                "supplier_gstin": "27AAPFU0939F1ZV",
                "invoice_number": "INV-101",
                "taxable_value": 5000.0,
                "tax_amount": 900.0,
            },
            # Within tolerance, book tax > 2B tax: eligible ITC capped at GSTR-2B tax (359.0)
            {
                "supplier_gstin": "22AAAAA0000A1ZC",
                "invoice_number": "INV-102",
                "taxable_value": 2000.0,
                "tax_amount": 360.5,
            },
            # Within tolerance, book tax < 2B tax: eligible ITC capped at book tax (179.25)
            {
                "supplier_gstin": "37AAAAA0000A1Z1",
                "invoice_number": "INV-103",
                "taxable_value": 1000.0,
                "tax_amount": 179.25,
            },
            # Value mismatch: excluded from eligible ITC
            {
                "supplier_gstin": "07AAAAA0000A1Z4",
                "invoice_number": "INV-202",
                "taxable_value": 2000.0,
                "tax_amount": 360.0,
            },
            # Missing in 2B: counted in itc_at_risk_amount
            {
                "supplier_gstin": "24ABCDE1234F1Z6",
                "invoice_number": "INV-303",
                "taxable_value": 1500.0,
                "tax_amount": 75.0,
            },
        ]
        gstr2b_records = [
            {
                "supplier_gstin": "27AAPFU0939F1ZV",
                "invoice_number": "INV-101",
                "taxable_value": 5000.0,
                "tax_amount": 900.0,
            },
            {
                "supplier_gstin": "22AAAAA0000A1ZC",
                "invoice_number": "INV-102",
                "taxable_value": 2000.0,
                "tax_amount": 359.0,
            },
            {
                "supplier_gstin": "37AAAAA0000A1Z1",
                "invoice_number": "INV-103",
                "taxable_value": 1000.0,
                "tax_amount": 180.0,
            },
            {
                "supplier_gstin": "07AAAAA0000A1Z4",
                "invoice_number": "INV-202",
                "taxable_value": 1800.0,
                "tax_amount": 324.0,
            },
            {
                "supplier_gstin": "33XYZAB9876C1Z5",
                "invoice_number": "INV-999",
                "taxable_value": 3000.0,
                "tax_amount": 540.0,
            },
        ]

        result = match_gstr2b(purchase_register, gstr2b_records)
        summary = result["summary"]

        self.assertEqual(summary["total_purchase_records"], 5)
        self.assertEqual(summary["matched_count"], 3)
        self.assertEqual(summary["value_mismatch_count"], 1)
        self.assertEqual(summary["missing_in_2b_count"], 1)
        self.assertEqual(summary["missing_in_books_count"], 1)
        self.assertEqual(summary["total_eligible_itc"], 1438.25)
        self.assertEqual(summary["itc_at_risk_amount"], 75.0)

        matched_by_inv = {m["invoice_number"]: m for m in result["matched"]}
        self.assertEqual(matched_by_inv["INV-101"]["tax_amount"], 900.0)
        self.assertEqual(matched_by_inv["INV-102"]["tax_amount"], 359.0)
        self.assertEqual(matched_by_inv["INV-103"]["tax_amount"], 179.25)


if __name__ == "__main__":
    unittest.main()
