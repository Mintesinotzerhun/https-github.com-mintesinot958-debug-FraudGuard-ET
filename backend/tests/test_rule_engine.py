import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from app.rule_engine import (
    IntelligenceIndicator,
    classify,
    fraud_intelligence_rules,
    payment_rules,
    qr_destination_rules,
    receipt_rules,
    recipient_rules,
    sms_rules,
    url_rules,
)


class RuleEngineTests(unittest.TestCase):
    def ids(self, findings):
        return {item.rule_id for item in findings}

    def test_payment_rules_legitimate_and_triggers(self):
        clean = payment_rules(provider="cbe", reference="REF-1", amount=500,
                              existing_duplicate=False, velocity=1, failed_attempts=0)
        self.assertEqual(clean, [])
        flagged = payment_rules(provider=None, reference=None, amount=0,
                                existing_duplicate=True, velocity=10, failed_attempts=3)
        self.assertEqual(self.ids(flagged), {"R01", "R02", "R04", "R07", "R20"})

    def test_sms_rules_normal_keywords_links_sender_and_sensitive_requests(self):
        self.assertEqual(sms_rules(text="Payment received ETB 500", sender="Bank"), [])
        findings = sms_rules(
            text="Urgent! Your account blocked. Share your OTP at https://bit.ly/pay",
            sender="CBE-Support",
        )
        self.assertTrue({"R09", "R10", "R12"}.issubset(self.ids(findings)))
        with patch("app.rule_engine._TRUSTED_SENDERS", frozenset({"cbe"})):
            spoof = sms_rules(text="Please review", sender="CBE-support")
        self.assertIn("R11", self.ids(spoof))
        # An unknown sender alone is not considered fraudulent.
        self.assertEqual(sms_rules(text="Payment received", sender="Unlisted Bank"), [])

    def test_receipt_rules_hash_amount_and_required_fields(self):
        self.assertEqual(receipt_rules(image_hash="abc", duplicate_hash=False,
                                       entered_amount=500, actual_amount=500,
                                       required_missing=[]), [])
        findings = receipt_rules(image_hash="abc", duplicate_hash=True,
                                 entered_amount=450, actual_amount=500,
                                 required_missing=["transaction reference"])
        self.assertEqual(self.ids(findings), {"R15", "R16", "R17"})

    def test_scanned_amount_difference_is_only_a_review_signal_without_provider_amount(self):
        findings = receipt_rules(
            image_hash=None,
            duplicate_hash=False,
            entered_amount=500,
            actual_amount=500,
            required_missing=[],
            scanned_amount=450,
        )
        self.assertEqual(self.ids(findings), {"R23"})
        self.assertIn("does not prove manipulation", findings[0].explanation)

        provider_amount_returned = receipt_rules(
            image_hash=None,
            duplicate_hash=False,
            entered_amount=500,
            actual_amount=500,
            required_missing=[],
            scanned_amount=450,
            provider_amount_available=True,
        )
        self.assertEqual(provider_amount_returned, [])

    def test_qr_destination_rules(self):
        self.assertEqual(
            qr_destination_rules(qr_data="https://pay.example.com/merchant",
                                 expected_destination="https://pay.example.com/request"),
            [],
        )
        findings = qr_destination_rules(
            qr_data="http://192.168.1.10/pay",
            expected_destination="https://official.example/pay",
        )
        self.assertTrue({"R18", "R19", "R21"}.issubset(self.ids(findings)))

    def test_dedicated_url_rules_detect_deceptive_destinations(self):
        with patch("app.rule_engine._TRUSTED_DOMAINS", frozenset({"bank.example"})):
            findings = url_rules(
                "Open https://bank.example.attacker.invalid/login and "
                "https://user@192.0.2.1/login"
            )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "R10")
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("imitates configured trusted domain", findings[0].explanation)
        self.assertIn("URL credentials", findings[0].explanation)

    def test_multilingual_scam_and_credential_request_rules(self):
        amharic = sms_rules(text="አካውንትዎ ታግዷል ኦቲፒ አስገባ", sender=None)
        self.assertTrue({"R09", "R12"}.issubset(self.ids(amharic)))
        oromo = sms_rules(text="ariifachiisaa maallaqa deebisi", sender=None)
        self.assertIn("R09", self.ids(oromo))

    def test_recipient_verification_distinguishes_match_mismatch_and_unavailable(self):
        self.assertEqual(recipient_rules(expected=None, actual=None), ("not_requested", []))
        status, findings = recipient_rules(
            expected="Abebe Trading PLC",
            actual="ABEBE Trading, P.L.C.",
        )
        self.assertEqual(status, "matched")
        self.assertEqual(findings, [])
        status, findings = recipient_rules(expected="Abebe Trading", actual="Other Shop")
        self.assertEqual(status, "mismatch")
        self.assertEqual(findings[0].severity, "high")
        status, findings = recipient_rules(expected="Abebe Trading", actual=None)
        self.assertEqual(status, "unable_to_verify")
        self.assertEqual(findings[0].severity, "medium")

    def test_severity_points_and_classification(self):
        findings = payment_rules(provider=None, reference=None, amount=0,
                                  existing_duplicate=False, velocity=0, failed_attempts=0)
        self.assertEqual([item.points for item in findings], [15, 30])
        self.assertEqual(classify(findings)[:2], (45, "medium"))

    def test_confirmed_indicator_matches_normalize_and_deduplicate(self):
        indicators = [
            IntelligenceIndicator(
                "phone", "+251 911 000 000", None, "high", "active", True
            ),
            IntelligenceIndicator(
                "phone", "0911000000", None, "high", "active", False
            ),
            IntelligenceIndicator(
                "account", "12-34 5678", "CBE", "high", "active", True
            ),
            IntelligenceIndicator(
                "account", "12345678", "cbe", "high", "active", True
            ),
        ]

        result = fraud_intelligence_rules(
            indicators=indicators,
            providers=["Commercial Bank of Ethiopia", "CBE"],
            phones=["0911-000-000"],
            accounts=["12 34 5678"],
        )

        self.assertEqual(
            {finding.rule_id: finding.points for finding in result.findings},
            {"FI-R18": 40, "FI-R19": 50, "FI-R25": 10},
        )
        self.assertEqual(result.matched_indicator_count, 2)
        self.assertEqual(result.confirmed_indicator_count, 2)

    def test_suspected_phone_and_account_require_matching_provider(self):
        indicators = [
            IntelligenceIndicator(
                "phone", "251911000000", None, "medium", "active", False
            ),
            IntelligenceIndicator(
                "account", "12345678", "CBE", "high", "active", False
            ),
        ]

        no_provider_match = fraud_intelligence_rules(
            indicators=indicators,
            phones=["+251911000000"],
            accounts=["12345678"],
        )
        self.assertEqual(
            {finding.rule_id: finding.points for finding in no_provider_match.findings},
            {"FI-R23": 15},
        )

        matched = fraud_intelligence_rules(
            indicators=indicators,
            providers=["cbe"],
            phones=["0911000000"],
            accounts=["12345678"],
        )
        self.assertEqual(
            {finding.rule_id: finding.points for finding in matched.findings},
            {"FI-R23": 15, "FI-R24": 20, "FI-R25": 10},
        )

    def test_url_reference_identity_normalization_and_inactive_indicators(self):
        now = datetime(2026, 12, 15, tzinfo=timezone.utc)
        indicators = [
            IntelligenceIndicator(
                "url", "http://www.BAD.example/path/", None, "high", "active", True
            ),
            IntelligenceIndicator(
                "reference", "TX-12345678", None, "high", "active", True
            ),
            IntelligenceIndicator(
                "identity", "Abebe Trading PLC", None, "medium", "active", False
            ),
            IntelligenceIndicator(
                "url", "expired.example", None, "high", "active", True,
                now - timedelta(seconds=1),
            ),
            IntelligenceIndicator(
                "reference", "TX-87654321", None, "high", "retired", True
            ),
            IntelligenceIndicator(
                "url", "suspected.example", None, "medium", "active", True
            ),
        ]

        result = fraud_intelligence_rules(
            indicators=indicators,
            urls=["https://bad.example/another-path"],
            references=["tx-12345678"],
            identities=["ABEBE Trading, P.L.C."],
            now=now,
        )

        self.assertEqual(
            {finding.rule_id: finding.points for finding in result.findings},
            {"FI-R20": 40, "FI-R21": 50, "FI-R22": 20, "FI-R25": 10},
        )
        self.assertEqual(result.matched_indicator_count, 3)


if __name__ == "__main__":
    unittest.main()
