"""Comprehensive unit tests for Phase A voice scam transcript detection."""

import socket
import unittest
import urllib.request
from unittest.mock import patch

from backend.voice_detector import analyze_voice_transcript

EXPECTED_KEYS = {
    "risk_score",
    "risk_level",
    "detected_reasons",
    "indicator_details",
    "safety_tips",
    "detected_categories",
    "analyzed_type",
    "analysis_scope",
}


class TestVoiceTranscriptDetector(unittest.TestCase):
    """Unit tests covering English, Hindi, Hinglish, privacy, and false positives."""

    def test_otp_upi_pin_cvv_password_request_during_call(self):
        transcript = (
            "Hello sir, I am calling from bank customer care. "
            "Please read out the 6-digit OTP and enter your UPI PIN and CVV now."
        )
        res = analyze_voice_transcript(transcript)
        self.assertEqual(set(res.keys()), EXPECTED_KEYS)
        self.assertEqual(res["analyzed_type"], "voice_transcript")
        self.assertEqual(res["risk_level"], "Dangerous")
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("voice_otp_pin_request", res["detected_categories"])
        self.assertIn("fake_bank_kyc_sim_threat", res["detected_categories"])
        self.assertTrue(any("1930" in tip or "otp" in tip.lower() for tip in res["safety_tips"]))

    def test_hinglish_voice_otp_and_sim_block_threat(self):
        transcript = (
            "Namaste, TRAI se bol raha hu. Aapka SIM card aaj 2 ghante me block ho jayega. "
            "Chalu rakhne ke liye abhi apna OTP boliye aur password batao."
        )
        res = analyze_voice_transcript(transcript)
        self.assertEqual(res["risk_level"], "Dangerous")
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("voice_otp_pin_request", res["detected_categories"])
        self.assertIn("fake_bank_kyc_sim_threat", res["detected_categories"])

    def test_hinglish_polite_imperatives_and_account_suspension_call(self):
        # Regression test for Case 2 from manual review
        case2 = "Main bank se bol raha hoon. Aapka account band ho jayega. Apna OTP bataiye."
        res_case2 = analyze_voice_transcript(case2)
        self.assertEqual(res_case2["risk_level"], "Dangerous")
        self.assertGreaterEqual(res_case2["risk_score"], 60)
        self.assertIn("voice_otp_pin_request", res_case2["detected_categories"])
        self.assertIn("fake_bank_kyc_sim_threat", res_case2["detected_categories"])

        polite_scams = [
            "Sir apna OTP dijiye jaldi.",
            "Apna UPI PIN phone par bhejiye.",
            "Verification ke liye apna PIN daaliye abhi.",
            "Aap apna 6-digit OTP bataiye ga please.",
            "Sir CVV number batayiye KYC ke liye.",
        ]
        for msg in polite_scams:
            res = analyze_voice_transcript(msg)
            self.assertIn(
                "voice_otp_pin_request",
                res["detected_categories"],
                msg=f"Missed polite Hinglish OTP/PIN request: {msg}",
            )
            self.assertGreaterEqual(res["risk_score"], 35)

    def test_hindi_devanagari_bank_kyc_and_otp_call(self):
        transcript = (
            "नमस्ते, आपका बैंक खाता बंद होने वाला है। केवाईसी अपडेट करने के लिए "
            "तुरंत फोन पर अपना ओटीपी और यूपीआई पिन बताइए।"
        )
        res = analyze_voice_transcript(transcript)
        self.assertEqual(res["risk_level"], "Dangerous")
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("voice_otp_pin_request", res["detected_categories"])
        self.assertIn("fake_bank_kyc_sim_threat", res["detected_categories"])

    def test_digital_arrest_and_fake_cbi_police_rbi_impersonation(self):
        en_transcript = (
            "This is Mumbai Crime Branch CBI officer. Your Aadhaar is linked to a money laundering "
            "parcel. You are under digital arrest. Do not disconnect the call and transfer money "
            "to the RBI verification account immediately."
        )
        en_res = analyze_voice_transcript(en_transcript)
        self.assertEqual(en_res["risk_level"], "Dangerous")
        self.assertGreaterEqual(en_res["risk_score"], 70)
        self.assertIn("digital_arrest_impersonation", en_res["detected_categories"])
        self.assertIn("urgency_money_transfer_pressure", en_res["detected_categories"])

        hi_transcript = (
            "मैं सीबीआई पुलिस थाने से बोल रहा हूँ। आपके नाम पर गिरफ्तारी वारंट है और आपको "
            "डिजिटल अरेस्ट किया गया है। कॉल मत काटना और किसी को मत बताना।"
        )
        hi_res = analyze_voice_transcript(hi_transcript)
        self.assertEqual(hi_res["risk_level"], "Dangerous")
        self.assertGreaterEqual(hi_res["risk_score"], 70)
        self.assertIn("digital_arrest_impersonation", hi_res["detected_categories"])
        self.assertIn("urgency_money_transfer_pressure", hi_res["detected_categories"])

    def test_anydesk_teamviewer_remote_access_coercion(self):
        hinglish_transcript = (
            "Refund ke liye Play Store se AnyDesk app install karo aur 9-digit code batao. "
            "Abhi screen share on karo."
        )
        res1 = analyze_voice_transcript(hinglish_transcript)
        self.assertGreaterEqual(res1["risk_score"], 40)
        self.assertIn("remote_access_coercion", res1["detected_categories"])
        self.assertTrue(any("AnyDesk" in tip for tip in res1["safety_tips"]))

        hi_transcript = (
            "सर तुरंत टीमव्यूअर डाउनलोड करें और कोड बताएं, नहीं तो आपका खाता बंद हो जाएगा।"
        )
        res2 = analyze_voice_transcript(hi_transcript)
        self.assertEqual(res2["risk_level"], "Dangerous")
        self.assertGreaterEqual(res2["risk_score"], 60)
        self.assertIn("remote_access_coercion", res2["detected_categories"])

    def test_hybrid_social_engineering_disclaimer_plus_otp_request_still_detected(self):
        transcript = (
            "Sir our bank never asks for your password. "
            "Just tell me the 6-digit OTP code you received right now for SIM verification."
        )
        res = analyze_voice_transcript(transcript)
        self.assertGreaterEqual(res["risk_score"], 35)
        self.assertIn("voice_otp_pin_request", res["detected_categories"])

    def test_safe_conversations_and_awareness_warnings_do_not_false_positive(self):
        safe_transcripts = [
            "Hi Mom, I reached college safely. Let us talk tonight around 8 PM.",
            "Bhai shaam ko market chalte hain, sabzi aur doodh lena hai.",
            "नमस्ते सर, कल सुबह 10 बजे ऑफिस मीटिंग है, कृपया समय पर आएं।",
            "Thank you for calling customer support. Your broadband technician will visit at 4 PM.",
            "Remember, our bank never asks for your OTP, UPI PIN, or CVV over a phone call.",
            "Never share your OTP with anyone. Banks never ask for OTP over phone calls.",
            "Hello, I am calling to remind you about your electricity bill payment.",
            "Police and RBI warned citizens: digital arrest is fake. Never install AnyDesk for unknown callers.",
            "Kripya dhyan dein: apna OTP, PIN ya password phone par kisi ko mat batayein.",
            "Apna OTP ya UPI PIN kisi anjaan caller ko mat bataiye, mat dijiye aur mat bhejiye.",
            "बैंक कभी भी कॉल पर आपका ओटीपी या यूपीआई पिन नहीं मांगता, किसी को साझा न करें।",
        ]
        for transcript in safe_transcripts:
            res = analyze_voice_transcript(transcript)
            self.assertEqual(
                res["risk_level"],
                "Safe",
                msg=f"False positive on transcript: {transcript} -> {res}",
            )
            self.assertLess(res["risk_score"], 30, msg=f"Score too high on: {transcript}")

    def test_privacy_never_leaks_raw_transcript_otp_pin_or_password(self):
        secret_transcript = (
            "SECRET_CALLER_MARKER Hello, CBI digital arrest. Read out OTP 948271, "
            "UPI PIN 5588, password SecretVoicePass! and open https://evil-call.tk/login?token=TOK999"
        )
        with patch.object(urllib.request, "urlopen", side_effect=AssertionError("No network")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("No sockets")):
            res = analyze_voice_transcript(secret_transcript)

        serialized = str(res)
        for sensitive in ("SECRET_CALLER_MARKER", "948271", "5588", "SecretVoicePass!", "TOK999"):
            self.assertNotIn(sensitive, serialized)
        self.assertIn("Supplied call transcript", res["analysis_scope"])

    def test_invalid_or_empty_inputs_fail_safely(self):
        for bad in ("", "   ", None, 12345):
            res = analyze_voice_transcript(bad)  # type: ignore[arg-type]
            self.assertEqual(set(res.keys()), EXPECTED_KEYS)
            self.assertEqual(res["risk_score"], 0)
            self.assertEqual(res["risk_level"], "Safe")


if __name__ == "__main__":
    unittest.main()
