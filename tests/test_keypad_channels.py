"""Comprehensive unit and Flask API integration tests for Phase B Keypad Channels."""

import socket
import unittest
import urllib.request
from unittest.mock import patch

from app import app
from backend.detector import MAX_MESSAGE_LENGTH
from backend.keypad_channels import (
    USSD_MAX_SCREEN_CHARS,
    measure_sms_encoding,
    simulate_ivr_session,
    simulate_sms,
    simulate_ussd_session,
)


class TestKeypadChannels(unittest.TestCase):
    """Tests for SMS, USSD, IVR channels, simulators, privacy, and validation."""

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    # ------------------------------------------------------------------
    # SMS Channel & Encoding Tests
    # ------------------------------------------------------------------

    def test_sms_encoding_gsm7_and_unicode_awareness(self):
        gsm_meta = measure_sms_encoding("PHISHGUARD SAFE (0/100): Keep OTP/PIN secret.")
        self.assertEqual(gsm_meta["encoding"], "GSM-7")
        self.assertEqual(gsm_meta["max_single_segment_chars"], 160)
        self.assertEqual(gsm_meta["segments"], 1)

        # GSM-7 extension character '{' counts as 2 septets
        ext_meta = measure_sms_encoding("{" * 81)
        self.assertEqual(ext_meta["encoding"], "GSM-7")
        self.assertEqual(ext_meta["unit_count"], 162)
        self.assertEqual(ext_meta["segments"], 2)

        # Devanagari Hindi uses UCS-2 (70-char single-segment limit, never 160)
        hi_text = "PhishGuard खतरा (65/100): कॉल/लिंक तुरंत बंद करें। OTP या PIN कभी न दें। हेल्पलाइन: 1930।"
        ucs2_meta = measure_sms_encoding(hi_text)
        self.assertEqual(ucs2_meta["encoding"], "UCS-2")
        self.assertEqual(ucs2_meta["max_single_segment_chars"], 70)
        self.assertGreater(ucs2_meta["segments"], 1)
        self.assertFalse(ucs2_meta["fits_single_sms"])

    def test_sms_endpoint_routes_url_and_message_without_network(self):
        with patch.object(urllib.request, "urlopen", side_effect=AssertionError("No network")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("No sockets")):
            msg_res = self.client.post(
                "/api/keypad/sms",
                json={
                    "text": "URGENT: Your bank KYC expired! Share your OTP now."
                },
            )
            url_res = self.client.post(
                "/api/keypad/sms",
                json={
                    "text": "URL http://192.168.1.50/login?token=SECRET_SMS_TOK&otp=991122"
                },
            )
            bare_url_res = self.client.post(
                "/api/keypad/sms",
                json={"text": "http://192.168.1.50/login?token=BARE_SECRET_99"},
            )

        self.assertEqual(msg_res.status_code, 200)
        msg_data = msg_res.get_json()
        self.assertEqual(msg_data["detected_mode"], "message")
        self.assertEqual(msg_data["risk_level"], "Dangerous")
        self.assertGreaterEqual(msg_data["risk_score"], 60)
        self.assertEqual(msg_data["sms_meta"]["encoding"], "GSM-7")
        self.assertEqual(msg_data["sms_meta"]["segments"], 1)
        self.assertLessEqual(msg_data["sms_meta"]["unit_count"], 160)
        self.assertIn("1930", msg_data["sms_reply"])

        for u_res, leaked in ((url_res, "SECRET_SMS_TOK"), (bare_url_res, "BARE_SECRET_99")):
            self.assertEqual(u_res.status_code, 200)
            u_data = u_res.get_json()
            self.assertEqual(u_data["detected_mode"], "url")
            self.assertEqual(u_data["risk_level"], "Dangerous")
            self.assertNotIn(leaked, str(u_data))
        self.assertNotIn("991122", str(url_res.get_json()))

    def test_sms_hindi_unicode_never_silently_truncates_safety_advice(self):
        res = self.client.post(
            "/api/keypad/sms",
            json={
                "text": "आपका बैंक खाता बंद हो जाएगा, तुरंत केवाईसी अपडेट करें और ओटीपी 456789 भेजें।",
                "language": "hi",
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["risk_level"], "Dangerous")
        self.assertEqual(data["sms_meta"]["encoding"], "UCS-2")
        self.assertEqual(data["sms_meta"]["max_single_segment_chars"], 70)
        self.assertIn("1930", data["sms_reply"])
        self.assertNotIn("456789", str(data))

    def test_sms_privacy_and_safe_message(self):
        scam_secret = "RAW_SECRET_SMS_TEXT MyPassword!88 OTP 778899 Urgent KYC block"
        res = self.client.post("/api/keypad/sms", json={"text": scam_secret})
        self.assertEqual(res.status_code, 200)
        serialized = str(res.get_json())
        for secret in ("RAW_SECRET_SMS_TEXT", "MyPassword!88", "778899"):
            self.assertNotIn(secret, serialized)

        safe_res = self.client.post(
            "/api/keypad/sms",
            json={"text": "Hello, calling to remind you about electricity bill payment tomorrow."},
        )
        self.assertEqual(safe_res.status_code, 200)
        self.assertEqual(safe_res.get_json()["risk_level"], "Safe")

    def test_sms_routing_never_uses_voice_transcript_and_preserves_ussd_ivr(self):
        # 1. Hinglish text via SMS -> always 'message', never 'voice_transcript'
        unprefixed_sms = self.client.post(
            "/api/keypad/sms",
            json={
                "text": "Main bank se bol raha hoon. Aapka account band ho jayega. Apna OTP bataiye."
            },
        )
        self.assertEqual(unprefixed_sms.status_code, 200)
        self.assertEqual(unprefixed_sms.get_json()["detected_mode"], "message")

        # 2. CALL:-prefixed text via SMS -> treated as 'message', never 'voice_transcript'
        call_colon_sms = self.client.post(
            "/api/keypad/sms",
            json={
                "text": "CALL: Urgent KYC expired! Share your OTP now or account blocked."
            },
        )
        self.assertEqual(call_colon_sms.status_code, 200)
        cc_data = call_colon_sms.get_json()
        self.assertEqual(cc_data["detected_mode"], "message")
        self.assertEqual(cc_data["risk_level"], "Dangerous")

        call_space_sms = self.client.post(
            "/api/keypad/sms",
            json={
                "text": "CALL This is CBI digital arrest. Install AnyDesk now."
            },
        )
        self.assertEqual(call_space_sms.status_code, 200)
        self.assertEqual(call_space_sms.get_json()["detected_mode"], "message")

        # 3. Ordinary SMS (and standard SMS scam) -> message analysis
        ordinary_sms = self.client.post(
            "/api/keypad/sms",
            json={"text": "Hi, let's meet at the college library at 5 PM."},
        )
        self.assertEqual(ordinary_sms.status_code, 200)
        ord_data = ordinary_sms.get_json()
        self.assertEqual(ord_data["detected_mode"], "message")
        self.assertEqual(ord_data["risk_level"], "Safe")

        sms_scam = self.client.post(
            "/api/keypad/sms",
            json={"text": "URGENT: Your bank KYC expired! Update at https://bit.ly/kyc-now"},
        )
        self.assertEqual(sms_scam.status_code, 200)
        self.assertEqual(sms_scam.get_json()["detected_mode"], "message")
        self.assertEqual(sms_scam.get_json()["risk_level"], "Dangerous")

        # 4. Awareness text -> Safe & message
        awareness = self.client.post(
            "/api/keypad/sms",
            json={
                "text": "Never share your OTP with anyone. Banks never ask for OTP over phone calls."
            },
        )
        self.assertEqual(awareness.status_code, 200)
        aw_data = awareness.get_json()
        self.assertEqual(aw_data["detected_mode"], "message")
        self.assertEqual(aw_data["risk_level"], "Safe")
        self.assertLess(aw_data["risk_score"], 30)

        # 5. USSD option 4 unprefixed voice check & IVR dtmf=4 remain untouched
        ussd_voice = self.client.post(
            "/api/keypad/ussd",
            json={
                "input": "4",
                "custom_text": "Main bank se bol raha hoon. Aapka account band ho jayega. Apna OTP bataiye.",
            },
        )
        self.assertEqual(ussd_voice.status_code, 200)
        self.assertEqual(ussd_voice.get_json()["detected_mode"], "voice_transcript")
        self.assertEqual(ussd_voice.get_json()["risk_level"], "Dangerous")

    # ------------------------------------------------------------------
    # USSD Channel Tests
    # ------------------------------------------------------------------

    def test_ussd_stateless_predefined_scenarios_and_screen_bounds(self):
        for lang in ("en", "hi"):
            for seq, expected_level in (
                (["", "1", "1*1"], "Dangerous"),
                (["", "1", "1*2"], "Dangerous"),
                (["", "1", "1*3"], "Safe"),
                (["", "2", "2*1"], "Dangerous"),
                (["", "3", "3*1"], "Dangerous"),
            ):
                for step in seq:
                    res = self.client.post(
                        "/api/keypad/ussd",
                        json={"input": step, "language": lang},
                    )
                    self.assertEqual(res.status_code, 200)
                    data = res.get_json()
                    self.assertLessEqual(
                        len(data["screen_text"]),
                        USSD_MAX_SCREEN_CHARS,
                        msg=f"USSD screen exceeded 182 chars on {lang}/{step}: {data['screen_text']}",
                    )
                    if "*" in step:
                        self.assertEqual(data["action"], "END")
                        self.assertEqual(data["evaluation_mode"], "predefined_scenario")
                        self.assertEqual(data["risk_level"], expected_level)

    def test_ussd_custom_text_actual_analysis_distinguished_and_redacted(self):
        prompt_res = self.client.post("/api/keypad/ussd", json={"input": "4"})
        self.assertEqual(prompt_res.status_code, 200)
        self.assertEqual(prompt_res.get_json()["action"], "CON")
        self.assertEqual(prompt_res.get_json()["evaluation_mode"], "awaiting_input")

        scan_res = self.client.post(
            "/api/keypad/ussd",
            json={
                "input": "4",
                "custom_text": "SECRET_USSD_TXT Urgent KYC expired! Verify at http://192.168.1.50/verify?pin=4455&token=TOPSEC",
            },
        )
        self.assertEqual(scan_res.status_code, 200)
        data = scan_res.get_json()
        self.assertEqual(data["action"], "END")
        self.assertEqual(data["evaluation_mode"], "actual_analysis")
        self.assertEqual(data["risk_level"], "Dangerous")
        self.assertLessEqual(len(data["screen_text"]), USSD_MAX_SCREEN_CHARS)
        serialized = str(data)
        self.assertNotIn("SECRET_USSD_TXT", serialized)
        self.assertNotIn("4455", serialized)
        self.assertNotIn("TOPSEC", serialized)

        # Standalone URL passed via USSD 4*<url> routes to URL analyzer with zero network calls
        with patch.object(urllib.request, "urlopen", side_effect=AssertionError("No network")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("No sockets")):
            url_ussd_res = self.client.post(
                "/api/keypad/ussd",
                json={"input": "4*http://192.168.1.50/login?token=USSD_TOK_77"},
            )
        self.assertEqual(url_ussd_res.status_code, 200)
        url_data = url_ussd_res.get_json()
        self.assertEqual(url_data["evaluation_mode"], "actual_analysis")
        self.assertEqual(url_data["detected_mode"], "url")
        self.assertEqual(url_data["risk_level"], "Dangerous")
        self.assertLessEqual(len(url_data["screen_text"]), USSD_MAX_SCREEN_CHARS)
        self.assertNotIn("USSD_TOK_77", str(url_data))

    def test_ussd_helpline_and_invalid_choice_recovery(self):
        help_res = self.client.post("/api/keypad/ussd", json={"input": "5"})
        self.assertEqual(help_res.status_code, 200)
        help_data = help_res.get_json()
        self.assertEqual(help_data["action"], "END")
        self.assertIn("1930", help_data["screen_text"])
        self.assertLessEqual(len(help_data["screen_text"]), USSD_MAX_SCREEN_CHARS)

        invalid_res = self.client.post("/api/keypad/ussd", json={"input": "99"})
        self.assertEqual(invalid_res.status_code, 200)
        invalid_data = invalid_res.get_json()
        self.assertEqual(invalid_data["action"], "CON")
        self.assertTrue(invalid_data["invalid_choice"])
        self.assertLessEqual(len(invalid_data["screen_text"]), USSD_MAX_SCREEN_CHARS)

    # ------------------------------------------------------------------
    # IVR Channel Tests
    # ------------------------------------------------------------------

    def test_ivr_menu_predefined_and_language_switch(self):
        menu_res = self.client.post("/api/keypad/ivr", json={"dtmf": ""})
        self.assertEqual(menu_res.status_code, 200)
        menu_data = menu_res.get_json()
        self.assertEqual(menu_data["action"], "menu")
        self.assertFalse(menu_data["audio_generated"])
        self.assertEqual(menu_data["prompt_mode"], "text_only_simulation")

        hi_menu = self.client.post("/api/keypad/ivr", json={"dtmf": "9", "language": "en"})
        self.assertEqual(hi_menu.status_code, 200)
        self.assertEqual(hi_menu.get_json()["language"], "hi")

        for key in ("1", "2", "3"):
            triage = self.client.post("/api/keypad/ivr", json={"dtmf": key})
            self.assertEqual(triage.status_code, 200)
            t_data = triage.get_json()
            self.assertEqual(t_data["action"], "verdict")
            self.assertEqual(t_data["evaluation_mode"], "predefined_scenario")
            self.assertEqual(t_data["risk_level"], "Dangerous")
            self.assertFalse(t_data["audio_generated"])

    def test_ivr_transcript_analysis_and_privacy(self):
        scam_res = self.client.post(
            "/api/keypad/ivr",
            json={
                "dtmf": "4",
                "transcript": (
                    "SECRET_IVR_MARKER Calling from CBI. Digital arrest warrant issued. "
                    "Read out OTP 654321 and install AnyDesk."
                ),
            },
        )
        self.assertEqual(scam_res.status_code, 200)
        scam_data = scam_res.get_json()
        self.assertEqual(scam_data["evaluation_mode"], "actual_analysis")
        self.assertEqual(scam_data["risk_level"], "Dangerous")
        self.assertGreaterEqual(scam_data["risk_score"], 80)
        self.assertFalse(scam_data["audio_generated"])
        self.assertEqual(scam_data["sms_meta"]["encoding"], "GSM-7")
        serialized = str(scam_data)
        self.assertNotIn("SECRET_IVR_MARKER", serialized)
        self.assertNotIn("654321", serialized)

        safe_res = self.client.post(
            "/api/keypad/ivr",
            json={
                "dtmf": "4",
                "transcript": "Never share your OTP with anyone. Banks never ask for OTP over phone calls.",
            },
        )
        self.assertEqual(safe_res.status_code, 200)
        self.assertEqual(safe_res.get_json()["risk_level"], "Safe")

        unmapped_res = self.client.post("/api/keypad/ivr", json={"dtmf": "7"})
        self.assertEqual(unmapped_res.status_code, 200)
        self.assertEqual(unmapped_res.get_json()["action"], "invalid_choice")

    # ------------------------------------------------------------------
    # Simulators & Validation Edge Cases
    # ------------------------------------------------------------------

    def test_offline_simulators(self):
        sms_out = simulate_sms("Urgent KYC expired! Share OTP now.")
        self.assertEqual(sms_out["risk_level"], "Dangerous")

        ussd_out = simulate_ussd_session(["", "2", "2*1"])
        self.assertEqual(len(ussd_out), 3)
        self.assertEqual(ussd_out[-1]["action"], "END")
        self.assertEqual(ussd_out[-1]["risk_level"], "Dangerous")

        ivr_out = simulate_ivr_session(
            [
                {"dtmf": ""},
                {"dtmf": "4", "transcript": "Main bank se bol raha hoon. Account band ho jayega. OTP bataiye."},
            ]
        )
        self.assertEqual(len(ivr_out), 2)
        self.assertEqual(ivr_out[-1]["risk_level"], "Dangerous")

    def test_invalid_payloads_types_sizes_and_options_return_400(self):
        too_long = "a" * (MAX_MESSAGE_LENGTH + 1)

        for endpoint in ("/api/keypad/sms", "/api/keypad/ussd", "/api/keypad/ivr"):
            res_text = self.client.post(endpoint, data="not-json", content_type="text/plain")
            self.assertEqual(res_text.status_code, 400)
            res_lang = self.client.post(endpoint, json={"language": "fr"})
            self.assertEqual(res_lang.status_code, 400)

        # SMS errors
        self.assertEqual(self.client.post("/api/keypad/sms", json={}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/sms", json={"text": 123}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/sms", json={"text": "   "}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/sms", json={"text": too_long}).status_code, 400)

        # USSD errors
        self.assertEqual(self.client.post("/api/keypad/ussd", json={"input": 1}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/ussd", json={"input": "x" * 600}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/ussd", json={"input": "4*"}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/ussd", json={"input": "4", "custom_text": too_long}).status_code, 400)

        # IVR errors
        self.assertEqual(self.client.post("/api/keypad/ivr", json={"dtmf": 1}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/ivr", json={"dtmf": "abc"}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/ivr", json={"dtmf": "4"}).status_code, 400)
        self.assertEqual(self.client.post("/api/keypad/ivr", json={"dtmf": "4", "transcript": too_long}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
