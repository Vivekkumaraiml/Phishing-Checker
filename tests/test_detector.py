"""Basic unit tests for the SW-16 phishing & scam detection engine."""

import unittest

from backend.detector import analyze_message, analyze_url

EXPECTED_KEYS = {
    "risk_score",
    "risk_level",
    "detected_reasons",
    "safety_tips",
    "analyzed_type",
}


class TestAnalyzeUrl(unittest.TestCase):
    """Test cases for analyze_url()."""

    def test_legitimate_https_url(self):
        result = analyze_url("https://www.python.org/downloads/")
        self.assertEqual(set(result.keys()), EXPECTED_KEYS)
        self.assertEqual(result["analyzed_type"], "url")
        self.assertEqual(result["risk_level"], "Safe")
        self.assertLess(result["risk_score"], 30)
        self.assertEqual(result["detected_reasons"], [])
        # Must not falsely guarantee safety when no rules matched.
        self.assertTrue(any("not guarantee" in tip.lower() for tip in result["safety_tips"]))

    def test_http_instead_of_https(self):
        result = analyze_url("http://example.com/about")
        self.assertTrue(any("http instead of https" in r.lower() for r in result["detected_reasons"]))
        self.assertGreater(result["risk_score"], 0)

    def test_ip_address_hostname(self):
        result = analyze_url("http://192.168.1.50/login/verify")
        self.assertEqual(result["risk_level"], "Dangerous")
        self.assertGreaterEqual(result["risk_score"], 60)
        self.assertTrue(any("ip address" in r.lower() for r in result["detected_reasons"]))

    def test_url_shortener(self):
        result = analyze_url("https://bit.ly/3xYzAbC")
        self.assertEqual(result["risk_level"], "Suspicious")
        self.assertGreaterEqual(result["risk_score"], 30)
        self.assertTrue(any("shortener" in r.lower() for r in result["detected_reasons"]))

    def test_suspicious_words_and_subdomains_and_length(self):
        long_phish = (
            "http://paypal.secure.login.verify-account.evil-domain.com/"
            "update/reward/confirm?session=1234567890abcdef1234567890abcdef"
        )
        result = analyze_url(long_phish)
        self.assertEqual(result["risk_level"], "Dangerous")
        self.assertGreaterEqual(result["risk_score"], 60)
        reasons_joined = " ".join(result["detected_reasons"]).lower()
        self.assertIn("subdomain", reasons_joined)
        self.assertIn("suspicious keyword", reasons_joined)
        self.assertIn("long", reasons_joined)

    def test_at_symbol_and_punycode(self):
        result = analyze_url("https://google.com@xn--pple-43d.com/login")
        self.assertEqual(result["risk_level"], "Dangerous")
        self.assertGreaterEqual(result["risk_score"], 60)
        reasons_joined = " ".join(result["detected_reasons"]).lower()
        self.assertIn("'@'", reasons_joined)
        self.assertIn("punycode", reasons_joined)

    def test_untrusted_malformed_or_empty_input(self):
        empty_res = analyze_url("   ")
        self.assertEqual(empty_res["risk_score"], 0)
        self.assertEqual(empty_res["analyzed_type"], "url")

        bad_port = analyze_url("http://example.com:99999/login")
        self.assertGreaterEqual(bad_port["risk_score"], 30)

    def test_detailed_url_breakdown_standard_and_multilevel_tlds(self):
        # Default call must still return exact 5 keys.
        default_res = analyze_url("https://gscc.jharkhand.gov.in/")
        self.assertEqual(set(default_res.keys()), EXPECTED_KEYS)
        self.assertEqual(default_res["risk_level"], "Safe")

        # Detailed mode handles multi-level .gov.in and .co.uk suffixes cleanly.
        gov_res = analyze_url("https://gscc.jharkhand.gov.in/portal/home", include_details=True)
        self.assertIn("url_breakdown", gov_res)
        bd = gov_res["url_breakdown"]
        self.assertEqual(bd["protocol"], "https")
        self.assertEqual(bd["hostname"], "gscc.jharkhand.gov.in")
        self.assertEqual(bd["subdomain"], "gscc")
        self.assertEqual(bd["root_domain"], "jharkhand.gov.in")
        self.assertEqual(bd["path"], "/portal/home")
        self.assertFalse(bd["is_ip_address"])
        self.assertFalse(bd["is_punycode"])

        uk_res = analyze_url("https://login.paypal.verify.example.co.uk/auth", include_details=True)
        uk_bd = uk_res["url_breakdown"]
        self.assertEqual(uk_bd["root_domain"], "example.co.uk")
        self.assertEqual(uk_bd["subdomain"], "login.paypal.verify")
        self.assertGreaterEqual(uk_res["risk_score"], 30)

    def test_detailed_url_ipv4_ipv6_and_malformed(self):
        ipv4_res = analyze_url("http://192.168.1.50:8080/login", include_details=True)
        bd4 = ipv4_res["url_breakdown"]
        self.assertTrue(bd4["is_ip_address"])
        self.assertEqual(bd4["ip_version"], "IPv4")
        self.assertEqual(bd4["port"], 8080)
        self.assertEqual(bd4["root_domain"], "")

        ipv6_res = analyze_url("http://[::1]:8443/verify", include_details=True)
        bd6 = ipv6_res["url_breakdown"]
        self.assertTrue(bd6["is_ip_address"])
        self.assertEqual(bd6["ip_version"], "IPv6")
        self.assertEqual(bd6["port"], 8443)

        malformed_res = analyze_url("http://[::1", include_details=True)
        self.assertGreaterEqual(malformed_res["risk_score"], 30)
        self.assertIn("url_breakdown", malformed_res)

    def test_detailed_url_punycode_unicode_and_invalid_punycode(self):
        puny_res = analyze_url("https://xn--pple-43d.com/login", include_details=True)
        bd_puny = puny_res["url_breakdown"]
        self.assertTrue(bd_puny["is_punycode"])
        self.assertIsNotNone(bd_puny["punycode_decoded"])
        self.assertTrue(len(bd_puny["indicator_explanations"]) >= 1)

        unicode_res = analyze_url("https://аррӏе.com/signin", include_details=True)
        bd_uni = unicode_res["url_breakdown"]
        self.assertTrue(bd_uni["is_punycode"])
        self.assertIn("xn--", bd_uni["punycode_decoded"])

        invalid_puny = analyze_url("https://xn--invalid---punycode-.com", include_details=True)
        bd_inv = invalid_puny["url_breakdown"]
        self.assertTrue(bd_inv["is_punycode"])
        self.assertIsNone(bd_inv["punycode_decoded"])
        self.assertGreaterEqual(invalid_puny["risk_score"], 30)

    def test_detailed_url_suspicious_chars_and_redacted_params(self):
        secret_url = (
            "https://trusted.com@evil-login-verify-site.com//auth"
            "?token=SUPER_SECRET_TOKEN_999&otp=482910&redirect=http://phish.test"
        )
        res = analyze_url(secret_url, include_details=True)
        bd = res["url_breakdown"]
        self.assertGreaterEqual(res["risk_score"], 60)
        self.assertIn("token", bd["suspicious_params"])
        self.assertIn("otp", bd["suspicious_params"])
        self.assertIn("redirect", bd["suspicious_params"])
        self.assertTrue(any("@" in item for item in bd["suspicious_characters"]))
        self.assertTrue(any("//" in item for item in bd["suspicious_characters"]))
        # Sensitive query parameter values MUST never be exposed.
        serialized = str(res)
        self.assertNotIn("SUPER_SECRET_TOKEN_999", serialized)
        self.assertNotIn("482910", serialized)


class TestAnalyzeMessage(unittest.TestCase):
    """Test cases for analyze_message()."""

    def test_legitimate_message(self):
        result = analyze_message("Hey! Let's meet at 5 PM near the college library.")
        self.assertEqual(set(result.keys()), EXPECTED_KEYS)
        self.assertEqual(result["analyzed_type"], "message")
        self.assertEqual(result["risk_level"], "Safe")
        self.assertLess(result["risk_score"], 30)
        self.assertEqual(result["detected_reasons"], [])

    def test_kyc_scam_with_urgency_and_shortener(self):
        msg = (
            "URGENT: Your bank KYC has expired! Your account will be blocked within 24 hours. "
            "Update now at https://bit.ly/update-kyc-fast"
        )
        result = analyze_message(msg)
        self.assertEqual(result["risk_level"], "Dangerous")
        self.assertGreaterEqual(result["risk_score"], 60)
        reasons_joined = " ".join(result["detected_reasons"]).lower()
        self.assertIn("kyc", reasons_joined)
        self.assertIn("urgency", reasons_joined)
        self.assertIn("shortened link", reasons_joined)

    def test_lottery_and_fee_scam(self):
        msg = "Congratulations! You won a lottery prize of $50,000! Pay processing fee immediately to claim your prize."
        result = analyze_message(msg)
        self.assertGreaterEqual(result["risk_score"], 50)
        self.assertIn(result["risk_level"], ("Suspicious", "Dangerous"))

    def test_fake_job_offer(self):
        msg = "Part-time job! Work from home and earn Rs 5000 daily with no interview. Pay registration fee now."
        result = analyze_message(msg)
        self.assertGreaterEqual(result["risk_score"], 30)
        self.assertTrue(any("job" in r.lower() for r in result["detected_reasons"]))

    def test_parcel_delivery_scam(self):
        msg = "Your parcel is held due to incomplete address. Pay customs fee urgently at bit.ly/parcel-fix"
        result = analyze_message(msg)
        self.assertEqual(result["risk_level"], "Dangerous")
        self.assertGreaterEqual(result["risk_score"], 60)

    def test_otp_password_request_vs_legitimate_warning(self):
        scam_msg = "Please share your OTP and password urgently to verify your account."
        scam_res = analyze_message(scam_msg)
        self.assertGreaterEqual(scam_res["risk_score"], 30)
        self.assertTrue(any("otp" in r.lower() for r in scam_res["detected_reasons"]))

        legit_msg = "Your login code is 482910. Never share your OTP with anyone."
        legit_res = analyze_message(legit_msg)
        self.assertEqual(legit_res["risk_level"], "Safe")

    def test_hinglish_kyc_and_bank_account_scam(self):
        msg = "Aapka bank khata band ho jayega! Turant apna KYC update karo aur OTP batao."
        result = analyze_message(msg)
        self.assertEqual(set(result.keys()), EXPECTED_KEYS)
        self.assertEqual(result["risk_level"], "Dangerous")
        self.assertGreaterEqual(result["risk_score"], 60)
        reasons_joined = " ".join(result["detected_reasons"]).lower()
        self.assertIn("kyc", reasons_joined)
        self.assertIn("otp", reasons_joined)

    def test_hinglish_electricity_disconnection_scam(self):
        msg = "Aaj raat 9 baje aapki bijli kat jayegi. Turant bill update aur payment karo bit.ly/bijli-fix"
        result = analyze_message(msg)
        self.assertEqual(result["risk_level"], "Dangerous")
        self.assertGreaterEqual(result["risk_score"], 60)
        reasons_joined = " ".join(result["detected_reasons"]).lower()
        self.assertIn("electricity", reasons_joined)
        self.assertIn("shortened link", reasons_joined)

    def test_hindi_devanagari_lottery_and_otp_scam(self):
        msg = "बधाई हो! आपने लॉटरी में 50,000 रुपये का इनाम जीता है। क्लेम करने के लिए तुरंत अपना ओटीपी भेजें।"
        result = analyze_message(msg)
        self.assertEqual(result["risk_level"], "Dangerous")
        self.assertGreaterEqual(result["risk_score"], 60)
        reasons_joined = " ".join(result["detected_reasons"]).lower()
        self.assertIn("lottery", reasons_joined)
        self.assertIn("otp", reasons_joined)

    def test_hindi_devanagari_kyc_and_electricity_scam(self):
        kyc_msg = "आपका बैंक खाता बंद हो जाएगा, तुरंत केवाईसी अपडेट करें।"
        kyc_res = analyze_message(kyc_msg)
        self.assertEqual(kyc_res["risk_level"], "Dangerous")
        self.assertGreaterEqual(kyc_res["risk_score"], 60)

        elec_msg = "आपका बिजली बिल बकाया है, आज रात बिजली कट जाएगी। अभी भुगतान करें।"
        elec_res = analyze_message(elec_msg)
        self.assertEqual(elec_res["risk_level"], "Dangerous")
        self.assertGreaterEqual(elec_res["risk_score"], 60)

    def test_hinglish_fake_job_and_parcel_scam(self):
        job_msg = "Ghar baithe roz 3000 rupaye kamaye! Part time job ke liye registration fee jama karein."
        job_res = analyze_message(job_msg)
        self.assertGreaterEqual(job_res["risk_score"], 30)
        self.assertTrue(any("job" in r.lower() for r in job_res["detected_reasons"]))

        parcel_msg = "Aapka parcel customs par ruka hai, delivery ke liye turant fee pay karo."
        parcel_res = analyze_message(parcel_msg)
        self.assertEqual(parcel_res["risk_level"], "Dangerous")
        self.assertGreaterEqual(parcel_res["risk_score"], 60)

    def test_legitimate_hindi_and_hinglish_messages(self):
        benign_messages = [
            "Aaj shaam 5 baje library ke paas milte hain.",
            "आज शाम 5 बजे कॉलेज में मिलते हैं।",
            "Apna OTP aur PIN kisi ko mat bataye.",
            "Apna OTP kisi ko mat bataiye, mat dijiye aur mat bhejiye.",
            "Kisi ko turant apna OTP mat bataiye.",
            "Apna OTP kisi ke sath share na karein.",
            "अपना ओटीपी किसी के साथ साझा न करें।",
            "Bijli ka bill har mahine samay par bharna chahiye.",
            "Courier delivery ke liye apna address aur PIN code bataiye.",
        ]
        for msg in benign_messages:
            res = analyze_message(msg)
            self.assertEqual(set(res.keys()), EXPECTED_KEYS)
            self.assertEqual(res["risk_level"], "Safe", msg=f"False positive on: {msg}")
            self.assertLess(res["risk_score"], 30, msg=f"Score too high on: {msg}")

    def test_hinglish_polite_otp_and_bank_suspension_sms_is_dangerous(self):
        msg = "Aapka bank account aaj band ho jayega. Apna OTP turant bataiye."
        res = analyze_message(msg, include_details=True)
        self.assertEqual(res["analyzed_type"], "message")
        self.assertEqual(res["risk_level"], "Dangerous")
        self.assertGreaterEqual(res["risk_score"], 60)
        indicators = {d["indicator"] for d in res["indicator_details"]}
        self.assertIn("Fake KYC or bank account scam", indicators)
        self.assertIn("OTP or password request", indicators)
        self.assertIn("Urgent payment or action pressure", indicators)

        for polite_otp in (
            "Sir apna OTP dijiye.",
            "Apna UPI PIN bhejiye jaldi.",
            "Verification ke liye PIN daaliye.",
            "Apna OTP bataiye ga please.",
        ):
            p_res = analyze_message(polite_otp, include_details=True)
            p_indicators = {d["indicator"] for d in p_res["indicator_details"]}
            self.assertIn(
                "OTP or password request",
                p_indicators,
                msg=f"Missed polite Hinglish OTP/PIN indicator on: {polite_otp}",
            )
            self.assertGreaterEqual(
                p_res["risk_score"],
                30,
                msg=f"Missed polite Hinglish OTP/PIN message: {polite_otp}",
            )

    def test_url_indicator_details_when_requested(self):
        url = "http://192.168.1.50/verify?token=SECRET_VAL_123"
        default_res = analyze_url(url)
        self.assertEqual(set(default_res.keys()), EXPECTED_KEYS)

        detailed_res = analyze_url(url, include_details=True)
        self.assertIn("indicator_details", detailed_res)
        self.assertIn("url_breakdown", detailed_res)
        details = detailed_res["indicator_details"]
        self.assertGreaterEqual(len(details), 2)
        self.assertNotIn("SECRET_VAL_123", str(details))
        for item in details:
            self.assertEqual(
                set(item.keys()),
                {"indicator", "severity", "score_contribution", "explanation"},
            )
            self.assertIn(item["severity"], {"Low", "Medium", "High", "Critical"})
            self.assertIsInstance(item["score_contribution"], int)
            self.assertGreater(item["score_contribution"], 0)
            self.assertTrue(item["explanation"])

    def test_message_indicator_details_when_requested(self):
        scam_msg = "Aapka bank khata band ho jayega! Turant apna KYC update karo aur OTP batao."
        default_res = analyze_message(scam_msg)
        self.assertEqual(set(default_res.keys()), EXPECTED_KEYS)

        detailed_res = analyze_message(scam_msg, include_details=True)
        self.assertIn("indicator_details", detailed_res)
        details = detailed_res["indicator_details"]
        self.assertGreaterEqual(len(details), 2)
        for item in details:
            self.assertEqual(
                set(item.keys()),
                {"indicator", "severity", "score_contribution", "explanation"},
            )
            self.assertIn(item["severity"], {"Low", "Medium", "High", "Critical"})
            self.assertGreater(item["score_contribution"], 0)

        safe_detailed = analyze_message("Let's meet tomorrow morning at 10.", include_details=True)
        self.assertEqual(safe_detailed["indicator_details"], [])


if __name__ == "__main__":
    unittest.main()
