"""Flask API integration tests using Flask's test_client()."""

import unittest

from app import app

EXPECTED_KEYS = {
    "risk_score",
    "risk_level",
    "detected_reasons",
    "safety_tips",
    "analyzed_type",
}


class TestFlaskApiIntegration(unittest.TestCase):
    """Integration tests for homepage and /api/* POST endpoints."""

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_homepage_returns_200(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("SW-16: Phishing Link &amp; Scam Message Checker", html)
        self.assertIn("PhishGuard", html)

    def test_check_url_legitimate_returns_200(self):
        response = self.client.post(
            "/api/check-url",
            json={"url": "https://www.python.org/downloads/"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(set(data.keys()), EXPECTED_KEYS)
        self.assertEqual(data["analyzed_type"], "url")
        self.assertEqual(data["risk_level"], "Safe")
        self.assertLess(data["risk_score"], 30)

    def test_check_url_dangerous_returns_200(self):
        response = self.client.post(
            "/api/check-url",
            json={"url": "http://192.168.1.50/login/verify"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(set(data.keys()), EXPECTED_KEYS)
        self.assertEqual(data["analyzed_type"], "url")
        self.assertEqual(data["risk_level"], "Dangerous")
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertTrue(len(data["detected_reasons"]) >= 2)

    def test_check_url_invalid_inputs_return_400(self):
        # Malformed JSON
        res_bad_json = self.client.post(
            "/api/check-url",
            data="{not valid json",
            content_type="application/json",
        )
        self.assertEqual(res_bad_json.status_code, 400)
        self.assertIn("error", res_bad_json.get_json())

        # Non-object JSON (list)
        res_list_json = self.client.post("/api/check-url", json=["https://example.com"])
        self.assertEqual(res_list_json.status_code, 400)
        self.assertIn("error", res_list_json.get_json())

        # Missing 'url' field
        res_missing = self.client.post("/api/check-url", json={"link": "https://example.com"})
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("Missing required field", res_missing.get_json()["error"])

        # Wrong type
        res_type = self.client.post("/api/check-url", json={"url": 12345})
        self.assertEqual(res_type.status_code, 400)
        self.assertIn("must be a string", res_type.get_json()["error"])

        # Empty / whitespace string
        res_empty = self.client.post("/api/check-url", json={"url": "   "})
        self.assertEqual(res_empty.status_code, 400)
        self.assertIn("cannot be blank", res_empty.get_json()["error"])

    def test_check_url_detailed_returns_breakdown_without_secret_values(self):
        response = self.client.post(
            "/api/check-url?detailed=1",
            json={
                "url": "http://login.example.co.uk/verify?token=TOPSECRET123&next=https://evil.test",
                "detailed": True,
            },
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertTrue(EXPECTED_KEYS.issubset(set(data.keys())))
        self.assertIn("url_breakdown", data)
        bd = data["url_breakdown"]
        self.assertEqual(bd["protocol"], "http")
        self.assertEqual(bd["root_domain"], "example.co.uk")
        self.assertEqual(bd["subdomain"], "login")
        self.assertIn("token", bd["suspicious_params"])
        self.assertIn("next", bd["suspicious_params"])
        self.assertNotIn("TOPSECRET123", str(data))

    def test_check_message_legitimate_returns_200(self):
        response = self.client.post(
            "/api/check-message",
            json={"message": "See you at 5 PM near the library."},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(set(data.keys()), EXPECTED_KEYS)
        self.assertEqual(data["analyzed_type"], "message")
        self.assertEqual(data["risk_level"], "Safe")
        self.assertLess(data["risk_score"], 30)

    def test_check_message_scam_returns_200(self):
        response = self.client.post(
            "/api/check-message",
            json={"message": "Your KYC will expire. Update now at https://bit.ly/kyc-fix"},
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(set(data.keys()), EXPECTED_KEYS)
        self.assertEqual(data["analyzed_type"], "message")
        self.assertEqual(data["risk_level"], "Dangerous")
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertTrue(any("kyc" in r.lower() for r in data["detected_reasons"]))

    def test_check_message_invalid_inputs_return_400(self):
        # Non-JSON plain text body
        res_non_json = self.client.post(
            "/api/check-message",
            data="hello",
            content_type="text/plain",
        )
        self.assertEqual(res_non_json.status_code, 400)
        self.assertIn("error", res_non_json.get_json())

        # Missing 'message' field
        res_missing = self.client.post("/api/check-message", json={"text": "hello"})
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("Missing required field", res_missing.get_json()["error"])

        # Wrong type
        res_type = self.client.post("/api/check-message", json={"message": ["bad"]})
        self.assertEqual(res_type.status_code, 400)
        self.assertIn("must be a string", res_type.get_json()["error"])

        # Empty / whitespace string
        res_empty = self.client.post("/api/check-message", json={"message": ""})
        self.assertEqual(res_empty.status_code, 400)
        self.assertIn("cannot be blank", res_empty.get_json()["error"])

    def test_detailed_query_and_body_flag_include_indicator_details(self):
        # Default message call still returns exact 5 keys
        default_res = self.client.post(
            "/api/check-message",
            json={"message": "Urgent KYC expired, share OTP now."},
        )
        self.assertEqual(default_res.status_code, 200)
        self.assertEqual(set(default_res.get_json().keys()), EXPECTED_KEYS)

        # Body detailed=True includes structured indicator_details
        detailed_res = self.client.post(
            "/api/check-message",
            json={"message": "Urgent KYC expired, share OTP now.", "detailed": True},
        )
        self.assertEqual(detailed_res.status_code, 200)
        msg_data = detailed_res.get_json()
        self.assertTrue(EXPECTED_KEYS.issubset(msg_data.keys()))
        self.assertIn("indicator_details", msg_data)
        self.assertGreater(len(msg_data["indicator_details"]), 0)

        # Query ?detailed=1 on URL endpoint returns indicator_details and url_breakdown
        url_res = self.client.post(
            "/api/check-url?detailed=1",
            json={"url": "http://192.168.0.1/login"},
        )
        self.assertEqual(url_res.status_code, 200)
        url_data = url_res.get_json()
        self.assertIn("indicator_details", url_data)
        self.assertIn("url_breakdown", url_data)
        self.assertGreater(len(url_data["indicator_details"]), 0)


if __name__ == "__main__":
    unittest.main()
