"""Unit and Flask API integration tests for the Phase 3 QR Code Scanner."""

import io
import socket
import unittest
import urllib.request
from unittest.mock import patch

import qrcode
from PIL import Image

from app import app
from backend.qr_scanner import MAX_QR_FILE_BYTES, QRScanError, scan_qr_image


def _make_qr_image_bytes(payload: str, fmt: str = "PNG") -> bytes:
    """Generate a QR code image strictly in memory."""
    qr = qrcode.QRCode(border=4, box_size=8)
    qr.add_data(payload)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def _make_blank_image_bytes(fmt: str = "PNG", size=(200, 200)) -> bytes:
    """Generate a blank image with no QR code in memory."""
    img = Image.new("RGB", size, color="white")
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


class TestQRScanner(unittest.TestCase):
    """Tests for local QR decoding, security redaction, and /api/check-qr."""

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_safe_url_qr_and_never_fetches_url(self):
        qr_bytes = _make_qr_image_bytes("https://www.python.org/downloads/", fmt="PNG")
        with patch.object(urllib.request, "urlopen", side_effect=AssertionError("Must never open URL")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("Must never connect")):
            response = self.client.post(
                "/api/check-qr",
                data={"file": (io.BytesIO(qr_bytes), "safe.png")},
                content_type="multipart/form-data",
            )

        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(data["source"], "qr")
        self.assertEqual(data["qr_payload_type"], "url")
        self.assertEqual(data["analyzed_type"], "url")
        self.assertEqual(data["risk_level"], "Safe")
        self.assertLess(data["risk_score"], 30)
        self.assertEqual(data["extracted_payload"], "https://www.python.org/downloads/")
        self.assertIn("url_breakdown", data)

    def test_phishing_ip_url_qr_jpeg_and_webp(self):
        for fmt, ext in (("JPEG", "phish.jpg"), ("WEBP", "phish.webp")):
            qr_bytes = _make_qr_image_bytes("http://192.168.1.50/login/verify", fmt=fmt)
            response = self.client.post(
                "/api/check-qr",
                data={"file": (io.BytesIO(qr_bytes), ext)},
                content_type="multipart/form-data",
            )
            self.assertEqual(response.status_code, 200)
            data = response.get_json()
            self.assertEqual(data["risk_level"], "Dangerous")
            self.assertGreaterEqual(data["risk_score"], 60)
            self.assertTrue(data["url_breakdown"]["is_ip_address"])

    def test_normal_text_qr_and_scam_text_qr(self):
        benign_bytes = _make_qr_image_bytes("Meet me at 5 PM near the college library.")
        benign_res = self.client.post(
            "/api/check-qr",
            data={"file": (io.BytesIO(benign_bytes), "note.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(benign_res.status_code, 200)
        benign_data = benign_res.get_json()
        self.assertEqual(benign_data["qr_payload_type"], "text")
        self.assertEqual(benign_data["analyzed_type"], "message")
        self.assertEqual(benign_data["risk_level"], "Safe")

        scam_bytes = _make_qr_image_bytes("URGENT: Your bank KYC expired! Share your OTP now.")
        scam_res = self.client.post(
            "/api/check-qr",
            data={"file": (io.BytesIO(scam_bytes), "scam.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(scam_res.status_code, 200)
        scam_data = scam_res.get_json()
        self.assertEqual(scam_data["risk_level"], "Dangerous")
        self.assertGreaterEqual(scam_data["risk_score"], 60)

    def test_sensitive_query_values_redacted_in_qr_response(self):
        qr_bytes = _make_qr_image_bytes(
            "https://evil-login.example.com/verify?token=SECRET_QR_TOKEN_888&otp=654321&user=alice"
        )
        response = self.client.post(
            "/api/check-qr",
            data={"file": (io.BytesIO(qr_bytes), "secret.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        serialized = str(data)
        self.assertNotIn("SECRET_QR_TOKEN_888", serialized)
        self.assertNotIn("654321", serialized)
        self.assertNotIn("alice", serialized)
        self.assertIn("token=[redacted]", data["extracted_payload"])
        self.assertIn("otp=[redacted]", data["extracted_payload"])

    def test_non_qr_image_returns_400(self):
        blank_bytes = _make_blank_image_bytes()
        response = self.client.post(
            "/api/check-qr",
            data={"file": (io.BytesIO(blank_bytes), "blank.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("no readable qr code", response.get_json()["error"].lower())

    def test_missing_and_invalid_files_return_400(self):
        res_missing = self.client.post("/api/check-qr", data={}, content_type="multipart/form-data")
        self.assertEqual(res_missing.status_code, 400)
        self.assertIn("error", res_missing.get_json())

        res_corrupt = self.client.post(
            "/api/check-qr",
            data={"file": (io.BytesIO(b"not-actually-a-png"), "fake.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(res_corrupt.status_code, 400)
        self.assertIn("invalid or corrupted", res_corrupt.get_json()["error"].lower())

        res_bad_ext = self.client.post(
            "/api/check-qr",
            data={"file": (io.BytesIO(b"abc"), "script.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(res_bad_ext.status_code, 400)
        self.assertIn("unsupported", res_bad_ext.get_json()["error"].lower())

    def test_oversized_upload_returns_400(self):
        oversized = b"\x00" * (MAX_QR_FILE_BYTES + 1024)
        with self.assertRaises(QRScanError):
            scan_qr_image(oversized, filename="huge.png")

        response = self.client.post(
            "/api/check-qr",
            data={"file": (io.BytesIO(oversized), "huge.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("5 mb", response.get_json()["error"].lower())


if __name__ == "__main__":
    unittest.main()
