"""Unit and API integration tests for Phase 4 PDF Threat Report generation."""

import re
import socket
import unittest
import urllib.request
import zlib
from unittest.mock import patch

from app import app
from backend.pdf_report import PDFReportError, generate_threat_report_pdf


def _extract_pdf_text(pdf_bytes: bytes) -> str:
    """Decompress PDF content streams to inspect rendered report text."""
    chunks = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, re.DOTALL):
        raw_stream = match.group(1)
        try:
            decompressed = zlib.decompress(raw_stream)
            chunks.append(decompressed.decode("latin-1", errors="ignore"))
        except zlib.error:
            chunks.append(raw_stream.decode("latin-1", errors="ignore"))
    if not chunks:
        chunks.append(pdf_bytes.decode("latin-1", errors="ignore"))
    return "\n".join(chunks)


class TestPDFThreatReport(unittest.TestCase):
    """Tests for fpdf2 threat report generation, endpoint, and privacy redaction."""

    def setUp(self):
        app.config["TESTING"] = True
        self.client = app.test_client()

    def test_url_pdf_report_redacts_sensitive_query_values(self):
        payload = {
            "type": "url",
            "url": (
                "https://secure-bank-login.tk/verify"
                "?otp=991122&password=SuperSecretPwd&token=TOK_XYZ_999"
            ),
        }
        with patch.object(urllib.request, "urlopen", side_effect=AssertionError("Must never open URL")), \
             patch.object(socket, "create_connection", side_effect=AssertionError("Must never connect")):
            response = self.client.post("/api/report-pdf", json=payload)

        self.assertEqual(response.status_code, 200)
        self.assertIn("application/pdf", response.content_type)
        self.assertIn(
            "phishguard-threat-report.pdf",
            response.headers.get("Content-Disposition", ""),
        )
        pdf_bytes = response.data
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

        text = _extract_pdf_text(pdf_bytes)
        self.assertIn("PhishGuard", text)
        self.assertIn("Threat Analysis Report", text)
        self.assertIn("Detailed Threat Indicators", text)
        self.assertIn("URL Technical Breakdown", text)
        self.assertIn("secure-bank-login.tk", text)
        self.assertIn("[redacted]", text)

        # Sensitive query values must never appear anywhere in PDF bytes or streams.
        for secret in ("991122", "SuperSecretPwd", "TOK_XYZ_999"):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret.encode("latin-1"), pdf_bytes)

    def test_message_pdf_report_never_contains_raw_message_otp_or_password(self):
        secret_msg = (
            "CONFIDENTIAL_MSG_MARKER Aapka bank khata band ho jayega! "
            "Turant KYC update karo, OTP 847291 aur password MySecretPass!99 bhejo."
        )
        response = self.client.post(
            "/api/report-pdf",
            json={"type": "message", "message": secret_msg},
        )
        self.assertEqual(response.status_code, 200)
        pdf_bytes = response.data
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

        text = _extract_pdf_text(pdf_bytes)
        self.assertIn("Message & SMS Scam Scan", text)
        self.assertIn("raw message omitted for privacy", text)
        self.assertIn("Detailed Threat Indicators", text)

        for secret in (
            "CONFIDENTIAL_MSG_MARKER",
            "Aapka bank khata",
            "847291",
            "MySecretPass!99",
        ):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret.encode("latin-1"), pdf_bytes)

    def test_hindi_devanagari_message_pdf_generates_without_encoding_crash(self):
        hindi_msg = "आपका बैंक खाता बंद हो जाएगा, तुरंत केवाईसी अपडेट करें और ओटीपी 123456 भेजें।"
        pdf_bytes = generate_threat_report_pdf({"type": "message", "message": hindi_msg})
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        text = _extract_pdf_text(pdf_bytes)
        self.assertIn("Dangerous", text)
        self.assertNotIn("123456", text)

    def test_qr_url_and_text_pdf_reports_privacy(self):
        qr_url_res = self.client.post(
            "/api/report-pdf",
            json={
                "type": "qr",
                "payload_type": "url",
                "extracted_payload": "http://192.168.1.50/login?token=QR_SECRET_VAL_777",
            },
        )
        self.assertEqual(qr_url_res.status_code, 200)
        qr_url_text = _extract_pdf_text(qr_url_res.data)
        self.assertIn("QR Code URL Scan", qr_url_text)
        self.assertNotIn("QR_SECRET_VAL_777", qr_url_text)

        qr_msg_res = self.client.post(
            "/api/report-pdf",
            json={
                "type": "qr",
                "payload_type": "text",
                "extracted_payload": "QR_SECRET_TEXT_MARKER Urgent KYC OTP 556677 required now.",
            },
        )
        self.assertEqual(qr_msg_res.status_code, 200)
        qr_msg_text = _extract_pdf_text(qr_msg_res.data)
        self.assertIn("QR Code Text Scan", qr_msg_text)
        self.assertIn("raw text omitted for privacy", qr_msg_text)
        self.assertNotIn("QR_SECRET_TEXT_MARKER", qr_msg_text)
        self.assertNotIn("556677", qr_msg_text)

    def test_pdf_endpoint_rejects_invalid_requests_with_400(self):
        bad_payloads = [
            {},
            {"type": "unknown"},
            {"type": "url", "url": ""},
            {"type": "message", "message": "   "},
            {"type": "qr", "payload_type": "binary", "extracted_payload": "abc"},
            {"type": "qr", "payload_type": "text", "extracted_payload": ""},
        ]
        for bad in bad_payloads:
            res = self.client.post("/api/report-pdf", json=bad)
            self.assertEqual(res.status_code, 400, msg=f"Expected 400 for {bad}")
            self.assertIn("error", res.get_json())

        res_non_json = self.client.post("/api/report-pdf", data="plain", content_type="text/plain")
        self.assertEqual(res_non_json.status_code, 400)

        with self.assertRaises(PDFReportError):
            generate_threat_report_pdf("not-a-dict")


if __name__ == "__main__":
    unittest.main()
