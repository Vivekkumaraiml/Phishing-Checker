"""Backend package for the SW-16 Phishing Link & Scam Message Checker."""

from backend.detector import analyze_message, analyze_url
from backend.pdf_report import PDFReportError, generate_threat_report_pdf
from backend.qr_scanner import QRScanError, decode_qr_image_bytes, scan_qr_image

__all__ = [
    "analyze_url",
    "analyze_message",
    "QRScanError",
    "decode_qr_image_bytes",
    "scan_qr_image",
    "PDFReportError",
    "generate_threat_report_pdf",
]
