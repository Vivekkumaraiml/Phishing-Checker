"""
PDF Threat Report generator for PhishGuard (SW-16) using fpdf2.

Strictly sanitizes all inputs so raw message contents, OTPs, passwords,
and sensitive URL query values are NEVER written into the generated PDF.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fpdf import FPDF

from backend.detector import analyze_message, analyze_url
from backend.qr_scanner import sanitize_qr_payload_for_display


class PDFReportError(ValueError):
    """Raised when a PDF report request has missing or invalid input."""


def _pdf_safe(text: object) -> str:
    """Convert text safely to Latin-1 for core fpdf2 PDF fonts."""
    if text is None:
        return ""
    cleaned = str(text).replace("\r", " ").replace("\n", " ")
    # Replace non-Latin-1 glyphs gracefully instead of raising an encoding error.
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")


def build_sanitized_report_payload(request_data: object) -> dict:
    """
    Validate request data, run deterministic server-side analysis, and build
    a sanitized report dictionary containing zero raw secrets or messages.
    """
    if not isinstance(request_data, dict):
        raise PDFReportError("Invalid JSON payload. Expected a JSON object.")

    scan_type = str(request_data.get("type", "")).strip().lower()
    if scan_type not in {"url", "message", "qr"}:
        raise PDFReportError("Invalid or missing 'type'. Expected 'url', 'message', or 'qr'.")

    if scan_type == "url":
        raw_url = request_data.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            raise PDFReportError("Missing or empty 'url' field for URL PDF report.")
        analysis = analyze_url(raw_url, include_details=True)
        target_label = f"URL: {sanitize_qr_payload_for_display(raw_url, is_url=True)}"
        scan_label = "URL & Domain Threat Scan"

    elif scan_type == "message":
        raw_msg = request_data.get("message")
        if not isinstance(raw_msg, str) or not raw_msg.strip():
            raise PDFReportError("Missing or empty 'message' field for message PDF report.")
        analysis = analyze_message(raw_msg, include_details=True)
        # Never store or print raw message contents, OTPs, or passwords in the PDF.
        target_label = (
            f"Text / SMS Message ({len(raw_msg.strip())} chars - raw message omitted for privacy)"
        )
        scan_label = "Message & SMS Scam Scan"

    else:  # scan_type == "qr"
        payload_type = str(request_data.get("payload_type", "")).strip().lower()
        extracted = request_data.get("extracted_payload")
        if payload_type not in {"url", "text"}:
            raise PDFReportError("Invalid 'payload_type' for QR report. Expected 'url' or 'text'.")
        if not isinstance(extracted, str) or not extracted.strip():
            raise PDFReportError("Missing or empty 'extracted_payload' for QR PDF report.")

        if payload_type == "url":
            analysis = analyze_url(extracted, include_details=True)
            sanitized_url = sanitize_qr_payload_for_display(extracted, is_url=True)
            target_label = f"QR Extracted URL: {sanitized_url}"
            scan_label = "QR Code URL Scan"
        else:
            analysis = analyze_message(extracted, include_details=True)
            target_label = (
                f"QR Extracted Text ({len(extracted.strip())} chars - raw text omitted for privacy)"
            )
            scan_label = "QR Code Text Scan"

    return {
        "scan_label": scan_label,
        "target_label": target_label,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "analysis": analysis,
    }


def _write_multi_line(pdf: FPDF, height: float, text: str) -> None:
    """Write wrapped text safely across the full effective page width."""
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(
        pdf.epw,
        height,
        _pdf_safe(text),
        new_x="LMARGIN",
        new_y="NEXT",
    )


def generate_threat_report_pdf(request_data: object) -> bytes:
    """Generate a formatted PDF threat analysis report using fpdf2."""
    report = build_sanitized_report_payload(request_data)
    analysis = report["analysis"]
    risk_score = int(analysis["risk_score"])
    risk_level = str(analysis["risk_level"])

    pdf = FPDF()
    pdf.set_margins(14, 14, 14)
    pdf.set_auto_page_break(auto=True, margin=16)
    pdf.add_page()

    # Header Banner (GSCC Forest Green)
    pdf.set_fill_color(6, 78, 59)
    pdf.rect(0, 0, 210, 30, style="F")
    pdf.set_xy(14, 7)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 8, "PhishGuard - Threat Analysis Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(14)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.cell(
        0,
        6,
        _pdf_safe(
            f"SW-16 Rule-Based Phishing & Scam Protection | Generated: {report['generated_at']}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.set_y(36)
    pdf.set_text_color(23, 36, 58)

    # Scan Metadata & Sanitized Target
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "1. Scan Summary (Privacy-Sanitized)", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    _write_multi_line(pdf, 6, f"Scan Type: {report['scan_label']}")
    _write_multi_line(pdf, 6, f"Target: {report['target_label']}")
    pdf.ln(2)

    # Risk Level Box
    if risk_level == "Dangerous":
        pdf.set_fill_color(254, 226, 226)
        pdf.set_text_color(185, 28, 28)
    elif risk_level == "Suspicious":
        pdf.set_fill_color(255, 237, 213)
        pdf.set_text_color(194, 65, 12)
    else:
        pdf.set_fill_color(220, 252, 231)
        pdf.set_text_color(21, 128, 61)

    pdf.set_font("Helvetica", "B", 12)
    pdf.set_x(pdf.l_margin)
    pdf.cell(
        pdf.epw,
        11,
        _pdf_safe(f"  Risk Score: {risk_score} / 100   |   Risk Level: {risk_level}"),
        fill=True,
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_text_color(23, 36, 58)
    pdf.ln(3)

    if risk_level == "Safe":
        pdf.set_font("Helvetica", "I", 9.5)
        _write_multi_line(
            pdf,
            5.5,
            "Notice: A Safe (0-29) score means no known rule-based indicators matched. "
            "It is NOT a 100% guarantee of safety.",
        )
        pdf.ln(2)

    # Detailed Indicators with Severity & Score Contribution
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "2. Detailed Threat Indicators", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9.5)
    details = analysis.get("indicator_details") or []
    if not details:
        _write_multi_line(pdf, 6, "- No obvious rule-based phishing or scam indicators matched.")
    else:
        for item in details:
            line = (
                f"[{item.get('severity', 'Info')} | +{item.get('score_contribution', 0)} pts] "
                f"{item.get('indicator', 'Indicator')}: {item.get('explanation', '')}"
            )
            _write_multi_line(pdf, 5.5, f"- {line}")
            pdf.ln(1)
    pdf.ln(2)

    # Optional URL Technical Breakdown
    url_bd = analysis.get("url_breakdown")
    if isinstance(url_bd, dict):
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 7, "3. URL Technical Breakdown (Query Values Redacted)", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9.5)
        bd_rows = [
            ("Protocol", url_bd.get("protocol") or "missing"),
            ("Hostname", url_bd.get("hostname") or "None"),
            ("Subdomain", url_bd.get("subdomain") or "None"),
            ("Root Domain", url_bd.get("root_domain") or ("N/A (Raw IP)" if url_bd.get("is_ip_address") else "None")),
            ("Port", str(url_bd.get("port")) if url_bd.get("port") is not None else "Default"),
            ("Path", url_bd.get("path") or "/"),
            ("URL Length", f"{url_bd.get('url_length', 0)} characters"),
            ("IP Hostname", f"Yes ({url_bd.get('ip_version')})" if url_bd.get("is_ip_address") else "No"),
            (
                "Punycode / IDN",
                f"Yes ({url_bd.get('punycode_decoded') or 'invalid'})" if url_bd.get("is_punycode") else "No",
            ),
            (
                "Suspicious Query Params",
                ", ".join(url_bd.get("suspicious_params") or []) or "None flagged",
            ),
        ]
        for key, val in bd_rows:
            _write_multi_line(pdf, 5.5, f"- {key}: {val}")
        pdf.ln(2)

    # Safety Recommendations
    section_num = "4" if isinstance(url_bd, dict) else "3"
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, f"{section_num}. Safety Recommendations", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9.5)
    for tip in analysis.get("safety_tips") or []:
        _write_multi_line(pdf, 5.5, f"- {tip}")
    pdf.ln(3)

    # Privacy & Scope Footer Disclaimer
    pdf.set_font("Helvetica", "I", 8.5)
    pdf.set_text_color(100, 116, 139)
    _write_multi_line(
        pdf,
        5,
        "Disclaimer: Generated locally by PhishGuard using deterministic rule-based heuristics. "
        "Submitted URLs were never visited or fetched, and raw messages, OTPs, passwords, and "
        "sensitive query parameter values are intentionally excluded from this report.",
    )

    return bytes(pdf.output())
