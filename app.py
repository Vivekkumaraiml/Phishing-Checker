"""Flask web server and API endpoints for SW-16: Phishing Link & Scam Message Checker."""

import io
import os

from flask import Flask, jsonify, render_template, request, send_file

from backend.detector import analyze_message, analyze_url
from backend.keypad_channels import keypad_bp
from backend.pdf_report import PDFReportError, generate_threat_report_pdf
from backend.qr_scanner import MAX_QR_FILE_BYTES, QRScanError, scan_qr_image

# Create the Flask application instance
app = Flask(__name__)
# Disable Flask debug mode by default (including WSGI/Gunicorn imports).
app.config["DEBUG"] = False
# Guard request body size just above the 5 MB QR upload limit so >5 MB returns a clean 400/413 JSON error.
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024
app.register_blueprint(keypad_bp)


@app.errorhandler(413)
def handle_request_too_large(_error):
    """Return a clean JSON error if a request exceeds MAX_CONTENT_LENGTH."""
    return jsonify({"error": "Uploaded file exceeds the 5 MB size limit."}), 400


def _extract_validated_text_field(field_name: str):
    """
    Parse and validate a required non-empty string field from a JSON request body.

    Returns:
        tuple: (value, None) when valid, or (None, (response, status_code)) on error.
    """
    payload = request.get_json(silent=True)
    if payload is None or not isinstance(payload, dict):
        return None, (
            jsonify(
                {
                    "error": (
                        "Invalid JSON payload. Send a valid JSON object with "
                        "Content-Type: application/json."
                    )
                }
            ),
            400,
        )

    if field_name not in payload:
        return None, (
            jsonify({"error": f"Missing required field: '{field_name}'."}),
            400,
        )

    value = payload[field_name]
    if not isinstance(value, str):
        return None, (
            jsonify({"error": f"Invalid input type: '{field_name}' must be a string."}),
            400,
        )

    if not value.strip():
        return None, (
            jsonify({"error": f"Empty input: '{field_name}' cannot be blank."}),
            400,
        )

    return value, None


@app.route("/")
def home():
    """Render the PhishGuard dashboard page."""
    return render_template("index.html")


@app.route("/api/check-url", methods=["POST"])
def check_url():
    """Analyze a submitted URL string using static phishing rules."""
    url_value, error_response = _extract_validated_text_field("url")
    if error_response is not None:
        return error_response

    payload = request.get_json(silent=True) or {}
    detailed_param = request.args.get("detailed", "").lower() in ("1", "true", "yes")
    include_details = detailed_param or (payload.get("detailed") is True)

    result = analyze_url(url_value, include_details=include_details)
    return jsonify(result), 200


@app.route("/api/check-message", methods=["POST"])
def check_message():
    """Analyze a submitted text message using static scam detection rules."""
    message_value, error_response = _extract_validated_text_field("message")
    if error_response is not None:
        return error_response

    payload = request.get_json(silent=True) or {}
    detailed_param = request.args.get("detailed", "").lower() in ("1", "true", "yes")
    include_details = detailed_param or (payload.get("detailed") is True)

    result = analyze_message(message_value, include_details=include_details)
    return jsonify(result), 200


@app.route("/api/report-pdf", methods=["POST"])
def report_pdf():
    """Generate and return a sanitized PDF threat report for a scan."""
    payload = request.get_json(silent=True)
    if payload is None or not isinstance(payload, dict):
        return (
            jsonify(
                {
                    "error": (
                        "Invalid JSON payload. Send a valid JSON object with "
                        "Content-Type: application/json."
                    )
                }
            ),
            400,
        )

    try:
        pdf_bytes = generate_threat_report_pdf(payload)
    except PDFReportError as exc:
        return jsonify({"error": str(exc)}), 400

    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name="phishguard-threat-report.pdf",
    )


@app.route("/api/check-qr", methods=["POST"])
def check_qr():
    """Decode an uploaded QR code image in memory and analyze its URL or text payload."""
    if "file" not in request.files:
        return jsonify({"error": "Missing required file upload field: 'file'."}), 400

    uploaded_file = request.files["file"]
    if not uploaded_file or not uploaded_file.filename:
        return jsonify({"error": "Please select a PNG, JPG, JPEG, or WEBP QR image."}), 400

    # Read up to 1 byte past MAX_QR_FILE_BYTES so oversized payloads fail cleanly with 400.
    file_bytes = uploaded_file.read(MAX_QR_FILE_BYTES + 1)
    if len(file_bytes) > MAX_QR_FILE_BYTES:
        return jsonify({"error": "Uploaded file exceeds the 5 MB size limit."}), 400

    try:
        result = scan_qr_image(file_bytes, filename=uploaded_file.filename)
    except QRScanError as exc:
        return jsonify({"error": str(exc)}), 400

    return jsonify(result), 200


if __name__ == "__main__":
    # Debug mode is disabled by default; allow opt-in for local dev only via FLASK_DEBUG=1.
    debug_enabled = os.environ.get("FLASK_DEBUG", "").strip().lower() in ("1", "true", "yes")
    app.run(debug=debug_enabled)
