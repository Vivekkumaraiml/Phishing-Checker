"""Flask web server and API endpoints for SW-16: Phishing Link & Scam Message Checker."""

from flask import Flask, jsonify, render_template, request

from backend.detector import analyze_message, analyze_url

# Create the Flask application instance
app = Flask(__name__)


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

    result = analyze_message(message_value)
    return jsonify(result), 200


if __name__ == "__main__":
    # Start the local development server with debug mode enabled
    app.run(debug=True)
