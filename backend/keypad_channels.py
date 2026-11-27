"""
Keypad Phone Protection Channels & Offline Simulators for PhishGuard (Phase B).

Provides local, privacy-preserving Flask API endpoints and offline simulators
for basic keypad/feature phones via:
- SMS (`POST /api/keypad/sms`) with GSM-7 & UCS-2 Unicode segment awareness
- USSD (`POST /api/keypad/ussd`) with stateless <=182-char CON/END navigation
- IVR (`POST /api/keypad/ivr`) with DTMF menu simulation and text-only prompts

Strict boundaries:
- Zero telecom operator integration, paid APIs, audio synthesis, ASR, or network calls.
- Never collects, logs, stores, or echoes phone numbers, raw transcripts, OTPs, PINs,
  passwords, or sensitive URL query values.
"""

from __future__ import annotations

import math
import re

from flask import Blueprint, jsonify, request

from backend.detector import (
    MAX_MESSAGE_LENGTH,
    MAX_URL_LENGTH,
    analyze_message,
    analyze_url,
)
from backend.voice_detector import analyze_voice_transcript

keypad_bp = Blueprint("keypad_channels", __name__)

USSD_MAX_SCREEN_CHARS = 182
MAX_USSD_INPUT_LENGTH = 500
MAX_DTMF_LENGTH = 10

SUPPORTED_LANGUAGES = frozenset({"en", "hi"})

# Standard GSM-7 basic character set and 2-septet extension table.
_GSM7_BASIC_CHARS = frozenset(
    "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !\"#¤%&'()*+,-./"
    "0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿"
    "abcdefghijklmnopqrstuvwxyzäöñüà"
)
_GSM7_EXTENSION_CHARS = frozenset("^{}\\[~]|€")

_DTMF_VALID_RE = re.compile(r"^[0-9*#]*$")
_URL_PREFIX_RE = re.compile(r"^url\s+(.+)$", re.IGNORECASE | re.DOTALL)
_CALL_PREFIX_RE = re.compile(r"^call\s+(.+)$", re.IGNORECASE | re.DOTALL)
_MSG_PREFIX_RE = re.compile(r"^msg\s+(.+)$", re.IGNORECASE | re.DOTALL)
_LOOKS_LIKE_URL_RE = re.compile(
    r"^(?:(?:https?|ftp|javascript|data|vbscript|file):|www\.|[a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,12}(?:[:/?#]|$)|(?:\d{1,3}\.){3}\d{1,3}(?:[:/?#]|$))",
    re.IGNORECASE,
)

# Canonical phrases used only for predefined keypad menu scenarios (distinct from custom text analysis).
_PREDEFINED_SCENARIOS = {
    "otp_pin_call": (
        "I am calling from bank customer care. Read out your 6-digit OTP and UPI PIN now."
    ),
    "bank_kyc_sim_block": (
        "Calling from telecom and bank KYC desk. Your SIM card and account will be blocked today, update KYC immediately."
    ),
    "digital_arrest": (
        "This is CBI cyber crime officer. You are under digital arrest. Do not disconnect the call."
    ),
    "remote_access": (
        "Download AnyDesk app and share the 9-digit screen share code immediately."
    ),
    "routine_safe": (
        "Hello, I am calling to remind you about your scheduled appointment tomorrow morning."
    ),
}


class KeypadInputError(ValueError):
    """Raised when a keypad API payload fails validation."""


def measure_sms_encoding(text: str) -> dict:
    """
    Calculate accurate GSM-7 or UCS-2 (Unicode) SMS character units and segments.

    GSM-7 uses 160 septets for a single SMS (153 per concatenated segment),
    counting extension characters as 2 septets. Any non-GSM-7 character switches
    the entire SMS to UCS-2 (70 UTF-16 code units single, 67 concatenated).
    """
    is_gsm7 = all(
        ch in _GSM7_BASIC_CHARS or ch in _GSM7_EXTENSION_CHARS for ch in text
    )
    if is_gsm7:
        unit_count = sum(2 if ch in _GSM7_EXTENSION_CHARS else 1 for ch in text)
        single_limit = 160
        concat_limit = 153
        encoding = "GSM-7"
    else:
        unit_count = len(text.encode("utf-16-le")) // 2
        single_limit = 70
        concat_limit = 67
        encoding = "UCS-2"

    segments = 1 if unit_count <= single_limit else math.ceil(unit_count / concat_limit)
    return {
        "encoding": encoding,
        "char_count": len(text),
        "unit_count": unit_count,
        "segments": segments,
        "max_single_segment_chars": single_limit,
        "fits_single_sms": segments == 1,
    }


def _validate_json_dict(raw_payload: object) -> dict:
    if not isinstance(raw_payload, dict):
        raise KeypadInputError(
            "Invalid JSON payload. Send a JSON object with Content-Type: application/json."
        )
    return raw_payload


def _validate_language(payload: dict) -> str:
    lang = payload.get("language", "en")
    if not isinstance(lang, str):
        raise KeypadInputError("Invalid field type: 'language' must be a string ('en' or 'hi').")
    cleaned = lang.strip().lower() or "en"
    if cleaned not in SUPPORTED_LANGUAGES:
        raise KeypadInputError("Unsupported 'language'. Supported values: 'en', 'hi'.")
    return cleaned


def _validate_text(value: object, field_name: str, max_len: int = MAX_MESSAGE_LENGTH) -> str:
    if not isinstance(value, str):
        raise KeypadInputError(f"Invalid input type: '{field_name}' must be a string.")
    cleaned = value.strip()
    if not cleaned:
        raise KeypadInputError(f"Empty input: '{field_name}' cannot be blank.")
    if len(cleaned) > max_len:
        raise KeypadInputError(
            f"Input too long: '{field_name}' exceeds the {max_len}-character limit."
        )
    return cleaned


def _summarize_categories(result: dict, mode: str, language: str) -> str:
    """Build a short, privacy-safe category label without leaking raw user inputs."""
    cats = set(result.get("detected_categories") or [])
    reasons_joined = " ".join(result.get("detected_reasons") or []).lower()

    if language == "hi":
        if "digital_arrest_impersonation" in cats:
            return "फर्जी पुलिस/CBI डिजिटल अरेस्ट झांसा"
        if "remote_access_coercion" in cats:
            return "AnyDesk/स्क्रीन-शेयर रिमोट ऐप खतरा"
        if "voice_otp_pin_request" in cats or "otp" in reasons_joined:
            return "कॉल/मैसेज पर OTP/PIN मांगने का धोखा"
        if "fake_bank_kyc_sim_threat" in cats or "kyc" in reasons_joined:
            return "फर्जी बैंक/KYC/सिम बंद करने की धमकी"
        if mode == "url":
            return "संदिग्ध फिशिंग लिंक संकेत"
        if result["risk_level"] == "Safe":
            return "कोई सामान्य स्कैम पैटर्न नहीं मिला"
        return "संदिग्ध धोखाधड़ी के संकेत"

    if "digital_arrest_impersonation" in cats:
        return "fake police/CBI digital arrest"
    if "remote_access_coercion" in cats:
        return "AnyDesk/screen-share coercion"
    if "voice_otp_pin_request" in cats or "otp" in reasons_joined:
        return "OTP/PIN request trap"
    if "fake_bank_kyc_sim_threat" in cats or "kyc" in reasons_joined:
        return "fake bank/KYC/SIM-block threat"
    if mode == "url":
        if "shortener" in reasons_joined:
            return "shortened URL risk"
        return "suspicious phishing link"
    if result["risk_level"] == "Safe":
        return "no common scam pattern matched"
    return "scam/urgency pattern"


def _build_sms_reply(result: dict, mode: str, language: str) -> str:
    """
    Construct a complete, never-truncated SMS response.

    English replies stay strictly GSM-7 <= 160 septets (1 segment).
    Hindi replies remain complete Devanagari text without silent truncation and
    accurately report UCS-2 multi-segment metadata.
    """
    score = int(result.get("risk_score", 0))
    level = str(result.get("risk_level", "Safe"))
    summary = _summarize_categories(result, mode, language)

    if language == "hi":
        if level == "Dangerous":
            return (
                f"PhishGuard खतरा ({score}/100): {summary}। "
                "कॉल/लिंक तुरंत बंद करें। OTP, PIN या पैसे कभी न दें। हेल्पलाइन: 1930।"
            )
        if level == "Suspicious":
            return (
                f"PhishGuard सतर्क ({score}/100): {summary}। "
                "आधिकारिक बैंक नंबर/ऐप से जांच करें। OTP या PIN साझा न करें।"
            )
        return (
            f"PhishGuard सुरक्षित ({score}/100): {summary}। "
            "यह 100% सुरक्षा की गारंटी नहीं है; OTP/PIN साझा न करें।"
        )

    if level == "Dangerous":
        prefix = f"PHISHGUARD DANGER ({score}/100): {summary}."
        action = (
            " Hang up now. Never share OTP/PIN or install apps. Help: 1930."
            if mode == "voice_transcript"
            else " Do NOT click, pay, or share OTP/PIN. Help: 1930."
        )
        candidate = f"{prefix}{action}"
        if measure_sms_encoding(candidate)["fits_single_sms"]:
            return candidate
        return f"PHISHGUARD DANGER ({score}/100): Scam signs found. Hang up/do not click. Never share OTP/PIN. Help: 1930."

    if level == "Suspicious":
        candidate = (
            f"PHISHGUARD CAUTION ({score}/100): {summary}. "
            "Verify via official app/number. Never share OTP/PIN."
        )
        if measure_sms_encoding(candidate)["fits_single_sms"]:
            return candidate
        return f"PHISHGUARD CAUTION ({score}/100): Verify via official app or number. Never share OTP/PIN."

    return (
        f"PHISHGUARD SAFE ({score}/100): No common scam pattern found "
        "(not a 100% guarantee). Never share OTP/PIN."
    )


def _route_text_analysis(raw_text: str) -> tuple[str, dict]:
    """Classify and evaluate SMS/USSD text using existing Phase 1-3 & Phase A detectors."""
    url_match = _URL_PREFIX_RE.match(raw_text)
    call_match = _CALL_PREFIX_RE.match(raw_text)
    msg_match = _MSG_PREFIX_RE.match(raw_text)

    if url_match:
        target = url_match.group(1).strip()[:MAX_URL_LENGTH]
        return "url", analyze_url(target, include_details=True)

    if call_match:
        return "voice_transcript", analyze_voice_transcript(call_match.group(1).strip())

    if msg_match:
        return "message", analyze_message(msg_match.group(1).strip(), include_details=True)

    if " " not in raw_text and "\n" not in raw_text and _LOOKS_LIKE_URL_RE.match(raw_text):
        return "url", analyze_url(raw_text[:MAX_URL_LENGTH], include_details=True)

    # Evaluate unprefixed text with both analyzers; prefer voice_transcript when voice rules add risk.
    msg_res = analyze_message(raw_text, include_details=True)
    voice_res = analyze_voice_transcript(raw_text)
    voice_cats = set(voice_res.get("detected_categories") or [])
    if voice_cats:
        voice_only = voice_cats & {
            "digital_arrest_impersonation",
            "remote_access_coercion",
        }
        if voice_only or voice_res["risk_score"] > msg_res["risk_score"]:
            return "voice_transcript", voice_res

    return "message", msg_res


def _route_sms_text_analysis(raw_text: str) -> tuple[str, dict]:
    """Route SMS endpoint input strictly between URL analysis and message analysis."""
    url_match = _URL_PREFIX_RE.match(raw_text)
    msg_match = _MSG_PREFIX_RE.match(raw_text)

    if url_match:
        target = url_match.group(1).strip()[:MAX_URL_LENGTH]
        return "url", analyze_url(target, include_details=True)

    if msg_match:
        return "message", analyze_message(msg_match.group(1).strip(), include_details=True)

    if " " not in raw_text and "\n" not in raw_text and _LOOKS_LIKE_URL_RE.match(raw_text):
        return "url", analyze_url(raw_text[:MAX_URL_LENGTH], include_details=True)

    return "message", analyze_message(raw_text, include_details=True)


def handle_sms_command(raw_payload: object) -> dict:
    """Process a simulated inbound SMS check without phone numbers or network calls."""
    payload = _validate_json_dict(raw_payload)
    language = _validate_language(payload)
    text_input = payload.get("text") if "text" in payload else payload.get("message")
    if text_input is None:
        raise KeypadInputError("Missing required field: 'text'.")

    cleaned_text = _validate_text(text_input, "text", max_len=MAX_MESSAGE_LENGTH)
    mode, analysis = _route_sms_text_analysis(cleaned_text)

    sms_reply = _build_sms_reply(analysis, mode, language)
    sms_meta = measure_sms_encoding(sms_reply)

    return {
        "channel": "sms",
        "simulated": True,
        "language": language,
        "detected_mode": mode,
        "risk_score": analysis["risk_score"],
        "risk_level": analysis["risk_level"],
        "detected_reasons": analysis["detected_reasons"],
        "safety_tips": analysis["safety_tips"],
        "sms_reply": sms_reply,
        "sms_meta": sms_meta,
    }


def _ussd_screen(action: str, screen_text: str, **extra) -> dict:
    """Build a strictly bounded <=182-character USSD screen payload."""
    if len(screen_text) > USSD_MAX_SCREEN_CHARS:
        raise ValueError(
            f"USSD template exceeded {USSD_MAX_SCREEN_CHARS} characters ({len(screen_text)})."
        )
    response = {
        "channel": "ussd",
        "simulated": True,
        "action": action,
        "screen_text": screen_text,
        "ussd_response": f"{action} {screen_text}",
        "screen_length": len(screen_text),
        "max_screen_length": USSD_MAX_SCREEN_CHARS,
    }
    response.update(extra)
    return response


def _build_ussd_custom_screen(result: dict, mode: str, language: str) -> str:
    """Build a complete <=182-char USSD END screen for user-supplied custom text."""
    score = int(result.get("risk_score", 0))
    level = str(result.get("risk_level", "Safe"))
    summary = _summarize_categories(result, mode, language)

    if language == "hi":
        if level == "Dangerous":
            return (
                f"खतरा ({score}/100): {summary}। कॉल/लिंक बंद करें, OTP/PIN न दें। हेल्पलाइन: 1930"
            )
        if level == "Suspicious":
            return f"सतर्क ({score}/100): {summary}। आधिकारिक ऐप से जांचें, OTP/PIN न दें।"
        return f"सुरक्षित ({score}/100): कोई सामान्य खतरा नहीं (100% गारंटी नहीं)। OTP न दें।"

    if level == "Dangerous":
        candidate = (
            f"DANGER ({score}/100): {summary}. Hang up/do not click. Never share OTP/PIN. Dial 1930."
        )
        return candidate if len(candidate) <= USSD_MAX_SCREEN_CHARS else (
            f"DANGER ({score}/100): Scam indicators detected. Hang up/do not click. Never share OTP/PIN. Dial 1930."
        )
    if level == "Suspicious":
        candidate = f"CAUTION ({score}/100): {summary}. Verify via official number/app. Keep OTP/PIN secret."
        return candidate if len(candidate) <= USSD_MAX_SCREEN_CHARS else (
            f"CAUTION ({score}/100): Verify via official bank/agency number. Never share OTP/PIN."
        )
    return (
        f"SAFE ({score}/100): No common scam pattern matched (not 100% guarantee). Keep OTP/PIN secret."
    )


def handle_ussd_step(raw_payload: object) -> dict:
    """
    Process a stateless USSD menu step (e.g., '', '1', '1*1', '4', '4*<text>').

    Distinguishes 'predefined_scenario' (menu-guided risk patterns) from
    'actual_analysis' (user-supplied SMS/URL/call text via option 4).
    """
    payload = _validate_json_dict(raw_payload)
    language = _validate_language(payload)

    raw_input = payload.get("input", "")
    if not isinstance(raw_input, str):
        raise KeypadInputError("Invalid input type: 'input' must be a string.")
    if len(raw_input) > MAX_USSD_INPUT_LENGTH:
        raise KeypadInputError(
            f"Input too long: 'input' exceeds {MAX_USSD_INPUT_LENGTH} characters."
        )

    custom_text = payload.get("custom_text")
    if custom_text is not None:
        custom_text = _validate_text(custom_text, "custom_text", max_len=MAX_MESSAGE_LENGTH)

    ussd_input = raw_input.strip()

    # Root Menu
    if ussd_input == "":
        text = (
            "PhishGuard (Hindi/EN):\n1.OTP/Bank कॉल\n2.पुलिस/डिजिटल अरेस्ट\n3.AnyDesk/स्क्रीन\n4.SMS/लिंक जांचें\n5.हेल्पलाइन 1930"
            if language == "hi"
            else "PhishGuard Check:\n1. Caller asks OTP/KYC\n2. Police/Digital Arrest\n3. Screen-share app\n4. Check SMS/Link\n5. Helpline 1930"
        )
        return _ussd_screen("CON", text, language=language, evaluation_mode="menu")

    # Option 1 Submenu: OTP / Bank / SIM threat
    if ussd_input == "1":
        text = (
            "कॉलर क्या मांग रहा है?\n1. OTP/PIN/CVV\n2. KYC/सिम/खाता बंद धमकी\n3. केवल सामान्य बिल सूचना"
            if language == "hi"
            else "Caller request:\n1. Asks OTP/PIN/CVV\n2. SIM/Bank KYC block\n3. Routine reminder only"
        )
        return _ussd_screen("CON", text, language=language, evaluation_mode="menu")

    if ussd_input == "1*1":
        analysis = analyze_voice_transcript(_PREDEFINED_SCENARIOS["otp_pin_call"])
        text = (
            f"खतरा ({analysis['risk_score']}/100): बैंक/अधिकारी OTP या PIN नहीं मांगते। तुरंत कॉल काटें। हेल्पलाइन: 1930"
            if language == "hi"
            else f"DANGER ({analysis['risk_score']}/100): Predefined OTP-scam check. Banks NEVER ask OTP/PIN on calls. Hang up. Dial 1930."
        )
        return _ussd_screen(
            "END",
            text,
            language=language,
            evaluation_mode="predefined_scenario",
            scenario_id="otp_pin_call",
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            safety_tips=analysis["safety_tips"],
        )

    if ussd_input == "1*2":
        analysis = analyze_voice_transcript(_PREDEFINED_SCENARIOS["bank_kyc_sim_block"])
        text = (
            f"खतरा ({analysis['risk_score']}/100): फर्जी KYC/सिम धमकी। कॉल काटें और बैंक/टेलीकॉम ऐप से जांचें। 1930"
            if language == "hi"
            else f"DANGER ({analysis['risk_score']}/100): Predefined KYC/SIM threat check. Hang up. Check official bank/telecom app. Dial 1930."
        )
        return _ussd_screen(
            "END",
            text,
            language=language,
            evaluation_mode="predefined_scenario",
            scenario_id="bank_kyc_sim_block",
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            safety_tips=analysis["safety_tips"],
        )

    if ussd_input == "1*3":
        analysis = analyze_voice_transcript(_PREDEFINED_SCENARIOS["routine_safe"])
        text = (
            f"सुरक्षित ({analysis['risk_score']}/100): कोई OTP/PIN मांग नहीं। फिर भी सत्यापन करें और कोड साझा न करें।"
            if language == "hi"
            else f"SAFE ({analysis['risk_score']}/100): Predefined routine check. No code requested, but stay alert and never share OTP/PIN."
        )
        return _ussd_screen(
            "END",
            text,
            language=language,
            evaluation_mode="predefined_scenario",
            scenario_id="routine_safe",
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            safety_tips=analysis["safety_tips"],
        )

    # Option 2 Submenu: Digital Arrest / Police / CBI
    if ussd_input == "2":
        text = (
            "क्या कॉलर डिजिटल अरेस्ट/CBI कहकर कॉल न काटने का दबाव बना रहा है?\n1. हां\n2. नहीं"
            if language == "hi"
            else "Caller claims Police/CBI/RBI or Digital Arrest & says stay on call?\n1. Yes\n2. No"
        )
        return _ussd_screen("CON", text, language=language, evaluation_mode="menu")

    if ussd_input == "2*1":
        analysis = analyze_voice_transcript(_PREDEFINED_SCENARIOS["digital_arrest"])
        text = (
            f"खतरा ({analysis['risk_score']}/100): डिजिटल अरेस्ट फर्जी है! पुलिस कॉल पर गिरफ्तारी/पैसे नहीं मांगती। कॉल काटें: 1930"
            if language == "hi"
            else f"DANGER ({analysis['risk_score']}/100): Predefined Digital Arrest check. Real Police/CBI NEVER arrest by call. Hang up! 1930."
        )
        return _ussd_screen(
            "END",
            text,
            language=language,
            evaluation_mode="predefined_scenario",
            scenario_id="digital_arrest",
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            safety_tips=analysis["safety_tips"],
        )

    if ussd_input == "2*2":
        text = (
            "आधिकारिक हेल्पलाइन पर स्वयं कॉल करके जांचें। किसी अनजान खाते में पैसे न भेजें।"
            if language == "hi"
            else "Verify any claim via official agency helpline numbers. Never transfer verification money."
        )
        return _ussd_screen(
            "END",
            text,
            language=language,
            evaluation_mode="predefined_scenario",
            scenario_id="authority_verify",
            risk_score=0,
            risk_level="Safe",
        )

    # Option 3 Submenu: Remote-access coercion
    if ussd_input == "3":
        text = (
            "क्या कॉलर AnyDesk, TeamViewer या स्क्रीन-शेयर ऐप डालने को कह रहा है?\n1. हां\n2. नहीं"
            if language == "hi"
            else "Caller asks to install AnyDesk/TeamViewer or share screen code?\n1. Yes\n2. No"
        )
        return _ussd_screen("CON", text, language=language, evaluation_mode="menu")

    if ussd_input == "3*1":
        analysis = analyze_voice_transcript(_PREDEFINED_SCENARIOS["remote_access"])
        text = (
            f"खतरा ({analysis['risk_score']}/100): रिमोट ऐप से खाता खाली हो सकता है! ऐप न डालें, तुरंत कॉल काटें। 1930"
            if language == "hi"
            else f"DANGER ({analysis['risk_score']}/100): Predefined remote-app check. Never install AnyDesk/TeamViewer for callers. Hang up! 1930."
        )
        return _ussd_screen(
            "END",
            text,
            language=language,
            evaluation_mode="predefined_scenario",
            scenario_id="remote_access",
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            safety_tips=analysis["safety_tips"],
        )

    if ussd_input == "3*2":
        text = (
            "अच्छी बात है। किसी अनजान व्यक्ति को कभी भी स्क्रीन-शेयर कोड या OTP न दें।"
            if language == "hi"
            else "Good. Never install remote support apps or share codes with unverified callers."
        )
        return _ussd_screen(
            "END",
            text,
            language=language,
            evaluation_mode="predefined_scenario",
            scenario_id="no_remote_app",
            risk_score=0,
            risk_level="Safe",
        )

    # Option 4: Actual analysis of user-supplied SMS/URL/text
    if ussd_input == "4" and custom_text is None:
        text = (
            "जांचने के लिए संदिग्ध SMS, लिंक या कॉल की बात भेजें (4*टेक्स्ट या custom_text)।"
            if language == "hi"
            else "Reply with suspicious SMS, link, or call phrase to scan (e.g. 4*your text):"
        )
        return _ussd_screen("CON", text, language=language, evaluation_mode="awaiting_input")

    text_to_analyze = None
    if ussd_input == "4" and custom_text is not None:
        text_to_analyze = custom_text
    elif ussd_input.startswith("4*"):
        inline_text = ussd_input[2:].strip()
        text_to_analyze = custom_text if custom_text is not None else inline_text
        if not text_to_analyze:
            raise KeypadInputError("Empty input: text after '4*' cannot be blank.")

    if text_to_analyze is not None:
        mode, analysis = _route_text_analysis(text_to_analyze)
        screen = _build_ussd_custom_screen(analysis, mode, language)
        return _ussd_screen(
            "END",
            screen,
            language=language,
            evaluation_mode="actual_analysis",
            detected_mode=mode,
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            detected_reasons=analysis["detected_reasons"],
            safety_tips=analysis["safety_tips"],
        )

    # Option 5: Emergency Cyber Helpline 1930
    if ussd_input == "5":
        text = (
            "तुरंत सहायता: राष्ट्रीय साइबर हेल्पलाइन 1930 पर कॉल करें, cybercrime.gov.in पर रिपोर्ट करें, और बैंक कार्ड/UPI ब्लॉक करें।"
            if language == "hi"
            else "Emergency steps: Call Cyber Helpline 1930 immediately, report at cybercrime.gov.in, and freeze compromised bank/UPI."
        )
        return _ussd_screen("END", text, language=language, evaluation_mode="helpline_info")

    # Invalid menu selection recovery (never exceeds 182 chars)
    invalid_text = (
        "गलत विकल्प। चुनें:\n1.OTP/बैंक\n2.डिजिटल अरेस्ट\n3.AnyDesk\n4.SMS/लिंक जांच\n5.1930"
        if language == "hi"
        else "Invalid menu choice. Select:\n1.OTP/KYC\n2.Digital Arrest\n3.Screen-share\n4.Check SMS/Link\n5.Helpline 1930"
    )
    return _ussd_screen(
        "CON",
        invalid_text,
        language=language,
        evaluation_mode="menu",
        invalid_choice=True,
    )


def _build_ivr_menu_prompt(language: str) -> str:
    if language == "hi":
        return (
            "PhishGuard वॉयस सुरक्षा हेल्पलाइन में स्वागत है। "
            "यदि कॉलर OTP या बैंक KYC मांग रहा है तो 1 दबाएं। "
            "पुलिस, CBI या डिजिटल अरेस्ट धमकी के लिए 2 दबाएं। "
            "AnyDesk या स्क्रीन-शेयर ऐप के लिए 3 दबाएं। "
            "कॉल या मैसेज टेक्स्ट जांचने के लिए 4 दबाएं। "
            "अंग्रेजी भाषा के लिए 9 दबाएं।"
        )
    return (
        "Welcome to PhishGuard Voice Protection helpline. "
        "Press 1 if a caller asks for OTP, PIN, or bank KYC. "
        "Press 2 for police, CBI, or digital arrest threats. "
        "Press 3 if asked to install AnyDesk or screen-share apps. "
        "Press 4 to analyze supplied call or message text. "
        "Press 9 for Hindi."
    )


def _build_ivr_spoken_verdict(result: dict, language: str, is_predefined: bool) -> str:
    score = int(result.get("risk_score", 0))
    level = str(result.get("risk_level", "Safe"))
    summary = _summarize_categories(result, "voice_transcript", language)

    if language == "hi":
        prefix = "चेतावनी!" if level == "Dangerous" else ("सावधान।" if level == "Suspicious" else "सुरक्षित संकेत।")
        scope = "चुने गए विकल्प के आधार पर" if is_predefined else "दिए गए टेक्स्ट के आधार पर"
        if level == "Dangerous":
            return (
                f"{prefix} {scope} जोखिम स्कोर 100 में से {score} है ({summary})। "
                "तुरंत कॉल काट दें। OTP, UPI PIN या पासवर्ड न बताएं और कोई रिमोट ऐप इंस्टॉल न करें। "
                "सहायता के लिए 1930 डायल करें।"
            )
        if level == "Suspicious":
            return (
                f"{prefix} {scope} जोखिम स्कोर 100 में से {score} है ({summary})। "
                "कॉल काटकर अपने बैंक या सेवा के आधिकारिक नंबर से सत्यापन करें।"
            )
        return (
            f"{prefix} {scope} जोखिम स्कोर 100 में से {score} है। "
            "कोई सामान्य स्कैम पैटर्न नहीं मिला, लेकिन यह 100% सुरक्षा की गारंटी नहीं है। OTP साझा न करें।"
        )

    scope_en = "Based on the selected scam scenario" if is_predefined else "Based on the supplied text transcript"
    if level == "Dangerous":
        return (
            f"Warning! High scam risk. {scope_en}, the risk score is {score} out of 100 for {summary}. "
            "Hang up immediately. Do not share any OTP, UPI PIN, or password, and do not install remote-access apps. "
            "Dial cybercrime helpline 1930 for assistance."
        )
    if level == "Suspicious":
        return (
            f"Caution! {scope_en}, the risk score is {score} out of 100 for {summary}. "
            "End the call and verify independently via your bank or agency's official helpline number."
        )
    return (
        f"Safe check. {scope_en}, the risk score is {score} out of 100. "
        "No common scam patterns matched, though this is not a 100% guarantee. Never share OTP or PIN."
    )


def handle_ivr_step(raw_payload: object) -> dict:
    """
    Process a simulated DTMF IVR keypress and optional text transcript.

    Explicitly text-only: 'spoken_prompt' is TTS-ready simulation text; no audio,
    live call, recording, or speech recognition is performed.
    """
    payload = _validate_json_dict(raw_payload)
    language = _validate_language(payload)

    dtmf_raw = payload.get("dtmf", "")
    if not isinstance(dtmf_raw, str):
        raise KeypadInputError("Invalid input type: 'dtmf' must be a string.")
    dtmf = dtmf_raw.strip()
    if len(dtmf) > MAX_DTMF_LENGTH or not _DTMF_VALID_RE.match(dtmf):
        raise KeypadInputError(
            "Invalid 'dtmf': expected 0-9, *, # (up to 10 characters)."
        )

    transcript = payload.get("transcript")
    if transcript is not None:
        transcript = _validate_text(transcript, "transcript", max_len=MAX_MESSAGE_LENGTH)

    base_meta = {
        "channel": "ivr",
        "simulated": True,
        "audio_generated": False,
        "prompt_mode": "text_only_simulation",
        "simulation_notice": (
            "spoken_prompt is text for IVR menu simulation only; no live calls, "
            "audio files, call recording, or speech recognition are performed."
        ),
    }

    if dtmf == "" and transcript is None:
        return {
            **base_meta,
            "action": "menu",
            "evaluation_mode": "menu",
            "language": language,
            "spoken_prompt": _build_ivr_menu_prompt(language),
        }

    if dtmf == "9":
        new_lang = "hi" if language == "en" else "en"
        return {
            **base_meta,
            "action": "menu",
            "evaluation_mode": "language_switch",
            "language": new_lang,
            "spoken_prompt": _build_ivr_menu_prompt(new_lang),
        }

    predefined_map = {
        "1": ("otp_pin_call", _PREDEFINED_SCENARIOS["otp_pin_call"]),
        "2": ("digital_arrest", _PREDEFINED_SCENARIOS["digital_arrest"]),
        "3": ("remote_access", _PREDEFINED_SCENARIOS["remote_access"]),
    }
    if dtmf in predefined_map:
        scenario_id, canonical_text = predefined_map[dtmf]
        analysis = analyze_voice_transcript(canonical_text)
        spoken = _build_ivr_spoken_verdict(analysis, language, is_predefined=True)
        sms_followup = _build_sms_reply(analysis, "voice_transcript", language)
        return {
            **base_meta,
            "action": "verdict",
            "evaluation_mode": "predefined_scenario",
            "scenario_id": scenario_id,
            "language": language,
            "risk_score": analysis["risk_score"],
            "risk_level": analysis["risk_level"],
            "detected_reasons": analysis["detected_reasons"],
            "safety_tips": analysis["safety_tips"],
            "spoken_prompt": spoken,
            "sms_followup": sms_followup,
            "sms_meta": measure_sms_encoding(sms_followup),
        }

    if dtmf == "4" or (dtmf == "" and transcript is not None):
        if transcript is None:
            raise KeypadInputError(
                "Missing required field: 'transcript' is required when dtmf is '4'."
            )
        analysis = analyze_voice_transcript(transcript)
        spoken = _build_ivr_spoken_verdict(analysis, language, is_predefined=False)
        sms_followup = _build_sms_reply(analysis, "voice_transcript", language)
        return {
            **base_meta,
            "action": "verdict",
            "evaluation_mode": "actual_analysis",
            "language": language,
            "risk_score": analysis["risk_score"],
            "risk_level": analysis["risk_level"],
            "detected_reasons": analysis["detected_reasons"],
            "indicator_details": analysis["indicator_details"],
            "safety_tips": analysis["safety_tips"],
            "spoken_prompt": spoken,
            "sms_followup": sms_followup,
            "sms_meta": measure_sms_encoding(sms_followup),
        }

    # Valid DTMF key not mapped to a menu option
    invalid_prompt = (
        "अमान्य विकल्प। कृपया OTP या बैंक धमकी के लिए 1, डिजिटल अरेस्ट के लिए 2, AnyDesk के लिए 3, टेक्स्ट जांच के लिए 4, या भाषा बदलने के लिए 9 दबाएं।"
        if language == "hi"
        else "Invalid menu selection. Press 1 for OTP or bank KYC, 2 for digital arrest, 3 for AnyDesk, 4 to analyze text transcript, or 9 for Hindi."
    )
    return {
        **base_meta,
        "action": "invalid_choice",
        "evaluation_mode": "menu",
        "invalid_choice": True,
        "language": language,
        "spoken_prompt": invalid_prompt,
    }


@keypad_bp.route("/api/keypad/sms", methods=["POST"])
def keypad_sms():
    """Simulated SMS analysis endpoint for keypad phones."""
    try:
        result = handle_sms_command(request.get_json(silent=True))
    except KeypadInputError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result), 200


@keypad_bp.route("/api/keypad/ussd", methods=["POST"])
def keypad_ussd():
    """Simulated stateless USSD menu endpoint (<=182-char screens)."""
    try:
        result = handle_ussd_step(request.get_json(silent=True))
    except KeypadInputError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result), 200


@keypad_bp.route("/api/keypad/ivr", methods=["POST"])
def keypad_ivr():
    """Simulated text-only DTMF IVR menu and transcript endpoint."""
    try:
        result = handle_ivr_step(request.get_json(silent=True))
    except KeypadInputError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result), 200


# ---------------------------------------------------------------------------
# Offline Local Channel Simulators (Zero network / telecom integration)
# ---------------------------------------------------------------------------

def simulate_sms(text: str, language: str = "en") -> dict:
    """Run an offline simulated SMS check in memory."""
    return handle_sms_command({"text": text, "language": language})


def simulate_ussd_session(
    steps: list[str],
    custom_text: str | None = None,
    language: str = "en",
) -> list[dict]:
    """Replay a multi-step USSD keypad session locally."""
    transcript_log: list[dict] = []
    for step in steps:
        payload: dict = {"input": step, "language": language}
        if custom_text is not None and (step == "4" or step.startswith("4*")):
            payload["custom_text"] = custom_text
        transcript_log.append(handle_ussd_step(payload))
    return transcript_log


def simulate_ivr_session(steps: list[dict], language: str = "en") -> list[dict]:
    """Replay a simulated text-only IVR DTMF session locally."""
    session_log: list[dict] = []
    for step in steps:
        payload = {"language": language, **step}
        session_log.append(handle_ivr_step(payload))
    return session_log


if __name__ == "__main__":
    import json

    print("=== PhishGuard Offline Keypad Channel Simulator ===")
    print("\n1) SMS Simulator (Hinglish Voice OTP):")
    print(
        json.dumps(
            simulate_sms(
                "CALL Main bank se bol raha hoon. Aapka account band ho jayega. Apna OTP bataiye."
            ),
            indent=2,
            ensure_ascii=False,
        )
    )
    print("\n2) USSD Simulator (Root -> 1 -> 1*1):")
    for step_res in simulate_ussd_session(["", "1", "1*1"]):
        print(step_res["ussd_response"])
    print("\n3) IVR Simulator (Menu -> DTMF 4 transcript check):")
    for ivr_res in simulate_ivr_session(
        [
            {"dtmf": ""},
            {
                "dtmf": "4",
                "transcript": "This is CBI cyber crime officer. You are under digital arrest. Install AnyDesk.",
            },
        ]
    ):
        print(f"[{ivr_res['action']}] {ivr_res['spoken_prompt']}")
