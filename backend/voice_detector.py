"""
Rule-based Voice Scam Transcript Detection Engine for PhishGuard (Phase A).

Performs static, in-memory analysis of supplied phone-call transcripts across
English, Hindi, and Hinglish. Never connects to live telecom networks, never
records audio, never fetches URLs, and never stores raw transcripts, OTPs,
PINs, or passwords.
"""

from __future__ import annotations

import re

from backend.detector import (
    MAX_MESSAGE_LENGTH,
    _get_risk_level,
    _score_to_severity,
    analyze_message,
)

# Sentence/clause splitter supporting English punctuation and Hindi danda (।).
_UTTERANCE_SPLIT_RE = re.compile(r"[.!?।\n;]+")

# Polite and casual Hinglish request verbs for OTP/PIN/CVV/password solicitation.
_HINGLISH_OTP_VERBS = (
    r"bata(?:o|ye(?:n|in)?|iye(?:\s*ga)?|yega|yiye(?:\s*ga)?)?"
    r"|bol(?:o|e|iye(?:\s*ga)?|iyega)?"
    r"|dijiye(?:\s*ga)?|de\s+d(?:o|e|ijiye(?:\s*ga)?)"
    r"|bhej(?:o|e|en|iye(?:\s*ga)?)?"
    r"|da?al(?:o|e|en|iye(?:\s*ga)?)?"
    r"|sunao|sunaiye(?:\s*ga)?"
    r"|enter\s*kar(?:o|e|ein|iye(?:\s*ga)?)?"
    r"|share\s*kar(?:o|e|ein|iye(?:\s*ga)?)?"
    r"|approve\s*kar(?:o|e|ein|iye(?:\s*ga)?)?"
)

# Voice-specific rules focused on phone-call social engineering tactics.
VOICE_CALL_RULES = (
    {
        "category": "voice_otp_pin_request",
        "replaces_message_rule": "OTP or password request",
        "name": "Voice call OTP, UPI PIN, CVV, or password request",
        "score": 35,
        "reason": (
            "Call transcript asks you to read out, enter, or approve an OTP, "
            "UPI PIN, MPIN, CVV, ATM PIN, or password."
        ),
        "exclude_patterns": (
            re.compile(
                r"\b(?:never|do\s+not|don't|should\s+not|shouldn't|nobody)\b.{0,35}\b(?:share|tell|give|reveal|ask|mang|bata)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:fake|scam|fraud)\b.{0,30}\b(?:otp|pin|cvv|password)\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:mat|na|nahi|kabhi\s+nahi)\b.{{0,20}}\b(?:{_HINGLISH_OTP_VERBS}|share|de[no]?|mangt[aei]?)\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:share|sajha|{_HINGLISH_OTP_VERBS})\s+(?:mat|na|nahi)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:कभी\s*नहीं|साझा\s*न|शेयर\s*न|नहीं\s*मांगता|किसी\s*को\s*न|(?:^|[\s,])(?:मत|न)\s*बता)"
            ),
        ),
        "patterns": (
            re.compile(
                r"\b(?:read\s+out|read\s+back|dictate|tell\s+me|say|give\s+me|speak|share|enter|press|type|confirm|verify|approve)\b.{0,35}\b(?:otp|one[- ]time\s+password|\d[- ]?digit\s+code|verification\s+code|upi\s*pin|m-?pin|atm\s*pin|cvv|pin\s+number|password|passcode)\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:otp|upi\s*pin|m-?pin|atm\s*pin|(?<!postal\s)pin(?!\s*code)|cvv|password|passcode|verification\s+code)\b.{{0,35}}\b(?:received|came\s+on|sent\s+to\s+your\s+phone|just\s+now|on\s+call|over\s+the\s+phone|{_HINGLISH_OTP_VERBS})\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:approve|accept|confirm|enter\s+pin)\b.{0,30}\b(?:upi|collect|payment|refund)\s+(?:request|notification|prompt)\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:{_HINGLISH_OTP_VERBS})\b.{{0,25}}\b(?:otp|upi\s*pin|mpin|pin|cvv|password|code)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(
                r"(?:ओटीपी|यूपीआई\s*पिन|एमपिन|एटीएम\s*पिन|पिन|सीवीवी|पासवर्ड|कोड).{0,40}(?:बताएं|बताओ|बताइए|बोलिए|बोलो|डालें|डालो|भेजें|अप्रूव|दें)"
            ),
            re.compile(
                r"(?:फोन|कॉल)\s*पर.{0,25}(?:ओटीपी|पिन|सीवीवी|पासवर्ड)"
            ),
        ),
    },
    {
        "category": "fake_bank_kyc_sim_threat",
        "replaces_message_rule": "Fake KYC or bank account scam",
        "name": "Fake bank, KYC, or SIM-block call threat",
        "score": 30,
        "reason": (
            "Caller claims to be from a bank, telecom operator, or KYC desk "
            "threatening account freeze, card suspension, or SIM disconnection."
        ),
        "exclude_patterns": (
            re.compile(
                r"\b(?:beware|warning|alert|aware|scam|fake|never)\b.{0,40}\b(?:kyc|sim\s*block|bank\s*call|customer\s*care|account\s+band)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:सावधान|चेतावनी|फर्जी).{0,35}(?:केवाईसी|सिम|बैंक\s*कॉल)"
            ),
        ),
        "patterns": (
            re.compile(
                r"\b(?:sim\s*card|mobile\s*number|phone\s*number|connection)\b.{0,40}\b(?:block(?:ed)?|disconnect(?:ed)?|suspend(?:ed)?|deactivat(?:ed|e)|band\s*ho|band\s*kar)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:calling\s+from|bank\s+(?:se\s+bol\s+rah[ae]|officer|manager)|customer\s+care|head\s+office|kyc\s+department|telecom\s+department)\b.{0,70}\b(?:kyc|account|khata|card|sim|block|suspend|band|verify|update|expire|otp|pin|cvv|refund)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:aadhaar|aadhar|pan\s*card|bank\s*khata|khata)\b.{0,40}\b(?:block|suspend|band|freeze|kyc|update|verify|deactivat)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:aapka|tumhara)\b.{0,20}\b(?:sim|number|khata|(?:bank\s+)?account|card)\b.{0,35}\b(?:band\s*(?:ho|kar)|block|suspend|disconnect|freeze)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(
                r"(?:सिम|मोबाइल\s*नंबर|कनेक्शन|बैंक\s*खाता|अकाउंट|कार्ड).{0,40}(?:बंद|ब्लॉक|निलंबित|फ्रीज|डिस्कनेक्ट)"
            ),
            re.compile(
                r"(?:केवाईसी|पैन|आधार).{0,35}(?:अपडेट|सत्यापन|वेरीफाई|बंद|ब्लॉक)"
            ),
        ),
    },
    {
        "category": "digital_arrest_impersonation",
        "replaces_message_rule": None,
        "name": "Digital arrest or police/CBI/RBI impersonation",
        "score": 40,
        "reason": (
            "Transcript matches 'digital arrest' or fake law-enforcement/regulator "
            "impersonation (Police, CBI, Cyber Crime, ED, Customs, or RBI)."
        ),
        "exclude_patterns": (
            re.compile(
                r"\b(?:fake|scam|fraud|awareness|beware|warn(?:ed|ing)?|news|report(?:ed)?|never\s+(?:puts?|does|places?))\b.{0,45}\b(?:digital\s+arrest|cbi|police|rbi|customs|warrant)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:digital\s+arrest)\b.{0,25}\b(?:is\s+fake|is\s+a\s+scam|does\s+not\s+exist)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:फर्जी|धोखाधड़ी|सावधान|चेतावनी|असली\s*पुलिस).{0,40}(?:डिजिटल\s*अरेस्ट|सीबीआई|पुलिस|आरबीआई|वारंट)"
            ),
            re.compile(
                r"(?:डिजिटल\s*अरेस्ट).{0,25}(?:फर्जी|फ्रॉड|झूठ|नकली)"
            ),
        ),
        "patterns": (
            re.compile(r"\bdigital\s+arrest\b", re.IGNORECASE),
            re.compile(
                r"\b(?:cbi|cid|crime\s+branch|cyber\s+crime|enforcement\s+directorate|ed\s+officer|ncb|trai|dot|rbi|reserve\s+bank|supreme\s+court|high\s+court|customs\s+department)\b.{0,50}\b(?:case|fir|warrant|arrest|laundering|drugs|illegal|seized|aadhaar|suspend|verification|investigation|clearance|stay\s+on\s+(?:call|video))\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:police\s+(?:station|inspector|officer)|sub[- ]inspector|constable)\b.{0,45}\b(?:arrest\s+warrant|fir\s+registered|case\s+registered|money\s+laundering|don't\s+disconnect|do\s+not\s+cut\s+the\s+call|video\s+call\s+interrogation)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:thana|police|cbi|cyber\s+cell|trai|rbi)\b.{0,35}\b(?:bol\s+rah[ae]|call\s+hai|warrant|fir|giraftar|arrest|case\s+darj|money\s+laundering|illegal\s+parcel)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(r"डिजिटल\s*अरेस्ट"),
            re.compile(
                r"(?:पुलिस|सीबीआई|क्राइम\s*ब्रांच|साइबर\s*क्राइम|आरबीआई|ट्राई|कस्टम|ईडी).{0,45}(?:वारंट|एफआईआर|गिरफ्तार|गिरफ्तारी|मुकदमा|मनी\s*लॉन्ड्रिंग|अवैध\s*पार्सल|जांच|बोल\s*रहा)"
            ),
        ),
    },
    {
        "category": "remote_access_coercion",
        "replaces_message_rule": None,
        "name": "Remote-access / screen-sharing coercion",
        "score": 40,
        "reason": (
            "Caller instructs you to install or share a code for remote-access or "
            "screen-sharing tools (such as AnyDesk, TeamViewer, QuickSupport, or RustDesk)."
        ),
        "exclude_patterns": (
            re.compile(
                r"\b(?:never|do\s+not|don't|beware|scam|avoid)\b.{0,35}\b(?:anydesk|teamviewer|quicksupport|rustdesk|remote\s+access|screen\s*shar(?:e|ing))\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"(?:कभी\s*न|मत\s*(?:डाउनलोड|इंस्टॉल|शेयर)|न\s*(?:डाउनलोड|इंस्टॉल)|सावधान).{0,35}(?:एनीडेस्क|टीमव्यूअर|क्विकसपोर्ट|स्क्रीन\s*शेयर)"
            ),
        ),
        "patterns": (
            re.compile(
                r"\b(?:install|download|open|use|run|share|tell|give|connect)\b.{0,35}\b(?:anydesk|teamviewer|quicksupport|team\s*viewer|any\s*desk|rustdesk|airdroid|screen\s*shar(?:e|ing)|remote\s*(?:access|support|control)\s*app)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|airdroid)\b.{0,45}\b(?:code|id|digit|number|permission|allow|refund|kyc|verify|support|download|install|karo|karein|batao)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:screen\s*share|remote\s+app)\b.{0,30}\b(?:karo|karein|chalu|on\s+karo|allow|enable)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(
                r"(?:एनीडेस्क|टीमव्यूअर|क्विकसपोर्ट|रस्टडेस्क|स्क्रीन\s*शेयर|रिमोट\s*ऐप).{0,40}(?:डाउनलोड|इंस्टॉल|खोलें|चालू|कोड|नंबर|अनुमति|करें|करो|बताएं)"
            ),
            re.compile(
                r"(?:डाउनलोड|इंस्टॉल)\s*करें.{0,25}(?:एनीडेस्क|टीमव्यूअर|क्विकसपोर्ट)"
            ),
        ),
    },
    {
        "category": "urgency_money_transfer_pressure",
        "replaces_message_rule": "Urgent payment or action pressure",
        "name": "Call urgency, isolation, or money-transfer pressure",
        "score": 30,
        "reason": (
            "Caller pressures you not to disconnect, stay isolated from family, "
            "or urgently transfer money to a 'safe/verification' account."
        ),
        "exclude_patterns": (
            re.compile(
                r"\b(?:never\s+transfer|do\s+not\s+transfer|don't\s+send\s+money|scam\s+warning)\b",
                re.IGNORECASE,
            ),
            re.compile(r"(?:पैसे\s*(?:मत|न)\s*भेजें|ट्रांसफर\s*(?:मत|न)\s*करें)"),
        ),
        "patterns": (
            re.compile(
                r"\b(?:do\s+not|don't)\s+(?:disconnect|cut|hang\s+up|end)\s+(?:the\s+)?call\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:do\s+not|don't)\s+tell\s+(?:anyone|your\s+family|friends|parents)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:transfer|send|deposit)\b.{0,35}\b(?:safe\s+account|rbi\s+account|government\s+account|verification\s+account|settlement|bail|fine)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:right\s+now|immediately|within\s+\d+\s+(?:minutes?|hours?)|urgently)\b.{0,35}\b(?:transfer|pay|send\s+money|upi|neft|rtgs|imps)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:call|phone)\s+(?:mat\s+kaat(?:na|iye)?|disconnect\s+mat\s+kar(?:o|na)?)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:kisi\s+ko\s+(?:mat|na)\s+bata(?:na|o|iye)|ghar\s+walon?\s+ko\s+mat)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:turant|abhi|fauran|jaldi)\b.{0,35}\b(?:paise\s+(?:bhej|transfer)|transfer\s*kar[eo]?|upi\s*kar[eo]?|bhugtan|fine\s+bhar)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(r"कॉल\s*(?:मत\s*काट|काटना\s*मत|डिस्कनेक्ट\s*(?:मत|न))"),
            re.compile(r"(?:किसी\s*को|घर\s*वालों\s*को)\s*(?:मत|न)\s*बता"),
            re.compile(
                r"(?:तुरंत|अभी|फौरन).{0,35}(?:पैसे\s*भेज|ट्रांसफर|यूपीआई|भुगतान|जुर्माना|सेफ\s*अकाउंट)"
            ),
        ),
    },
)

_HIGH_LEVEL_CATEGORIES = frozenset(
    {
        "voice_otp_pin_request",
        "fake_bank_kyc_sim_threat",
        "digital_arrest_impersonation",
        "remote_access_coercion",
        "urgency_money_transfer_pressure",
    }
)


def _utterance_matches_rule(utterances: list[str], rule: dict) -> bool:
    """Return True if non-excluded utterances match a rule's pattern."""
    excludes = rule.get("exclude_patterns", ())
    kept: list[str] = []
    for utterance in utterances:
        if excludes and any(exc.search(utterance) for exc in excludes):
            continue
        kept.append(utterance)
        if any(pattern.search(utterance) for pattern in rule["patterns"]):
            return True

    if len(kept) > 1:
        joined = ". ".join(kept)
        if any(pattern.search(joined) for pattern in rule["patterns"]):
            return True
    return False


def _build_voice_safety_tips(risk_score: int, categories: list[str]) -> list[str]:
    """Generate immediate, actionable phone-call safety recommendations."""
    tips: list[str] = []
    cat_set = set(categories)

    if risk_score >= 60:
        tips.append(
            "Hang up immediately. Do not stay on the line out of fear or urgency."
        )
    elif risk_score >= 30:
        tips.append(
            "End the call and verify the claim independently using your bank or agency's official helpline number."
        )
    else:
        tips.append(
            "No common voice-scam patterns matched this transcript, but that does NOT guarantee the caller is genuine."
        )
        tips.append(
            "Always pause and verify unexpected requests for money, codes, or personal details via an official number."
        )

    if "voice_otp_pin_request" in cat_set:
        tips.append(
            "Never speak, type, or approve an OTP, UPI PIN, MPIN, CVV, or password during a phone call."
        )
    if "digital_arrest_impersonation" in cat_set:
        tips.append(
            "Police, CBI, Customs, and RBI never conduct 'digital arrests', video interrogations, or demand bail money on calls."
        )
    if "remote_access_coercion" in cat_set:
        tips.append(
            "Do not install AnyDesk, TeamViewer, QuickSupport, or share screen codes with unknown callers; uninstall if already installed."
        )
    if "fake_bank_kyc_sim_threat" in cat_set:
        tips.append(
            "Check KYC or SIM status only through your bank's official app, branch, or your telecom carrier's verified store."
        )
    if "urgency_money_transfer_pressure" in cat_set or risk_score >= 60:
        tips.append(
            "Never transfer money to a 'safe' or 'verification' account. If money was lost, call cybercrime helpline 1930 immediately."
        )

    return tips


def analyze_voice_transcript(transcript: str) -> dict:
    """
    Analyze a supplied phone-call transcript for voice OTP and call-scam patterns.

    Operates strictly in memory on provided transcript text. Never connects to
    live calls, never fetches URLs, and never includes raw transcripts, OTPs,
    PINs, or passwords in the returned result.
    """
    if not isinstance(transcript, str):
        return {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": ["Invalid input: transcript must be text."],
            "indicator_details": [],
            "safety_tips": ["Provide a valid call transcript string to analyze."],
            "detected_categories": [],
            "analyzed_type": "voice_transcript",
            "analysis_scope": (
                "Supplied call transcript (static rule-based analysis; "
                "no live call monitoring or transcript storage)."
            ),
        }

    cleaned = transcript.strip()
    if not cleaned:
        return {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": [],
            "indicator_details": [],
            "safety_tips": ["Please supply a non-empty call transcript to analyze."],
            "detected_categories": [],
            "analyzed_type": "voice_transcript",
            "analysis_scope": (
                "Supplied call transcript (static rule-based analysis; "
                "no live call monitoring or transcript storage)."
            ),
        }

    safe_transcript = cleaned[:MAX_MESSAGE_LENGTH]
    utterances = [part.strip() for part in _UTTERANCE_SPLIT_RE.split(safe_transcript) if part.strip()]
    if not utterances:
        utterances = [safe_transcript]

    # Evaluate baseline message/URL rules without mutating detector.py behavior.
    base_result = analyze_message(safe_transcript, include_details=True)
    base_details = list(base_result.get("indicator_details") or [])

    # Keep track of which baseline rules are upgraded/covered by voice rules to avoid double counting.
    matched_voice_rules: list[dict] = []
    replaced_base_names: set[str] = set()

    for rule in VOICE_CALL_RULES:
        if _utterance_matches_rule(utterances, rule):
            matched_voice_rules.append(rule)
            if rule["replaces_message_rule"]:
                replaced_base_names.add(rule["replaces_message_rule"])

    score = 0
    reasons: list[str] = []
    indicator_details: list[dict] = []
    categories: list[str] = []

    # 1. Include matched voice-specific call indicators.
    for rule in matched_voice_rules:
        points = int(rule["score"])
        score += points
        reasons.append(rule["reason"])
        categories.append(rule["category"])
        indicator_details.append(
            {
                "indicator": rule["name"],
                "severity": _score_to_severity(points),
                "score_contribution": points,
                "explanation": rule["reason"],
            }
        )

    # 2. Merge non-overlapping baseline indicators (e.g., embedded URLs, lottery, parcel, job, electricity).
    for item in base_details:
        base_name = item.get("indicator", "")
        if base_name in replaced_base_names:
            continue
        # If voice OTP/bank/urgency rules didn't trigger directly, check if baseline message rule matched
        # (except suppress false-positive baseline OTP/urgency if an utterance explicitly carried a warning guard).
        if base_name == "OTP or password request" and "voice_otp_pin_request" not in categories:
            # Re-verify against utterance-level exclusions so benign advisories stay safe.
            otp_rule = next(r for r in VOICE_CALL_RULES if r["category"] == "voice_otp_pin_request")
            if any(exc.search(u) for u in utterances for exc in otp_rule["exclude_patterns"]):
                continue
        points = int(item.get("score_contribution", 0))
        score += points
        reasons.append(str(item.get("explanation", base_name)))
        indicator_details.append(dict(item))
        if base_name == "OTP or password request":
            categories.append("voice_otp_pin_request")
        elif base_name == "Fake KYC or bank account scam":
            categories.append("fake_bank_kyc_sim_threat")
        elif base_name == "Urgent payment or action pressure":
            categories.append("urgency_money_transfer_pressure")

    # Preserve truncation indicator when overly long transcripts are bounded.
    if len(cleaned) > MAX_MESSAGE_LENGTH and not any(
        d.get("indicator") == "Excessive Message Length" for d in indicator_details
    ):
        score += 10
        trunc_reason = "Transcript is unusually long and was truncated for safe analysis."
        reasons.append(trunc_reason)
        indicator_details.append(
            {
                "indicator": "Excessive Transcript Length",
                "severity": _score_to_severity(10),
                "score_contribution": 10,
                "explanation": trunc_reason,
            }
        )

    final_score = min(score, 100)
    risk_level = _get_risk_level(final_score)

    return {
        "risk_score": final_score,
        "risk_level": risk_level,
        "detected_reasons": reasons,
        "indicator_details": indicator_details,
        "safety_tips": _build_voice_safety_tips(final_score, categories),
        "detected_categories": categories,
        "analyzed_type": "voice_transcript",
        "analysis_scope": (
            "Supplied call transcript (static rule-based analysis; "
            "no live call monitoring or transcript storage)."
        ),
    }
