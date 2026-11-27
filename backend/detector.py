"""
Rule-based Phishing Link & Scam Message Detection Engine (SW-16).

This module performs static, lexical analysis using Python standard libraries
(`urllib.parse`, `ipaddress`, and `re`). It NEVER opens, visits, fetches,
or executes any submitted URL or message content.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

# Input bounds so untrusted user input cannot trigger excessive work.
MAX_URL_LENGTH = 2048
MAX_MESSAGE_LENGTH = 10000

# Thresholds for flagging unusually long URLs.
MODERATE_LONG_URL_LENGTH = 75
VERY_LONG_URL_LENGTH = 120

# Common URL shortener domains frequently abused to hide final destinations.
URL_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "tiny.cc",
        "lnkd.in",
        "t.ly",
        "bl.ink",
        "v.gd",
        "s.id",
        "clk.sh",
    }
)

# Keywords often found in phishing URLs trying to trick users into logging in
# or claiming fake rewards.
SUSPICIOUS_URL_WORDS = (
    "login",
    "verify",
    "reward",
    "update",
    "secure",
    "signin",
    "account",
    "confirm",
    "password",
    "banking",
    "kyc",
    "wallet",
    "claim",
    "bonus",
)

# High-value brand/payment keywords commonly impersonated in subdomains.
IMPERSONATED_BRAND_KEYWORDS = (
    "paypal",
    "amazon",
    "google",
    "apple",
    "microsoft",
    "netflix",
    "sbi",
    "hdfc",
    "icici",
    "paytm",
    "phonepe",
    "gpay",
    "upi",
)

# Dangerous or non-web URL schemes that should never be trusted as normal links.
DANGEROUS_SCHEMES = frozenset({"javascript", "data", "vbscript", "file"})

# Common multi-part public suffixes handled statically without network lookups.
MULTI_PART_TLDS = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "gov.in",
        "nic.in",
        "ac.in",
        "co.in",
        "net.in",
        "org.in",
        "edu.in",
        "res.in",
        "com.au",
        "org.au",
        "net.au",
        "edu.au",
        "gov.au",
        "co.jp",
        "or.jp",
        "ne.jp",
        "co.nz",
        "com.br",
        "com.sg",
        "com.mx",
    }
)

# Query parameter names that frequently appear in phishing/redirect/credential URLs.
SUSPICIOUS_PARAM_NAMES = frozenset(
    {
        "login",
        "verify",
        "update",
        "token",
        "session",
        "sess",
        "auth",
        "password",
        "passwd",
        "pwd",
        "otp",
        "pin",
        "cvv",
        "secret",
        "key",
        "apikey",
        "api_key",
        "redirect",
        "next",
        "url",
        "target",
        "dest",
        "continue",
        "return",
        "return_url",
        "callback",
        "account",
        "kyc",
        "reward",
        "claim",
    }
)

# Regex to find full URLs inside a text message.
FULL_URL_PATTERN = re.compile(r"https?://[^\s<>\"'\]\)\}]+", re.IGNORECASE)

# Regex to find bare shortener links inside a message even without http://.
SHORTENER_HOST_ALTERNATION = "|".join(
    re.escape(domain) for domain in sorted(URL_SHORTENERS, key=len, reverse=True)
)
BARE_SHORTENER_PATTERN = re.compile(
    rf"(?<![a-z0-9.-])(?:www\.)?(?:{SHORTENER_HOST_ALTERNATION})/[^\s<>\"'\]\)\}}]+",
    re.IGNORECASE,
)

# Shared Hinglish request/action verbs (casual and polite '-iye' forms) for SMS rules.
_HINGLISH_MSG_VERBS = (
    r"bata(?:o|ye(?:n|in)?|iye(?:\s*ga)?|yega|yiye(?:\s*ga)?)?"
    r"|bhej(?:o|e|en|iye(?:\s*ga)?)?"
    r"|dijiye(?:\s*ga)?|de\s*d(?:o|e|ijiye(?:\s*ga)?)"
    r"|da?al(?:o|e|en|iye(?:\s*ga)?)?"
    r"|likh(?:o|e|iye(?:\s*ga)?)?"
    r"|share\s*kar(?:o|e|ein|iye(?:\s*ga)?)?"
)

# Pre-compiled message scam patterns grouped by scam category (English, Hinglish & Hindi).
MESSAGE_RULES = (
    {
        "name": "Fake KYC or bank account scam",
        "score": 30,
        "reason": "Message mentions urgent KYC, PAN, Aadhaar, or bank account verification/suspension.",
        "patterns": (
            re.compile(r"\b(?:re-?kyc|kyc|know your customer)\b", re.IGNORECASE),
            re.compile(
                r"\b(?:pan\s*card|aadhaar|aadhar)\b.{0,40}\b(?:update|verify|link|suspend|block|kare|karo)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:account|card|wallet|sim|khata|bank\s+khata)\b.{0,35}\b(?:blocked|suspended|frozen|deactivated|closed|band|block\s+ho)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:kyc|pan|aadhaar?)\b.{0,35}\b(?:update\s*kar[eo]?|karein|karwaye|band|pending|expire)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi patterns (avoid \b around combining vowel signs)
            re.compile(r"केवाईसी"),
            re.compile(r"(?:बैंक\s*)?(?:खाता|अकाउंट).{0,25}(?:बंद|ब्लॉक|निलंबित|फ्रीज)"),
            re.compile(r"(?:पैन\s*कार्ड|आधार).{0,30}(?:अपडेट|लिंक|सत्यापित|वेरीफाई|बंद)"),
        ),
    },
    {
        "name": "Lottery or prize scam",
        "score": 30,
        "reason": "Message claims you won a lottery, prize, jackpot, or free cash reward.",
        "patterns": (
            re.compile(r"\b(?:lottery|jackpot|lucky\s+winner|mega\s+draw)\b", re.IGNORECASE),
            re.compile(
                r"\b(?:congratulations|winner|won)\b.{0,45}\b(?:prize|reward|cash|gift|iphone|car|crore|lakh|\$\s*\d+)\b",
                re.IGNORECASE,
            ),
            re.compile(r"\bclaim\s+your\s+(?:prize|reward|winnings|bonus)\b", re.IGNORECASE),
            re.compile(
                r"\b(?:lottery|inam|inaam|prize|cashback)\b.{0,35}\b(?:jeet[aei]?|mila|nikla|claim|winner)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:badhai\s*ho|mubarak)\b.{0,45}\b(?:jeet|inam|inaam|prize|lakh|crore)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(r"(?:लॉटरी|इनाम|पुरस्कार|कैशबैक).{0,40}(?:जीता|जीते|मिला|निकला|क्लेम)"),
            re.compile(r"बधाई\s*हो.{0,45}(?:जीता|जीते|इनाम|लॉटरी|लाख|करोड़)"),
        ),
    },
    {
        "name": "Fake job offer scam",
        "score": 30,
        "reason": "Message promotes suspicious easy-money job offers, daily earnings, or upfront fees.",
        "patterns": (
            re.compile(
                r"\b(?:part[- ]time\s+job|work\s+from\s+home|online\s+task|data\s+entry\s+job)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:earn|income|salary)\b.{0,30}\b(?:daily|per\s+day|weekly|guaranteed|no\s+interview)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:registration\s+fee|joining\s+fee|training\s+fee|security\s+deposit)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:ghar\s+baithe|online\s+kaam|online\s+task|part[- ]time\s+job)\b.{0,45}\b(?:kama[oy]e?n?|kamai|earn|rupaye|rs\.?\s*\d+|daily|mahine)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:naukri|job)\b.{0,35}\b(?:registration\s*fee|joining\s*fee|paise\s*jama|bina\s+interview)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(r"घर\s*बैठे.{0,40}(?:कमाएं|कमायें|कमाओ|कमाई|रुपये|हजार|लाख)"),
            re.compile(r"(?:पार्ट\s*टाइम\s*जॉब|नौकरी|ऑनलाइन\s*काम).{0,40}(?:कमाएं|फीस|रजिस्ट्रेशन|गारंटी)"),
        ),
    },
    {
        "name": "Parcel delivery scam",
        "score": 30,
        "reason": "Message mimics a courier/parcel alert asking for customs fees, address updates, or redelivery.",
        "patterns": (
            re.compile(
                r"\b(?:parcel|package|courier|shipment|delivery)\b.{0,45}\b(?:held|stopped|failed|undelivered|customs|fee|charge|reschedule|incomplete\s+address|ruka|at[ak]a|wapas|cancel)\b",
                re.IGNORECASE,
            ),
            re.compile(r"\bcustoms\s+(?:clearance\s+)?fee\b", re.IGNORECASE),
            # Devanagari Hindi
            re.compile(r"(?:पार्सल|कूरियर|पैकेज|डिलीवरी).{0,45}(?:रुका|अटका|कस्टम|शुल्क|फीस|पता\s*(?:अपडेट|गलत)|वापस|रद्द)"),
        ),
    },
    {
        "name": "Electricity disconnection scam",
        "score": 30,
        "reason": "Message threatens electricity/power disconnection or demands urgent meter/bill verification.",
        "patterns": (
            re.compile(
                r"\b(?:electricity|power|meter)\b.{0,45}\b(?:disconnect|disconnected|cut\s*off|suspended|bill\s*(?:overdue|unpaid|update))\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:bijli|electricity|light|meter)\b.{0,45}\b(?:kat\s*jayeg[ia]|kaat\s*di\s*jayegi|band\s*ho\s*jayeg[ia]|disconnect|bill\s*(?:update|pending|baki|jama))\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(r"(?:बिजली|लाइट|मीटर).{0,45}(?:कट\s*जाएगी|काट\s*दी\s*जाएगी|कनेक्शन\s*(?:काट|बंद)|बिल\s*(?:अपडेट|बकाया|जमा))"),
        ),
    },
    {
        "name": "Urgent payment or action pressure",
        "score": 30,
        "reason": "Message uses urgency, threats, or pressure to force an immediate payment or action.",
        "exclude_patterns": (
            re.compile(
                r"\b(?:never|do\s+not|don't)\s+(?:pay|transfer|share|click|send)\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:mat|na|nahi)\s+(?:pay|transfer|bhugtan|share|click|verify|{_HINGLISH_MSG_VERBS})\b",
                re.IGNORECASE,
            ),
            re.compile(r"(?:साझा\s*न|शेयर\s*न|मत\s*बता|न\s*बता|मत\s*भेज)"),
        ),
        "patterns": (
            re.compile(
                r"\b(?:urgent|urgently|immediately|act\s+now|within\s+\d+\s+hours?|last\s+warning|final\s+notice)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:pay\s+now|pay\s+.{0,20}fee|overdue|penalty|legal\s+action|arrest\s+warrant|processing\s+fee|gift\s+card)\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:turant|abhi|jaldi|aaj\s+hi|fauran)\b.{{0,40}}\b(?:pay|bhugtan|paise\s*bhej|transfer|update|jama|link|verify|click|share|{_HINGLISH_MSG_VERBS})\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:aaj\s+last\s+date|aakhri\s+mauka|jurmana|kanooni\s+karwai)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(r"(?:तुरंत|अभी|फौरन|आज\s*ही).{0,40}(?:भुगतान|पे\s*करें|पैसे\s*भेजें|जमा\s*करें|अपडेट\s*करें)"),
            re.compile(r"(?:अंतिम\s*चेतावनी|कानूनी\s*कार्रवाई|जुर्माना)"),
        ),
    },
    {
        "name": "OTP or password request",
        "score": 30,
        "reason": "Message asks to share, send, or enter an OTP, password, PIN, or CVV.",
        "exclude_patterns": (
            re.compile(r"\b(?:never|do\s+not|don't)\s+share\b", re.IGNORECASE),
            re.compile(
                rf"\b(?:mat|na|nahi)\s+(?:{_HINGLISH_MSG_VERBS}|share)\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:share|sajha|{_HINGLISH_MSG_VERBS})\s+(?:mat|na|nahi)\b",
                re.IGNORECASE,
            ),
            re.compile(r"(?:साझा\s*न|शेयर\s*न|न\s*बता|किसी\s*को\s*न|(?:^|[\s,])(?:मत|न)\s*बता)"),
        ),
        "patterns": (
            re.compile(
                r"(?<!never\s)(?<!do not\s)(?<!don't\s)\b(?:share|send|provide|tell|give|enter|confirm|verify)\b.{0,25}\b(?:otp|one[- ]time\s+password|password|pin|cvv|passcode)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:otp|one[- ]time\s+password|password|cvv|passcode)\b.{0,25}\b(?:required|expire|expiring|immediately)\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:otp|(?<!postal\s)pin(?!\s*code)|cvv|password|passcode)\b.{{0,30}}\b(?:{_HINGLISH_MSG_VERBS})\b",
                re.IGNORECASE,
            ),
            re.compile(
                rf"\b(?:{_HINGLISH_MSG_VERBS})\b.{{0,25}}\b(?:otp|(?<!postal\s)pin(?!\s*code)|cvv|password|passcode)\b",
                re.IGNORECASE,
            ),
            # Devanagari Hindi
            re.compile(r"(?:ओटीपी|पासवर्ड|पिन|सीवीवी).{0,35}(?:बताएं|बताओ|बताइए|भेजें|भेजो|साझा\s*करें|शेयर\s*करें|डालें|लिखें|दें)"),
            re.compile(r"(?:अपना|आपका).{0,15}(?:ओटीपी|पासवर्ड|पिन|सीवीवी).{0,25}(?:तुरंत|अभी)"),
        ),
    },
)


def _get_risk_level(score: int) -> str:
    """Convert a 0-100 risk score into Safe, Suspicious, or Dangerous."""
    if score <= 29:
        return "Safe"
    if score <= 59:
        return "Suspicious"
    return "Dangerous"


def _score_to_severity(points: int) -> str:
    """Map an individual rule's score contribution to a severity label."""
    if points >= 35:
        return "Critical"
    if points >= 25:
        return "High"
    if points >= 15:
        return "Medium"
    return "Low"


def _redact_url_for_reason(raw_url: str) -> str:
    """Redact userinfo passwords and query values when mentioning a URL in messages/reports."""
    stripped = raw_url.strip()
    has_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", stripped))
    parse_target = stripped if has_scheme else f"http://{stripped}"
    try:
        parsed = urlsplit(parse_target)
    except ValueError:
        return "[malformed URL]"

    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, host_part = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user_only = userinfo.split(":", 1)[0]
            netloc = f"{user_only}:[redacted]@{host_part}"
        else:
            netloc = f"{userinfo}@{host_part}"

    redacted_query = ""
    if parsed.query:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        redacted_query = (
            "&".join(f"{k}=[redacted]" for k, _ in pairs) if pairs else "[redacted]"
        )
    redacted_fragment = "[redacted]" if parsed.fragment else ""
    rebuilt = urlunsplit(
        (
            parsed.scheme if has_scheme else "",
            netloc,
            parsed.path,
            redacted_query,
            redacted_fragment,
        )
    )
    if not has_scheme and rebuilt.startswith("//"):
        rebuilt = rebuilt[2:]
    return rebuilt


def _is_shortener_domain(hostname: str) -> bool:
    """Return True if hostname matches a known URL shortener domain."""
    clean_host = hostname.lower().rstrip(".")
    return any(
        clean_host == shortener or clean_host.endswith("." + shortener)
        for shortener in URL_SHORTENERS
    )


def _classify_ip_hostname(hostname: str) -> tuple[bool, str | None]:
    """Return (True, version_label) if hostname is an IPv4, IPv6, or obfuscated IP."""
    if not hostname:
        return False, None

    candidate = hostname.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(candidate)
        return True, f"IPv{ip_obj.version}"
    except ValueError:
        pass

    # Catch obfuscated single-integer IPv4 addresses (e.g. http://2130706433)
    # or hex-encoded IPv4 octets (e.g. http://0x7f.0.0.1).
    if re.fullmatch(r"\d+", candidate):
        return True, "Obfuscated IP"
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)(?:\.(?:0x[0-9a-fA-F]+|\d+)){3}", candidate):
        return True, "Obfuscated IP"

    return False, None


def _is_ip_hostname(hostname: str) -> bool:
    """Return True if the hostname is an IPv4, IPv6, or obfuscated integer IP."""
    is_ip, _ = _classify_ip_hostname(hostname)
    return is_ip


def _split_domain_parts(hostname: str) -> tuple[str, str, list[str]]:
    """
    Split a domain hostname into (subdomain, root_domain, subdomain_labels),
    supporting common two-level suffixes like .co.uk and .gov.in statically.
    """
    labels = [label for label in hostname.rstrip(".").split(".") if label]
    if not labels:
        return "", "", []

    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_TLDS:
        root_domain = ".".join(labels[-3:])
        subdomain_labels = labels[:-3]
    elif len(labels) >= 2:
        root_domain = ".".join(labels[-2:])
        subdomain_labels = labels[:-2]
    else:
        root_domain = labels[0]
        subdomain_labels = []

    return ".".join(subdomain_labels), root_domain, subdomain_labels


def _inspect_punycode_and_unicode(hostname: str) -> tuple[bool, bool, str | None, bool]:
    """
    Safely inspect a hostname for Punycode ('xn--') or non-ASCII Unicode labels.

    Returns:
        (has_punycode, has_unicode, decoded_representation, is_invalid_punycode)
    """
    if not hostname:
        return False, False, None, False

    labels = [label for label in hostname.split(".") if label]
    has_punycode = any(label.startswith("xn--") for label in labels)
    has_unicode = any(ord(ch) > 127 for ch in hostname)

    if has_punycode:
        decoded_labels: list[str] = []
        for label in labels:
            if label.startswith("xn--"):
                try:
                    decoded_labels.append(label.encode("ascii").decode("idna"))
                except UnicodeError:
                    return True, has_unicode, None, True
            else:
                decoded_labels.append(label)
        return True, has_unicode, ".".join(decoded_labels), False

    if has_unicode:
        try:
            ascii_idna = hostname.encode("idna").decode("ascii")
            return False, True, ascii_idna, False
        except UnicodeError:
            return False, True, None, True

    return False, False, None, False


def _extract_suspicious_param_names(query: str) -> list[str]:
    """Extract suspicious query parameter names while strictly omitting values."""
    if not query:
        return []

    flagged: list[str] = []
    seen: set[str] = set()
    for name, _value in parse_qsl(query, keep_blank_values=True):
        clean_name = name.strip().lower()
        if clean_name and clean_name not in seen:
            if clean_name in SUSPICIOUS_PARAM_NAMES or any(
                kw in clean_name for kw in ("pass", "token", "otp", "redirect", "login", "auth")
            ):
                seen.add(clean_name)
                flagged.append(clean_name)
    return flagged


def _build_url_safety_tips(risk_score: int, reasons: list[str]) -> list[str]:
    """Generate beginner-friendly safety tips for a URL analysis result."""
    tips: list[str] = []

    if risk_score >= 60:
        tips.append("Do not open this link or enter any passwords, OTPs, or payment details.")
        tips.append("If this link claims to be from a known company, visit their official website directly by typing it yourself.")
    elif risk_score >= 30:
        tips.append("Treat this link with caution and verify who sent it before clicking.")
        tips.append("Avoid entering personal information or login credentials on this page.")
    else:
        tips.append(
            "No obvious rule-based red flags were found, but this does NOT guarantee the URL is safe."
        )
        tips.append(
            "Always check the exact domain spelling and trust of the sender before signing in or sharing sensitive data."
        )

    joined_reasons = " ".join(reasons).lower()
    if "shortened" in joined_reasons:
        tips.append("Shortened links hide the true destination; confirm where it leads using a trusted preview tool or ask the sender.")
    if "http instead of https" in joined_reasons:
        tips.append("Never submit passwords or card numbers on an unencrypted HTTP page.")
    if "punycode" in joined_reasons or "non-ascii" in joined_reasons:
        tips.append("Attackers use look-alike international characters to impersonate famous brands; inspect the domain very carefully.")

    return tips


def _build_message_safety_tips(risk_score: int, reasons: list[str]) -> list[str]:
    """Generate beginner-friendly safety tips for a message analysis result."""
    tips: list[str] = []

    if risk_score >= 60:
        tips.append("This message shows strong scam indicators. Do not reply, click links, or send money.")
        tips.append("Block and report the sender through your messaging app or carrier.")
    elif risk_score >= 30:
        tips.append("Be cautious: verify this message through an official app, website, or customer care number.")
        tips.append("Never act quickly under pressure or deadlines in an unexpected message.")
    else:
        tips.append(
            "No common scam patterns were triggered, but that does NOT guarantee the message is legitimate."
        )
        tips.append(
            "Stay alert for unexpected requests for money, personal details, or unfamiliar links."
        )

    joined_reasons = " ".join(reasons).lower()
    if "otp" in joined_reasons or "password" in joined_reasons:
        tips.append("Legitimate banks and services never ask you to share your OTP, PIN, CVV, or password.")
    if "kyc" in joined_reasons:
        tips.append("Only complete KYC updates inside your bank's official mobile app or verified branch.")
    if "shortened" in joined_reasons or "embedded link" in joined_reasons:
        tips.append("Do not tap links in unsolicited messages; open the official service website manually.")

    return tips


def analyze_url(url: str, include_details: bool = False) -> dict:
    """
    Analyze a URL using static phishing heuristics without visiting it.

    Returns a dictionary with:
    - risk_score (0-100)
    - risk_level ("Safe", "Suspicious", "Dangerous")
    - detected_reasons (list of human-readable findings)
    - safety_tips (list of actionable recommendations)
    - analyzed_type ("url")
    And when include_details=True, also includes:
    - url_breakdown (structured protocol, domain, IP, Punycode, parameter,
      and plain-language indicator explanations with query values redacted)
    """
    empty_breakdown = {
        "protocol": "missing",
        "hostname": "",
        "subdomain": "",
        "root_domain": "",
        "port": None,
        "path": "",
        "url_length": 0,
        "is_ip_address": False,
        "ip_version": None,
        "is_punycode": False,
        "punycode_decoded": None,
        "suspicious_characters": [],
        "suspicious_params": [],
        "indicator_explanations": [],
    }

    if not isinstance(url, str):
        result = {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": ["Invalid input: URL must be text."],
            "safety_tips": ["Provide a valid URL string to analyze."],
            "analyzed_type": "url",
        }
        if include_details:
            result["url_breakdown"] = empty_breakdown
        return result

    cleaned_url = url.strip()
    if not cleaned_url:
        result = {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": [],
            "safety_tips": ["Please enter a non-empty URL to analyze."],
            "analyzed_type": "url",
        }
        if include_details:
            result["url_breakdown"] = empty_breakdown
        return result

    score = 0
    reasons: list[str] = []
    suspicious_characters: list[str] = []
    indicator_explanations: list[dict[str, str]] = []
    indicator_details: list[dict] = []

    def _add_indicator(
        reason_text: str,
        indicator_name: str,
        explanation: str,
        points: int = 0,
    ) -> None:
        reasons.append(reason_text)
        indicator_explanations.append(
            {"indicator": indicator_name, "explanation": explanation}
        )
        indicator_details.append(
            {
                "indicator": indicator_name,
                "severity": _score_to_severity(points),
                "score_contribution": points,
                "explanation": explanation,
            }
        )

    # Rule: Unusually long URLs (checked before truncating untrusted input).
    url_length = len(cleaned_url)
    if url_length > VERY_LONG_URL_LENGTH:
        score += 15
        _add_indicator(
            f"URL is unusually long ({url_length} characters), which can hide malicious parameters.",
            "Unusually Long URL",
            f"This link has {url_length} characters. Phishing links often add long strings to hide the real destination domain on smaller screens.",
            15,
        )
    elif url_length > MODERATE_LONG_URL_LENGTH:
        score += 10
        _add_indicator(
            f"URL is longer than typical links ({url_length} characters).",
            "Long URL Length",
            f"This link has {url_length} characters, which is longer than standard homepages and warrants closer inspection.",
            10,
        )

    # Truncate overly long untrusted input before parsing/regex checks.
    safe_url = cleaned_url[:MAX_URL_LENGTH]

    # Rule: Detect whitespace or control characters inside a URL.
    if re.search(r"[\s\x00-\x1f\x7f]", safe_url):
        score += 15
        suspicious_characters.append("Whitespace or control characters")
        _add_indicator(
            "URL contains whitespace or control characters, which is an unusual URL structure.",
            "Whitespace / Control Characters",
            "Standard web links do not contain spaces or hidden control characters; attackers sometimes use them to confuse URL parsers.",
            15,
        )

    # Inspect scheme safely without modifying the original check logic.
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", safe_url)
    explicit_scheme = scheme_match.group(1).lower() if scheme_match else ""
    protocol_label = explicit_scheme if explicit_scheme else "missing"

    if explicit_scheme in DANGEROUS_SCHEMES:
        score += 60
        _add_indicator(
            f"Uses a dangerous URL scheme ('{explicit_scheme}:') instead of HTTPS.",
            "Dangerous URL Scheme",
            f"The '{explicit_scheme}:' scheme can execute scripts or embed raw data directly instead of opening a standard HTTPS webpage.",
            60,
        )
    elif explicit_scheme == "http":
        score += 15
        _add_indicator(
            "Uses unencrypted HTTP instead of HTTPS.",
            "Unencrypted HTTP",
            "HTTP does not encrypt traffic between your browser and the website, making login credentials and forms unsafe.",
            15,
        )
    elif not explicit_scheme:
        score += 10
        _add_indicator(
            "URL does not explicitly specify HTTPS.",
            "Missing HTTPS Protocol",
            "No 'https://' prefix was provided, so encryption cannot be assumed from the link text alone.",
            10,
        )
    elif explicit_scheme != "https":
        score += 20
        _add_indicator(
            f"Uses an unusual URL scheme ('{explicit_scheme}://') instead of HTTPS.",
            "Non-HTTPS Protocol",
            f"The '{explicit_scheme}://' protocol is uncommon for regular sign-in or public web pages.",
            20,
        )

    # Add a temporary scheme if none was supplied so urlsplit can extract hostname/path.
    parse_target = safe_url if explicit_scheme else f"http://{safe_url}"

    try:
        parsed = urlsplit(parse_target)
        # Accessing port validates numeric port syntax; may raise ValueError.
        port = parsed.port
    except ValueError:
        score += 30
        suspicious_characters.append("Malformed host/port syntax")
        _add_indicator(
            "URL has a malformed structure or invalid port/host format.",
            "Malformed URL Structure",
            "The link could not be parsed cleanly because its host brackets or port number are invalid.",
            30,
        )
        final_score = min(score, 100)
        result = {
            "risk_score": final_score,
            "risk_level": _get_risk_level(final_score),
            "detected_reasons": reasons,
            "safety_tips": _build_url_safety_tips(final_score, reasons),
            "analyzed_type": "url",
        }
        if include_details:
            result["indicator_details"] = indicator_details
            result["url_breakdown"] = {
                **empty_breakdown,
                "protocol": protocol_label,
                "url_length": url_length,
                "suspicious_characters": suspicious_characters,
                "indicator_explanations": indicator_explanations,
            }
        return result

    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc or ""
    path_display = parsed.path or "/"

    # Rule: Detect @ symbols in netloc (hides the real destination host after @).
    if "@" in netloc:
        score += 30
        suspicious_characters.append("'@' symbol in authority/domain section")
        _add_indicator(
            "Contains an '@' symbol in the domain section, which can disguise the real website.",
            "'@' Authority Trick",
            "Browsers ignore text before '@' in a URL's host section and connect to the domain after '@', making 'https://trusted.com@evil.com' go to evil.com.",
            30,
        )

    # Rule: Detect non-standard ports.
    if port is not None and port not in (80, 443):
        score += 10
        suspicious_characters.append(f"Non-standard port (:{port})")
        _add_indicator(
            f"Uses a non-standard port (:{port}), which is uncommon for legitimate websites.",
            "Non-Standard Port",
            f"Most legitimate websites run on standard ports 80 or 443; port :{port} is unusual for public services.",
            10,
        )

    # Rule: Detect multiple slashes inside the URL path or embedded http(s) redirects.
    if "//" in parsed.path:
        score += 10
        suspicious_characters.append("Double slash '//' in path")
        _add_indicator(
            "Contains unusual '//' sequences inside the URL path.",
            "Unusual Path Slashes",
            "Extra '//' sequences in the path can be used to obfuscate URL routing or mimic a separate URL.",
            10,
        )
    if re.search(r"https?://", f"{parsed.path}?{parsed.query}", re.IGNORECASE):
        score += 15
        suspicious_characters.append("Embedded URL in path/query")
        _add_indicator(
            "Embeds another URL inside the path or query string (possible open redirect).",
            "Embedded Redirect URL",
            "Links containing another 'http://' or 'https://' inside the query/path may silently bounce you to a different site.",
            15,
        )

    # Rule: Excessive percent-encoding often used to obfuscate URLs.
    encoded_count = len(re.findall(r"%[0-9a-fA-F]{2}", safe_url))
    if encoded_count >= 5:
        score += 10
        suspicious_characters.append(f"Heavy percent-encoding ({encoded_count} %XX sequences)")
        _add_indicator(
            f"Contains heavy percent-encoding ({encoded_count} encoded sequences) that may obscure the link.",
            "Heavy Percent-Encoding",
            "Many '%XX' hex codes can hide suspicious words or redirect destinations from casual inspection.",
            10,
        )

    is_ip = False
    ip_version: str | None = None
    is_punycode = False
    punycode_decoded: str | None = None
    subdomain = ""
    root_domain = ""

    if hostname:
        # Rule: Detect IP addresses used as hostnames.
        is_ip, ip_version = _classify_ip_hostname(hostname)
        if is_ip:
            score += 35
            _add_indicator(
                f"Uses a raw IP address ({hostname}) instead of a normal domain name.",
                f"Raw {ip_version} Hostname",
                "Legitimate banks and portals use registered domain names rather than raw IP addresses.",
                35,
            )
        else:
            # Rule: Detect known URL shorteners.
            if _is_shortener_domain(hostname):
                score += 35
                _add_indicator(
                    f"Uses a known URL shortener ({hostname}) that hides the final destination.",
                    "URL Shortener",
                    f"'{hostname}' masks the real website address until visited, which attackers exploit in SMS and QR scams.",
                    35,
                )

            # Rule: Detect punycode or non-ASCII homograph domains safely.
            has_punycode, has_unicode, decoded_host, invalid_punycode = _inspect_punycode_and_unicode(hostname)
            is_punycode = has_punycode or has_unicode
            punycode_decoded = decoded_host

            if invalid_punycode:
                score += 30
                suspicious_characters.append("Invalid Punycode ('xn--') encoding")
                _add_indicator(
                    "Uses a Punycode domain ('xn--') with invalid or malformed encoding.",
                    "Invalid Punycode Domain",
                    "This domain uses malformed internationalized 'xn--' encoding, which is suspicious and cannot decode cleanly.",
                    30,
                )
            elif has_punycode:
                score += 30
                _add_indicator(
                    "Uses a Punycode domain ('xn--'), which can disguise look-alike characters.",
                    "Punycode Homograph Domain",
                    f"The 'xn--' label decodes to '{decoded_host}', which can mimic a trusted brand using visually similar characters.",
                    30,
                )
            elif has_unicode:
                score += 30
                suspicious_characters.append("Non-ASCII Unicode characters in domain")
                _add_indicator(
                    "Contains non-ASCII characters in the domain name (possible homograph attack).",
                    "Unicode Homograph Characters",
                    f"Non-ASCII characters in '{hostname}' (Punycode: {decoded_host}) can imitate familiar English letters.",
                    30,
                )

            # Rule: Detect suspicious subdomains using multi-level TLD awareness.
            subdomain, root_domain, subdomain_labels = _split_domain_parts(hostname)
            non_www_subdomains = [
                lbl for idx, lbl in enumerate(subdomain_labels) if not (idx == 0 and lbl == "www")
            ]

            if len(non_www_subdomains) >= 2:
                score += 20
                _add_indicator(
                    f"Has too many subdomains ({len(non_www_subdomains)} subdomain levels), a common phishing tactic.",
                    "Excessive Subdomains",
                    f"Multiple subdomain levels ('{subdomain}') before the root domain ('{root_domain}') are often used to make a fake site look official.",
                    20,
                )

            if subdomain:
                spoof_hits = [
                    kw
                    for kw in (*IMPERSONATED_BRAND_KEYWORDS, "login", "verify", "secure", "update")
                    if kw in subdomain
                ]
                if spoof_hits:
                    score += 15
                    _add_indicator(
                        f"Subdomain contains suspicious or brand-impersonating keyword(s): {', '.join(spoof_hits)}.",
                        "Suspicious Subdomain Keywords",
                        f"Keywords ({', '.join(spoof_hits)}) appear in the subdomain rather than the true root domain '{root_domain}'.",
                        15,
                    )

            # Rule: Excessive hyphens in the hostname.
            if hostname.count("-") >= 4:
                score += 10
                suspicious_characters.append(f"{hostname.count('-')} hyphens in hostname")
                _add_indicator(
                    "Domain name contains an unusually high number of hyphens.",
                    "Excessive Hyphens",
                    "Legitimate brand domains rarely string together four or more hyphens.",
                    10,
                )
    elif explicit_scheme not in DANGEROUS_SCHEMES:
        score += 20
        _add_indicator(
            "URL does not contain a valid hostname.",
            "Missing Hostname",
            "No valid domain name or IP host could be extracted from this input.",
            20,
        )

    # Rule: Detect suspicious words across hostname, path, and query.
    inspectable_text = f"{hostname}{parsed.path}?{parsed.query}".lower()
    matched_words = [word for word in SUSPICIOUS_URL_WORDS if word in inspectable_text]
    if matched_words:
        # 15 points for the first keyword, +5 per additional keyword up to 25 points.
        word_score = min(15 + (len(matched_words) - 1) * 5, 25)
        score += word_score
        _add_indicator(
            f"Contains suspicious keyword(s) in URL: {', '.join(matched_words)}.",
            "Phishing Keywords in URL",
            f"Terms like {', '.join(matched_words)} frequently appear in credential-harvesting or fake reward links.",
            word_score,
        )

    # Extract suspicious query parameter names (strictly omitting sensitive values).
    suspicious_params = _extract_suspicious_param_names(parsed.query)
    if suspicious_params:
        indicator_explanations.append(
            {
                "indicator": "Suspicious Query Parameters",
                "explanation": (
                    f"Parameter name(s) [{', '.join(suspicious_params)}] commonly carry login, OTP, token, or redirect data. Values are redacted for privacy."
                ),
            }
        )

    final_score = min(score, 100)
    result = {
        "risk_score": final_score,
        "risk_level": _get_risk_level(final_score),
        "detected_reasons": reasons,
        "safety_tips": _build_url_safety_tips(final_score, reasons),
        "analyzed_type": "url",
    }

    if include_details:
        result["indicator_details"] = indicator_details
        result["url_breakdown"] = {
            "protocol": protocol_label,
            "hostname": hostname,
            "subdomain": subdomain,
            "root_domain": root_domain,
            "port": port,
            "path": path_display,
            "url_length": url_length,
            "is_ip_address": is_ip,
            "ip_version": ip_version,
            "is_punycode": is_punycode,
            "punycode_decoded": punycode_decoded,
            "suspicious_characters": suspicious_characters,
            "suspicious_params": suspicious_params,
            "indicator_explanations": indicator_explanations,
        }

    return result


def analyze_message(message: str, include_details: bool = False) -> dict:
    """
    Analyze a text/SMS/email/chat message for common scam and phishing patterns.

    Returns a dictionary with:
    - risk_score (0-100)
    - risk_level ("Safe", "Suspicious", "Dangerous")
    - detected_reasons (list of human-readable findings)
    - safety_tips (list of actionable recommendations)
    - analyzed_type ("message")
    And when include_details=True, also includes:
    - indicator_details (list of severity, score_contribution, and explanation)
    """
    if not isinstance(message, str):
        result = {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": ["Invalid input: message must be text."],
            "safety_tips": ["Provide a valid text message to analyze."],
            "analyzed_type": "message",
        }
        if include_details:
            result["indicator_details"] = []
        return result

    cleaned_message = message.strip()
    if not cleaned_message:
        result = {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": [],
            "safety_tips": ["Please enter a non-empty message to analyze."],
            "analyzed_type": "message",
        }
        if include_details:
            result["indicator_details"] = []
        return result

    safe_message = cleaned_message[:MAX_MESSAGE_LENGTH]
    score = 0
    reasons: list[str] = []
    indicator_details: list[dict] = []

    if len(cleaned_message) > MAX_MESSAGE_LENGTH:
        score += 10
        reason_text = "Message is unusually long and was truncated for safe analysis."
        reasons.append(reason_text)
        indicator_details.append(
            {
                "indicator": "Excessive Message Length",
                "severity": _score_to_severity(10),
                "score_contribution": 10,
                "explanation": reason_text,
            }
        )

    # Check each scam category rule (skipping excluded warning phrases).
    for rule in MESSAGE_RULES:
        excludes = rule.get("exclude_patterns", ())
        if excludes and any(pattern.search(safe_message) for pattern in excludes):
            continue
        if any(pattern.search(safe_message) for pattern in rule["patterns"]):
            points = rule["score"]
            score += points
            reasons.append(rule["reason"])
            indicator_details.append(
                {
                    "indicator": rule["name"],
                    "severity": _score_to_severity(points),
                    "score_contribution": points,
                    "explanation": rule["reason"],
                }
            )

    # Extract embedded URLs and shortened links (bounded to first 5 links).
    full_urls = FULL_URL_PATTERN.findall(safe_message)
    bare_shorteners = BARE_SHORTENER_PATTERN.findall(safe_message)

    # Deduplicate links while preserving order.
    extracted_links: list[str] = []
    seen_links: set[str] = set()
    for link in (*full_urls, *bare_shorteners):
        # Strip trailing punctuation often attached in sentences.
        clean_link = link.rstrip(".,!?;:")
        key = clean_link.lower()
        if clean_link and key not in seen_links:
            seen_links.add(key)
            extracted_links.append(clean_link)

    shortener_flagged = False
    risky_link_flagged = False

    for link in extracted_links[:5]:
        link_result = analyze_url(link)
        link_reasons_text = " ".join(link_result["detected_reasons"]).lower()
        safe_link_display = _redact_url_for_reason(link)

        if "url shortener" in link_reasons_text and not shortener_flagged:
            shortener_flagged = True
            score += 30
            reason_text = f"Message contains a suspicious shortened link ({safe_link_display})."
            reasons.append(reason_text)
            indicator_details.append(
                {
                    "indicator": "Embedded Shortened Link",
                    "severity": _score_to_severity(30),
                    "score_contribution": 30,
                    "explanation": reason_text,
                }
            )
        elif link_result["risk_score"] >= 30 and not risky_link_flagged:
            risky_link_flagged = True
            score += 25
            reason_text = (
                f"Message contains a suspicious embedded link ({safe_link_display}) rated {link_result['risk_level']}."
            )
            reasons.append(reason_text)
            indicator_details.append(
                {
                    "indicator": "Suspicious Embedded URL",
                    "severity": _score_to_severity(25),
                    "score_contribution": 25,
                    "explanation": reason_text,
                }
            )

    final_score = min(score, 100)
    result = {
        "risk_score": final_score,
        "risk_level": _get_risk_level(final_score),
        "detected_reasons": reasons,
        "safety_tips": _build_message_safety_tips(final_score, reasons),
        "analyzed_type": "message",
    }
    if include_details:
        result["indicator_details"] = indicator_details
    return result
