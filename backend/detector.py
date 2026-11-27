"""
Rule-based Phishing Link & Scam Message Detection Engine (SW-16).

This module performs static, lexical analysis using Python standard libraries
(`urllib.parse`, `ipaddress`, and `re`). It NEVER opens, visits, fetches,
or executes any submitted URL or message content.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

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

# Pre-compiled message scam patterns grouped by scam category.
MESSAGE_RULES = (
    {
        "name": "Fake KYC update scam",
        "score": 30,
        "reason": "Message mentions urgent KYC, PAN, Aadhaar, or account verification/suspension.",
        "patterns": (
            re.compile(r"\b(?:re-?kyc|kyc|know your customer)\b", re.IGNORECASE),
            re.compile(
                r"\b(?:pan\s*card|aadhaar|aadhar)\b.{0,40}\b(?:update|verify|link|suspend|block)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:account|card|wallet|sim)\b.{0,35}\b(?:blocked|suspended|frozen|deactivated|closed)\b",
                re.IGNORECASE,
            ),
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
        ),
    },
    {
        "name": "Parcel delivery scam",
        "score": 30,
        "reason": "Message mimics a courier/parcel alert asking for customs fees, address updates, or redelivery.",
        "patterns": (
            re.compile(
                r"\b(?:parcel|package|courier|shipment|delivery)\b.{0,45}\b(?:held|stopped|failed|undelivered|customs|fee|charge|reschedule|incomplete\s+address)\b",
                re.IGNORECASE,
            ),
            re.compile(r"\bcustoms\s+(?:clearance\s+)?fee\b", re.IGNORECASE),
        ),
    },
    {
        "name": "Urgent payment or action pressure",
        "score": 30,
        "reason": "Message uses urgency, threats, or pressure to force an immediate payment or action.",
        "patterns": (
            re.compile(
                r"\b(?:urgent|urgently|immediately|act\s+now|within\s+\d+\s+hours?|last\s+warning|final\s+notice)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:pay\s+now|pay\s+.{0,20}fee|overdue|penalty|legal\s+action|arrest\s+warrant|processing\s+fee|gift\s+card)\b",
                re.IGNORECASE,
            ),
        ),
    },
    {
        "name": "OTP or password request",
        "score": 30,
        "reason": "Message asks to share, send, or enter an OTP, password, PIN, or CVV.",
        "patterns": (
            # Avoid matching legitimate warnings such as "never share your OTP".
            re.compile(
                r"(?<!never\s)(?<!do not\s)(?<!don't\s)\b(?:share|send|provide|tell|give|enter|confirm|verify)\b.{0,25}\b(?:otp|one[- ]time\s+password|password|pin|cvv|passcode)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:otp|one[- ]time\s+password|password|cvv|passcode)\b.{0,25}\b(?:required|expire|expiring|immediately)\b",
                re.IGNORECASE,
            ),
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


def _is_shortener_domain(hostname: str) -> bool:
    """Return True if hostname matches a known URL shortener domain."""
    clean_host = hostname.lower().rstrip(".")
    return any(
        clean_host == shortener or clean_host.endswith("." + shortener)
        for shortener in URL_SHORTENERS
    )


def _is_ip_hostname(hostname: str) -> bool:
    """Return True if the hostname is an IPv4, IPv6, or obfuscated integer IP."""
    if not hostname:
        return False

    # Strip brackets from IPv6 hostnames if present.
    candidate = hostname.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        pass

    # Catch obfuscated single-integer IPv4 addresses (e.g. http://2130706433)
    # or hex-encoded IPv4 octets (e.g. http://0x7f.0.0.1).
    if re.fullmatch(r"\d+", candidate):
        return True
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)(?:\.(?:0x[0-9a-fA-F]+|\d+)){3}", candidate):
        return True

    return False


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


def analyze_url(url: str) -> dict:
    """
    Analyze a URL using static phishing heuristics without visiting it.

    Returns a dictionary with:
    - risk_score (0-100)
    - risk_level ("Safe", "Suspicious", "Dangerous")
    - detected_reasons (list of human-readable findings)
    - safety_tips (list of actionable recommendations)
    - analyzed_type ("url")
    """
    if not isinstance(url, str):
        return {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": ["Invalid input: URL must be text."],
            "safety_tips": ["Provide a valid URL string to analyze."],
            "analyzed_type": "url",
        }

    cleaned_url = url.strip()
    if not cleaned_url:
        return {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": [],
            "safety_tips": ["Please enter a non-empty URL to analyze."],
            "analyzed_type": "url",
        }

    score = 0
    reasons: list[str] = []

    # Rule: Unusually long URLs (checked before truncating untrusted input).
    url_length = len(cleaned_url)
    if url_length > VERY_LONG_URL_LENGTH:
        score += 15
        reasons.append(f"URL is unusually long ({url_length} characters), which can hide malicious parameters.")
    elif url_length > MODERATE_LONG_URL_LENGTH:
        score += 10
        reasons.append(f"URL is longer than typical links ({url_length} characters).")

    # Truncate overly long untrusted input before parsing/regex checks.
    safe_url = cleaned_url[:MAX_URL_LENGTH]

    # Rule: Detect whitespace or control characters inside a URL.
    if re.search(r"[\s\x00-\x1f\x7f]", safe_url):
        score += 15
        reasons.append("URL contains whitespace or control characters, which is an unusual URL structure.")

    # Inspect scheme safely without modifying the original check logic.
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", safe_url)
    explicit_scheme = scheme_match.group(1).lower() if scheme_match else ""

    if explicit_scheme in DANGEROUS_SCHEMES:
        score += 60
        reasons.append(f"Uses a dangerous URL scheme ('{explicit_scheme}:') instead of HTTPS.")
    elif explicit_scheme == "http":
        score += 15
        reasons.append("Uses unencrypted HTTP instead of HTTPS.")
    elif not explicit_scheme:
        score += 10
        reasons.append("URL does not explicitly specify HTTPS.")
    elif explicit_scheme != "https":
        score += 20
        reasons.append(f"Uses an unusual URL scheme ('{explicit_scheme}://') instead of HTTPS.")

    # Add a temporary scheme if none was supplied so urlsplit can extract hostname/path.
    parse_target = safe_url if explicit_scheme else f"http://{safe_url}"

    try:
        parsed = urlsplit(parse_target)
        # Accessing port validates numeric port syntax; may raise ValueError.
        port = parsed.port
    except ValueError:
        score += 30
        reasons.append("URL has a malformed structure or invalid port/host format.")
        final_score = min(score, 100)
        return {
            "risk_score": final_score,
            "risk_level": _get_risk_level(final_score),
            "detected_reasons": reasons,
            "safety_tips": _build_url_safety_tips(final_score, reasons),
            "analyzed_type": "url",
        }

    hostname = (parsed.hostname or "").lower()
    netloc = parsed.netloc or ""

    # Rule: Detect @ symbols in netloc (hides the real destination host after @).
    if "@" in netloc:
        score += 30
        reasons.append("Contains an '@' symbol in the domain section, which can disguise the real website.")

    # Rule: Detect non-standard ports.
    if port is not None and port not in (80, 443):
        score += 10
        reasons.append(f"Uses a non-standard port (:{port}), which is uncommon for legitimate websites.")

    # Rule: Detect multiple slashes inside the URL path or embedded http(s) redirects.
    if "//" in parsed.path:
        score += 10
        reasons.append("Contains unusual '//' sequences inside the URL path.")
    if re.search(r"https?://", f"{parsed.path}?{parsed.query}", re.IGNORECASE):
        score += 15
        reasons.append("Embeds another URL inside the path or query string (possible open redirect).")

    # Rule: Excessive percent-encoding often used to obfuscate URLs.
    encoded_count = len(re.findall(r"%[0-9a-fA-F]{2}", safe_url))
    if encoded_count >= 5:
        score += 10
        reasons.append(f"Contains heavy percent-encoding ({encoded_count} encoded sequences) that may obscure the link.")

    if hostname:
        # Rule: Detect IP addresses used as hostnames.
        if _is_ip_hostname(hostname):
            score += 35
            reasons.append(f"Uses a raw IP address ({hostname}) instead of a normal domain name.")
        else:
            # Rule: Detect known URL shorteners.
            if _is_shortener_domain(hostname):
                score += 35
                reasons.append(f"Uses a known URL shortener ({hostname}) that hides the final destination.")

            # Rule: Detect punycode or non-ASCII homograph domains.
            labels = [label for label in hostname.split(".") if label]
            if any(label.startswith("xn--") for label in labels):
                score += 30
                reasons.append("Uses a Punycode domain ('xn--'), which can disguise look-alike characters.")
            elif any(ord(ch) > 127 for ch in hostname):
                score += 30
                reasons.append("Contains non-ASCII characters in the domain name (possible homograph attack).")

            # Rule: Detect suspicious subdomains (excessive depth or brand/auth spoofing).
            trimmed_labels = labels[1:] if labels and labels[0] == "www" else labels
            subdomain_labels = trimmed_labels[:-2] if len(trimmed_labels) > 2 else []
            subdomain_text = ".".join(subdomain_labels)

            if len(trimmed_labels) >= 4:
                score += 20
                reasons.append(
                    f"Has too many subdomains ({len(subdomain_labels)} subdomain levels), a common phishing tactic."
                )

            if subdomain_text:
                spoof_hits = [
                    kw
                    for kw in (*IMPERSONATED_BRAND_KEYWORDS, "login", "verify", "secure", "update")
                    if kw in subdomain_text
                ]
                if spoof_hits:
                    score += 15
                    reasons.append(
                        f"Subdomain contains suspicious or brand-impersonating keyword(s): {', '.join(spoof_hits)}."
                    )

            # Rule: Excessive hyphens in the hostname.
            if hostname.count("-") >= 4:
                score += 10
                reasons.append("Domain name contains an unusually high number of hyphens.")
    elif explicit_scheme not in DANGEROUS_SCHEMES:
        score += 20
        reasons.append("URL does not contain a valid hostname.")

    # Rule: Detect suspicious words across hostname, path, and query.
    inspectable_text = f"{hostname}{parsed.path}?{parsed.query}".lower()
    matched_words = [word for word in SUSPICIOUS_URL_WORDS if word in inspectable_text]
    if matched_words:
        # 15 points for the first keyword, +5 per additional keyword up to 25 points.
        word_score = min(15 + (len(matched_words) - 1) * 5, 25)
        score += word_score
        reasons.append(
            f"Contains suspicious keyword(s) in URL: {', '.join(matched_words)}."
        )

    final_score = min(score, 100)
    return {
        "risk_score": final_score,
        "risk_level": _get_risk_level(final_score),
        "detected_reasons": reasons,
        "safety_tips": _build_url_safety_tips(final_score, reasons),
        "analyzed_type": "url",
    }


def analyze_message(message: str) -> dict:
    """
    Analyze a text/SMS/email/chat message for common scam and phishing patterns.

    Returns a dictionary with:
    - risk_score (0-100)
    - risk_level ("Safe", "Suspicious", "Dangerous")
    - detected_reasons (list of human-readable findings)
    - safety_tips (list of actionable recommendations)
    - analyzed_type ("message")
    """
    if not isinstance(message, str):
        return {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": ["Invalid input: message must be text."],
            "safety_tips": ["Provide a valid text message to analyze."],
            "analyzed_type": "message",
        }

    cleaned_message = message.strip()
    if not cleaned_message:
        return {
            "risk_score": 0,
            "risk_level": "Safe",
            "detected_reasons": [],
            "safety_tips": ["Please enter a non-empty message to analyze."],
            "analyzed_type": "message",
        }

    safe_message = cleaned_message[:MAX_MESSAGE_LENGTH]
    score = 0
    reasons: list[str] = []

    if len(cleaned_message) > MAX_MESSAGE_LENGTH:
        score += 10
        reasons.append("Message is unusually long and was truncated for safe analysis.")

    # Check each scam category rule.
    for rule in MESSAGE_RULES:
        if any(pattern.search(safe_message) for pattern in rule["patterns"]):
            score += rule["score"]
            reasons.append(rule["reason"])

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

        if "url shortener" in link_reasons_text and not shortener_flagged:
            shortener_flagged = True
            score += 30
            reasons.append(f"Message contains a suspicious shortened link ({link}).")
        elif link_result["risk_score"] >= 30 and not risky_link_flagged:
            risky_link_flagged = True
            score += 25
            reasons.append(
                f"Message contains a suspicious embedded link ({link}) rated {link_result['risk_level']}."
            )

    final_score = min(score, 100)
    return {
        "risk_score": final_score,
        "risk_level": _get_risk_level(final_score),
        "detected_reasons": reasons,
        "safety_tips": _build_message_safety_tips(final_score, reasons),
        "analyzed_type": "message",
    }
