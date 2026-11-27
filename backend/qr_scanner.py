"""
Local in-memory QR Code Scanner for PhishGuard (SW-16).

Uses Pillow and OpenCV (`opencv-python-headless`) to validate uploaded images
and decode QR payloads strictly in memory. Never writes uploaded files to disk
permanently and never opens, visits, fetches, or executes extracted URLs.
"""

from __future__ import annotations

import io
import os
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import cv2
import numpy as np
from PIL import Image, UnidentifiedImageError

from backend.detector import analyze_message, analyze_url

MAX_QR_FILE_BYTES = 5 * 1024 * 1024  # 5 MB strict upload limit
MAX_IMAGE_WIDTH = 5000
MAX_IMAGE_HEIGHT = 5000
MAX_IMAGE_PIXELS = 25_000_000

ALLOWED_IMAGE_FORMATS = frozenset({"PNG", "JPEG", "WEBP"})
ALLOWED_EXTENSIONS = frozenset({".png", ".jpg", ".jpeg", ".webp"})

URL_SCHEME_PREFIX_RE = re.compile(
    r"^(?:https?|ftp|javascript|data|vbscript|file):", re.IGNORECASE
)
DOMAIN_LIKE_RE = re.compile(
    r"^(?:www\.|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,12}|(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]+\])(?::\d{1,5})?(?:/.*)?$",
    re.IGNORECASE,
)
EMBEDDED_URL_RE = re.compile(r"https?://[^\s<>\"'\]\)\}]+", re.IGNORECASE)


class QRScanError(ValueError):
    """Raised when an uploaded QR image fails validation or decoding."""


def _is_url_payload(payload: str) -> bool:
    """Return True if the decoded QR text represents a URL rather than ordinary text."""
    text = payload.strip()
    if not text or any(ch.isspace() for ch in text):
        return False
    if URL_SCHEME_PREFIX_RE.match(text):
        return True
    return bool(DOMAIN_LIKE_RE.match(text))


def _redact_url_sensitive_parts(raw_url: str) -> str:
    """
    Redact userinfo passwords and all query parameter values in a URL
    so sensitive tokens, OTPs, or secrets are never returned in plain text.
    """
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
        if pairs:
            redacted_query = "&".join(f"{key}=[redacted]" for key, _ in pairs)
        else:
            redacted_query = "[redacted]"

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


def sanitize_qr_payload_for_display(payload: str, is_url: bool) -> str:
    """Sanitize a decoded QR payload for non-clickable display without leaking secrets."""
    cleaned = payload.strip()[:2048]
    if is_url:
        return _redact_url_sensitive_parts(cleaned)
    # Also redact any embedded HTTP(S) query values inside plain-text QR messages.
    return EMBEDDED_URL_RE.sub(lambda m: _redact_url_sensitive_parts(m.group(0)), cleaned)


def _decode_qr_from_bgr(bgr_img: np.ndarray) -> str:
    """Attempt QR decoding using OpenCV with grayscale/padding/threshold fallbacks."""
    detector = cv2.QRCodeDetector()

    def _try_decode(image: np.ndarray) -> str:
        data, _pts, _ = detector.detectAndDecode(image)
        if data and data.strip():
            return data.strip()
        ok, decoded_info, _multi_pts, _ = detector.detectAndDecodeMulti(image)
        if ok and decoded_info:
            for item in decoded_info:
                if item and item.strip():
                    return item.strip()
        return ""

    # 1. Direct BGR decode
    decoded = _try_decode(bgr_img)
    if decoded:
        return decoded

    # 2. Padded border + grayscale (helps when quiet zone is tight)
    padded = cv2.copyMakeBorder(
        bgr_img, 24, 24, 24, 24, cv2.BORDER_CONSTANT, value=(255, 255, 255)
    )
    gray = cv2.cvtColor(padded, cv2.COLOR_BGR2GRAY)
    decoded = _try_decode(gray)
    if decoded:
        return decoded

    # 3. Upscaled grayscale for small QR images
    h, w = gray.shape[:2]
    if min(h, w) < 600:
        upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
        decoded = _try_decode(upscaled)
        if decoded:
            return decoded

    # 4. Otsu binary threshold for low-contrast images
    _, binary = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    return _try_decode(binary)


def decode_qr_image_bytes(file_bytes: bytes, filename: str = "") -> str:
    """
    Validate image bytes and extract a QR code string strictly in memory.

    Raises:
        QRScanError: if the file is missing, oversized, invalid, unsupported,
                     exceeds dimension limits, or contains no readable QR code.
    """
    if not isinstance(file_bytes, (bytes, bytearray)) or len(file_bytes) == 0:
        raise QRScanError("Uploaded image file is empty.")

    if len(file_bytes) > MAX_QR_FILE_BYTES:
        raise QRScanError("Uploaded file exceeds the 5 MB size limit.")

    if filename:
        _, ext = os.path.splitext(filename.strip().lower())
        if ext and ext not in ALLOWED_EXTENSIONS:
            raise QRScanError(
                "Unsupported file extension. Please upload a PNG, JPG, JPEG, or WEBP image."
            )

    prev_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        # First pass: verify image container integrity, format, and dimensions.
        try:
            with Image.open(io.BytesIO(file_bytes)) as probe_img:
                img_format = (probe_img.format or "").upper()
                if img_format not in ALLOWED_IMAGE_FORMATS:
                    raise QRScanError(
                        "Unsupported image format. Only PNG, JPG, JPEG, and WEBP images are allowed."
                    )
                width, height = probe_img.size
                if width <= 0 or height <= 0 or width > MAX_IMAGE_WIDTH or height > MAX_IMAGE_HEIGHT:
                    raise QRScanError(
                        f"Image dimensions ({width}x{height}) exceed the safe 5000x5000 limit."
                    )
                probe_img.verify()
        except QRScanError:
            raise
        except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
            raise QRScanError("Invalid or corrupted image file.") from exc

        # Second pass: decode pixels into RGB -> OpenCV BGR array.
        try:
            with Image.open(io.BytesIO(file_bytes)) as img:
                rgb_img = img.convert("RGB")
                bgr_img = cv2.cvtColor(np.array(rgb_img), cv2.COLOR_RGB2BGR)
        except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
            raise QRScanError("Could not read pixel data from the uploaded image.") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_max_pixels

    decoded_text = _decode_qr_from_bgr(bgr_img)
    if not decoded_text:
        raise QRScanError("No readable QR code was found in the uploaded image.")

    return decoded_text


def scan_qr_image(file_bytes: bytes, filename: str = "") -> dict:
    """
    Decode a QR image in memory and analyze the extracted URL or text payload.
    Never visits, opens, fetches, or executes extracted URLs.
    """
    decoded_text = decode_qr_image_bytes(file_bytes, filename=filename)
    is_url = _is_url_payload(decoded_text)

    if is_url:
        result = analyze_url(decoded_text, include_details=True)
        payload_type = "url"
    else:
        result = analyze_message(decoded_text, include_details=True)
        payload_type = "text"

    result["source"] = "qr"
    result["qr_payload_type"] = payload_type
    result["extracted_payload"] = sanitize_qr_payload_for_display(
        decoded_text, is_url=is_url
    )
    return result
