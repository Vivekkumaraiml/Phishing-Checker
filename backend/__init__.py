"""Backend package for the SW-16 Phishing Link & Scam Message Checker."""

from backend.detector import analyze_message, analyze_url

__all__ = ["analyze_url", "analyze_message"]
