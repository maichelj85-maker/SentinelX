import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "urgent",
    "verify your account",
    "reset your password",
    "suspended",
    "unusual activity",
    "confirm your identity",
    "click here",
    "account locked",
    "payment failed",
    "security alert",
    "immediately",
    "limited time",
    "avoid suspension",
    "enter your password",
    "confirm your password",
    "account will be deleted",
    "winner",
    "claim your prize"
]

SHORTENED_DOMAINS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy"
]

SENSITIVE_TERMS = [
    "password",
    "credit card",
    "bank account",
    "one time password",
    "otp",
    "verification code"
]


def extract_urls(text):
    pattern = r"https?://[^\s<>\"']+"
    return re.findall(pattern, text, re.IGNORECASE)


def analyze_email(sender, subject, body):

    if not sender or not subject or not body:
        raise ValueError(
            "Sender, subject, and message body are required."
        )

    score = 0
    findings = []

    sender = sender.strip()
    content = f"{subject} {body}".lower()

    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    if not re.match(email_pattern, sender):
        score += 20
        findings.append("Invalid sender email format.")

    if any(word in content for word in SUSPICIOUS_KEYWORDS):
        matches = [
            word for word in SUSPICIOUS_KEYWORDS
            if word in content
        ]

        points = min(len(matches) * 10, 40)
        score += points

        findings.append(
            "Suspicious phrases detected: "
            + ", ".join(matches)
        )

    sensitive_matches = [
        word for word in SENSITIVE_TERMS
        if word in content
    ]

    if sensitive_matches:
        score += 20
        findings.append(
            "Sensitive information requested: "
            + ", ".join(sensitive_matches)
        )

    urls = extract_urls(body)

    if urls:
        findings.append(
            f"{len(urls)} URL(s) found in the email."
        )

    for url in urls:

        parsed = urlparse(url)
        hostname = (parsed.hostname or "").lower()

        if parsed.scheme != "https":
            score += 10
            findings.append(
                f"Non-HTTPS link detected: {url}"
            )

        if hostname and re.match(
            r"^\d{1,3}(?:\.\d{1,3}){3}$",
            hostname
        ):
            score += 20
            findings.append(
                f"Link uses an IP address: {url}"
            )

        if hostname in SHORTENED_DOMAINS:
            score += 20
            findings.append(
                f"Shortened URL detected: {url}"
            )

        if len(url) > 100:
            score += 10
            findings.append(
                f"Unusually long URL detected: {url}"
            )

    score = min(score, 100)

    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not findings:
        findings.append(
            "No suspicious indicators detected by local rules."
        )

    return {
        "sender": sender,
        "subject": subject,
        "risk_score": score,
        "risk_level": risk_level,
        "urls": urls,
        "findings": findings,
    }