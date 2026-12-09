import re
import socket
import requests
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure",
    "account", "password", "banking",
    "confirm", "signin", "authentication"
]

SHORTENED_DOMAINS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy"
]


def normalize_url(url):
    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    return url


def scan_url(url):

    url = normalize_url(url)
    parsed = urlparse(url)

    if not parsed.hostname:
        raise ValueError("Invalid URL or missing hostname.")

    hostname = parsed.hostname.lower()

    score = 0
    findings = []

    # ================= HTTPS CHECK =================

    if parsed.scheme.lower() != "https":
        score += 20
        findings.append(
            "Website does not use HTTPS."
        )
    else:
        findings.append(
            "HTTPS is enabled."
        )

    # ================= IP ADDRESS CHECK =================

    try:
        socket.inet_aton(hostname)

        score += 20

        findings.append(
            "URL uses an IP address instead of a domain."
        )

    except OSError:
        pass

    # ================= SUSPICIOUS KEYWORDS =================

    matched_keywords = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in url.lower()
    ]

    if matched_keywords:

        keyword_score = min(
            len(matched_keywords) * 10,
            30
        )

        score += keyword_score

        findings.append(
            "Suspicious keywords detected: "
            + ", ".join(matched_keywords)
        )

    # ================= URL LENGTH =================

    if len(url) > 100:

        score += 10

        findings.append(
            "Unusually long URL."
        )

    # ================= SHORTENED DOMAIN =================

    if hostname in SHORTENED_DOMAINS:

        score += 20

        findings.append(
            "URL uses a shortened domain."
        )

    # ================= DNS RESOLUTION =================

    ip_address = None

    try:

        ip_address = socket.gethostbyname(hostname)

        findings.append(
            f"DNS resolved successfully: {ip_address}"
        )

    except socket.gaierror:

        score += 20

        findings.append(
            "DNS resolution failed."
        )

    # ================= WEBSITE RESPONSE =================

    http_status = None

    try:

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            headers={
                "User-Agent": "SentinelX-Security-Scanner"
            }
        )

        http_status = response.status_code

        findings.append(
            f"Website responded with HTTP {http_status}."
        )

        if len(response.history) > 3:

            score += 10

            findings.append(
                "Multiple redirects detected."
            )

        if response.url != url:

            findings.append(
                f"Website redirected to: {response.url}"
            )

    except requests.RequestException as error:

        findings.append(
            f"Website connection failed: {error}"
        )

    # ================= RISK CALCULATION =================

    score = min(score, 100)

    if score >= 60:

        risk_level = "High"

    elif score >= 30:

        risk_level = "Medium"

    else:

        risk_level = "Low"

    # ================= FINAL RESULT =================

    return {
        "target": url,
        "hostname": hostname,
        "ip_address": ip_address,
        "http_status": http_status,
        "risk_score": score,
        "risk_level": risk_level,
        "findings": findings
    }
if __name__ == "__main__":

    test_url = "http://example.com/login"

    result = scan_url(test_url)

    print("\n===== SENTINELX TEST =====")
    print("URL:", result["target"])
    print("Risk Score:", result["risk_score"])
    print("Risk Level:", result["risk_level"])

    for finding in result["findings"]:
        print("-", finding)