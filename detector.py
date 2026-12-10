
import ipaddress
import re
from urllib.parse import urlparse


SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure",
    "account", "password", "banking",
    "signin", "confirm", "wallet"
]


def invalid_result(message):
    return {
        "risk": "INVALID",
        "score": 0,
        "reasons": [message]
    }


def analyze_url(url):

    # Check empty input
    if not url or not url.strip():
        return invalid_result("Please enter a website URL.")

    url = url.strip()

    # Reject spaces inside URLs
    if any(char.isspace() for char in url):
        return invalid_result("URL contains invalid spaces.")

    # Add HTTPS if no scheme is provided
    if "://" not in url:
        url = "https://" + url

    parsed = urlparse(url)

    # Allow only HTTP and HTTPS
    if parsed.scheme.lower() not in ["http", "https"]:
        return invalid_result("Unsupported URL scheme.")

    # Check hostname
    host = parsed.hostname

    if not host:
        return invalid_result("Invalid URL: website address is missing.")

    host = host.lower().rstrip(".")

    if len(host) > 253:
        return invalid_result("Invalid URL: domain name is too long.")

    # Validate port if one is provided
    try:
        parsed.port
    except ValueError:
        return invalid_result("Invalid URL: incorrect port number.")

    # Check domain format
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if not is_ip:

        domain_pattern = r"^[a-z0-9.-]+$"

        if not re.match(domain_pattern, host):
            return invalid_result("Invalid domain name format.")

        if ".." in host or host.startswith(".") or host.endswith("."):
            return invalid_result("Invalid domain name format.")

        labels = host.split(".")

        for label in labels:
            if (
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
            ):
                return invalid_result("Invalid domain name format.")

    # Start risk analysis
    score = 0
    reasons = []

    if parsed.scheme.lower() != "https":
        score += 20
        reasons.append("HTTPS is not used")

    if len(url) > 75:
        score += 10
        reasons.append("Unusually long URL")

    if is_ip:
        score += 30
        reasons.append("Uses an IP address instead of a domain")

    if "@" in url:
        score += 20
        reasons.append("Contains an @ symbol")

    found_words = [
        word for word in SUSPICIOUS_WORDS
        if word in url.lower()
    ]

    if found_words:
        score += min(20, len(found_words) * 5)
        reasons.append(
            "Suspicious keywords: " + ", ".join(found_words)
        )

    if len(host.split(".")) > 4:
        score += 15
        reasons.append("Too many subdomains")

    if "xn--" in host:
        score += 20
        reasons.append("Punycode domain detected")

    score = min(score, 100)

    # Classify risk
    if score >= 50:
        risk = "HIGH"
    elif score >= 25:
        risk = "MEDIUM"
    else:
        risk = "LOW"

    if not reasons:
        reasons.append("No suspicious indicators detected")

    return {
        "risk": risk,
        "score": score,
        "reasons": reasons
    }
