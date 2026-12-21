from url_rules_v22 import url_review_reasons
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse
import ipaddress
from email.parser import HeaderParser


suspicious_keywords = {
    "urgent": 5,
    "password": 10,
    "suspended": 10,
    "verify": 5,
    "immediately": 5,
    "click here": 5,
    "unauthorized": 10,
    "confirm your identity": 15,
    "reset your password": 15,
    "account locked": 10,
    "unusual activity": 10,
    "action required": 5,
    "payment overdue": 10,
    "wire transfer": 15,
    "gift card": 15,
    "banking information": 15,
    "social security number": 15,
    "credit card information": 15
}


# Only standalone imperative clauses. Keep separate warnings and examples intact.
DIRECT = re.compile(
    r"(?:^|[.!?]\s+)(?:please |kindly )?(?:verify|confirm|send|share|enter|provide) "
    r"(?:your |the )?(?:password|verification code|one[- ]time code) "
    r"(?:immediately|now|right away|within [0-9]{1,3} (?:minutes?|hours?))\b"
)

def urgent_request(message):
    # The application separates subject and body with the first newline.
    return any(DIRECT.search(" ".join(part.lower().split()))
               for part in message.split("\n", 1))


def analyze_email(email, sender="", headers=""):
    """Apply PhishLab rules locally without opening links or saving scans."""
    if not email.strip():
        raise ValueError("Please enter an email first.")

    risk_score = 0
    detected_keywords = []
    sender_domain = ""
    sender_warnings = []
    auth_results = {
        "SPF": [],
        "DKIM": [],
        "DMARC": []
    }

    if headers.strip():

        parsed_headers = HeaderParser().parsestr(headers)

        authentication_headers = parsed_headers.get_all(
            "Authentication-Results", []
        )

        for auth_header in authentication_headers:

            matches = re.findall(
                r"(?:^|;)\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)\b",
                auth_header,
                re.IGNORECASE
            )

            for protocol, result in matches:
                auth_results[protocol.upper()].append(
                    result.upper()
                )

    if sender.strip():

        if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", sender.strip()):

            sender_domain = sender.strip().split("@")[1].lower()

            suspicious_domain_words = [
                "secure",
                "verify",
                "login",
                "account",
                "security",
                "update",
                "support"
            ]

            for word in suspicious_domain_words:
                if word in sender_domain:
                    sender_warnings.append(
                        f"Domain contains the word '{word}'"
                    )

        else:
            sender_warnings.append("Invalid email address format.")

    # Demo references only. Compare labels without counting a shared suffix.
    references = ("phishlab.example", "mycompany.example", "securebank.example")
    host = sender_domain.lower().removesuffix(".") if sender_domain else ""
    if host in references:
        sender_warnings = [w for w in sender_warnings if not w.startswith("Domain contains")]
    points = 0
    for ref in sorted(references, key=lambda r: "."+r+"." not in "."+host+"."):
        if not host or host == ref or host.endswith("." + ref):
            continue
        brand, suffix = ref.split(".", 1)
        labels = host.split(".")
        reason = ""
        weight = 25
        if "." + ref + "." in "." + host + ".":
            reason = "the address continues after this domain"
            weight = 35
        elif host.endswith("." + suffix):
            label = labels[-2]
            folded = label.translate(str.maketrans("0135", "oles")).replace("-", "")
            if folded == brand:
                if label.replace("-", "") == brand:
                    reason = "extra hyphens"
                else:
                    reason = "a digit resembles a letter"
                    weight = 30
            elif len(label) == len(brand):
                diff = [i for i,c in enumerate(label) if c != brand[i]]
                if len(diff) == 1:
                    reason = "one letter differs"
                elif len(diff) == 2 and diff[1] == diff[0]+1 and label[diff[0]:diff[1]+1] == brand[diff[0]:diff[1]+1][::-1]:
                    reason = "adjacent letters swapped"
            elif abs(len(label)-len(brand)) == 1:
                short,long = sorted((label,brand),key=len)
                if any(long[:i]+long[i+1:] == short for i in range(len(long))):
                    reason = "one letter added or missing"
        if reason:
            points = weight
            sender_warnings.append(f"Possible lookalike domain for {ref} ({reason}). This adds {points} points. Verify the sender independently.")
            break
    sender_score = 0

    suspicious_word_found = any(
        warning.startswith("Domain contains")
        for warning in sender_warnings
    )

    lookalike_found = any(
        warning.startswith("Possible lookalike domain")
        for warning in sender_warnings
    )

    if suspicious_word_found:
        sender_score += 5

    if lookalike_found:
        sender_score += points

    risk_score += sender_score
    keyword_score = 0

    remaining_text = email.lower()

    sorted_keywords = sorted(
        suspicious_keywords,
        key=len,
        reverse=True
    )

    for keyword in sorted_keywords:

        pattern = r"\b" + re.escape(keyword) + r"\b"

        if re.search(pattern, remaining_text):

            detected_keywords.append(keyword)

            keyword_score += suspicious_keywords[keyword]

            remaining_text = re.sub(
                pattern,
                " ",
                remaining_text
            )

    risk_score += keyword_score

    links = re.findall(r'https?://[^\s]+', email, re.IGNORECASE)
    url_shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "ow.ly",
        "shorturl.at",
        "buff.ly",
        "rebrand.ly",
        "short.example"
    ]

    shortened_links = []

    for link in links:
        try:
            domain = urlparse(link).hostname

            if domain and domain.lower() in url_shorteners:
                shortened_links.append(link)

        except ValueError:
            continue
    ip_links = []
    suspicious_extensions = [
        ".exe",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".scr",
        ".msi",
        ".docm",
        ".xlsm",
        ".hta",
        ".jar",
        ".com",
        ".pif"
    ]

    suspicious_files = []
    email_text = re.sub(
        r'https?://\S+|\S+@\S+',
        '',
        email,
        flags=re.IGNORECASE
    )

    filenames = re.findall(
        r'[\w.-]+\.[a-zA-Z0-9]+',
        email_text
    )

    for filename in filenames:
        if filename.lower().endswith(tuple(suspicious_extensions)):
            if not filename.lower().endswith(".com"):
                suspicious_files.append(filename)

    for link in links:
        try:
            path = urlparse(link).path
            filename = path.split("/")[-1]

            if filename.lower().endswith(tuple(suspicious_extensions)):
                suspicious_files.append(filename)

        except ValueError:
            continue


    for link in links:
        try:
            hostname = urlparse(link).hostname

            if hostname:
                ipaddress.ip_address(hostname)
                ip_links.append(link)

        except ValueError:
            continue

    url_score = 0

    if shortened_links:
        url_score += 10

    if ip_links:
        url_score += 15

    url_reasons = url_review_reasons(email, [link for link in links if link not in shortened_links and link not in ip_links])
    if url_reasons:
        url_score += 30  # Experimental review weight, once per message.
    # Add once, only when the same link combines all three signals.
    from urllib.parse import unquote
    for link in ip_links:
        parsed = urlparse(link)
        segments = unquote(parsed.path).casefold().split("/")
        if parsed.scheme == "http" and set(segments).intersection({"download","login","signin","verify"}):
            url_score += 15
            url_reasons.append("An IP-based HTTP link contains a download, sign-in or verification path. This combination adds 15 points once per email. Verify the destination independently.")
            break
    risk_score += url_score
    file_score = 0

    if suspicious_files:
        file_score += 30

    risk_score += file_score
    auth_score = 0

    if "PASS" not in auth_results["SPF"]:

        if "FAIL" in auth_results["SPF"]:
            auth_score += 10

        elif "SOFTFAIL" in auth_results["SPF"]:
            auth_score += 5

    if "FAIL" in auth_results["DKIM"] and "PASS" not in auth_results["DKIM"]:
        auth_score += 10

    if "FAIL" in auth_results["DMARC"] and "PASS" not in auth_results["DMARC"]:
        auth_score += 20

    risk_score += auth_score

    direct_request = urgent_request(email)
    review_points = max(0, 30 - risk_score) if direct_request else 0
    risk_score = min(risk_score + review_points, 100)

    if risk_score >= 80:
        risk_level = "CRITICAL"
        risk_color = "#EF4444"

    elif risk_score >= 60:
        risk_level = "HIGH"
        risk_color = "#F97316"

    elif risk_score >= 30:
        risk_level = "MEDIUM"
        risk_color = "#EAB308"

    else:
        risk_level = "LOW"
        risk_color = "#22C55E"

    recommendations = []
    if url_reasons:
        recommendations.append("Check the request using a known official site or app.")

    if lookalike_found:
        recommendations.append(
            "Possible impersonation detected. Verify the sender "
            "through a trusted contact method."
        )

    if suspicious_word_found:
        recommendations.append(
            "Review the sender's domain carefully for "
            "misleading wording."
        )

    if shortened_links:
        recommendations.append(
            "Avoid opening shortened URLs because their "
            "final destination may be hidden."
        )

    if ip_links:
        recommendations.append(
            "Avoid opening unexpected IP-based links. "
            "Verify their destination independently."
        )

    if suspicious_files:
        recommendations.append(
            "Do not download or open unexpected files. "
            "Contact your IT security team for investigation."
        )

    if auth_score > 0:
        recommendations.append(
            "Email authentication issues were reported. "
            "Verify the sender independently."
        )

    if "password" in email.lower():
        recommendations.append(
            "Never share your password through email. "
            "Access the official website independently."
        )

    if risk_score >= 60:
        recommendations.append(
            "Report this email to your IT security team "
            "or email provider."
        )

    return {
        "url_reasons": url_reasons,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_color": risk_color,
        "detected_keywords": detected_keywords,
        "keyword_score": keyword_score,
        "review_points": review_points,
        "direct_request": direct_request,
        "sender_domain": sender_domain,
        "sender_warnings": sender_warnings,
        "sender_score": sender_score,
        "auth_results": auth_results,
        "auth_score": auth_score,
        "links": links,
        "shortened_links": shortened_links,
        "ip_links": ip_links,
        "url_score": url_score,
        "suspicious_files": suspicious_files,
        "file_score": file_score,
        "recommendations": recommendations,
    }
