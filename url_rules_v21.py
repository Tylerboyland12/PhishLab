"""Offline URL checks. Each message can receive one additional review flag."""
import re
from urllib.parse import urlparse

ACTION = re.compile(r"\b(?:verify|confirm|validate|reset|restore|unlock|reactivate|update|log in|sign in|authenticate)\b", re.I)
SENSITIVE = re.compile(r"\b(?:accounts?|passwords?|credentials?|billing|payment|identity|login|banking|card|security|mailbox)\b", re.I)


NEGATED = re.compile(r"\b(?:never|do\s+not|don['’]t)\s+(?:ever\s+)?$", re.I)


def has_request(prose):
    # Only discount a directly negated verb. Other requests still count.
    return any(not NEGATED.search(prose[:m.start()]) for m in ACTION.finditer(prose))


def url_review_reasons(text, links):
    reasons = []
    # Exclude URL wording from the message context check.
    prose = re.sub(r"https?://\S+", " ", text, flags=re.I)
    has_link = False
    for link in links:
        try:
            parsed = urlparse(link)
            if not parsed.hostname:
                continue
            has_link = True
            if parsed.username is not None:
                reasons.append("Link contains user information before the hostname.")
        except ValueError:
            continue
    if has_link and has_request(prose) and SENSITIVE.search(prose):
        reasons.append("Message combines a link with sensitive account or payment language and an action request.")
    return list(dict.fromkeys(reasons))
