"""Keep V2.1 checks and add one review reason without stacking points."""
import re
from urllib.parse import urlparse
from url_rules_v21 import url_review_reasons as previous_reasons, NEGATED

SENSITIVE = re.compile(r"\b(?:accounts?|passwords?|credentials?|billing|payment|identity|login|banking|card|mailbox)\b", re.I)
PRESSURE = re.compile(
    r"\b(?:urgent|immediately|act now|final (?:warning|notice)|within \d+ hours?|"
    r"locked|suspended|blocked|disabled|unauthorized|unusual activity|expires? today)\b",
    re.I,
)


def url_review_reasons(text, links):
    reasons = previous_reasons(text, links)
    prose = re.sub(r"https?://\S+", " ", text, flags=re.I)
    if not SENSITIVE.search(prose):
        return reasons
    if not any(not NEGATED.search(prose[:m.start()]) for m in PRESSURE.finditer(prose)):
        return reasons
    for link in links:
        try:
            if urlparse(link).hostname:
                reasons.append("Link accompanies sensitive language and urgency or an access warning.")
                break
        except ValueError:
            continue
    return reasons
