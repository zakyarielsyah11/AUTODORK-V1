import re

def detect_deface_pattern(content):
    score = 0
    content_lower = content.lower()

    if "<iframe" in content_lower:
        score += 10

    if "hacked by" in content_lower:
        score += 25

    if "owned by" in content_lower:
        score += 20

    if len(content) < 3000:
        score += 5

    title_match = re.search(r'<title>(.*?)</title>', content, re.I | re.S)

    if title_match:
        title = title_match.group(1).lower()

        suspicious = [
            "hacked",
            "owned",
            "anonymous",
            "defaced"
        ]

        for word in suspicious:
            if word in title:
                score += 20

    return score
