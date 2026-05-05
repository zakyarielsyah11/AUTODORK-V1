import re

def detect_hidden_content(content):
    score = 0

    patterns = [
        r'display\s*:\s*none',
        r'visibility\s*:\s*hidden',
        r'font-size\s*:\s*0',
        r'opacity\s*:\s*0',
        r'height\s*:\s*0',
        r'width\s*:\s*0'
    ]

    for p in patterns:
        if re.search(p, content, re.I):
            score += 10

    return score
