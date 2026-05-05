from bs4 import BeautifulSoup

def detect_external_links(content, domain):
    soup = BeautifulSoup(content, "html.parser")
    score = 0

    for a in soup.find_all("a", href=True):
        href = a["href"].lower()

        if href.startswith("http") and domain not in href:
            score += 5

    return score
