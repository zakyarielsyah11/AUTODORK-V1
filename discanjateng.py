import requests
import sys
import re
import html
import concurrent.futures
import urllib3
from datetime import datetime
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from threading import Lock
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.columns import Columns
from rich.progress import (
    Progress,
    BarColumn,
    TextColumn,
    TimeElapsedColumn,
    SpinnerColumn
)
from rich.align import Align

from keywords import KEYWORDS
from scorer import calculate_score
from pattern_detector import detect_deface_pattern
from hidden_detector import detect_hidden_content
from external_link_checker import detect_external_links
from baseline_compare import content_hash
from report_exporter import save_json_report

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

console = Console()

SERPER_API_KEY = "fe7392f9959db87a2e808737161843da6d8c8d14"

HEADERS = {
    "X-API-KEY": SERPER_API_KEY,
    "Content-Type": "application/json"
}

REQUEST_HEADERS = {
    "User-Agent": "Mozilla/5.0"
}

visited = set()
visited_lock = Lock()
print_lock = Lock()

session = requests.Session()

retry = Retry(
    total=3,
    backoff_factor=1,
    status_forcelist=[429, 500, 502, 503, 504]
)

adapter = HTTPAdapter(max_retries=retry)
session.mount("http://", adapter)
session.mount("https://", adapter)

SKIP_EXTENSIONS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".zip", ".rar", ".jpg", ".jpeg", ".png",
    ".gif", ".svg", ".js", ".css"
)


def is_valid_url(url):
    parsed = urlparse(url)
    path = parsed.path.lower()

    for ext in SKIP_EXTENSIONS:
        if path.endswith(ext):
            return False

    return True


def banner():
    title = Panel(
        Align.center(
            "[bold red]DISCANJATENG v3 HYBRID[/bold red]\n"
            "[cyan]Advanced Monitoring Detection Engine Cyber[/cyan]"
        ),
        border_style="red",
        padding=(1, 4)
    )
    console.print(title)


def status_panel(domain):
    left = Panel(
        f"[cyan]Target[/cyan]      {domain}\n"
        f"[cyan]Engine[/cyan]      Hybrid Detection\n"
        f"[cyan]Threads[/cyan]     15",
        title="[bold]SYSTEM[/bold]",
        border_style="cyan"
    )

    right = Panel(
        f"[green]Status[/green]     ACTIVE\n"
        f"[yellow]Started[/yellow]    {datetime.now().strftime('%H:%M:%S')}\n"
        f"[magenta]Mode[/magenta]      SIEM Console",
        title="[bold]RUNTIME[/bold]",
        border_style="green"
    )

    console.print(Columns([left, right], equal=True))


def get_severity(score):
    if score >= 80:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"
    elif score > 0:
        return "LOW"
    return "INFO"


# ============================
# 🔥 CLASSIFIER TAMBAHAN
# ============================
def classify_findings(findings):
    category_map = {}

    for f in findings:
        cat = f["category"]
        kw = f["keyword"]

        if cat not in category_map:
            category_map[cat] = set()

        category_map[cat].add(kw)

    labels = []

    for cat, words in category_map.items():

        sample = ", ".join(list(words)[:2]).upper()

        if cat == "judi":
            labels.append(f"JUDI ({sample})")

        elif cat == "porn":
            labels.append(f"PORN ({sample})")

        elif cat == "penggugur":
            labels.append(f"OBAT ILEGAL ({sample})")

        elif cat == "defacement":
            labels.append("DEFACEMENT (HACKED PAGE)")

        elif cat == "pharma_spam":
            labels.append("PHARMA SPAM")

        elif cat == "scam":
            labels.append("SCAM / FRAUD")

    return labels


def extract_snippet(content, keyword, radius=80):
    match = re.search(re.escape(keyword), content, re.IGNORECASE)
    if match:
        start = max(match.start() - radius, 0)
        end = min(match.end() + radius, len(content))
        return content[start:end].replace("\n", " ").strip()
    return ""


def search_dork(domain, keyword):
    query = f'site:{domain} ("{keyword}" OR inurl:{keyword} OR intitle:"{keyword}")'
    payload = {"q": query, "num": 10}

    try:
        res = session.post(
            "https://google.serper.dev/search",
            headers=HEADERS,
            json=payload,
            timeout=10
        )

        data = res.json()
        links = []

        if "organic" in data:
            for result in data["organic"]:
                link = result.get("link")
                if link and domain in link and is_valid_url(link):
                    links.append(link)

        return list(set(links))

    except:
        return []


def crawl_internal(url, domain):
    found = set()

    try:
        res = session.get(url, headers=REQUEST_HEADERS, timeout=8, verify=False)
        soup = BeautifulSoup(res.text, "html.parser")

        for a in soup.find_all("a", href=True):
            link = urljoin(url, a["href"])

            if domain in link and is_valid_url(link):
                found.add(link)

    except:
        pass

    return found


def scan_url(url, domain):
    try:
        if not is_valid_url(url):
            return None

        with visited_lock:
            if url in visited:
                return None
            visited.add(url)

        res = session.get(
            url,
            headers=REQUEST_HEADERS,
            timeout=10,
            allow_redirects=True,
            verify=False
        )

        content_type = res.headers.get("Content-Type", "").lower()

        if "text/html" not in content_type:
            return None

        content = html.unescape(res.text)
        content_lower = content.lower()

        title_match = re.search(r'<title>(.*?)</title>', content, re.I | re.S)
        title_text = title_match.group(1) if title_match else ""

        combined_content = content + " " + title_text
        combined_lower = combined_content.lower()
        normalized = re.sub(r'[^a-z0-9]', '', combined_lower)

        total_score = 0
        findings = []

        url_lower = url.lower()

        for category, data in KEYWORDS.items():
            weight = data["weight"]

            for word in data["words"]:
                if re.search(r'\b' + re.escape(word.lower()) + r'\b', url_lower):
                    total_score += calculate_score(1, weight)

        for category, data in KEYWORDS.items():
            weight = data["weight"]

            for word in data["words"]:
                word_lower = word.lower()
                word_clean = re.sub(r'[^a-z0-9]', '', word_lower)

                exact_matches = len(re.findall(re.escape(word_lower), combined_lower))
                normalized_matches = normalized.count(word_clean)

                matches = exact_matches + normalized_matches

                if matches > 0:
                    total_score += calculate_score(matches, weight)

                    findings.append({
                        "category": category,
                        "keyword": word,
                        "matches": matches,
                        "source": "content",
                        "snippet": extract_snippet(combined_content, word)
                    })

        total_score += detect_deface_pattern(content)
        total_score += detect_hidden_content(content)
        total_score += detect_external_links(content, domain)

        severity = get_severity(total_score)
        confidence = min(total_score, 100)

        color = {
            "CRITICAL": "red",
            "HIGH": "bright_red",
            "MEDIUM": "yellow",
            "LOW": "green",
            "INFO": "cyan"
        }[severity]

        labels = classify_findings(findings)

        with print_lock:
            console.print(f"[bold bright_white]SCAN[/bold bright_white] [dim]{url}[/dim]")

            for label in labels:
                console.print(f"   [cyan]→ {label}[/cyan]")

            console.print(
                f"   [{color}]{severity:<8}[/{color}] "
                f"[white]score[/white]={total_score:<4} "
                f"[white]confidence[/white]={confidence}%\n"
            )

        return {
            "url": url,
            "score": total_score,
            "severity": severity,
            "confidence": confidence,
            "hash": content_hash(content),
            "findings": findings
        }

    except:
        return None


def main():
    if len(sys.argv) != 2:
        print("Usage: python discanjateng.py domain.com")
        sys.exit()

    domain = sys.argv[1]

    banner()
    status_panel(domain)

    all_urls = set()

    console.print("\n[bold yellow]DORKING INTELLIGENCE[/bold yellow]\n")

    total_keywords = sum(len(KEYWORDS[c]["words"]) for c in KEYWORDS)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TimeElapsedColumn(),
        console=console
    ) as progress:

        task = progress.add_task("Collecting search footprints", total=total_keywords)

        for category in KEYWORDS:
            for word in KEYWORDS[category]["words"]:
                urls = search_dork(domain, word)
                all_urls.update(urls)
                progress.update(task, advance=1)

    console.print("\n[bold yellow]ROOT CRAWLING[/bold yellow]\n")

    for root in [f"https://{domain}", f"http://{domain}"]:
        console.print(f"[cyan]CRAWL[/cyan] {root}")
        all_urls.update(crawl_internal(root, domain))

    console.print(f"\n[green]Indexed URLs : {len(all_urls)}[/green]")

    if len(all_urls) == 0:
        return

    console.print("\n[bold yellow]CONTENT INSPECTION[/bold yellow]\n")

    results = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as executor:
        futures = [executor.submit(scan_url, url, domain) for url in all_urls]

        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result and result["score"] > 0:
                results.append(result)

    results.sort(key=lambda x: x["score"], reverse=True)

    table = Table(title="Detection Summary", expand=True)
    table.add_column("URL")
    table.add_column("Score", justify="center")
    table.add_column("Severity", justify="center")

    for r in results:
        table.add_row(r["url"], str(r["score"]), r["severity"])

    console.print()
    console.print(table)

    save_json_report(results, domain)

    console.print(
        Panel(
            f"[green]JSON saved[/green] result_{domain}.json\n"
            f"[cyan]Finished[/cyan] {datetime.now()}",
            border_style="green"
        )
    )


if __name__ == "__main__":
    main()
