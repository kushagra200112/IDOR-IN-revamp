import os, sys, time, requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from colorama import Fore, Back, Style
import hashlib
import re

# COLOURS
red = Fore.RED + Style.BRIGHT
green = Fore.GREEN + Style.BRIGHT
yellow = Fore.YELLOW + Style.BRIGHT
blue = Fore.BLUE + Style.BRIGHT
purple = Fore.MAGENTA + Style.BRIGHT
cyan = Fore.CYAN + Style.BRIGHT
white = Fore.WHITE + Style.BRIGHT
no_colour = Fore.RESET + Back.RESET + Style.RESET_ALL

# SYMBOLS
ask = green + "[" + white + "?" + green + "] " + blue
success = yellow + "[" + white + "√" + yellow + "] " + green
error = blue + "[" + white + "!" + blue + "] " + red
info = yellow + "[" + white + "+" + yellow + "] " + cyan
info2 = green + "[" + white + "•" + green + "] " + purple

# Logo
banner = f"""
{red}      ________  ____  ____     _____   __
{cyan}    /  _/ __ \/ __ \/ __ \   /  _/ | / /
{yellow}  / // / / / / / / /_/ /   / //  |/ / 
{blue}  _/ // /_/ / /_/ / _, _/  _/ // /|  /  
{red} /___/_____/\____/_/ |_|  /___/_/ |_/ 
{blue}A IDOR Vulnerability Scanner Tool For Termux
{red}  Made With L3v By @GManOfficial
{yellow}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

def logo():
    split_banner = banner.split("\n")
    for line in split_banner:
        print(line.center(os.get_terminal_size().columns - 4))

def exit_msg():
    print("\n" + info2 + green + "Thanks for using the smarter IDOR scanner!\n" + no_colour)
    os.system("clear")
    exit(0)

# Configuration
endpoints = [
    "/DVWA/vulnerabilities/idor_custom/index.php"
]
parameters = ["id", "userid", "username", "user"]
headers = {
    "User-Agent": "Mozilla/5.0",
    "Accept": "text/html"
}
test_values = ["1", "2", "3", "4"]
payloads = ["../", "/etc/passwd", "admin"]
http_methods = ["GET", "POST"]

visited_urls = set()
discovered_endpoints = set()

def crawl(url, base_url):
    visited_urls.add(url)
    try:
        response = requests.get(url, headers=headers)
        soup = BeautifulSoup(response.content, "html.parser")
        for link in soup.find_all("a"):
            href = link.get("href")
            if href:
                # Make it absolute
                full_url = urljoin(url, href)
                # Add to discovered endpoints for scanning
                discovered_endpoints.add(full_url)
                # Continue crawling if it's within the same base URL
                if full_url.startswith(base_url) and full_url not in visited_urls:
                    crawl(full_url, base_url)
    except requests.RequestException as e:
        print(error + f"Error crawling {url}: {str(e)}")

def get_baseline_response(url):
    try:
        resp = requests.get(url, headers=headers)
        return resp.text
    except requests.RequestException:
        return ""

def test_request(url, method):
    try:
        response = requests.request(method, url, headers=headers)
        return response.status_code, response.text
    except requests.RequestException as e:
        return None, str(e)

# Remove volatile noise so diffs are meaningful
VOLATILE_PATTERNS = [
    r"\b\d{10,}\b",                      # long timestamps/IDs
    r"\b[a-f0-9]{16,}\b",                # random hex tokens
]

def strip_dynamic(text: str) -> str:
    if not text:
        return ""
    for pat in VOLATILE_PATTERNS:
        text = re.sub(pat, "", text, flags=re.I)
    # collapse whitespace
    return re.sub(r"\s+", " ", text).strip()

OWNERSHIP_MARKERS = [
    r"\b(user(name)?|email|uid|account|owner|profile|order[_-]?id)\b",
]

def has_ownership_markers(text: str) -> bool:
    return any(re.search(p, text, re.I) for p in OWNERSHIP_MARKERS)


def content_hash(content):
    normalized = strip_dynamic(content)
    return hashlib.sha1(normalized.encode("utf-8", errors="ignore")).hexdigest()


def analyze_response(url, method, status_code, response_text, baseline_hash):
    if status_code == 200:
        current_hash = content_hash(response_text)
        if current_hash != baseline_hash:
            if has_ownership_markers(response_text):
                print(success + f"Potential IDOR (meaningful diff + ownership markers): {url} | Method: {method}")
            else:
                print(info + f"Content changed but no ownership markers (review manually): {url}")
        else:
            print(info + f"No meaningful diff (likely no IDOR): {url}")
    else:
        print(error + f"Request failed: {url} | Status: {status_code}")


def main():
    target_url = input(ask + "Enter your target URL: ").strip()
    # remove any trailing slash
    if target_url.endswith("/"):
        target_url = target_url.rstrip("/")
    # Get base directory URL:
    # Example: if target_url is ".../index.php" -> base_dir = ".../"
    if target_url.endswith(".php"):
        base_url = target_url.rsplit("/", 1)[0] + "/"
    else:
        base_url = target_url + "/"
    
    start_url = target_url

    # Crawl initial page
    crawl(start_url, base_url)

    # Combine manual endpoints + discovered
    all_targets = set()
    for ep in endpoints:
        all_targets.add(urljoin(base_url, ep))
    all_targets.update(discovered_endpoints)

    print(info + f"Discovered {len(all_targets)} endpoints to scan.")

    for target in all_targets:
        baseline_content = get_baseline_response(target)
        baseline_hash = content_hash(baseline_content)

        for parameter in parameters:
            for value in test_values + payloads:
                for method in http_methods:
                    param_url = f"{target}?{parameter}={value}"
                    status_code, response_text = test_request(param_url, method)
                    analyze_response(param_url, method, status_code, response_text, baseline_hash)


if __name__ == '__main__':
    try:
        os.system("clear")
        logo()
        main()
    except KeyboardInterrupt:
        exit_msg()
