#!/usr/bin/env python3
import re, os, sys
from colorama import init, Fore, Style
import tldextract
from bs4 import BeautifulSoup

init(autoreset=True)

urgent_keywords = [
    "verify now", "account suspended", "urgent", "click here",
    "login immediately", "verify your account", "failure to do so"
]

def extract_sender_domain(text):
    m = re.search(r'From:\s*.*@([\w\.-]+)', text, re.IGNORECASE)
    return m.group(1).strip() if m else None

def is_suspicious_domain(domain):
    if not domain:
        return False
    if re.search(r'\d', domain):
        return True
    if '-' in domain:
        return True
    ext = tldextract.extract(domain)
    if ext.subdomain and ext.subdomain.lower() != 'www':
        return True
    return False

def find_link_mismatch(text):
    mismatches = []
    if '<a ' in text.lower():
        soup = BeautifulSoup(text, 'html.parser')
        for a in soup.find_all('a'):
            href = a.get('href') or ''
            display = a.get_text(strip=True) or href
            if href and display and display.startswith('http') and display.strip() != href.strip():
                mismatches.append((display, href))
            d1 = re.search(r'https?://([^/\s]+)', display)
            d2 = re.search(r'https?://([^/\s]+)', href)
            if d1 and d2 and d1.group(1) != d2.group(1):
                mismatches.append((display, href))
    links = re.findall(r'https?://[^\s\)]+', text)
    if len(links) >= 2 and links[0].strip() != links[1].strip():
        mismatches.append((links[1].strip(), links[0].strip()))
    return mismatches

def find_urgent_keywords(text):
    found = []
    lower = text.lower()
    for kw in urgent_keywords:
        if kw in lower:
            found.append(kw)
    return found

def score_and_print(filename, issues):
    score = 0
    if issues.get('suspicious_domain'):
        score += 4
    if issues.get('link_mismatch'):
        if issues['link_mismatch']:
            score += 4
    if issues.get('urgent_keywords'):
        score += 3 * len(issues['urgent_keywords']) // max(1, len(urgent_keywords))
    if score > 10:
        score = 10

    print(Fore.CYAN + f"\n--- Scanning {filename} ---" + Style.RESET_ALL)
    if issues.get('suspicious_domain'):
        print(Fore.RED + f"Suspicious sender domain: {issues['suspicious_domain']}" + Style.RESET_ALL)
    if issues.get('link_mismatch'):
        for display, href in issues['link_mismatch']:
            print(Fore.RED + f"Link mismatch: displayed {display} -> actual {href}" + Style.RESET_ALL)
    if issues.get('urgent_keywords'):
        print(Fore.YELLOW + "Urgent keyword(s) detected: " + ", ".join(issues['urgent_keywords']) + Style.RESET_ALL)

    print(f"Risk score: {score}/10 - ", end='')
    if score >= 7:
        print(Fore.RED + "HIGH RISK" + Style.RESET_ALL)
    elif score >= 4:
        print(Fore.YELLOW + "MEDIUM RISK" + Style.RESET_ALL)
    else:
        print(Fore.GREEN + "LOW RISK" + Style.RESET_ALL)

def analyze_file(path):
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()
    issues = {}
    domain = extract_sender_domain(content)
    issues['suspicious_domain'] = domain if is_suspicious_domain(domain) else None
    issues['link_mismatch'] = find_link_mismatch(content)
    issues['urgent_keywords'] = find_urgent_keywords(content)
    score_and_print(os.path.basename(path), issues)

def main():
    if len(sys.argv) < 2:
        print(Fore.RED + "Error: No file or directory provided.\n" + Style.RESET_ALL)
        print("Usage: python detector.py [emails/ or path/to/file]")
        sys.exit(1)

    target = sys.argv[1]

    if os.path.isdir(target):
        files = [f for f in os.listdir(target) if f.lower().endswith(('.txt', '.eml', '.html'))]
        if not files:
            print(Fore.RED + "No valid email files found in the directory." + Style.RESET_ALL)
            sys.exit(1)
        for fname in sorted(files):
            analyze_file(os.path.join(target, fname))

    elif os.path.isfile(target):
        analyze_file(target)
    else:
        print(Fore.RED + f"Error: '{target}' is not a valid file or directory." + Style.RESET_ALL)
        sys.exit(1)

if __name__ == '__main__':
    main()
