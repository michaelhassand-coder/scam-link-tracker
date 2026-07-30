#!/usr/bin/env python3
"""
Scam/Phishing Link Tracker (OSINT-based)
For defensive/educational use - analyze suspicious links before clicking.
"""

import socket
import subprocess
import sys
import re
from urllib.parse import urlparse
from datetime import datetime

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
MAGENTA = "\033[95m"
BOLD = "\033[1m"
RESET = "\033[0m"

SUSPICIOUS_KEYWORDS = [
    "verify", "suspended", "login-secure", "account-update", "free-money",
    "claim-prize", "urgent", "confirm-identity", "billing-issue", "gcash",
    "paymaya-verify", "bank-alert", "reward", "bonus-claim", "win-now"
]

GAMBLING_KEYWORDS = [
    "bet", "casino", "slot", "jackpot", "withdraw", "deposit", "jili",
    "pagcor", "spin", "888", "gogo", "vip", "agent", "invite",
    "referral", "cashout", "bigwin", "freespin"
]

SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".club", ".online", ".site", ".click", ".gq", ".tk", ".ml",
    ".vip", ".cc", ".win", ".bet", ".live", ".icu", ".fun", ".cyou", ".buzz", ".sbs"
]

BRAND_KEYWORDS = ["facebook", "google", "paypal", "gcash", "paymaya", "bpi", "bdo",
                   "instagram", "netflix", "amazon", "apple", "microsoft"]

def banner():
    print(f"{BOLD}{MAGENTA}{'='*50}{RESET}")
    print(f"{BOLD}{MAGENTA}   SCAM/PHISHING LINK TRACKER (OSINT){RESET}")
    print(f"{BOLD}{MAGENTA}{'='*50}{RESET}\n")

def normalize_url(raw):
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    return raw

def get_domain(url):
    parsed = urlparse(url)
    return parsed.netloc.split(":")[0]

def check_ip_based(domain):
    ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
    return bool(ip_pattern.match(domain))

def check_suspicious_keywords(url):
    found = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url.lower()]
    return found

def check_gambling_keywords(url):
    found = [kw for kw in GAMBLING_KEYWORDS if kw in url.lower()]
    return found

def check_brand_impersonation(domain):
    """Flag if a brand name appears but isn't the actual official domain."""
    flags = []
    for brand in BRAND_KEYWORDS:
        if brand in domain.lower() and not domain.lower().endswith(f"{brand}.com"):
            flags.append(brand)
    return flags

def check_suspicious_tld(domain):
    return any(domain.lower().endswith(tld) for tld in SUSPICIOUS_TLDS)

def check_excessive_subdomains(domain):
    parts = domain.split(".")
    return len(parts) > 4

def check_hyphens(domain):
    return domain.count("-") >= 2

def dns_lookup(domain):
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        return None

def whois_lookup(domain):
    try:
        result = subprocess.run(
            ["whois", domain], capture_output=True, text=True, timeout=10
        )
        return result.stdout
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None

def extract_creation_date(whois_text):
    if not whois_text:
        return None
    patterns = [
        r"Creation Date:\s*(.+)",
        r"created:\s*(.+)",
        r"Registered on:\s*(.+)",
        r"Registration Date:\s*(.+)",
    ]
    for pat in patterns:
        match = re.search(pat, whois_text, re.IGNORECASE)
        if match:
            return match.group(1).strip()
    return None

def domain_age_days(date_str):
    if not date_str:
        return None
    date_str_clean = date_str.split("T")[0].strip()
    formats = ["%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y"]
    for fmt in formats:
        try:
            created = datetime.strptime(date_str_clean, fmt)
            return (datetime.now() - created).days
        except ValueError:
            continue
    return None

def analyze(raw_input):
    url = normalize_url(raw_input)
    domain = get_domain(url)

    print(f"{BOLD}Target:{RESET} {raw_input}")
    print(f"{BOLD}Parsed domain:{RESET} {domain}\n")

    risk_score = 0
    flags = []

    # 1. IP-based URL
    if check_ip_based(domain):
        risk_score += 25
        flags.append("URL uses raw IP address instead of domain name")

    # 2. Suspicious keywords
    kws = check_suspicious_keywords(url)
    if kws:
        risk_score += 15 * len(kws)
        flags.append(f"Suspicious keywords found: {', '.join(kws)}")

    # 2b. Gambling-related keywords
    gambling_kws = check_gambling_keywords(url)
    if gambling_kws:
        risk_score += 12 * len(gambling_kws)
        flags.append(f"Gambling-related terms found: {', '.join(gambling_kws)}")

    # 3. Brand impersonation
    brand_flags = check_brand_impersonation(domain)
    if brand_flags:
        risk_score += 30
        flags.append(f"Possible brand impersonation: {', '.join(brand_flags)}")

    # 4. Suspicious TLD
    if check_suspicious_tld(domain):
        risk_score += 15
        flags.append("Domain uses a TLD commonly abused for scams (.xyz, .top, .click, etc.)")

    # 5. Excessive subdomains
    if check_excessive_subdomains(domain):
        risk_score += 10
        flags.append("Excessive number of subdomains (obfuscation attempt)")

    # 6. Multiple hyphens
    if check_hyphens(domain):
        risk_score += 10
        flags.append("Multiple hyphens in domain (common typosquatting pattern)")

    # 7. DNS resolution
    print(f"{CYAN}[*] Resolving DNS...{RESET}")
    ip = dns_lookup(domain)
    if ip:
        print(f"{GREEN}    Resolved IP:{RESET} {ip}")
    else:
        print(f"{RED}    Could not resolve domain (may be dead or invalid){RESET}")
        risk_score += 5
        flags.append("Domain does not resolve (dead/invalid)")

    # 8. WHOIS lookup
    print(f"{CYAN}[*] Running WHOIS lookup...{RESET}")
    whois_text = whois_lookup(domain)
    if whois_text:
        created = extract_creation_date(whois_text)
        if created:
            age = domain_age_days(created)
            if age is not None:
                print(f"{GREEN}    Domain created:{RESET} {created} ({age} days ago)")
                if age < 90:
                    risk_score += 30
                    flags.append(f"Domain is very new ({age} days old) - common with scam sites")
                elif age < 180:
                    risk_score += 20
                    flags.append(f"Domain is fairly new ({age} days old)")
                elif age < 365:
                    risk_score += 12
                    flags.append(f"Domain is relatively new ({age} days old)")
            else:
                print(f"{YELLOW}    Creation date found but could not parse:{RESET} {created}")
        else:
            print(f"{YELLOW}    Could not extract creation date from WHOIS{RESET}")
    else:
        print(f"{YELLOW}    WHOIS lookup unavailable (install 'whois' package){RESET}")

    # Final report
    print(f"\n{BOLD}{'='*50}{RESET}")
    print(f"{BOLD}RISK ASSESSMENT{RESET}")
    print(f"{'='*50}")

    risk_score = min(risk_score, 100)
    if risk_score >= 60:
        level = f"{RED}{BOLD}HIGH RISK{RESET}"
    elif risk_score >= 30:
        level = f"{YELLOW}{BOLD}MEDIUM RISK{RESET}"
    else:
        level = f"{GREEN}{BOLD}LOW RISK{RESET}"

    print(f"{BOLD}Risk Score:{RESET} {risk_score}/100")
    print(f"{BOLD}Risk Level:{RESET} {level}\n")

    if flags:
        print(f"{BOLD}Red flags detected:{RESET}")
        for f in flags:
            print(f"  {RED}[!]{RESET} {f}")
    else:
        print(f"{GREEN}No major red flags detected.{RESET}")

    print(f"\n{YELLOW}Note: This is a heuristic tool, not definitive proof.{RESET}")
    print(f"{YELLOW}Always verify through official channels before entering credentials/payment info.{RESET}")

def main():
    banner()
    try:
        raw = input(f"{BOLD}Enter URL or domain to analyze: {RESET}").strip()
        if not raw:
            print(f"{RED}No input provided.{RESET}")
            sys.exit(1)
        print()
        analyze(raw)
    except KeyboardInterrupt:
        print(f"\n{RED}[!] Cancelled by user.{RESET}")
        sys.exit(0)

if __name__ == "__main__":
    main()
