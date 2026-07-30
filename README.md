# Scam/Phishing Link Tracker

An OSINT-based CLI tool that analyzes suspicious links and gives a heuristic risk score before you click.

## Features
- WHOIS lookup — flags recently registered domains (common with scam sites)
- DNS resolution check
- Suspicious keyword detection (phishing-style terms)
- Gambling-related keyword detection (common in Filipino scam messages)
- Suspicious TLD detection (.xyz, .vip, .win, .click, etc.)
- Brand impersonation detection
- Typosquatting pattern detection (excessive hyphens/subdomains)
- Risk score (0-100) with LOW / MEDIUM / HIGH rating

## Usage
```
python3 scam_tracker.py
```
Enter a URL or domain when prompted.

## Example
```
Enter URL or domain to analyze: 7788eg.vip/?id=276355562

Domain created: 2026-03-09 (143 days ago)

=== RISK ASSESSMENT ===
Risk Score: 47/100
Risk Level: MEDIUM RISK

Red flags detected:
  [!] Gambling-related terms found: vip
  [!] Domain uses a TLD commonly abused for scams
  [!] Domain is fairly new (143 days old)
```

## Requirements
- Python 3
- `whois` package (`pkg install whois` on Termux)

## ⚠️ Disclaimer
This is a heuristic tool, not definitive proof of a scam. Always verify through official channels before entering credentials or payment information. For educational and defensive/OSINT purposes only.
