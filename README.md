# Port Scanner

A simple multi-threaded TCP port scanner built in Python, runs on Termux.

## Features
- Multi-threaded scanning for speed (100 threads)
- Colored terminal output
- Common service name detection (SSH, HTTP, FTP, etc.)
- Custom port range input

## Usage
```
python3 portscan.py
```
Enter a target (IP or hostname) and port range when prompted.

## Example
```
Target (IP or hostname): scanme.nmap.org
Port range (e.g. 1-1024) [default: 1-1024]:

[OPEN]  Port 22     SSH
[OPEN]  Port 53     DNS
[OPEN]  Port 80     HTTP

=== Scan Complete ===
Open ports found: 3
```

## ⚠️ Disclaimer
For educational and authorized testing purposes only. Only scan systems you own or have explicit permission to test (e.g. `scanme.nmap.org`, an official Nmap test target). Unauthorized scanning of networks/devices you don't own may be illegal.

## Requirements
- Python 3
