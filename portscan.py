#!/usr/bin/env python3
"""
Simple Multi-threaded Port Scanner
For educational/ethical use only - scan only hosts you own or have permission to test.
"""

import socket
import sys
import threading
from datetime import datetime
from queue import Queue

# ANSI colors para presentable sa terminal
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

print_lock = threading.Lock()
open_ports = []

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt"
}

def scan_port(target, port, timeout):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        if result == 0:
            service = COMMON_PORTS.get(port, "unknown")
            with print_lock:
                print(f"{GREEN}[OPEN]{RESET}  Port {BOLD}{port:<6}{RESET} {CYAN}{service}{RESET}")
                open_ports.append((port, service))
        sock.close()
    except socket.error:
        pass

def worker(target, timeout, q):
    while not q.empty():
        port = q.get()
        scan_port(target, port, timeout)
        q.task_done()

def main():
    print(f"{BOLD}{CYAN}=== Simple Port Scanner ==={RESET}")
    target_input = input(f"{YELLOW}Target (IP or hostname): {RESET}").strip()
    port_range = input(f"{YELLOW}Port range (e.g. 1-1024) [default: 1-1024]: {RESET}").strip() or "1-1024"

    try:
        target = socket.gethostbyname(target_input)
    except socket.gaierror:
        print(f"{RED}[ERROR] Could not resolve hostname.{RESET}")
        sys.exit(1)

    try:
        start_port, end_port = map(int, port_range.split("-"))
    except ValueError:
        print(f"{RED}[ERROR] Invalid port range.{RESET}")
        sys.exit(1)

    print(f"\n{BOLD}Scanning target:{RESET} {target}")
    print(f"{BOLD}Port range:{RESET} {start_port}-{end_port}")
    print(f"{BOLD}Started at:{RESET} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    q = Queue()
    for port in range(start_port, end_port + 1):
        q.put(port)

    threads = []
    thread_count = 100
    start_time = datetime.now()

    for _ in range(thread_count):
        t = threading.Thread(target=worker, args=(target, 0.5, q))
        t.daemon = True
        t.start()
        threads.append(t)

    q.join()

    elapsed = (datetime.now() - start_time).total_seconds()
    print(f"\n{BOLD}{CYAN}=== Scan Complete ==={RESET}")
    print(f"{BOLD}Open ports found:{RESET} {len(open_ports)}")
    print(f"{BOLD}Time elapsed:{RESET} {elapsed:.2f} seconds")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{RED}[!] Scan interrupted by user.{RESET}")
        sys.exit(0)
