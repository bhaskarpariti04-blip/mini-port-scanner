#!/usr/bin/env python3
"""
Mini Port Scanner (beginner-friendly)
- Multithreaded TCP port scanner with optional banner grabbing
- Outputs JSON or CSV report
- Educational use only: run against hosts you own or have permission to test
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse
import socket
import json
import csv
import time
import sys
from typing import List, Dict, Tuple

DEFAULT_TIMEOUT = 1.0
DEFAULT_THREADS = 50

def check_port(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> Tuple[int, bool, str]:
    """
    Try to connect to host:port. If open, optionally attempt to read a small banner.
    Returns (port, is_open, banner)
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        banner = ""
        try:
            s.settimeout(0.5)
            banner = s.recv(1024).decode(errors="ignore").strip()
        except Exception:
            banner = ""
        finally:
            s.close()
        return (port, True, banner)
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        return (port, False, "")

def scan_ports(host: str, start: int, end: int, threads: int = DEFAULT_THREADS, timeout: float = DEFAULT_TIMEOUT) -> List[Dict]:
    """
    Scans ports in [start, end] on host using a ThreadPoolExecutor and returns list of open ports info.
    Each item: {'port': int, 'banner': str}
    """
    open_ports: List[Dict] = []
    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(check_port, host, p, timeout): p for p in range(start, end + 1)}
        for fut in as_completed(futures):
            port, is_open, banner = fut.result()
            if is_open:
                open_ports.append({"port": port, "banner": banner})
    open_ports.sort(key=lambda x: x["port"])
    return open_ports

def save_json(path: str, data) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)

def save_csv(path: str, host: str, results: List[Dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["host", "port", "banner"])
        for r in results:
            writer.writerow([host, r["port"], r["banner"]])

def parse_args():
    p = argparse.ArgumentParser(description="Mini multithreaded TCP port scanner (educational use only).")
    p.add_argument("--host", required=True, help="Target host (IP or hostname)")
    p.add_argument("--start", type=int, default=1, help="Start port (default: 1)")
    p.add_argument("--end", type=int, default=1024, help="End port (default: 1024)")
    p.add_argument("--threads", type=int, default=DEFAULT_THREADS, help=f"Max worker threads (default: {DEFAULT_THREADS})")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help=f"Connection timeout seconds (default: {DEFAULT_TIMEOUT})")
    p.add_argument("--json", help="Write results to JSON file (e.g., results.json)")
    p.add_argument("--csv", help="Write results to CSV file (e.g., results.csv)")
    p.add_argument("--show-closed", action="store_true", help="Also print closed ports to stdout (verbose)")
    return p.parse_args()

def main():
    args = parse_args()

    # Basic validation
    if args.start < 1 or args.end > 65535 or args.start > args.end:
        print("Invalid port range. Use 1-65535 and start <= end.", file=sys.stderr)
        sys.exit(2)

    print(f"Scanning {args.host} ports {args.start}-{args.end} with {args.threads} threads (timeout {args.timeout}s)...")
    t0 = time.time()
    open_ports = scan_ports(args.host, args.start, args.end, threads=args.threads, timeout=args.timeout)
    t1 = time.time()

    report = {
        "target": args.host,
        "start_port": args.start,
        "end_port": args.end,
        "threads": args.threads,
        "timeout": args.timeout,
        "scan_time_seconds": round(t1 - t0, 2),
        "open_ports": open_ports,
    }

    # Print a short summary
    if open_ports:
        print(f"Found {len(open_ports)} open port(s):")
        for r in open_ports:
            banner_part = f" — banner: {r['banner']}" if r["banner"] else ""
            print(f"  - {r['port']}{banner_part}")
    else:
        print("No open ports found in the given range.")

    if args.show_closed:
        # Optionally print closed ports to give full view (warning: may be long)
        closed = [p for p in range(args.start, args.end + 1) if p not in {r["port"] for r in open_ports}]
        print(f"Closed ports ({len(closed)}):", closed)

    # Save outputs if requested
    if args.json:
        save_json(args.json, report)
        print(f"Wrote JSON report to {args.json}")
    if args.csv:
        save_csv(args.csv, args.host, open_ports)
        print(f"Wrote CSV report to {args.csv}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nScan cancelled by user.", file=sys.stderr)
        sys.exit(1)
