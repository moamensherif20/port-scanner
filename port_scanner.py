#!/usr/bin/env python3
"""A simple multithreaded TCP port scanner.

Only scan machines you own or have written permission to scan.
"""

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 139: "netbios", 143: "imap", 443: "https", 445: "smb",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 6379: "redis",
    8080: "http-alt", 8443: "https-alt",
}


def parse_ports(spec):
    """Turn a string like "22,80,8000-8010" into a sorted list of ports."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = (int(p) for p in part.split("-", 1))
            if start > end:
                raise ValueError(f"bad range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError("ports must be between 1 and 65535")
    return sorted(ports)


def grab_banner(sock):
    """Read the first bytes a service sends, if any."""
    try:
        sock.settimeout(0.5)
        data = sock.recv(100)
        return data.decode(errors="replace").strip()
    except OSError:
        return ""


def scan_port(host, port, timeout, banner=False):
    """Return a result dict if the port is open, otherwise None."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((host, port)) != 0:
            return None
        result = {"port": port, "service": COMMON_SERVICES.get(port, "unknown")}
        if banner:
            result["banner"] = grab_banner(sock)
        return result


def scan(host, ports, timeout=0.5, workers=100, banner=False):
    """Scan the ports of one host in parallel and return the open ones."""
    ip = socket.gethostbyname(host)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = pool.map(lambda p: scan_port(ip, p, timeout, banner), ports)
    return [r for r in results if r]


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan TCP ports on a host you are allowed to scan.")
    parser.add_argument("host", help="host name or IP address, e.g. 127.0.0.1")
    parser.add_argument("-p", "--ports", default="1-1024", help='ports, e.g. "22,80,443" or "1-1024"')
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="seconds to wait per port")
    parser.add_argument("-w", "--workers", type=int, default=100, help="number of threads")
    parser.add_argument("-b", "--banner", action="store_true", help="try to read service banners")
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args(argv)

    try:
        ports = parse_ports(args.ports)
        started = time.time()
        open_ports = scan(args.host, ports, args.timeout, args.workers, args.banner)
    except (ValueError, socket.gaierror) as err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps({"host": args.host, "open": open_ports}, indent=2))
    else:
        print(f"Scanned {len(ports)} ports on {args.host} in {time.time() - started:.1f}s")
        if not open_ports:
            print("No open ports found.")
        for r in open_ports:
            line = f"{r['port']:>5}/tcp  open  {r['service']}"
            if r.get("banner"):
                line += f"  {r['banner']}"
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
