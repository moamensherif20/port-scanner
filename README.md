# Port Scanner

A fast, multithreaded TCP port scanner written in Python, using only the standard library.

> ⚠️ Only scan machines you own or have written permission to scan. Scanning other people's systems can be illegal.

## Features

- Scans single ports, lists and ranges (`22,80,443` or `1-1024`)
- Runs many checks at once with a thread pool
- Names common services (ssh, http, mysql, ...)
- Optional banner grabbing to see what a service says about itself
- Plain text or JSON output

## Usage

```bash
python port_scanner.py 127.0.0.1
python port_scanner.py 192.168.1.10 -p 22,80,443 --banner
python port_scanner.py 192.168.1.10 -p 1-65535 -w 300 --json
```

Example output:

```
Scanned 1024 ports on 127.0.0.1 in 0.3s
   22/tcp  open  ssh  SSH-2.0-OpenSSH_9.6
   80/tcp  open  http
```

## How it works

For each port the scanner tries a full TCP connection (`connect_ex`). If the three-way handshake completes, the port is open. Closed ports answer with a reset, and filtered ports time out. A `ThreadPoolExecutor` runs the checks in parallel, so a full range takes seconds instead of minutes.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Ideas to extend it

- UDP scanning
- Scanning a whole subnet (`192.168.1.0/24`)
- Comparing results with Nmap

## License

MIT
