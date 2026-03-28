# Map My Net 🗺️
### Digital Forensic – Network Scanning Tool

> **Comprehensive vulnerability and network reconnaissance tool powered by Nmap, Scapy, and Requests.**

---

## 📌 Resume Entry

```
Projects:
  Map My Net | Digital Forensic – Network Scanning Tool          Python | Nmap | Scapy
  • Built a CLI-based network scanner covering host discovery, port scanning, OS fingerprinting,
    service detection, traceroute, and HTTP/HTTPS analysis across 16 scan modes.
  • Exercised Nmap flags: -sn, -sV, -O, -A, --traceroute, -p, -p- (TCP/UDP/stealth).
  • Applied python-nmap, Scapy (packet crafting / ARP / ICMP), requests (web header audit),
    json (structured report output), and colorama (terminal UI).
  • Implemented input validation to prevent command injection; auto-saves timestamped JSON reports.
```

---

## 🎤 Interview Summary 

> *"Map My Net is a Python-based digital forensic network scanning tool I built that wraps Nmap,
> Scapy, and the Requests library into a single CLI application with 16 scan modes.
> It can discover live hosts on a subnet, identify open ports, detect running services and their
> versions, fingerprint the OS, trace network routes, and audit HTTP/HTTPS security headers —
> all saving structured JSON reports. I also focused on security: all user inputs are validated
> through a whitelist regex to prevent command injection before anything reaches Nmap or Scapy."*

**Key talking points:**
- Nmap flags: `-sn` (host discovery), `-sV` (service version), `-O` (OS detection), `-A` (aggressive), `--traceroute`, `-p` / `-p-` (TCP/UDP port ranges)
- Scapy: used for ARP broadcast scans, ICMP pings, TCP SYN probes, UDP probes, and TTL-decrement traceroute
- Requests: passive HTTP/HTTPS analysis — security header auditing (OWASP baseline), banner grabbing, TLS cert inspection
- JSON: all scan results serialized and saved as timestamped reports
- Security: regex-based input validation prevents injection; no shell=True anywhere in the codebase

---

## 📋 What It Does

Map My Net is a **network reconnaissance and vulnerability surface mapping tool** used in digital forensics and penetration testing contexts. Given a target (IP, hostname, or subnet), it:

| Capability | What it finds |
|---|---|
| Host Discovery | Which machines are alive on a network |
| Port Scanning | Which TCP/UDP ports are open, closed, or filtered |
| Service Detection | What software is running on each port |
| Version Detection | Exact version strings (e.g. Apache 2.4.51, OpenSSH 8.9) |
| OS Fingerprinting | Target's operating system and version |
| Traceroute | Every network hop between you and the target |
| Aggressive Scan | All of the above combined, plus NSE scripts |
| Web Header Audit | Missing OWASP security headers, server banners, page titles |
| TLS Inspection | Certificate subject, issuer, expiry date |
| Packet Crafting | Raw ICMP/TCP/UDP/ARP packet send & receive via Scapy |
| Banner Grabbing | First bytes sent by a service on connect |

---

## 🔧 Tech Stack

```
Language  : Python 3.x
Libraries : python-nmap  →  wraps the nmap binary
            scapy        →  raw packet crafting (Layer 2/3)
            requests     →  HTTP/HTTPS web probing
            json         →  structured output and report saving
            colorama     →  ANSI colour terminal UI (Windows-safe)
External  : Nmap binary  (https://nmap.org)
            Npcap        (https://npcap.com  – Windows raw sockets)
```

---

## 🗂️ Project Structure

```
Project_4_Map_my_net/
│
├── main.py                    ← Entry point: interactive menu + argparse CLI
├── config.py                  ← All constants (ports, timeouts, nmap flags, headers)
├── requirements.txt           ← pip dependencies
│
├── scanner/                   ← Core scanning modules
│   ├── host_discovery.py      ← nmap -sn  +  Scapy ARP broadcast
│   ├── port_scanner.py        ← -sT  -sS  -sU  -p  -p-
│   ├── service_scanner.py     ← -sV  service & version
│   ├── os_detection.py        ← -O   TCP/IP fingerprinting
│   ├── traceroute_scanner.py  ← --traceroute  +  Scapy TTL-decrement
│   ├── aggressive_scanner.py  ← -A  (all-in-one)
│   ├── web_scanner.py         ← requests HTTP/HTTPS header analysis
│   └── packet_crafter.py      ← Scapy: ICMP, SYN, UDP, ARP, banner grab
│
├── utils/
│   ├── validator.py           ← Input validation (blocks injection attacks)
│   ├── logger.py              ← File + console structured logger
│   └── report_generator.py   ← JSON save + coloured console output
│
└── reports/                   ← Auto-saved JSON scan results
    └── scan_YYYYMMDD_HHMMSS.json
```

---

## 🔄 Detailed Flow — How It Works

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          USER LAUNCHES main.py                              │
└─────────────────────────────┬───────────────────────────────────────────────┘
                              │
          ┌───────────────────▼───────────────────┐
          │   Has  -t  and  -s  CLI flags?         │
          └───────────┬───────────────┬────────────┘
                     YES              NO
                      │               │
                      ▼               ▼
           Non-Interactive      Interactive Menu
           _run_non_interactive  interactive_loop()
                      │               │
                      └───────┬───────┘
                              │
          ┌───────────────────▼──────────────────────────┐
          │            INPUT VALIDATION                   │
          │  validator.validate_target()                  │
          │  validator.validate_ports()                   │
          │  • Whitelist regex (RFC-1123 / CIDR)          │
          │  • Port range bounds check (0–65535)          │
          │  • Blocks shell metacharacters                │
          └───────────────────┬──────────────────────────┘
                              │
              ┌───────────────▼───────────────┐
              │      SCAN DISPATCHER           │
              │   (16 scan types available)    │
              └──┬────┬────┬────┬────┬────┬───┘
                 │    │    │    │    │    │
    ┌────────────▼┐ ┌─▼──┐ │  ┌▼──┐ │  ┌▼──────────┐
    │HostDiscovery│ │Port│ │  │Svc│ │  │  Web      │
    │  nmap -sn   │ │Scan│ │  │Ver│ │  │  Scanner  │
    │  Scapy ARP  │ │-sT │ │  │-sV│ │  │ requests  │
    └─────────────┘ │-sS │ │  └───┘ │  └───────────┘
                    │-sU │ │        │
                    │-p- │ │   ┌────▼──────────┐
                    └────┘ │   │  OS Detection │
                           │   │   nmap -O     │
                    ┌──────▼┐  └───────────────┘
                    │Aggres-│
                    │sive -A│  ┌────────────────┐
                    │(all-  │  │  Traceroute    │
                    │in-one)│  │ --traceroute   │
                    └───────┘  │  Scapy TTL     │
                               └────────────────┘
                              │
          ┌───────────────────▼──────────────────────────┐
          │             RESULT PROCESSING                 │
          │                                               │
          │  1. Parse nmap XML output via python-nmap     │
          │  2. Extract: hosts / ports / services /       │
          │     OS matches / traceroute hops /            │
          │     NSE script output                         │
          │  3. Build structured Python dict              │
          └───────────────────┬──────────────────────────┘
                              │
          ┌───────────────────▼──────────────────────────┐
          │             OUTPUT LAYER                      │
          │                                               │
          │  report_generator.py                         │
          │  ├── print_host_discovery()   → console       │
          │  ├── print_port_results()     → console       │
          │  ├── print_service_results()  → console       │
          │  ├── print_os_results()       → console       │
          │  ├── print_traceroute()       → console       │
          │  ├── print_web_results()      → console       │
          │  └── save_json_report()       → reports/*.json│
          └──────────────────────────────────────────────┘
```

---

## 🔍 Scan-by-Scan Breakdown

### 1. Host Discovery  `nmap -sn`
- Sends ICMP echo, TCP SYN to port 443, TCP ACK to port 80, ICMP timestamp
- Returns: IP, hostname, MAC address, vendor, status (up/down)
- No ports are scanned — fastest way to map a subnet

### 2. ARP Scan  `Scapy`
- Sends Ethernet broadcast ARP requests to every address in the CIDR range
- Layer-2 only — works even if ICMP is firewalled
- Returns: IP → MAC mapping of all responding devices

### 3. TCP Connect Scan  `nmap -sT`
- Completes the full TCP 3-way handshake on each port
- Does NOT require administrator privileges
- Returns: port state (open/closed/filtered), service name

### 4. SYN Stealth Scan  `nmap -sS`  *(admin)*
- Sends SYN, waits for SYN-ACK, then sends RST (never completes handshake)
- Harder to detect in server access logs
- Returns: same as TCP connect but without leaving a connection trace

### 5. UDP Scan  `nmap -sU`  *(admin)*
- Sends UDP packets; ICMP port-unreachable = closed, no reply = open|filtered
- Slow but essential — DNS(53), SNMP(161), NTP(123) are UDP
- Returns: UDP port states

### 6. Full Port Scan  `nmap -p-`
- Scans all 65,535 TCP ports
- Finds services on non-standard ports (e.g. SSH on 2222, HTTP on 9090)

### 7. Service & Version  `nmap -sV`
- Probes open ports with protocol-specific payloads
- Returns: product name, version string, CPE (Common Platform Enumeration)
- Example: `443/tcp → nginx 1.24.0`

### 8. OS Detection  `nmap -O`  *(admin)*
- Analyses TCP/IP stack behaviour (TTL, window size, TCP options)
- Returns: OS name, accuracy %, OS family, vendor
- Example: `Linux 5.15.x [accuracy: 95%]`

### 9. Traceroute  `nmap --traceroute` + `Scapy TTL`
- Nmap: appended to any scan, traces route using decreasing TTL probes
- Scapy: manual TTL-decrement using TCP SYN packets
- Returns: each hop's IP, hostname, round-trip time

### 10. Aggressive Scan  `nmap -A`
- Combines: `-sV` + `-O` + `-sC` (default NSE scripts) + `--traceroute`
- NSE scripts include: http-title, ssl-cert, ssh-hostkey, smb-os-discovery, etc.
- Most complete single-command scan

### 11. Web Service Scan  `requests`
- Probes ports 80, 443, 8080, 8443, 8000, 8888, 5000, 3000
- Checks OWASP security headers:
  - ✓ Present: `Strict-Transport-Security`, `X-Frame-Options`, `CSP`, etc.
  - ✗ Missing: flagged as vulnerability
- Extracts: status code, page title, server banner, redirect chain, TLS cert

### 12. ICMP Ping  `Scapy`
- Sends crafted ICMP Echo-Request packets (like `ping` but via raw socket)
- Returns: RTT per packet, packet loss %, min/max/avg times

### 13. TCP SYN Probe  `Scapy`
- Sends a single SYN to one port
- SYN-ACK → open | RST → closed | no reply → filtered
- Sends RST to cleanly reset the half-open connection

### 14. UDP Probe  `Scapy`
- Raw UDP datagram to a single port
- ICMP Type 3 (unreachable) → closed | no reply → open|filtered

### 15. Banner Grab  `socket`
- Raw TCP connection; sends `HEAD / HTTP/1.0`
- Reads first 1 KB returned by the service
- Reveals: web server type, FTP welcome, SSH version, SMTP banner

### 16. Comprehensive Scan
- Runs scans 1, 7, 8, 9, 10, 11 sequentially on one target
- Merges all results into a single master JSON report

---

## 📊 What the Results Look Like

### Console Output Example
```
────────────────────────────────────────────────────────────────
  HOST DISCOVERY  (3 host(s) found)
────────────────────────────────────────────────────────────────
    1. 192.168.1.1     up   router.local   MAC: AA:BB:CC:DD:EE:FF (Cisco)
    2. 192.168.1.10    up   desktop.local
    3. 192.168.1.20    up

────────────────────────────────────────────────────────────────
  PORT SCAN RESULTS  –  192.168.1.10
────────────────────────────────────────────────────────────────
  PORT      PROTO   STATE        SERVICE            VERSION
  ──────────────────────────────────────────────────────────────
  22        tcp     open         ssh                OpenSSH 8.9
  80        tcp     open         http               Apache 2.4.54
  443       tcp     open         https              
  3306      tcp     filtered     mysql

────────────────────────────────────────────────────────────────
  OS DETECTION  –  192.168.1.10
────────────────────────────────────────────────────────────────
  • Linux 5.15 - 5.19  [accuracy: 94%]
      → Linux Linux 5.X

  WEB SERVICE SCAN RESULTS
────────────────────────────────────────────────────────────────
  [HTTP ]  http://192.168.1.10:80/
    Status Code  : 200
    Server       : Apache/2.4.54 (Ubuntu)       ← information disclosure risk
    Page Title   : Apache2 Ubuntu Default Page
    Missing Security Headers:
      ✗ Strict-Transport-Security
      ✗ Content-Security-Policy
      ✗ X-Frame-Options
```

### JSON Report Example (`reports/scan_20260329_143022.json`)
```json
{
    "scan_type": "service_version_scan",
    "target": "192.168.1.10",
    "start_time": "2026-03-29T14:30:20",
    "end_time":   "2026-03-29T14:30:45",
    "hosts": {
        "192.168.1.10": {
            "status": "up",
            "hostname": "desktop.local",
            "ports": {
                "22": {
                    "proto": "tcp",
                    "state": "open",
                    "name": "ssh",
                    "product": "OpenSSH",
                    "version": "8.9",
                    "cpe": "cpe:/a:openbsd:openssh:8.9"
                },
                "80": {
                    "proto": "tcp",
                    "state": "open",
                    "name": "http",
                    "product": "Apache httpd",
                    "version": "2.4.54"
                }
            }
        }
    }
}
```

---

## ⚡ Quick Start

```powershell
# 1. Install Nmap from https://nmap.org  (add to PATH)
# 2. Install Npcap from https://npcap.com  (Windows)

# 3. Install Python libraries
pip install -r requirements.txt

# 4. Run interactive mode
python main.py

# 5. Or run directly (example: aggressive scan)
python main.py -t 192.168.1.1 -s 10
```

### CLI Flags
```
-t / --target    Target IP, CIDR, or hostname
-s / --scan      Scan type number (1–16)
-p / --ports     Port(s) e.g. 80, 22,443, 1-1024  (default: 1-1024)
-o / --output    Custom JSON output filename
-v / --verbose   Enable debug logging
```

### Scans requiring Run as Administrator
`-s 4` SYN Stealth · `-s 5` UDP · `-s 8` OS Detection · `-s 12` ICMP Ping · `-s 13` SYN Probe

---

## 🛡️ Security Notes

- All user inputs validated via whitelist regex — **no shell injection possible**
- No `subprocess(shell=True)` anywhere — Nmap is called via python-nmap's safe API
- `verify=False` used intentionally in web scanner (scanning self-signed certs is the goal)
- Tool is for **authorized network testing only** — always obtain written permission before scanning

---

## 💻 Environment

| Requirement | Version |
|---|---|
| Python | 3.8+ |
| Nmap binary | 7.94+ |
| Npcap (Windows) | 1.7+ |
| python-nmap | 0.7.1+ |
| scapy | 2.5.0+ |
| requests | 2.31.0+ |

---

