"""
Map My Net  –  Global Configuration
Digital Forensic – Network Scanning Tool  v1.0.0
"""

import os

# ── Tool Identity ──────────────────────────────────────────────────────────────
TOOL_NAME   = "Map My Net"
SUBTITLE    = "Digital Forensic – Network Scanning Tool"
VERSION     = "1.0.0"

# ── Paths ──────────────────────────────────────────────────────────────────────
BASE_DIR    = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")
LOG_FILE    = os.path.join(BASE_DIR, "mapmynet.log")

# ── Port Presets ───────────────────────────────────────────────────────────────
DEFAULT_PORTS = "1-1024"
COMMON_PORTS  = (
    "21,22,23,25,53,80,110,111,135,139,143,443,445,"
    "993,995,1433,1723,3306,3389,5900,8080,8443"
)
ALL_PORTS     = "1-65535"

# Common UDP ports
DEFAULT_UDP_PORTS = "53,67,68,69,123,161,162,500,514,1194"

# ── Timeouts (seconds) ─────────────────────────────────────────────────────────
SCAN_TIMEOUT  = 300
HTTP_TIMEOUT  = 10
ARP_TIMEOUT   = 3

# ── Nmap Flag Map ──────────────────────────────────────────────────────────────
NMAP_FLAGS = {
    "host_discovery": "-sn",
    "service":        "-sV",
    "os":             "-O",
    "aggressive":     "-A",
    "traceroute":     "--traceroute",
    "tcp_connect":    "-sT",
    "syn_stealth":    "-sS",
    "udp":            "-sU",
    "timing_t4":      "-T4",
    "verbose":        "-v",
    "all_ports":      "-p-",
}

# ── Web Scanner ────────────────────────────────────────────────────────────────
WEB_PORTS = [80, 443, 8080, 8443, 8000, 8888, 5000, 3000]

HTTP_HEADERS = {
    "User-Agent": "MapMyNet/1.0 NetworkScanner",
    "Accept":     "text/html,application/xhtml+xml,*/*;q=0.8",
}

# Security headers to look for in HTTP responses
SECURITY_HEADERS = [
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
]

# Headers that may reveal server information
INFO_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "Via",
]
