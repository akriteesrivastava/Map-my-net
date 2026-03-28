"""
Map My Net – Host Discovery
Implements two complementary discovery techniques:
  1. Nmap -sn  →  ICMP/TCP/UDP ping sweep across any range
  2. Scapy ARP →  Layer-2 broadcast scan (local subnets only, needs raw socket)
"""

import datetime
from typing import Any, Dict, List

import nmap

from config import ARP_TIMEOUT, NMAP_FLAGS
from utils.logger import log
from utils.validator import validate_target

# ── Optional Scapy dependency ──────────────────────────────────────────────────
try:
    from scapy.all import ARP, Ether, srp  # type: ignore
    _SCAPY_AVAILABLE = True
except ImportError:
    _SCAPY_AVAILABLE = False
    log.warning("Scapy not found – ARP scan disabled. Install: pip install scapy")


class HostDiscovery:
    """Discover live hosts via Nmap ping sweep and/or Scapy ARP broadcast."""

    def __init__(self) -> None:
        self.nm = nmap.PortScanner()

    # ── Nmap -sn ──────────────────────────────────────────────────────────────

    def nmap_ping_scan(self, target: str) -> Dict[str, Any]:
        """
        Run  nmap -sn -T4 <target>
        Works on single IPs, ranges, and CIDR blocks.
        Does not require administrator privileges.
        """
        valid, norm = validate_target(target)
        if not valid:
            return {"error": norm, "target": target, "hosts": [], "count": 0}

        args    = f"{NMAP_FLAGS['host_discovery']} {NMAP_FLAGS['timing_t4']}"
        command = f"nmap {args} {norm}"
        log.info("Host discovery (nmap -sn): %s", command)
        start = datetime.datetime.now().isoformat()

        try:
            self.nm.scan(hosts=norm, arguments=args)
        except nmap.PortScannerError as exc:
            log.error("Nmap error: %s", exc)
            return {"error": str(exc), "target": norm, "hosts": [], "count": 0}

        hosts: List[Dict[str, Any]] = []
        for host in self.nm.all_hosts():
            entry: Dict[str, Any] = {
                "ip":       host,
                "hostname": self.nm[host].hostname(),
                "status":   self.nm[host].state(),
                "mac":      "",
                "vendor":   "",
            }
            if "addresses" in self.nm[host]:
                entry["mac"] = self.nm[host]["addresses"].get("mac", "")
                if entry["mac"] and "vendor" in self.nm[host]:
                    entry["vendor"] = self.nm[host]["vendor"].get(entry["mac"], "")
            hosts.append(entry)

        return {
            "scan_type":  "host_discovery_nmap",
            "target":     norm,
            "command":    command,
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "hosts":      hosts,
            "count":      len(hosts),
        }

    # ── Scapy ARP ─────────────────────────────────────────────────────────────

    def arp_scan(self, network: str) -> Dict[str, Any]:
        """
        Layer-2 ARP broadcast scan for local subnet discovery.
        Faster and more reliable than ICMP on switched networks.
        Requires: Scapy + Npcap (Windows) or libpcap (Linux/macOS) + admin/root.
        """
        if not _SCAPY_AVAILABLE:
            return {
                "error": (
                    "Scapy is not installed. "
                    "Install it with: pip install scapy  "
                    "On Windows you also need Npcap: https://npcap.com/"
                ),
                "target": network,
                "hosts":  [],
                "count":  0,
            }

        valid, norm = validate_target(network)
        if not valid:
            return {"error": norm, "target": network, "hosts": [], "count": 0}

        log.info("ARP scan: %s", norm)
        start = datetime.datetime.now().isoformat()

        try:
            pkt    = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=norm)
            result = srp(pkt, timeout=ARP_TIMEOUT, verbose=0)[0]
        except Exception as exc:
            log.error("Scapy ARP error: %s", exc)
            return {"error": str(exc), "target": norm, "hosts": [], "count": 0}

        hosts: List[Dict[str, Any]] = [
            {"ip": rcv.psrc, "mac": rcv.hwsrc, "status": "up", "hostname": ""}
            for _, rcv in result
        ]

        return {
            "scan_type":  "host_discovery_arp",
            "target":     norm,
            "command":    f"ARP broadcast → {norm}",
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "hosts":      hosts,
            "count":      len(hosts),
        }
