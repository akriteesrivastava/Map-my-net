"""
Map My Net – Traceroute
Dual-implementation route tracing:
  1. Nmap   --traceroute  (via  nmap -sT --traceroute -T4)
  2. Scapy  sr1 + TTL     (fallback; requires raw socket / admin)
"""

import datetime
from typing import Any, Dict, List

import nmap

from config import NMAP_FLAGS
from utils.logger import log
from utils.validator import validate_target

# ── Optional Scapy ────────────────────────────────────────────────────────────
try:
    from scapy.all import IP, TCP, sr1  # type: ignore
    _SCAPY_AVAILABLE = True
except ImportError:
    _SCAPY_AVAILABLE = False


class TracerouteScanner:
    """Trace the network path to a target using Nmap and/or Scapy."""

    def __init__(self) -> None:
        self.nm = nmap.PortScanner()

    # ── Nmap --traceroute ─────────────────────────────────────────────────────

    def nmap_traceroute(self, target: str) -> Dict[str, Any]:
        """
        Run  nmap -sT --traceroute -T4 <target>
        Parses hop data from nmap XML output.
        """
        valid, norm = validate_target(target)
        if not valid:
            return {"error": norm, "target": target, "hops": []}

        args    = f"{NMAP_FLAGS['tcp_connect']} {NMAP_FLAGS['traceroute']} {NMAP_FLAGS['timing_t4']}"
        command = f"nmap {args} {norm}"

        log.info("[traceroute_nmap] %s", command)
        start = datetime.datetime.now().isoformat()

        try:
            self.nm.scan(hosts=norm, arguments=args)
        except nmap.PortScannerError as exc:
            log.error("Nmap error: %s", exc)
            return {"error": str(exc), "target": norm, "hops": []}

        hops: List[Dict[str, Any]] = []

        for host in self.nm.all_hosts():
            # python-nmap stores traceroute under ['hostscript'] or directly
            trace_data = self.nm[host].get("traceroute", {})
            if isinstance(trace_data, dict):
                for ttl_str, hop_info in sorted(
                    trace_data.items(), key=lambda x: int(x[0])
                ):
                    hops.append({
                        "ttl":  ttl_str,
                        "ip":   hop_info.get("ipaddr", "*"),
                        "rtt":  hop_info.get("rtt",    ""),
                        "host": hop_info.get("host",   ""),
                    })

        return {
            "scan_type":  "traceroute_nmap",
            "target":     norm,
            "command":    command,
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "hops":       hops,
            "hop_count":  len(hops),
        }

    # ── Scapy TTL-decrement traceroute ────────────────────────────────────────

    def scapy_traceroute(
        self, target: str, max_ttl: int = 30, dest_port: int = 80
    ) -> Dict[str, Any]:
        """
        Manual TTL-decrement traceroute using Scapy TCP SYN probes.
        Requires: Scapy + Npcap/libpcap + administrator/root.
        """
        if not _SCAPY_AVAILABLE:
            return {
                "error": (
                    "Scapy is not installed. "
                    "Install it with: pip install scapy  "
                    "On Windows you also need Npcap: https://npcap.com/"
                ),
                "target": target,
                "hops":   [],
            }

        valid, norm = validate_target(target)
        if not valid:
            return {"error": norm, "target": target, "hops": []}

        # Clamp max_ttl to a safe range
        max_ttl = max(1, min(max_ttl, 64))

        log.info("[traceroute_scapy] target=%s max_ttl=%d", norm, max_ttl)
        start = datetime.datetime.now().isoformat()
        hops:  List[Dict[str, Any]] = []

        try:
            for ttl in range(1, max_ttl + 1):
                pkt    = IP(dst=norm, ttl=ttl) / TCP(dport=dest_port, flags="S")
                reply  = sr1(pkt, verbose=0, timeout=2)

                if reply is None:
                    hops.append({"ttl": ttl, "ip": "*", "rtt": "", "host": ""})
                    continue

                hop_ip = reply.src
                rtt    = round((reply.time - pkt.sent_time) * 1000, 2) if hasattr(reply, "time") else ""

                hops.append({
                    "ttl":  ttl,
                    "ip":   hop_ip,
                    "rtt":  rtt,
                    "host": "",
                })

                # ICMP type 0 = echo reply (destination reached)
                # TCP RST or SYN-ACK also means we reached the target
                if reply.haslayer("ICMP") and reply["ICMP"].type == 0:
                    break
                if reply.haslayer("TCP") and reply["TCP"].flags in (0x12, 0x14):
                    break

        except Exception as exc:
            log.error("Scapy traceroute error: %s", exc)
            return {"error": str(exc), "target": norm, "hops": hops}

        return {
            "scan_type":  "traceroute_scapy",
            "target":     norm,
            "command":    f"Scapy TTL-probe → {norm} (max_ttl={max_ttl})",
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "hops":       hops,
            "hop_count":  len(hops),
        }
