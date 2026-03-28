"""
Map My Net – Aggressive Scan
Nmap -A: combines OS detection, version detection, script scanning,
         and traceroute into a single comprehensive sweep.
"""

import datetime
from typing import Any, Dict, List

import nmap

from config import DEFAULT_PORTS, NMAP_FLAGS
from utils.logger import log
from utils.validator import validate_ports, validate_target


class AggressiveScanner:
    """
    Run  nmap -A -sT -T4  against the target.
    -A enables:
      • -O   OS detection
      • -sV  Version detection
      • -sC  Default NSE scripts
      • --traceroute
    """

    def __init__(self) -> None:
        self.nm = nmap.PortScanner()

    def scan(self, target: str, ports: str = DEFAULT_PORTS) -> Dict[str, Any]:
        """
        Full aggressive scan including version, OS, scripts, and traceroute.
        Note: best results when run as administrator/root.
        """
        valid_t, norm = validate_target(target)
        if not valid_t:
            return {"error": norm, "target": target}

        valid_p, port_msg = validate_ports(ports)
        if not valid_p:
            return {"error": port_msg, "target": norm}

        port_flag = "-p-" if port_msg == "-" else f"-p {port_msg}"
        args      = (
            f"{NMAP_FLAGS['aggressive']} {NMAP_FLAGS['tcp_connect']} "
            f"{port_flag} {NMAP_FLAGS['timing_t4']}"
        )
        command = f"nmap {args} {norm}"

        log.info("[aggressive_scan] %s", command)
        start = datetime.datetime.now().isoformat()

        try:
            self.nm.scan(hosts=norm, arguments=args)
        except nmap.PortScannerError as exc:
            log.error("Nmap error: %s", exc)
            return {"error": str(exc), "target": norm}

        result: Dict[str, Any] = {
            "scan_type":  "aggressive_scan",
            "target":     norm,
            "command":    command,
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "hosts":      {},
        }

        for host in self.nm.all_hosts():
            host_data: Dict[str, Any] = {
                "status":     self.nm[host].state(),
                "hostname":   self.nm[host].hostname(),
                "ports":      {},
                "os_matches": [],
                "scripts":    {},
                "traceroute": [],
            }

            # ── Ports + Services ──────────────────────────────────────────────
            for proto in self.nm[host].all_protocols():
                for port in sorted(self.nm[host][proto].keys()):
                    p = self.nm[host][proto][port]
                    port_entry: Dict[str, Any] = {
                        "proto":     proto,
                        "state":     p.get("state",     ""),
                        "name":      p.get("name",      ""),
                        "product":   p.get("product",   ""),
                        "version":   p.get("version",   ""),
                        "extrainfo": p.get("extrainfo", ""),
                        "cpe":       p.get("cpe",       ""),
                        "scripts":   {},
                    }
                    # Per-port NSE script results
                    script_data = p.get("script", {})
                    if isinstance(script_data, dict):
                        port_entry["scripts"] = script_data
                    host_data["ports"][port] = port_entry

            # ── OS Detection ──────────────────────────────────────────────────
            if "osmatch" in self.nm[host]:
                for m in self.nm[host]["osmatch"]:
                    host_data["os_matches"].append({
                        "name":     m.get("name",     "Unknown"),
                        "accuracy": m.get("accuracy", "0"),
                        "osclass":  [
                            {
                                "type":     cls.get("type",     ""),
                                "vendor":   cls.get("vendor",   ""),
                                "osfamily": cls.get("osfamily", ""),
                                "osgen":    cls.get("osgen",    ""),
                            }
                            for cls in m.get("osclass", [])
                        ],
                    })

            # ── Host-level NSE Scripts ────────────────────────────────────────
            if "hostscript" in self.nm[host]:
                for script in self.nm[host]["hostscript"]:
                    sname   = script.get("id",     "unknown")
                    soutput = script.get("output", "")
                    host_data["scripts"][sname] = soutput

            # ── Traceroute ────────────────────────────────────────────────────
            trace_data = self.nm[host].get("traceroute", {})
            if isinstance(trace_data, dict):
                for ttl_str, hop_info in sorted(
                    trace_data.items(), key=lambda x: int(x[0])
                ):
                    host_data["traceroute"].append({
                        "ttl":  ttl_str,
                        "ip":   hop_info.get("ipaddr", "*"),
                        "rtt":  hop_info.get("rtt",    ""),
                        "host": hop_info.get("host",   ""),
                    })

            result["hosts"][host] = host_data

        return result
