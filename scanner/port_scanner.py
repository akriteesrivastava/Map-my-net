"""
Map My Net – Port Scanner
Nmap-backed port scanning with multiple scan types:
  -sT   TCP Connect  (no privileges needed)
  -sS   TCP SYN / Stealth  (admin/root required)
  -sU   UDP scan            (admin/root required)
  -p    specific ports / range
  -p-   all 65535 TCP ports
"""

import datetime
from typing import Any, Dict

import nmap

from config import DEFAULT_PORTS, DEFAULT_UDP_PORTS, NMAP_FLAGS
from utils.logger import log
from utils.validator import validate_ports, validate_target


class PortScanner:
    """Flexible port scanner wrapping python-nmap."""

    def __init__(self) -> None:
        self.nm = nmap.PortScanner()

    # ── Internal scan engine ──────────────────────────────────────────────────

    def _scan(
        self,
        target:    str,
        ports:     str,
        nmap_args: str,
        label:     str,
    ) -> Dict[str, Any]:
        """
        Validate inputs, invoke nmap, and return a structured result.
        All nmap flags (including -p) are placed inside *nmap_args* so that
        python-nmap forwards them verbatim to the nmap binary.
        """
        valid_t, norm = validate_target(target)
        if not valid_t:
            return {"error": norm, "target": target}

        valid_p, port_msg = validate_ports(ports)
        if not valid_p:
            return {"error": port_msg, "target": norm}

        # Build port flag
        port_flag = "-p-" if port_msg == "-" else f"-p {port_msg}"
        full_args = f"{nmap_args} {port_flag} {NMAP_FLAGS['timing_t4']}"
        command   = f"nmap {full_args} {norm}"

        log.info("[%s] %s", label, command)
        start = datetime.datetime.now().isoformat()

        try:
            self.nm.scan(hosts=norm, arguments=full_args)
        except nmap.PortScannerError as exc:
            log.error("Nmap error: %s", exc)
            return {"error": str(exc), "target": norm}

        return self._build_result(norm, label, command, start)

    # ── Result builder ────────────────────────────────────────────────────────

    def _build_result(
        self, target: str, label: str, command: str, start: str
    ) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "scan_type":  label,
            "target":     target,
            "command":    command,
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "hosts":      {},
        }

        for host in self.nm.all_hosts():
            host_data: Dict[str, Any] = {
                "status":   self.nm[host].state(),
                "hostname": self.nm[host].hostname(),
                "ports":    {},
            }
            for proto in self.nm[host].all_protocols():
                for port in sorted(self.nm[host][proto].keys()):
                    p = self.nm[host][proto][port]
                    host_data["ports"][port] = {
                        "proto":     proto,
                        "state":     p.get("state",     ""),
                        "name":      p.get("name",      ""),
                        "product":   p.get("product",   ""),
                        "version":   p.get("version",   ""),
                        "extrainfo": p.get("extrainfo", ""),
                        "cpe":       p.get("cpe",       ""),
                    }
            result["hosts"][host] = host_data

        return result

    # ── Public scan methods ───────────────────────────────────────────────────

    def tcp_connect_scan(
        self, target: str, ports: str = DEFAULT_PORTS
    ) -> Dict[str, Any]:
        """TCP Connect scan (-sT). No root/admin required."""
        return self._scan(target, ports, NMAP_FLAGS["tcp_connect"], "tcp_connect_scan")

    def syn_stealth_scan(
        self, target: str, ports: str = DEFAULT_PORTS
    ) -> Dict[str, Any]:
        """SYN / Stealth scan (-sS). Requires administrator/root."""
        return self._scan(target, ports, NMAP_FLAGS["syn_stealth"], "syn_stealth_scan")

    def udp_scan(
        self, target: str, ports: str = DEFAULT_UDP_PORTS
    ) -> Dict[str, Any]:
        """UDP scan (-sU). Requires administrator/root."""
        return self._scan(target, ports, NMAP_FLAGS["udp"], "udp_scan")

    def full_tcp_scan(self, target: str) -> Dict[str, Any]:
        """Scan all 65535 TCP ports (-p-)."""
        return self._scan(target, "-", NMAP_FLAGS["tcp_connect"], "full_tcp_scan")

    def custom_scan(self, target: str, ports: str) -> Dict[str, Any]:
        """Scan a user-supplied port list / range."""
        return self._scan(target, ports, NMAP_FLAGS["tcp_connect"], "custom_port_scan")
