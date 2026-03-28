"""
Map My Net – Service & Version Detection
Nmap -sV: probes open ports to determine running service and software version.
"""

import datetime
from typing import Any, Dict

import nmap

from config import DEFAULT_PORTS, NMAP_FLAGS
from utils.logger import log
from utils.validator import validate_ports, validate_target


class ServiceScanner:
    """
    Runs  nmap -sV  to identify services and their version strings.
    Combines with -sT for a fully unprivileged scan.
    """

    def __init__(self) -> None:
        self.nm = nmap.PortScanner()

    def scan(self, target: str, ports: str = DEFAULT_PORTS) -> Dict[str, Any]:
        """
        Service & version detection on *target* for the given *ports*.

        nmap flags used:  -sV -sT -T4
        """
        valid_t, norm = validate_target(target)
        if not valid_t:
            return {"error": norm, "target": target}

        valid_p, port_msg = validate_ports(ports)
        if not valid_p:
            return {"error": port_msg, "target": norm}

        port_flag = "-p-" if port_msg == "-" else f"-p {port_msg}"
        args      = (
            f"{NMAP_FLAGS['service']} {NMAP_FLAGS['tcp_connect']} "
            f"{port_flag} {NMAP_FLAGS['timing_t4']}"
        )
        command = f"nmap {args} {norm}"

        log.info("[service_scan] %s", command)
        start = datetime.datetime.now().isoformat()

        try:
            self.nm.scan(hosts=norm, arguments=args)
        except nmap.PortScannerError as exc:
            log.error("Nmap error: %s", exc)
            return {"error": str(exc), "target": norm}

        result: Dict[str, Any] = {
            "scan_type":  "service_version_scan",
            "target":     norm,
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
                    if p.get("state") != "open":
                        continue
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
