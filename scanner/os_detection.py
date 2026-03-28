"""
Map My Net – OS Detection
Nmap -O: TCP/IP fingerprinting to identify the target operating system.
Requires administrator (Windows) or root (Linux/macOS) privileges.
"""

import datetime
from typing import Any, Dict, List

import nmap

from config import NMAP_FLAGS
from utils.logger import log
from utils.validator import validate_target


class OSDetection:
    """
    Run  nmap -O -T4  and parse the OS match results.
    Falls back gracefully when insufficient privileges are available.
    """

    def __init__(self) -> None:
        self.nm = nmap.PortScanner()

    def scan(self, target: str) -> Dict[str, Any]:
        """
        OS fingerprinting via  nmap -O -sT -T4 <target>.

        Note: Nmap requires at least one open and one closed TCP port for
        a reliable OS guess.  Results improve with -v or more scan data.
        """
        valid, norm = validate_target(target)
        if not valid:
            return {"error": norm, "target": target}

        args    = f"{NMAP_FLAGS['os']} {NMAP_FLAGS['tcp_connect']} {NMAP_FLAGS['timing_t4']}"
        command = f"nmap {args} {norm}"

        log.info("[os_detection] %s", command)
        start = datetime.datetime.now().isoformat()

        try:
            self.nm.scan(hosts=norm, arguments=args)
        except nmap.PortScannerError as exc:
            log.error("Nmap error: %s", exc)
            # Likely a privilege error
            if "requires root" in str(exc).lower() or "requires admin" in str(exc).lower():
                return {
                    "error": (
                        "OS detection requires administrator/root privileges. "
                        "Re-run as admin (Windows) or with sudo (Linux/macOS)."
                    ),
                    "target": norm,
                }
            return {"error": str(exc), "target": norm}

        result: Dict[str, Any] = {
            "scan_type":  "os_detection",
            "target":     norm,
            "command":    command,
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "hosts":      {},
        }

        for host in self.nm.all_hosts():
            os_matches: List[Dict[str, Any]] = []

            if "osmatch" in self.nm[host]:
                for match in self.nm[host]["osmatch"]:
                    os_matches.append({
                        "name":     match.get("name",     "Unknown"),
                        "accuracy": match.get("accuracy", "0"),
                        "osclass":  [
                            {
                                "type":     cls.get("type",     ""),
                                "vendor":   cls.get("vendor",   ""),
                                "osfamily": cls.get("osfamily", ""),
                                "osgen":    cls.get("osgen",    ""),
                                "accuracy": cls.get("accuracy", ""),
                            }
                            for cls in match.get("osclass", [])
                        ],
                    })

            result["hosts"][host] = {
                "status":     self.nm[host].state(),
                "hostname":   self.nm[host].hostname(),
                "os_matches": os_matches,
            }

        return result
