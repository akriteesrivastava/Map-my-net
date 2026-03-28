"""
Map My Net – Report Generator
Saves structured JSON reports and renders rich console output.
"""

import json
import os
import datetime
from typing import Any, Dict, List, Optional

try:
    from colorama import Fore, Style, init as _cinit
    _cinit(autoreset=True)
    _COLOR = True
except ImportError:
    _COLOR = False

    class _Stub:
        def __getattr__(self, _: str) -> str:
            return ""

    Fore = Style = _Stub()  # type: ignore[assignment]


# ── Internal helpers ───────────────────────────────────────────────────────────

def _ts() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def _hr(char: str = "─", width: int = 64) -> str:
    return char * width


def _section(title: str) -> None:
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{_hr()}")
    print(f"  {title}")
    print(f"{_hr()}{Style.RESET_ALL}")


# ── JSON report persistence ────────────────────────────────────────────────────

def save_json_report(data: Dict[str, Any], filename: Optional[str] = None) -> str:
    """
    Persist *data* as a prettily-indented JSON file inside reports/.
    Returns the absolute path of the saved file.
    """
    from config import REPORTS_DIR

    os.makedirs(REPORTS_DIR, exist_ok=True)
    fname = filename or f"scan_{_ts()}.json"
    if not fname.endswith(".json"):
        fname += ".json"

    # Strip any path component from the filename to prevent path traversal
    fname = os.path.basename(fname)
    path  = os.path.join(REPORTS_DIR, fname)

    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=4, default=str)

    return path


# ── Console printers ───────────────────────────────────────────────────────────

def print_host_discovery(hosts: List[Dict[str, Any]]) -> None:
    _section(f"HOST DISCOVERY  ({len(hosts)} host(s) found)")
    if not hosts:
        print(f"  {Fore.YELLOW}No active hosts found.{Style.RESET_ALL}")
        return

    for i, h in enumerate(hosts, 1):
        ip     = h.get("ip",       "N/A")
        status = h.get("status",   "up")
        hname  = h.get("hostname", "")
        mac    = h.get("mac",      "")
        vendor = h.get("vendor",   "")

        line = f"  {i:>3}. {Fore.GREEN}{ip:<18}{Style.RESET_ALL}  {status}"
        if hname and hname != ip:
            line += f"  {Fore.CYAN}{hname}{Style.RESET_ALL}"
        if mac:
            line += f"  MAC: {mac}"
        if vendor:
            line += f" ({vendor})"
        print(line)


def print_port_results(host: str, ports: Dict[str, Any]) -> None:
    _section(f"PORT SCAN RESULTS  –  {host}")
    if not ports:
        print(f"  {Fore.YELLOW}No open ports detected.{Style.RESET_ALL}")
        return

    hdr = f"  {'PORT':<9} {'PROTO':<7} {'STATE':<12} {'SERVICE':<18} VERSION"
    print(hdr)
    print(f"  {_hr('-', 62)}")

    for port, d in sorted(ports.items(), key=lambda x: int(x[0])):
        state = d.get("state",     "")
        proto = d.get("proto",     "tcp")
        svc   = d.get("name",      "")
        ver   = (d.get("product", "") + " " + d.get("version", "") +
                 " " + d.get("extrainfo", "")).strip()

        if state == "open":
            col = Fore.GREEN
        elif state == "filtered":
            col = Fore.YELLOW
        else:
            col = Fore.RED

        print(
            f"  {str(port):<9} {proto:<7} "
            f"{col}{state:<12}{Style.RESET_ALL} {svc:<18} {ver}"
        )


def print_os_results(host: str, matches: List[Dict[str, Any]]) -> None:
    _section(f"OS DETECTION  –  {host}")
    if not matches:
        print(
            f"  {Fore.YELLOW}No OS match found "
            f"(OS detection may require administrator/root).{Style.RESET_ALL}"
        )
        return

    for m in matches[:5]:
        name = m.get("name",     "Unknown")
        acc  = m.get("accuracy", "?")
        print(f"  {Fore.GREEN}• {name}  {Fore.YELLOW}[accuracy: {acc}%]{Style.RESET_ALL}")

        for cls in m.get("osclass", []):
            family = cls.get("osfamily", "")
            gen    = cls.get("osgen",    "")
            vendor = cls.get("vendor",   "")
            if family:
                print(f"      → {vendor} {family} {gen}".strip())


def print_traceroute(host: str, hops: List[Dict[str, Any]]) -> None:
    _section(f"TRACEROUTE  –  {host}")
    if not hops:
        print(f"  {Fore.YELLOW}No traceroute data available.{Style.RESET_ALL}")
        return

    for hop in hops:
        ttl  = str(hop.get("ttl",  "?")).rjust(3)
        ip   = hop.get("ip",   "*")
        rtt  = hop.get("rtt",  "")
        hn   = hop.get("host", "")

        line = f"  {ttl}  {Fore.GREEN}{ip:<18}{Style.RESET_ALL}"
        if hn and hn != ip:
            line += f"  {Fore.CYAN}{hn}{Style.RESET_ALL}"
        if rtt:
            line += f"  {rtt} ms"
        print(line)


def print_service_results(host: str, ports: Dict[str, Any]) -> None:
    _section(f"SERVICE & VERSION DETECTION  –  {host}")
    if not ports:
        print(f"  {Fore.YELLOW}No services detected.{Style.RESET_ALL}")
        return

    print(f"  {'PORT':<9} {'SERVICE':<18} {'PRODUCT':<20} VERSION")
    print(f"  {_hr('-', 62)}")

    for port, d in sorted(ports.items(), key=lambda x: int(x[0])):
        if d.get("state") != "open":
            continue
        svc     = d.get("name",      "")
        product = d.get("product",   "")
        ver     = d.get("version",   "")
        extra   = d.get("extrainfo", "")
        cpe     = d.get("cpe",       "")

        full_ver = " ".join(filter(None, [product, ver, extra])).strip()
        line     = f"  {str(port):<9} {Fore.GREEN}{svc:<18}{Style.RESET_ALL} {product:<20} {ver}"
        if extra:
            line += f" ({extra})"
        print(line)
        if cpe:
            print(f"    CPE: {Fore.CYAN}{cpe}{Style.RESET_ALL}")


def print_web_results(results: List[Dict[str, Any]]) -> None:
    _section("WEB SERVICE SCAN RESULTS")
    if not results:
        print(f"  {Fore.YELLOW}No web services found.{Style.RESET_ALL}")
        return

    for r in results:
        url    = r.get("url",         "N/A")
        code   = r.get("status_code", "N/A")
        server = r.get("server",      "")
        title  = r.get("title",       "")
        https  = r.get("https",       False)

        pc = Fore.GREEN if https else Fore.YELLOW
        cc = (Fore.GREEN  if str(code).startswith("2") else
              Fore.YELLOW if str(code).startswith("3") else Fore.RED)

        print(f"\n  {pc}{'[HTTPS]' if https else '[HTTP] '}{Style.RESET_ALL}  {url}")
        print(f"    Status Code  : {cc}{code}{Style.RESET_ALL}")

        if server:
            print(f"    Server       : {Fore.RED}{server}{Style.RESET_ALL}")
        if title:
            print(f"    Page Title   : {title}")

        missing = r.get("missing_security_headers", [])
        if missing:
            print(f"    {Fore.YELLOW}Missing Security Headers:{Style.RESET_ALL}")
            for h in missing:
                print(f"      ✗ {h}")

        present = r.get("present_security_headers", {})
        if present:
            print(f"    {Fore.GREEN}Present Security Headers:{Style.RESET_ALL}")
            for k, v in present.items():
                print(f"      ✓ {k}: {v}")


def print_script_results(host: str, scripts: Dict[str, str]) -> None:
    _section(f"NSE SCRIPT OUTPUT  –  {host}")
    if not scripts:
        print(f"  {Fore.YELLOW}No script output available.{Style.RESET_ALL}")
        return

    for name, output in scripts.items():
        print(f"\n  {Fore.CYAN}{name}{Style.RESET_ALL}")
        for line in output.splitlines():
            print(f"    {line}")


def print_summary(report: Dict[str, Any]) -> None:
    """Print a final scan summary box."""
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'═' * 64}")
    print("  SCAN COMPLETE")
    print(f"{'═' * 64}{Style.RESET_ALL}")

    rows = [
        ("Target",    report.get("target",    "N/A")),
        ("Scan Type", report.get("scan_type", "N/A")),
        ("Started",   report.get("start_time", "N/A")),
        ("Finished",  report.get("end_time",   "N/A")),
    ]
    for key, val in rows:
        print(f"  {key:<12}: {val}")

    rf = report.get("report_file")
    if rf:
        print(f"  {'Report':<12}: {Fore.GREEN}{rf}{Style.RESET_ALL}")

    print(f"{'═' * 64}\n")
