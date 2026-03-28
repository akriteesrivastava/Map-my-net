"""
Map My Net  –  Main CLI Entry Point
Digital Forensic – Network Scanning Tool  v1.0.0

Usage:
    python main.py                          # interactive menu
    python main.py -t 192.168.1.1 -s 2     # non-interactive: port scan
    python main.py --help                   # show all options
"""

import argparse
import datetime
import json
import os
import sys

# ── Colorama (graceful fallback) ──────────────────────────────────────────────
try:
    from colorama import Fore, Style, init as _cinit
    _cinit(autoreset=True)
    _COLOR = True
except ImportError:
    _COLOR = False

    class _Stub:
        def __getattr__(self, _: str) -> str:
            return ""

    Fore = Style = _Stub()   # type: ignore[assignment]

# ── Local imports ─────────────────────────────────────────────────────────────
from config import (
    COMMON_PORTS, DEFAULT_PORTS, DEFAULT_UDP_PORTS,
    REPORTS_DIR, TOOL_NAME, VERSION,
)
from scanner.aggressive_scanner  import AggressiveScanner
from scanner.host_discovery      import HostDiscovery
from scanner.os_detection        import OSDetection
from scanner.packet_crafter      import PacketCrafter
from scanner.port_scanner        import PortScanner
from scanner.service_scanner     import ServiceScanner
from scanner.traceroute_scanner  import TracerouteScanner
from scanner.web_scanner         import WebScanner
from utils.report_generator      import (
    print_host_discovery, print_os_results, print_port_results,
    print_script_results, print_service_results, print_summary,
    print_traceroute, print_web_results,
    save_json_report,
)
from utils.validator import validate_ports, validate_target

# ── Ensure reports directory exists ──────────────────────────────────────────
os.makedirs(REPORTS_DIR, exist_ok=True)


# ═══════════════════════════════════════════════════════════════════════════════
#  Banner
# ═══════════════════════════════════════════════════════════════════════════════

BANNER = rf"""
{Fore.CYAN}{Style.BRIGHT}
  ███╗   ███╗ █████╗ ██████╗     ███╗   ███╗██╗   ██╗    ███╗   ██╗███████╗████████╗
  ████╗ ████║██╔══██╗██╔══██╗    ████╗ ████║╚██╗ ██╔╝    ████╗  ██║██╔════╝╚══██╔══╝
  ██╔████╔██║███████║██████╔╝    ██╔████╔██║ ╚████╔╝     ██╔██╗ ██║█████╗     ██║
  ██║╚██╔╝██║██╔══██║██╔═══╝     ██║╚██╔╝██║  ╚██╔╝      ██║╚██╗██║██╔══╝     ██║
  ██║ ╚═╝ ██║██║  ██║██║         ██║ ╚═╝ ██║   ██║       ██║ ╚████║███████╗   ██║
  ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝         ╚═╝     ╚═╝   ╚═╝       ╚═╝  ╚═══╝╚══════╝   ╚═╝
{Style.RESET_ALL}
{Fore.YELLOW}  Digital Forensic – Network Scanning Tool   v{VERSION}{Style.RESET_ALL}
  {Fore.WHITE}Powered by Nmap · Scapy · Requests{Style.RESET_ALL}
"""

MENU = f"""
{Fore.CYAN}{'─' * 60}{Style.RESET_ALL}
  {Fore.WHITE}{Style.BRIGHT}SCAN MENU{Style.RESET_ALL}
{Fore.CYAN}{'─' * 60}{Style.RESET_ALL}
  {Fore.GREEN}[1]{Style.RESET_ALL}  Host Discovery         {Fore.YELLOW}nmap -sn{Style.RESET_ALL}
  {Fore.GREEN}[2]{Style.RESET_ALL}  ARP Scan               {Fore.YELLOW}Scapy ARP broadcast{Style.RESET_ALL}
  {Fore.GREEN}[3]{Style.RESET_ALL}  TCP Connect Scan       {Fore.YELLOW}nmap -sT -p{Style.RESET_ALL}
  {Fore.GREEN}[4]{Style.RESET_ALL}  SYN Stealth Scan       {Fore.YELLOW}nmap -sS -p  (admin){Style.RESET_ALL}
  {Fore.GREEN}[5]{Style.RESET_ALL}  UDP Scan               {Fore.YELLOW}nmap -sU -p  (admin){Style.RESET_ALL}
  {Fore.GREEN}[6]{Style.RESET_ALL}  Full Port Scan         {Fore.YELLOW}nmap -sT -p-{Style.RESET_ALL}
  {Fore.GREEN}[7]{Style.RESET_ALL}  Service & Version      {Fore.YELLOW}nmap -sV{Style.RESET_ALL}
  {Fore.GREEN}[8]{Style.RESET_ALL}  OS Detection           {Fore.YELLOW}nmap -O      (admin){Style.RESET_ALL}
  {Fore.GREEN}[9]{Style.RESET_ALL}  Traceroute             {Fore.YELLOW}nmap --traceroute{Style.RESET_ALL}
  {Fore.GREEN}[10]{Style.RESET_ALL} Aggressive Scan        {Fore.YELLOW}nmap -A      (admin){Style.RESET_ALL}
  {Fore.GREEN}[11]{Style.RESET_ALL} Web Service Scan       {Fore.YELLOW}requests HTTP/HTTPS{Style.RESET_ALL}
  {Fore.GREEN}[12]{Style.RESET_ALL} ICMP Ping              {Fore.YELLOW}Scapy ICMP   (admin){Style.RESET_ALL}
  {Fore.GREEN}[13]{Style.RESET_ALL} TCP SYN Probe          {Fore.YELLOW}Scapy SYN    (admin){Style.RESET_ALL}
  {Fore.GREEN}[14]{Style.RESET_ALL} UDP Probe              {Fore.YELLOW}Scapy UDP    (admin){Style.RESET_ALL}
  {Fore.GREEN}[15]{Style.RESET_ALL} Banner Grab            {Fore.YELLOW}TCP socket{Style.RESET_ALL}
  {Fore.GREEN}[16]{Style.RESET_ALL} Comprehensive Scan     {Fore.YELLOW}All techniques{Style.RESET_ALL}
{Fore.CYAN}{'─' * 60}{Style.RESET_ALL}
  {Fore.RED}[0]{Style.RESET_ALL}  Exit
{Fore.CYAN}{'─' * 60}{Style.RESET_ALL}
"""


# ═══════════════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _prompt(msg: str, default: str = "") -> str:
    try:
        val = input(f"  {Fore.CYAN}{msg}{Style.RESET_ALL} ").strip()
        return val if val else default
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(0)


def _ask_target() -> str:
    while True:
        target = _prompt("Enter target [IP / CIDR / hostname]:")
        valid, result = validate_target(target)
        if valid:
            return result
        print(f"  {Fore.RED}✗ {result}{Style.RESET_ALL}")


def _ask_ports(default: str = DEFAULT_PORTS) -> str:
    while True:
        ports = _prompt(f"Enter port(s) [{default}]:", default=default)
        valid, result = validate_ports(ports)
        if valid:
            return ports   # return original string (validator normalised "-" means all)
        print(f"  {Fore.RED}✗ {result}{Style.RESET_ALL}")


def _save_and_summarise(data: dict, scan_type: str, target: str) -> None:
    """Save JSON report and print the summary box."""
    data.setdefault("scan_type",  scan_type)
    data.setdefault("target",     target)
    data.setdefault("start_time", datetime.datetime.now().isoformat())
    data["end_time"] = datetime.datetime.now().isoformat()
    path = save_json_report(data)
    data["report_file"] = path
    print_summary(data)


# ═══════════════════════════════════════════════════════════════════════════════
#  Scan handlers (one per menu option)
# ═══════════════════════════════════════════════════════════════════════════════

def do_host_discovery() -> None:
    target = _ask_target()
    result = HostDiscovery().nmap_ping_scan(target)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    print_host_discovery(result.get("hosts", []))
    _save_and_summarise(result, "host_discovery_nmap", target)


def do_arp_scan() -> None:
    target = _ask_target()
    result = HostDiscovery().arp_scan(target)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    print_host_discovery(result.get("hosts", []))
    _save_and_summarise(result, "host_discovery_arp", target)


def do_tcp_connect() -> None:
    target = _ask_target()
    ports  = _ask_ports()
    result = PortScanner().tcp_connect_scan(target, ports)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    for host, hd in result.get("hosts", {}).items():
        print_port_results(host, hd.get("ports", {}))
    _save_and_summarise(result, "tcp_connect_scan", target)


def do_syn_scan() -> None:
    target = _ask_target()
    ports  = _ask_ports()
    result = PortScanner().syn_stealth_scan(target, ports)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    for host, hd in result.get("hosts", {}).items():
        print_port_results(host, hd.get("ports", {}))
    _save_and_summarise(result, "syn_stealth_scan", target)


def do_udp_scan() -> None:
    target = _ask_target()
    ports  = _ask_ports(default=DEFAULT_UDP_PORTS)
    result = PortScanner().udp_scan(target, ports)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    for host, hd in result.get("hosts", {}).items():
        print_port_results(host, hd.get("ports", {}))
    _save_and_summarise(result, "udp_scan", target)


def do_full_port_scan() -> None:
    target = _ask_target()
    print(f"\n  {Fore.YELLOW}Scanning all 65535 ports – this may take several minutes…{Style.RESET_ALL}")
    result = PortScanner().full_tcp_scan(target)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    for host, hd in result.get("hosts", {}).items():
        print_port_results(host, hd.get("ports", {}))
    _save_and_summarise(result, "full_tcp_scan", target)


def do_service_scan() -> None:
    target = _ask_target()
    ports  = _ask_ports()
    result = ServiceScanner().scan(target, ports)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    for host, hd in result.get("hosts", {}).items():
        print_service_results(host, hd.get("ports", {}))
    _save_and_summarise(result, "service_version_scan", target)


def do_os_detection() -> None:
    target = _ask_target()
    result = OSDetection().scan(target)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    for host, hd in result.get("hosts", {}).items():
        print_os_results(host, hd.get("os_matches", []))
    _save_and_summarise(result, "os_detection", target)


def do_traceroute() -> None:
    target = _ask_target()
    choice = _prompt("Use [1] Nmap  or  [2] Scapy traceroute? [1]:", default="1")
    if choice == "2":
        result = TracerouteScanner().scapy_traceroute(target)
    else:
        result = TracerouteScanner().nmap_traceroute(target)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    print_traceroute(target, result.get("hops", []))
    _save_and_summarise(result, "traceroute", target)


def do_aggressive_scan() -> None:
    target = _ask_target()
    ports  = _ask_ports()
    print(f"\n  {Fore.YELLOW}Aggressive scan running (OS + version + scripts + traceroute)…{Style.RESET_ALL}")
    result = AggressiveScanner().scan(target, ports)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    for host, hd in result.get("hosts", {}).items():
        print_port_results(host, hd.get("ports", {}))
        print_os_results(host, hd.get("os_matches", []))
        print_traceroute(host, hd.get("traceroute", []))
        if hd.get("scripts"):
            print_script_results(host, hd["scripts"])
    _save_and_summarise(result, "aggressive_scan", target)


def do_web_scan() -> None:
    target = _ask_target()
    ports_input = _prompt(
        "Web ports to probe [80,443,8080,8443,8000,8888] (blank = defaults):", default=""
    )
    ports_list = None
    if ports_input:
        try:
            valid_p, _ = validate_ports(ports_input)
            if valid_p:
                ports_list = [int(p.strip()) for p in ports_input.split(",") if p.strip().isdigit()]
        except ValueError:
            pass

    result = WebScanner().scan_host(target, ports_list)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    print_web_results(result.get("endpoints", []))
    _save_and_summarise(result, "web_service_scan", target)


def do_icmp_ping() -> None:
    target = _ask_target()
    count  = _prompt("Number of pings [4]:", default="4")
    try:
        count = int(count)
    except ValueError:
        count = 4
    result = PacketCrafter().icmp_ping(target, count=count)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    _print_ping_result(result)
    _save_and_summarise(result, "icmp_ping", target)


def _print_ping_result(r: dict) -> None:
    print(f"\n{Fore.CYAN}{'─'*60}")
    print(f"  ICMP PING  –  {r.get('target')}")
    print(f"{'─'*60}{Style.RESET_ALL}")
    for rep in r.get("replies", []):
        if rep["status"] == "reply":
            print(f"  seq={rep['seq']} from {rep['src']}  ttl={rep['ttl']}  time={rep['rtt_ms']} ms")
        else:
            print(f"  seq={rep['seq']}  {Fore.YELLOW}Request timeout{Style.RESET_ALL}")
    print(f"\n  Sent={r['sent']}  Received={r['received']}  "
          f"Loss={r['packet_loss']}  "
          f"Min={r['min_rtt_ms']} ms  Max={r['max_rtt_ms']} ms  "
          f"Avg={r['avg_rtt_ms']} ms")


def do_tcp_syn_probe() -> None:
    target = _ask_target()
    port   = _prompt("Port to probe [80]:", default="80")
    try:
        port = int(port)
    except ValueError:
        port = 80
    result = PacketCrafter().tcp_syn_probe(target, port)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    state = result.get("state", "unknown")
    col   = Fore.GREEN if state == "open" else (Fore.YELLOW if state == "filtered" else Fore.RED)
    print(f"\n  {Fore.CYAN}TCP SYN Probe{Style.RESET_ALL}  {target}:{port}  →  {col}{state}{Style.RESET_ALL}")
    _save_and_summarise(result, "tcp_syn_probe", target)


def do_udp_probe() -> None:
    target = _ask_target()
    port   = _prompt("UDP port to probe [53]:", default="53")
    try:
        port = int(port)
    except ValueError:
        port = 53
    result = PacketCrafter().udp_probe(target, port)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    state = result.get("state", "unknown")
    print(f"\n  {Fore.CYAN}UDP Probe{Style.RESET_ALL}  {target}:{port}  →  {Fore.YELLOW}{state}{Style.RESET_ALL}")
    _save_and_summarise(result, "udp_probe", target)


def do_banner_grab() -> None:
    target = _ask_target()
    port   = _prompt("Port to grab banner from [80]:", default="80")
    try:
        port = int(port)
    except ValueError:
        port = 80
    result = PacketCrafter().banner_grab(target, port)
    if "error" in result:
        print(f"\n  {Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        return
    banner = result.get("banner", "")
    print(f"\n{Fore.CYAN}{'─'*60}")
    print(f"  BANNER  –  {target}:{port}")
    print(f"{'─'*60}{Style.RESET_ALL}")
    if banner:
        for line in banner.splitlines()[:20]:
            print(f"  {line}")
    else:
        print(f"  {Fore.YELLOW}No banner received.{Style.RESET_ALL}")
    _save_and_summarise(result, "banner_grab", target)


def do_comprehensive_scan() -> None:
    """Run all scan types against a single target and merge results."""
    target = _ask_target()
    ports  = _ask_ports(default=COMMON_PORTS)

    print(f"\n  {Fore.YELLOW}Starting comprehensive scan on {target}…{Style.RESET_ALL}")

    master: dict = {
        "scan_type":  "comprehensive_scan",
        "target":     target,
        "start_time": datetime.datetime.now().isoformat(),
        "results":    {},
    }

    steps = [
        ("host_discovery",  lambda: HostDiscovery().nmap_ping_scan(target)),
        ("service_scan",    lambda: ServiceScanner().scan(target, ports)),
        ("os_detection",    lambda: OSDetection().scan(target)),
        ("traceroute",      lambda: TracerouteScanner().nmap_traceroute(target)),
        ("aggressive_scan", lambda: AggressiveScanner().scan(target, ports)),
        ("web_scan",        lambda: WebScanner().scan_host(target)),
    ]

    for name, fn in steps:
        print(f"  → {name.replace('_', ' ').title()}…", end="", flush=True)
        try:
            res = fn()
            master["results"][name] = res
            print(f"  {Fore.GREEN}done{Style.RESET_ALL}")
        except Exception as exc:
            master["results"][name] = {"error": str(exc)}
            print(f"  {Fore.RED}failed ({exc}){Style.RESET_ALL}")

    # ── Pretty-print highlights ───────────────────────────────────────────────
    hd = master["results"].get("host_discovery", {})
    print_host_discovery(hd.get("hosts", []))

    svc = master["results"].get("service_scan", {})
    for host, hdata in svc.get("hosts", {}).items():
        print_service_results(host, hdata.get("ports", {}))

    agg = master["results"].get("aggressive_scan", {})
    for host, hdata in agg.get("hosts", {}).items():
        print_os_results(host, hdata.get("os_matches", []))
        print_traceroute(host, hdata.get("traceroute",  []))

    web = master["results"].get("web_scan", {})
    print_web_results(web.get("endpoints", []))

    master["end_time"] = datetime.datetime.now().isoformat()
    path = save_json_report(master)
    master["report_file"] = path
    print_summary(master)


# ═══════════════════════════════════════════════════════════════════════════════
#  Dispatch table
# ═══════════════════════════════════════════════════════════════════════════════

_HANDLERS = {
    "1":  do_host_discovery,
    "2":  do_arp_scan,
    "3":  do_tcp_connect,
    "4":  do_syn_scan,
    "5":  do_udp_scan,
    "6":  do_full_port_scan,
    "7":  do_service_scan,
    "8":  do_os_detection,
    "9":  do_traceroute,
    "10": do_aggressive_scan,
    "11": do_web_scan,
    "12": do_icmp_ping,
    "13": do_tcp_syn_probe,
    "14": do_udp_probe,
    "15": do_banner_grab,
    "16": do_comprehensive_scan,
}


# ═══════════════════════════════════════════════════════════════════════════════
#  CLI argument parser (non-interactive mode)
# ═══════════════════════════════════════════════════════════════════════════════

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mapmynet",
        description=(
            "Map My Net – Digital Forensic Network Scanner\n"
            "Use without arguments to enter interactive mode."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python main.py                          # interactive menu\n"
            "  python main.py -t 192.168.1.0/24 -s 1  # host discovery\n"
            "  python main.py -t 192.168.1.1 -s 3 -p 1-1024\n"
            "  python main.py -t scanme.nmap.org -s 10\n"
        ),
    )
    p.add_argument("-t", "--target",  help="Target IP / CIDR range / hostname")
    p.add_argument(
        "-s", "--scan",
        metavar="N",
        help=(
            "Scan type: 1=HostDisc 2=ARP 3=TCPConnect 4=SYN 5=UDP 6=FullTCP "
            "7=Service 8=OS 9=Traceroute 10=Aggressive 11=Web "
            "12=ICMPPing 13=SYNProbe 14=UDPProbe 15=Banner 16=Comprehensive"
        ),
    )
    p.add_argument("-p", "--ports",   default=DEFAULT_PORTS, help="Port(s) / range (default: 1-1024)")
    p.add_argument("-o", "--output",  help="Custom output JSON filename")
    p.add_argument("-v", "--verbose", action="store_true", help="Enable verbose logging")
    return p


def _run_non_interactive(args: argparse.Namespace) -> None:
    """Run a single scan from CLI arguments and exit."""
    from utils.logger import setup_logger
    if args.verbose:
        setup_logger(verbose=True)

    valid_t, norm = validate_target(args.target)
    if not valid_t:
        print(f"{Fore.RED}Invalid target: {norm}{Style.RESET_ALL}")
        sys.exit(1)

    scan_id = args.scan or "3"
    ports   = args.ports

    # Dispatch
    scanner_map = {
        "1":  lambda: HostDiscovery().nmap_ping_scan(norm),
        "2":  lambda: HostDiscovery().arp_scan(norm),
        "3":  lambda: PortScanner().tcp_connect_scan(norm, ports),
        "4":  lambda: PortScanner().syn_stealth_scan(norm, ports),
        "5":  lambda: PortScanner().udp_scan(norm, DEFAULT_UDP_PORTS),
        "6":  lambda: PortScanner().full_tcp_scan(norm),
        "7":  lambda: ServiceScanner().scan(norm, ports),
        "8":  lambda: OSDetection().scan(norm),
        "9":  lambda: TracerouteScanner().nmap_traceroute(norm),
        "10": lambda: AggressiveScanner().scan(norm, ports),
        "11": lambda: WebScanner().scan_host(norm),
        "12": lambda: PacketCrafter().icmp_ping(norm),
        "13": lambda: PacketCrafter().tcp_syn_probe(norm, 80),
        "14": lambda: PacketCrafter().udp_probe(norm, 53),
        "15": lambda: PacketCrafter().banner_grab(norm, 80),
    }

    fn = scanner_map.get(scan_id)
    if not fn:
        print(f"{Fore.RED}Unknown scan type: {scan_id}{Style.RESET_ALL}")
        sys.exit(1)

    result = fn()
    if "error" in result:
        print(f"{Fore.RED}Error: {result['error']}{Style.RESET_ALL}")
        sys.exit(1)

    path = save_json_report(result, args.output)
    print(json.dumps(result, indent=2, default=str))
    print(f"\n{Fore.GREEN}Report saved: {path}{Style.RESET_ALL}")


# ═══════════════════════════════════════════════════════════════════════════════
#  Interactive loop
# ═══════════════════════════════════════════════════════════════════════════════

def interactive_loop() -> None:
    print(BANNER)

    while True:
        print(MENU)
        choice = _prompt("Select option [0-16]:").strip()

        if choice == "0":
            print(f"\n  {Fore.YELLOW}Goodbye.{Style.RESET_ALL}\n")
            break

        handler = _HANDLERS.get(choice)
        if handler:
            try:
                handler()
            except KeyboardInterrupt:
                print(f"\n  {Fore.YELLOW}Scan interrupted.{Style.RESET_ALL}")
        else:
            print(f"  {Fore.RED}Invalid option. Choose 0-16.{Style.RESET_ALL}")


# ═══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ═══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    if args.target and args.scan:
        _run_non_interactive(args)
    else:
        interactive_loop()


if __name__ == "__main__":
    main()
