"""
Map My Net – Input Validation
Prevents command/argument injection by whitelisting only known-safe patterns.
All user-supplied targets and port specifications are validated here before
being passed to Nmap or Scapy.
"""

import ipaddress
import re
from typing import Tuple


# RFC 1123 hostname label pattern
_HOSTNAME_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$"
)

# Each comma-separated port token: "80" or "1-1024"
_PORT_TOKEN_RE = re.compile(r"^\d+(-\d+)?$")


def validate_target(target: str) -> Tuple[bool, str]:
    """
    Accept an IPv4/v6 address, CIDR network, or RFC-1123 hostname.

    Returns:
        (True,  normalized_string)   on success
        (False, error_message)       on failure
    """
    target = target.strip()
    if not target:
        return False, "Target cannot be empty."

    # ── Try as strict IPv4/v6 address first ───────────────────────────────────
    try:
        addr = ipaddress.ip_address(target)
        return True, str(addr)
    except ValueError:
        pass

    # ── Try as CIDR network ───────────────────────────────────────────────────
    try:
        net = ipaddress.ip_network(target, strict=False)
        return True, str(net)
    except ValueError:
        pass

    # ── Try as hostname ───────────────────────────────────────────────────────
    if len(target) <= 255 and _HOSTNAME_RE.match(target):
        return True, target

    return False, (
        f"'{target}' is not a valid IPv4/v6 address, CIDR range, or hostname."
    )


def validate_ports(ports: str) -> Tuple[bool, str]:
    """
    Accept port specifications: "80", "1-1024", "22,80,443", "-" / "all" (all ports).

    Returns:
        (True,  ports_string)   on success
        (False, error_message)  on failure
    """
    ports = ports.strip()

    # Special sentinel for "all ports"
    if ports in ("-", "all", "-p-", "0-65535", "1-65535"):
        return True, "-"

    tokens = [t.strip() for t in ports.split(",") if t.strip()]
    if not tokens:
        return False, "Port specification is empty."

    for token in tokens:
        if not _PORT_TOKEN_RE.match(token):
            return (
                False,
                f"Invalid port token '{token}'. "
                "Use e.g. '80', '1-1024', or '22,80,443'.",
            )
        parts = list(map(int, token.split("-")))
        for p in parts:
            if not (0 <= p <= 65535):
                return False, f"Port {p} is outside the valid range 0-65535."
        if len(parts) == 2 and parts[0] > parts[1]:
            return False, f"Port range '{token}': start > end."

    return True, ports
