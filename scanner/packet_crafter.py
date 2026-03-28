"""
Map My Net – Packet Crafter  (Scapy)
Demonstrates low-level packet construction and analysis:
  • ICMP echo ping
  • TCP SYN probe  (single port reachability check)
  • UDP probe
  • ARP resolution
  • Banner grabbing via raw TCP connect

All operations require Scapy.  Raw-socket operations (SYN/UDP/ARP)
additionally require administrator (Windows) or root (Linux/macOS).
"""

import datetime
import socket
from typing import Any, Dict, List, Optional

from utils.logger import log
from utils.validator import validate_target

# ── Scapy import guard ────────────────────────────────────────────────────────
try:
    from scapy.all import (  # type: ignore
        ARP, Ether, ICMP, IP, TCP, UDP,
        sr1, srp,
        conf as scapy_conf,
    )
    scapy_conf.verb = 0        # suppress Scapy output globally
    _SCAPY_AVAILABLE = True
except ImportError:
    _SCAPY_AVAILABLE = False

_NO_SCAPY_MSG = (
    "Scapy is not installed.  "
    "Install it with: pip install scapy  "
    "On Windows you also need Npcap: https://npcap.com/"
)


def _require_scapy(result_key: str = "data") -> Dict[str, Any]:
    return {"error": _NO_SCAPY_MSG, result_key: None}


class PacketCrafter:
    """
    Build and send custom Scapy packets for network probing.
    Intended for educational / forensic demonstration of packet-level
    network interaction.
    """

    # ── ICMP Echo (Ping) ──────────────────────────────────────────────────────

    def icmp_ping(
        self, target: str, count: int = 4, timeout: int = 2
    ) -> Dict[str, Any]:
        """
        Send ICMP Echo-Request packets and report round-trip times.
        Requires raw-socket privileges on most OSes.
        """
        if not _SCAPY_AVAILABLE:
            return _require_scapy("replies")

        valid, norm = validate_target(target)
        if not valid:
            return {"error": norm, "target": target}

        count   = max(1, min(count, 20))   # clamp to safe range
        replies: List[Dict[str, Any]] = []
        start   = datetime.datetime.now().isoformat()

        log.info("[icmp_ping] %s × %d", norm, count)

        for seq in range(1, count + 1):
            pkt   = IP(dst=norm) / ICMP(id=0xDEAD, seq=seq)
            reply = sr1(pkt, timeout=timeout, verbose=0)

            if reply and reply.haslayer(ICMP) and reply[ICMP].type == 0:
                rtt = round((reply.time - pkt.sent_time) * 1000, 3)
                replies.append({
                    "seq":    seq,
                    "src":    reply.src,
                    "ttl":    reply[IP].ttl,
                    "rtt_ms": rtt,
                    "status": "reply",
                })
            else:
                replies.append({"seq": seq, "status": "timeout"})

        sent     = count
        received = sum(1 for r in replies if r["status"] == "reply")
        rtts     = [r["rtt_ms"] for r in replies if "rtt_ms" in r]

        return {
            "scan_type":   "icmp_ping",
            "target":      norm,
            "command":     f"Scapy ICMP ping × {count}",
            "start_time":  start,
            "end_time":    datetime.datetime.now().isoformat(),
            "sent":        sent,
            "received":    received,
            "packet_loss": f"{((sent - received) / sent * 100):.1f}%",
            "min_rtt_ms":  min(rtts) if rtts else None,
            "max_rtt_ms":  max(rtts) if rtts else None,
            "avg_rtt_ms":  round(sum(rtts) / len(rtts), 3) if rtts else None,
            "replies":     replies,
        }

    # ── TCP SYN Probe ─────────────────────────────────────────────────────────

    def tcp_syn_probe(
        self, target: str, port: int, timeout: int = 3
    ) -> Dict[str, Any]:
        """
        Send a single TCP SYN packet and classify the response.
        SYN-ACK → open, RST → closed, no reply → filtered.
        Requires raw-socket privileges.
        """
        if not _SCAPY_AVAILABLE:
            return _require_scapy("response")

        valid, norm = validate_target(target)
        if not valid:
            return {"error": norm, "target": target}

        if not (1 <= port <= 65535):
            return {"error": f"Port {port} is out of range.", "target": norm}

        pkt   = IP(dst=norm) / TCP(dport=port, flags="S")
        start = datetime.datetime.now().isoformat()
        log.info("[tcp_syn_probe] %s:%d", norm, port)

        try:
            reply = sr1(pkt, timeout=timeout, verbose=0)
        except Exception as exc:
            return {"error": str(exc), "target": norm}

        state = "filtered"
        info  = {}
        if reply:
            if reply.haslayer(TCP):
                flags = reply[TCP].flags
                if flags & 0x12:   # SYN-ACK
                    state = "open"
                    info  = {"flags": "SYN-ACK", "sport": reply[TCP].sport}
                    # Send RST to cleanly close
                    try:
                        rst = IP(dst=norm) / TCP(dport=port, flags="R",
                                                  seq=reply[TCP].ack)
                        sr1(rst, timeout=1, verbose=0)
                    except Exception:
                        pass
                elif flags & 0x04:   # RST
                    state = "closed"
                    info  = {"flags": "RST"}
            elif reply.haslayer("ICMP") and reply["ICMP"].type == 3:
                state = "filtered"
                info  = {"icmp_unreachable": True}

        return {
            "scan_type":  "tcp_syn_probe",
            "target":     norm,
            "port":       port,
            "command":    f"Scapy SYN → {norm}:{port}",
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "state":      state,
            "details":    info,
        }

    # ── UDP Probe ─────────────────────────────────────────────────────────────

    def udp_probe(
        self, target: str, port: int, payload: bytes = b"", timeout: int = 3
    ) -> Dict[str, Any]:
        """
        Send a UDP packet to *port* and classify the response.
        ICMP Port-Unreachable → closed.  No reply → open|filtered.
        Requires raw-socket privileges.
        """
        if not _SCAPY_AVAILABLE:
            return _require_scapy("response")

        valid, norm = validate_target(target)
        if not valid:
            return {"error": norm, "target": target}

        if not (1 <= port <= 65535):
            return {"error": f"Port {port} is out of range.", "target": norm}

        pkt   = IP(dst=norm) / UDP(dport=port) / payload
        start = datetime.datetime.now().isoformat()
        log.info("[udp_probe] %s:%d", norm, port)

        try:
            reply = sr1(pkt, timeout=timeout, verbose=0)
        except Exception as exc:
            return {"error": str(exc), "target": norm}

        state = "open|filtered"
        if reply and reply.haslayer("ICMP") and reply["ICMP"].type == 3:
            state = "closed"

        return {
            "scan_type":  "udp_probe",
            "target":     norm,
            "port":       port,
            "command":    f"Scapy UDP → {norm}:{port}",
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "state":      state,
        }

    # ── ARP Resolution ────────────────────────────────────────────────────────

    def arp_resolve(self, ip: str) -> Dict[str, Any]:
        """
        Send a single ARP request and return the MAC address of *ip*.
        Works only on the local subnet.
        """
        if not _SCAPY_AVAILABLE:
            return _require_scapy("mac")

        valid, norm = validate_target(ip)
        if not valid:
            return {"error": norm, "target": ip}

        pkt    = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=norm)
        start  = datetime.datetime.now().isoformat()
        log.info("[arp_resolve] %s", norm)

        try:
            result = srp(pkt, timeout=3, verbose=0)[0]
        except Exception as exc:
            return {"error": str(exc), "target": norm, "mac": None}

        mac = result[0][1].hwsrc if result else None
        return {
            "scan_type":  "arp_resolve",
            "target":     norm,
            "command":    f"Scapy ARP request → {norm}",
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "mac":        mac,
            "resolved":   mac is not None,
        }

    # ── TCP Banner Grab ───────────────────────────────────────────────────────

    def banner_grab(self, host: str, port: int, timeout: int = 5) -> Dict[str, Any]:
        """
        Connect to *host*:*port* with a regular TCP socket and read the
        first 1 KB of data (service banner).  Does NOT require Scapy.
        """
        valid, norm = validate_target(host)
        if not valid:
            return {"error": norm, "target": host}

        if not (1 <= port <= 65535):
            return {"error": f"Port {port} is out of range.", "target": norm}

        start  = datetime.datetime.now().isoformat()
        banner = ""
        log.info("[banner_grab] %s:%d", norm, port)

        try:
            with socket.create_connection((norm, port), timeout=timeout) as sock:
                # Send a generic probe; many services send banner on connect
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + norm.encode() + b"\r\n\r\n")
                banner = sock.recv(1024).decode(errors="replace").strip()
        except (ConnectionRefusedError, socket.timeout):
            pass
        except Exception as exc:
            return {"error": str(exc), "target": norm, "port": port, "banner": ""}

        return {
            "scan_type":  "banner_grab",
            "target":     norm,
            "port":       port,
            "command":    f"TCP banner grab → {norm}:{port}",
            "start_time": start,
            "end_time":   datetime.datetime.now().isoformat(),
            "banner":     banner,
        }
