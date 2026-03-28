"""
Map My Net – Web Service Scanner
Uses the `requests` library to probe HTTP/HTTPS endpoints discovered during
port scanning.  Collects:
  • HTTP status code
  • Server / X-Powered-By banners (information disclosure risk)
  • Page <title>
  • Present and missing security headers (OWASP baseline)
  • Basic redirect chain
  • TLS certificate subject (HTTPS)
"""

import datetime
import re
import socket
import ssl
from typing import Any, Dict, List, Optional

import requests
import urllib3

from config import HTTP_HEADERS, HTTP_TIMEOUT, INFO_HEADERS, SECURITY_HEADERS, WEB_PORTS
from utils.logger import log
from utils.validator import validate_target

# Suppress TLS warnings for self-signed certs (intentional in security scans)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_TITLE_RE = re.compile(r"<title[^>]*>([^<]{1,256})</title>", re.IGNORECASE)


class WebScanner:
    """
    Probe HTTP and HTTPS services on a host.
    Does not perform active exploitation; only passive banner / header analysis.
    """

    def __init__(self, timeout: int = HTTP_TIMEOUT) -> None:
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(HTTP_HEADERS)
        self.session.max_redirects = 5

    def scan_host(
        self,
        host: str,
        ports: Optional[List[int]] = None,
    ) -> Dict[str, Any]:
        """
        Probe *host* on each port in *ports*.
        Automatically determines HTTP vs HTTPS per port.

        Returns a structured dict with per-endpoint results.
        """
        valid, norm = validate_target(host)
        if not valid:
            return {"error": norm, "target": host, "endpoints": []}

        probe_ports = ports if ports else WEB_PORTS
        results: List[Dict[str, Any]] = []
        start = datetime.datetime.now().isoformat()

        for port in probe_ports:
            # Try HTTPS first on known TLS ports, HTTP otherwise
            schemes = ["https", "http"] if port in (443, 8443) else ["http", "https"]
            for scheme in schemes:
                endpoint = self._probe(norm, port, scheme)
                if endpoint is not None:
                    results.append(endpoint)
                    break  # port claimed by first successful scheme

        return {
            "scan_type":   "web_service_scan",
            "target":      norm,
            "start_time":  start,
            "end_time":    datetime.datetime.now().isoformat(),
            "endpoints":   results,
            "found_count": len(results),
        }

    # ── Internal probe ────────────────────────────────────────────────────────

    def _probe(
        self, host: str, port: int, scheme: str
    ) -> Optional[Dict[str, Any]]:
        """
        Make a single HTTP/HTTPS request and extract metadata.
        Returns None if the endpoint is unreachable.
        """
        url = f"{scheme}://{host}:{port}/"
        log.info("[web_scan] GET %s", url)

        try:
            resp = self.session.get(
                url,
                timeout=self.timeout,
                verify=False,          # allow self-signed certs
                allow_redirects=True,
            )
        except requests.exceptions.ConnectionError:
            return None
        except requests.exceptions.Timeout:
            log.warning("[web_scan] Timeout: %s", url)
            return None
        except requests.exceptions.RequestException as exc:
            log.debug("[web_scan] %s → %s", url, exc)
            return None

        headers  = resp.headers
        body     = ""
        try:
            body = resp.text[:4096]   # cap body read
        except Exception:
            pass

        # ── Extract metadata ──────────────────────────────────────────────────
        title = ""
        m = _TITLE_RE.search(body)
        if m:
            title = m.group(1).strip()

        # Server info headers (potential information disclosure)
        info_headers: Dict[str, str] = {}
        for h in INFO_HEADERS:
            val = headers.get(h, "")
            if val:
                info_headers[h] = val

        # Security headers audit
        present_sec: Dict[str, str] = {}
        missing_sec: List[str]      = []
        for h in SECURITY_HEADERS:
            val = headers.get(h, "")
            if val:
                present_sec[h] = val
            else:
                missing_sec.append(h)

        # Redirect chain
        redirect_chain = [r.url for r in resp.history]

        # TLS certificate info
        cert_info: Dict[str, str] = {}
        if scheme == "https":
            cert_info = self._get_cert_info(host, port)

        return {
            "url":                     url,
            "final_url":               resp.url,
            "https":                   scheme == "https",
            "status_code":             resp.status_code,
            "server":                  headers.get("Server", ""),
            "title":                   title,
            "info_headers":            info_headers,
            "present_security_headers": present_sec,
            "missing_security_headers": missing_sec,
            "redirect_chain":          redirect_chain,
            "content_type":            headers.get("Content-Type", ""),
            "x_powered_by":            headers.get("X-Powered-By", ""),
            "cert_info":               cert_info,
        }

    def _get_cert_info(self, host: str, port: int) -> Dict[str, str]:
        """Retrieve TLS certificate subject / issuer / expiry."""
        try:
            ctx  = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    if not cert:
                        return {}
                    subject = dict(x[0] for x in cert.get("subject", []))
                    issuer  = dict(x[0] for x in cert.get("issuer",  []))
                    return {
                        "subject_cn":  subject.get("commonName",         ""),
                        "issuer_org":  issuer.get("organizationName",    ""),
                        "not_after":   cert.get("notAfter",              ""),
                    }
        except Exception:
            return {}
