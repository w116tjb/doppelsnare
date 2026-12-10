#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║                     DOPPELSNARE RECON                               ║
║         Active Domain Reconnaissance & Threat Assessment            ║
╚══════════════════════════════════════════════════════════════════════╝

Performs deep reconnaissance on active lookalike domains detected by
DoppelSnare.  Produces an analyst-ready report with port scans, TLS
certificate inspection, HTTP fingerprinting, content analysis, email
security posture, reputation scoring, and optional screenshots.

Usage:
    python doppelsnare_recon.py --baseline doppelsnare_baseline.json
    python doppelsnare_recon.py --csv siem_lookup.csv
    python doppelsnare_recon.py --domains evil-example.com,phish-example.com
    python doppelsnare_recon.py --domain-file targets.txt --vt-key YOUR_KEY

Dependencies (required):
    pip install requests dnspython

Dependencies (optional):
    pip install playwright && playwright install chromium   # screenshots
"""

import argparse
import csv
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import concurrent.futures
from datetime import datetime, timezone
from urllib.parse import quote, urljoin, urlparse

# ── Optional dependencies ────────────────────────────────────────────────────

try:
    import requests as _requests
    # Suppress insecure-request warnings (we intentionally hit suspect sites)
    from urllib3.exceptions import InsecureRequestWarning
    _requests.packages.urllib3.disable_warnings(InsecureRequestWarning)
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from playwright.sync_api import sync_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

# Shared DNS resolution + domain parsing (see doppelsnare_common.py). HAS_DNS
# and the resolver live there so a fix lands in one place for both scripts.
from doppelsnare_common import (
    HAS_DNS,
    csv_safe_row,
    is_global_ip,
    is_public_host,
    normalise_target,
    registration_age_days,
    resolve as _dns_resolve,
    resolve_txt as _dns_txt,
    reverse_dns,
    socket_resolve as resolve_ip,
    text_safe,
    text_safe_or_none,
    whois_lookup,
)


# ══════════════════════════════════════════════════════════════════════════════
#  CONFIGURATION
# ══════════════════════════════════════════════════════════════════════════════

# Ports to scan — organised by threat relevance
SCAN_PORTS: dict[int, str] = {
    21:   "FTP",
    22:   "SSH",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    465:  "SMTPS",
    587:  "SMTP-Submission",
    993:  "IMAPS",
    995:  "POP3S",
    2082: "cPanel",
    2083: "cPanel-SSL",
    2086: "WHM",
    2087: "WHM-SSL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt-2",
    9090: "Admin-Console",
}

# Certificate issuers frequently used by attackers (free / automated)
HIGH_RISK_CA = [
    "let's encrypt",
    "letsencrypt",
    "r3",                    # Let's Encrypt intermediate
    "r10", "r11",            # Let's Encrypt newer intermediates
    "e5", "e6",              # Let's Encrypt ECDSA intermediates
    "zerossl",
    "buypass",
    "ssl.com",
    "cloudflare",            # Cloudflare universal SSL (hides origin)
]

MEDIUM_RISK_CA = [
    "comodo",
    "sectigo",
    "rapidssl",
    "thawte",
    "positivessl",
]



def _ca_regex(names: list[str]) -> re.Pattern:
    """
    Match CA names as whole tokens. Plain substring tests let two-character
    intermediates such as "r3" or "e5" match inside unrelated issuer names.
    """
    return re.compile(
        r"(?<![a-z0-9])(?:" + "|".join(re.escape(n) for n in names) + r")(?![a-z0-9])"
    )


_HIGH_RISK_CA_RE   = _ca_regex(HIGH_RISK_CA)
_MEDIUM_RISK_CA_RE = _ca_regex(MEDIUM_RISK_CA)

# Content indicators of credential harvesting / phishing.
# Every quantifier that can span attacker-supplied text is bounded: the
# unbounded forms ([^>]+, .*) made matching quadratic in the size of a
# response the scanned host chooses.
LOGIN_FORM_PATTERNS = [
    r'<input[^>]{1,500}type=["\']?password',
    r'<form[^>]{1,500}(?:login|signin|auth|credential)',
    r'name=["\'](?:user|username|email|login|password|passwd|pass)["\']',
    r'placeholder=["\'](?:email|username|password|enter your)',
    r'<button[^>]{0,200}>(?:log\s{0,5}in|sign\s{0,5}in|submit|verify|continue)<',
]

# Suspicious page title patterns
SUSPICIOUS_TITLE_PATTERNS = [
    r'login|log in|sign in|signin',
    r'verify|verification|confirm|confirmation',
    r'account.*(?:update|secure|suspend|limit)',
    r'security.*(?:alert|warning|notice|update)',
    r'password.*(?:reset|change|update|expire)',
    r'unlock|restore|recover',
    r'authenticate|authorization',
]

# Technology detection patterns (header + body)
TECH_SIGNATURES: dict[str, list[str]] = {
    "WordPress":     [r'wp-content', r'wp-includes', r'wordpress'],
    "Joomla":        [r'/media/joo', r'joomla'],
    "Drupal":        [r'Drupal|drupal\.js', r'/sites/default/'],
    "PHP":           [r'X-Powered-By[^\n]{0,200}PHP', r'\.php'],
    "ASP.NET":       [r'X-AspNet-Version', r'X-Powered-By[^\n]{0,200}ASP'],
    "nginx":         [r'Server[^\n]{0,200}nginx'],
    "Apache":        [r'Server[^\n]{0,200}Apache'],
    "IIS":           [r'Server[^\n]{0,200}IIS', r'X-Powered-By[^\n]{0,200}ASP'],
    "Cloudflare":    [r'Server[^\n]{0,200}cloudflare', r'cf-ray'],
    "GoPhish":       [r'gophish', r'X-Gophish'],
    "Evilginx":      [r'evilginx'],
    "HiddenEye":     [r'hiddeneye'],
    "SocialFish":    [r'socialfish'],
    "King Phisher":  [r'king.phisher'],
}


# ══════════════════════════════════════════════════════════════════════════════
#  INPUT LOADING
# ══════════════════════════════════════════════════════════════════════════════

def _clean_target(raw, source: str) -> str | None:
    """
    Validate one target string. Anything that is not a plain DNS hostname
    (URLs, host:port, paths, IP literals, control characters …) is refused and
    reported, never scanned: the string later becomes a URL authority, a
    VirusTotal API path segment and terminal output.
    """
    host = normalise_target(raw)
    if host is None:
        shown = text_safe(raw, limit=80)
        print(f"  [!] Skipping invalid target from {source}: {shown!r}")
    return host


def _clean_ips(values) -> list[str]:
    """Keep only syntactically valid IP address literals."""
    out: list[str] = []
    if isinstance(values, str):
        values = values.split("|")
    if not isinstance(values, (list, tuple)):
        return out
    for v in values:
        try:
            out.append(str(ipaddress.ip_address(str(v).strip())))
        except ValueError:
            continue
    return out


def _target(domain: str, detection_type, ips=None,
            creation_date=None, registrar=None) -> dict:
    return {
        "domain":         domain,
        "detection_type": text_safe(detection_type or "Unknown", limit=60),
        "ip_addresses":   _clean_ips(ips or []),
        "creation_date":  text_safe_or_none(creation_date, limit=200),
        "registrar":      text_safe_or_none(registrar, limit=200),
    }


def load_targets_from_baseline(filepath: str) -> list[dict]:
    """Load active domains from a DoppelSnare baseline JSON file."""
    with open(filepath, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    active = data.get("active_domains", {}) if isinstance(data, dict) else {}
    if not isinstance(active, dict):
        active = {}
    seen: set[str] = set()
    targets = []
    for raw, info in active.items():
        if not isinstance(info, dict):
            info = {}
        domain = _clean_target(raw, "baseline")
        if domain is None or domain in seen:
            continue
        seen.add(domain)
        targets.append(_target(
            domain, info.get("detection_type", "Unknown"),
            info.get("ip_addresses", []),
            info.get("creation_date"), info.get("registrar"),
        ))
    return targets


def load_targets_from_csv(filepath: str) -> list[dict]:
    """Load active domains from a DoppelSnare SIEM CSV file."""
    seen: set[str] = set()
    targets = []
    with open(filepath, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            raw = row.get("domain") or ""
            active = (row.get("is_active") or "true").lower()
            if not raw or active != "true":
                continue
            domain = _clean_target(raw, "CSV")
            if domain is None or domain in seen:
                continue
            seen.add(domain)
            targets.append(_target(
                domain, row.get("detection_type") or "Unknown",
                row.get("ip") or [],
                row.get("creation_date"), row.get("registrar"),
            ))
    return targets


def load_targets_from_domains(domain_str: str) -> list[dict]:
    """Parse a comma-separated domain list."""
    targets = []
    seen: set[str] = set()
    for raw in domain_str.split(","):
        if not raw.strip():
            continue
        domain = _clean_target(raw, "domain list")
        if domain is not None and domain not in seen:
            seen.add(domain)
            targets.append(_target(domain, "Manual"))
    return targets


def load_targets_from_file(filepath: str) -> list[dict]:
    """Load one domain per line from a text file."""
    targets = []
    seen: set[str] = set()
    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            domain = _clean_target(raw, "domain file")
            if domain is not None and domain not in seen:
                seen.add(domain)
                targets.append(_target(domain, "File"))
    return targets


# ══════════════════════════════════════════════════════════════════════════════
#  RECON MODULE 1: PORT SCANNING
# ══════════════════════════════════════════════════════════════════════════════

# Ports where a plaintext service typically emits a greeting banner on
# connect (or responds to a bare CRLF). HTTP/TLS/RDP/DB ports are excluded —
# probing them with a raw CRLF yields nothing and just burns the recv timeout.
_BANNER_PORTS = frozenset({21, 22, 25, 110, 143, 465, 587, 993, 995})


def _scan_port(host: str, port: int, timeout: float = 3.0) -> dict | None:
    """
    Attempt a TCP connect to host:port. Returns a result dict if the port
    is open. A short banner grab is attempted only for ports that are
    expected to emit a greeting (see _BANNER_PORTS); for all other ports
    the connection success alone marks the port open, avoiding a wasted
    recv timeout.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            banner = ""
            if port in _BANNER_PORTS:
                try:
                    s.settimeout(2.0)
                    # Most banner services greet on connect; a bare CRLF nudges
                    # the few that wait for input.
                    s.sendall(b"\r\n")
                    banner = s.recv(512).decode("utf-8", errors="replace").strip()
                except Exception:
                    pass
            return {
                "port":    port,
                "service": SCAN_PORTS.get(port, "Unknown"),
                "state":   "open",
                "banner":  banner[:200] if banner else "",
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def port_scan(host: str, ports: dict[int, str] | None = None,
              threads: int = 20) -> list[dict]:
    """Scan a host for open ports using concurrent TCP connect probes."""
    ports = ports or SCAN_PORTS
    open_ports: list[dict] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(_scan_port, host, p): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            result = fut.result()
            if result:
                open_ports.append(result)

    return sorted(open_ports, key=lambda x: x["port"])


# ══════════════════════════════════════════════════════════════════════════════
#  RECON MODULE 2: TLS / CERTIFICATE INSPECTION
# ══════════════════════════════════════════════════════════════════════════════

def tls_inspect(domain: str, port: int = 443, timeout: float = 5.0) -> dict:
    """
    Connect via TLS and inspect the certificate chain.

    Uses a two-pass strategy:
      1. CERT_REQUIRED — a handshake that only completes for a certificate
         that chains to a trusted root and matches the hostname. When it
         completes, the certificate and the "valid chain" verdict come from
         this one connection.
      2. CERT_NONE + DER parsing via cryptography lib — handles self-signed,
         expired, and otherwise invalid certificates.

    Everything in a certificate that did not verify is self-asserted by the
    server, so such a certificate is never classified by its issuer name
    (`ca_risk` is "unverified" or, if self-signed, "high").

    `tls_served` records that a TLS server answered even when its certificate
    could not be read, so risk scoring does not treat "refused to show a
    parseable certificate" the same as "no TLS at all".
    """
    result: dict = {
        "available":      False,
        "tls_served":     False,
        "chain_verified": False,
        "validation_error": None,
        "parse_error":    None,
        "fingerprint_sha256": None,
        "issuer":         None,
        "issuer_org":     None,
        "subject_cn":     None,
        "san":            [],
        "not_before":     None,
        "not_after":      None,
        "days_remaining": None,
        "serial":         None,
        "protocol":       None,
        "self_signed":    False,
        "wildcard":       False,
        "ca_risk":        None,
        "cert_age_days":  None,
        "error":          None,
    }

    cert_dict: dict | None = None
    der: bytes | None      = None
    protocol: str | None   = None
    verified               = False

    # ── Pass 1: CERT_REQUIRED (valid chain) ──────────────────────────────────
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as s:
                cert_dict = s.getpeercert(binary_form=False)
                der       = s.getpeercert(binary_form=True)
                protocol  = s.version()
                verified  = True
                result["tls_served"] = True
    except ssl.SSLCertVerificationError as e:
        # The server got far enough to present a certificate we rejected.
        result["tls_served"] = True
        result["validation_error"] = text_safe(str(e), limit=300)
    except ssl.SSLError as e:
        result["validation_error"] = text_safe(f"TLS error: {e}", limit=300)
    except (OSError, UnicodeError) as e:
        result["error"] = text_safe(f"Connection failed: {e}", limit=300)
        return result

    # ── Pass 2: CERT_NONE + DER parse (invalid certs) ───────────────────────
    if not verified:
        cert_dict = None
        try:
            ctx2 = ssl.create_default_context()
            ctx2.check_hostname = False
            ctx2.verify_mode    = ssl.CERT_NONE
            with socket.create_connection((domain, port), timeout=timeout) as raw:
                with ctx2.wrap_socket(raw, server_hostname=domain) as s:
                    result["tls_served"] = True
                    protocol = s.version()
                    der = s.getpeercert(binary_form=True)
        except (OSError, UnicodeError) as e:      # ssl.SSLError is an OSError
            result["error"] = text_safe(f"TLS error: {e}", limit=300)
            return result
        except Exception as e:
            result["error"] = text_safe(f"TLS error: {e}", limit=300)
            return result

        if not der:
            result["parse_error"] = "no certificate presented"
        else:
            cert_dict, parse_error = _parse_der_cert_detail(der)
            result["parse_error"] = parse_error

    result["protocol"]       = protocol
    result["chain_verified"] = verified
    if der:
        result["fingerprint_sha256"] = hashlib.sha256(der).hexdigest()

    if not cert_dict:
        return result

    # ── Extract fields from the parsed cert dict ─────────────────────────────
    result["available"] = True

    try:
        subj = dict(x[0] for x in cert_dict.get("subject", ()) if x)
        iss  = dict(x[0] for x in cert_dict.get("issuer", ()) if x)
    except (TypeError, ValueError, IndexError):
        subj, iss = {}, {}
        result["parse_error"] = result["parse_error"] or "malformed certificate name"

    # Certificate text is written by the certificate's author.
    result["subject_cn"] = text_safe(subj.get("commonName", ""), limit=200)
    result["issuer"]     = text_safe(iss.get("commonName", ""), limit=200)
    result["issuer_org"] = text_safe(iss.get("organizationName", ""), limit=200)

    if subj and subj == iss:
        result["self_signed"] = True

    # SANs
    sans = []
    for entry in list(cert_dict.get("subjectAltName", ()))[:200]:
        try:
            san_type, san_val = entry
        except (TypeError, ValueError):
            continue
        if san_type == "DNS":
            san_val = text_safe(san_val, limit=255)
            sans.append(san_val)
            if san_val.startswith("*."):
                result["wildcard"] = True
    result["san"] = sans

    # Validity dates
    nb = cert_dict.get("notBefore", "")
    na = cert_dict.get("notAfter", "")
    for date_str, key_date, key_calc in [
        (nb, "not_before", "cert_age_days"),
        (na, "not_after",  "days_remaining"),
    ]:
        if not date_str:
            continue
        for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.strptime(date_str, fmt)
                result[key_date] = dt.strftime("%Y-%m-%d")
                if key_calc == "cert_age_days":
                    result[key_calc] = (datetime.now(timezone.utc).replace(tzinfo=None) - dt).days
                else:
                    result[key_calc] = (dt - datetime.now(timezone.utc).replace(tzinfo=None)).days
                break
            except ValueError:
                result[key_date] = text_safe(date_str, limit=40)

    result["serial"] = text_safe(cert_dict.get("serialNumber", ""), limit=80)

    # CA risk classification
    issuer_lower = (result["issuer"] or "").lower()
    org_lower    = (result["issuer_org"] or "").lower()
    combined     = f"{issuer_lower} {org_lower}"

    if result["self_signed"]:
        result["ca_risk"] = "high"
    elif not verified:
        # The issuer name of an unverified certificate is whatever its author
        # typed; it must not earn the "standard" (or any CA-based) label.
        result["ca_risk"] = "unverified"
    elif _HIGH_RISK_CA_RE.search(combined):
        result["ca_risk"] = "elevated"
    elif _MEDIUM_RISK_CA_RE.search(combined):
        result["ca_risk"] = "moderate"
    else:
        result["ca_risk"] = "standard"

    return result


def _parse_der_cert_detail(der: bytes) -> tuple[dict | None, str | None]:
    """
    Parse a DER-encoded certificate into the same dict format that
    ssl.getpeercert() returns, using the `cryptography` library.

    Returns (cert_dict, error). Each optional part (names, dates, SANs) is
    parsed on its own, so one malformed extension cannot hide the rest of the
    certificate; `error` says what, if anything, could not be read.
    """
    try:
        from cryptography import x509 as cx509
        from cryptography.x509.oid import NameOID, ExtensionOID
    except ImportError:
        return None, "cryptography library not installed"

    try:
        cert = cx509.load_der_x509_certificate(der)
    except Exception as e:
        return None, text_safe(f"unparseable certificate: {type(e).__name__}", limit=120)

    problems: list[str] = []

    def _name_tuples(name) -> tuple:
        mapping = {
            NameOID.COMMON_NAME:         "commonName",
            NameOID.ORGANIZATION_NAME:   "organizationName",
            NameOID.COUNTRY_NAME:        "countryName",
            NameOID.STATE_OR_PROVINCE_NAME: "stateOrProvinceName",
            NameOID.LOCALITY_NAME:       "localityName",
        }
        return tuple(
            ((mapping.get(attr.oid, attr.oid.dotted_string), attr.value),)
            for attr in name
        )

    result: dict = {"subject": (), "issuer": (), "serialNumber": "",
                    "notBefore": "", "notAfter": "", "subjectAltName": ()}

    for key, getter in (("subject", lambda: cert.subject),
                        ("issuer",  lambda: cert.issuer)):
        try:
            result[key] = _name_tuples(getter())
        except Exception:
            problems.append(f"malformed {key}")

    try:
        result["serialNumber"] = format(cert.serial_number, "X")
    except Exception:
        problems.append("malformed serial")

    # not_valid_*_utc exists from cryptography 42; fall back for older releases.
    for key, attr in (("notBefore", "not_valid_before"),
                      ("notAfter",  "not_valid_after")):
        try:
            dt = getattr(cert, attr + "_utc", None) or getattr(cert, attr)
            result[key] = dt.strftime("%Y-%m-%d %H:%M:%S")
        except Exception:
            problems.append(f"malformed {key}")

    # Subject Alternative Names
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        dns_names = san_ext.value.get_values_for_type(cx509.DNSName)
        result["subjectAltName"] = tuple(("DNS", n) for n in dns_names)
    except cx509.ExtensionNotFound:
        pass
    except Exception:
        problems.append("malformed extensions")

    return result, ("; ".join(problems) or None)


def _parse_der_cert(der: bytes) -> dict | None:
    """Compatibility wrapper around _parse_der_cert_detail()."""
    return _parse_der_cert_detail(der)[0]


# ══════════════════════════════════════════════════════════════════════════════
#  RECON MODULE 3: TLS INSPECTION WITH CERT_REQUIRED (validation check)
# ══════════════════════════════════════════════════════════════════════════════

def tls_validate(domain: str, port: int = 443, timeout: float = 5.0) -> dict:
    """
    Test whether the certificate is actually valid (trusted chain).

    Standalone check on its own connection. recon_domain() does not use it:
    it takes the verdict tls_inspect() recorded for the very handshake the
    certificate was read from (see tls_validation_from()).
    """
    result = {"valid_chain": False, "validation_error": None}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as s:
                result["valid_chain"] = True
    except ssl.SSLCertVerificationError as e:
        result["validation_error"] = text_safe(str(e), limit=300)
    except Exception as e:
        result["validation_error"] = text_safe(str(e), limit=300)
    return result


def tls_validation_from(tls: dict) -> dict:
    """The chain-validation verdict for the certificate tls_inspect() read."""
    return {
        "valid_chain":      bool(tls.get("chain_verified")),
        "validation_error": tls.get("validation_error") or tls.get("error"),
    }


# ══════════════════════════════════════════════════════════════════════════════
#  RECON MODULE 4: HTTP FINGERPRINTING & CONTENT ANALYSIS
# ══════════════════════════════════════════════════════════════════════════════

# Limits for anything fetched from a scanned host. The host chooses how much it
# sends, how slowly, and where it redirects, so each is bounded here.
HTTP_MAX_BODY      = 2 * 1024 * 1024     # page bytes kept (after decompression)
HTTP_MAX_FAVICON   = 512 * 1024
HTTP_DEADLINE      = 20.0                # seconds for a page, all hops included
HTTP_FAV_DEADLINE  = 10.0
HTTP_MAX_REDIRECTS = 5
_REDIRECT_CODES    = {301, 302, 303, 307, 308}

_BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                  "AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/125.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,*/*",
    "Accept-Language": "en-US,en;q=0.9",
}


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _redirect_allowed(url: str, origin: str) -> bool:
    """
    May the scanner send a request to `url`, given that it set out to scan
    `origin` (a URL, or a bare hostname)?

    Only http/https, and only to a host that resolves exclusively to public
    addresses. The one exception is the scanned host itself on a port the
    scan already talks to (its own port, 80 or 443), so an ordinary
    http -> https upgrade still works for a target the operator chose to scan
    on a private address. This stops a scanned site from steering requests at
    other loopback, private-network or cloud-metadata services reachable from
    the analyst's machine.
    """
    try:
        parts = urlparse(url)
        host = (parts.hostname or "").lower()
        port = parts.port or _DEFAULT_PORTS.get(parts.scheme)
        o = urlparse(origin if "://" in origin else f"https://{origin}")
        o_host = (o.hostname or "").lower()
        o_port = o.port
    except ValueError:
        return False
    if parts.scheme not in _DEFAULT_PORTS or not host:
        return False
    if host == o_host and port in {o_port, 80, 443}:
        return True
    return is_public_host(host)


def _read_bounded(resp, max_bytes: int, start: float, deadline: float) -> tuple[bytes, bool]:
    """
    Read at most `max_bytes` of a streamed response body, giving up when
    `deadline` seconds have passed since `start`. Returns (body, truncated).
    """
    raw = resp.raw
    reader = getattr(raw, "read1", None)     # urllib3 >= 2: returns as data arrives
    chunks: list[bytes] = []
    size = 0
    truncated = False
    try:
        while True:
            if time.monotonic() - start > deadline:
                truncated = True
                break
            want = min(16384, max_bytes - size + 1)
            chunk = (reader(want, decode_content=True) if reader
                     else raw.read(want, decode_content=True))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
            if size > max_bytes:
                truncated = True
                break
    except Exception:
        # Stalled, reset, or undecodable stream: keep what arrived.
        truncated = True
    finally:
        resp.close()
    return b"".join(chunks)[:max_bytes], truncated


def bounded_get(url: str, *, timeout: float = 10, deadline: float = HTTP_DEADLINE,
                max_bytes: int = HTTP_MAX_BODY,
                max_redirects: int = HTTP_MAX_REDIRECTS,
                headers: dict | None = None) -> dict:
    """
    GET `url` with every remote-controlled dimension bounded.

    Redirects are followed by hand so each Location can be vetted with
    _redirect_allowed() before anything is sent to it. Returns a dict:
      response, url (last URL requested), body, truncated,
      chain [{url, status}], redirect_blocked (refused Location or None).
    """
    start = time.monotonic()
    chain: list[dict] = []
    current = url
    while True:
        remaining = deadline - (time.monotonic() - start)
        if remaining <= 0:
            raise _requests.exceptions.Timeout("overall deadline exceeded")
        resp = _requests.get(
            current,
            timeout=max(0.5, min(timeout, remaining)),
            allow_redirects=False,
            verify=False,
            stream=True,
            headers=headers or _BROWSER_HEADERS,
        )
        location = resp.headers.get("Location")
        if resp.status_code in _REDIRECT_CODES and location:
            nxt = urljoin(current, location)
            if len(chain) >= max_redirects or not _redirect_allowed(nxt, url):
                resp.close()
                return {"response": resp, "url": current, "body": b"",
                        "truncated": False, "chain": chain,
                        "redirect_blocked": nxt}
            chain.append({"url": current, "status": resp.status_code})
            resp.close()
            current = nxt
            continue
        body, truncated = _read_bounded(resp, max_bytes, start, deadline)
        return {"response": resp, "url": current, "body": body,
                "truncated": truncated, "chain": chain, "redirect_blocked": None}


def decode_body(body: bytes) -> str:
    """
    Decode a page as UTF-8, replacing what does not decode. The charset a
    response declares is not honoured: Python ships codecs (unicode_escape,
    punycode, utf-7 …) that let a server manufacture lone surrogates or burn
    CPU, and every later use only needs approximate text.
    """
    return body.decode("utf-8", errors="replace")


def header_text(headers, per_value: int = 512, total: int = 8192) -> str:
    """Response headers as one capped `Name: value` line each."""
    lines = []
    for k, v in list(headers.items())[:100]:
        lines.append(f"{str(k)[:100]}: {str(v)[:per_value]}".replace("\n", " "))
    return "\n".join(lines)[:total]


def http_fingerprint(domain: str, timeout: int = 10) -> dict:
    """
    Perform HTTP/HTTPS fingerprinting:
      - Response headers (server, powered-by, security headers)
      - Redirect chain
      - Page title
      - Technology detection
      - Login form detection
      - Favicon hash
      - Content length
    """
    result: dict = {
        "reachable":        False,
        "final_url":        None,
        "status_code":      None,
        "redirect_chain":   [],
        "redirect_blocked": None,
        "truncated":        False,
        "server":           None,
        "powered_by":       None,
        "content_type":     None,
        "content_length":   None,
        "title":            None,
        "technologies":     [],
        "has_login_form":   False,
        "login_indicators": [],
        "suspicious_title": False,
        "favicon_hash":     None,
        "security_headers": {},
        "headers_raw":      {},
        "error":            None,
    }

    if not HAS_REQUESTS:
        result["error"] = "requests library not installed"
        return result

    # Try HTTPS first, fall back to HTTP
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}"
        try:
            # The whole exchange (all hops, whole body) gets a budget
            # proportional to the caller's timeout, not one timeout per read.
            fetched = bounded_get(url, timeout=timeout,
                                  deadline=min(HTTP_DEADLINE, 2.0 * timeout))
            resp    = fetched["response"]
            raw_body = fetched["body"]

            # Header values are written by the scanned host: cap and neutralise
            # them once, here, so every later sink receives safe text.
            def hdr(name: str, limit: int = 300):
                value = resp.headers.get(name)
                return None if value is None else text_safe(value, limit=limit)

            result["reachable"]      = True
            result["error"]          = None
            result["final_url"]      = text_safe(fetched["url"], limit=2000)
            result["status_code"]    = resp.status_code
            result["server"]         = hdr("Server") or ""
            result["powered_by"]     = hdr("X-Powered-By") or ""
            result["content_type"]   = hdr("Content-Type") or ""
            result["content_length"] = len(raw_body)
            result["truncated"]      = fetched["truncated"]
            result["headers_raw"]    = {
                text_safe(k, limit=100): text_safe(v, limit=512)
                for k, v in list(resp.headers.items())[:100]
            }

            # Redirect chain
            result["redirect_chain"] = [
                {"url": text_safe(r["url"], limit=2000), "status": r["status"]}
                for r in fetched["chain"]
            ]
            if fetched["redirect_blocked"]:
                result["redirect_blocked"] = text_safe(
                    fetched["redirect_blocked"], limit=2000)

            # Security headers (absence is notable)
            sec_headers = {}
            for name in ("Strict-Transport-Security", "X-Frame-Options",
                         "X-Content-Type-Options", "Content-Security-Policy",
                         "X-XSS-Protection", "Referrer-Policy",
                         "Permissions-Policy"):
                sec_headers[name] = hdr(name, limit=512)
            result["security_headers"] = sec_headers

            body = decode_body(raw_body[:200000])[:50000]   # Limit for analysis
            # Expose the fetched body (lower-cased) so downstream checks
            # (e.g. brand-keyword detection) can reuse it instead of
            # issuing a second HTTP GET for the same page.
            result["page_text_lower"] = body.lower()

            # Page title
            title_match = re.search(r'<title[^>]{0,200}>(.{0,300}?)</title>',
                                    body, re.IGNORECASE | re.DOTALL)
            if title_match:
                title = title_match.group(1).strip()
                title = text_safe(re.sub(r'\s+', ' ', title)[:200])
                result["title"] = title
                # Check for suspicious titles
                for pat in SUSPICIOUS_TITLE_PATTERNS:
                    if re.search(pat, title, re.IGNORECASE):
                        result["suspicious_title"] = True
                        break

            # Login form detection
            indicators = []
            for pat in LOGIN_FORM_PATTERNS:
                if re.search(pat, body, re.IGNORECASE):
                    indicators.append(pat.split(r'["\']')[0][:40])
            if indicators:
                result["has_login_form"]   = True
                result["login_indicators"] = list(set(indicators))[:5]

            # Technology detection
            techs = []
            combined_text = header_text(resp.headers) + "\n" + body[:20000]
            for tech, patterns in TECH_SIGNATURES.items():
                for pat in patterns:
                    if re.search(pat, combined_text, re.IGNORECASE):
                        techs.append(tech)
                        break
            result["technologies"] = techs

            # Favicon hash (useful for clone detection). Skipped when the
            # page itself had to be cut off: a host that stalls or floods one
            # request is not given a second one to do it again.
            try:
                if fetched["truncated"]:
                    raise _requests.exceptions.Timeout("page truncated")
                fav = bounded_get(f"{scheme}://{domain}/favicon.ico",
                                  timeout=min(5, timeout),
                                  deadline=min(HTTP_FAV_DEADLINE, 2.0 * timeout),
                                  max_bytes=HTTP_MAX_FAVICON)
                if (fav["response"].status_code == 200 and fav["body"]
                        and not fav["truncated"] and not fav["redirect_blocked"]):
                    result["favicon_hash"] = hashlib.md5(fav["body"]).hexdigest()
            except Exception:
                pass

            return result   # Success on first scheme that works

        except _requests.exceptions.ConnectionError:
            continue
        except _requests.exceptions.Timeout:
            result["error"] = f"Timeout on {scheme}"
            continue
        except Exception as e:
            result["error"] = text_safe(str(e), limit=300)
            continue

    return result


# ══════════════════════════════════════════════════════════════════════════════
#  RECON MODULE 5: EMAIL SECURITY (SPF / DKIM / DMARC)
# ══════════════════════════════════════════════════════════════════════════════
#
# DNS helpers (_dns_txt, reverse_dns, resolve_ip) are imported from
# doppelsnare_common at the top of this module.

def email_security(domain: str) -> dict:
    """
    Check email authentication records:
      - SPF (TXT on domain)
      - DMARC (TXT on _dmarc.domain)
      - DKIM (probe common selectors)
      - MX presence
    """
    result: dict = {
        "spf":           None,
        "spf_present":   False,
        "dmarc":         None,
        "dmarc_present": False,
        "dmarc_policy":  None,
        "dkim_selectors_found": [],
        "mx_present":    False,
        "mx_records":    [],
        "assessment":    None,
    }

    # SPF
    for txt in _dns_txt(domain):
        if txt.startswith("v=spf1"):
            result["spf"] = text_safe(txt, limit=1000)
            result["spf_present"] = True
            break

    # DMARC
    for txt in _dns_txt(f"_dmarc.{domain}"):
        if txt.startswith("v=DMARC1"):
            result["dmarc"] = text_safe(txt, limit=1000)
            result["dmarc_present"] = True
            # Extract the p= tag itself. An unanchored 'p=' also matches the
            # tail of 'sp=', letting a record with only a subdomain policy be
            # read as an enforced domain policy.
            m = re.search(r'(?:^|;)\s*p\s*=\s*(\w{1,20})', txt)
            if m:
                result["dmarc_policy"] = m.group(1).lower()
            break

    # DKIM — probe common selectors
    dkim_selectors = [
        "default", "selector1", "selector2", "google", "k1", "k2",
        "dkim", "mail", "smtp", "s1", "s2", "email",
    ]
    for sel in dkim_selectors:
        records = _dns_txt(f"{sel}._domainkey.{domain}")
        for txt in records:
            if "DKIM1" in txt or "k=rsa" in txt or "p=" in txt:
                result["dkim_selectors_found"].append(sel)
                break

    # MX
    mx = _dns_resolve(domain, "MX")
    result["mx_present"] = bool(mx)
    result["mx_records"] = [text_safe(m, limit=300) for m in mx[:50]]

    # Assessment
    if result["mx_present"] and not result["spf_present"] and not result["dmarc_present"]:
        result["assessment"] = "DANGEROUS — MX active with no SPF/DMARC; can send spoofed mail freely"
    elif result["mx_present"] and not result["dmarc_present"]:
        result["assessment"] = "RISKY — MX active with no DMARC; spoofed mail may not be rejected"
    elif result["mx_present"] and result["dmarc_policy"] == "none":
        result["assessment"] = "WEAK — DMARC exists but policy is 'none' (monitor only)"
    elif result["mx_present"] and result["dmarc_policy"] in ("quarantine", "reject"):
        result["assessment"] = "CONFIGURED — MX with enforced DMARC policy"
    elif not result["mx_present"]:
        result["assessment"] = "NO MAIL — No MX records (cannot receive email)"
    else:
        result["assessment"] = "PARTIAL — Some email auth present"

    return result


# ══════════════════════════════════════════════════════════════════════════════
#  RECON MODULE 6: REVERSE DNS & GEOLOCATION
# ══════════════════════════════════════════════════════════════════════════════
#
# reverse_dns() and resolve_ip() are imported from doppelsnare_common at the
# top of this module (resolve_ip is the shared socket_resolve helper).


# ══════════════════════════════════════════════════════════════════════════════
#  RECON MODULE 7: REPUTATION CHECKS (optional API keys)
# ══════════════════════════════════════════════════════════════════════════════

def check_virustotal(domain: str, api_key: str) -> dict:
    """Query VirusTotal API v3 for domain reputation."""
    result: dict = {
        "available":        False,
        "malicious":        0,
        "suspicious":       0,
        "harmless":         0,
        "undetected":       0,
        "reputation_score": None,
        "categories":       {},
        "error":            None,
    }
    if not HAS_REQUESTS or not api_key:
        return result

    # The request carries the operator's API key. Only a validated hostname,
    # percent-encoded as a single path segment, may be placed in the URL, and
    # the key is never re-sent to wherever a redirect points.
    host = normalise_target(domain)
    if host is None:
        result["error"] = "invalid domain — not sent to VirusTotal"
        return result

    try:
        resp = _requests.get(
            "https://www.virustotal.com/api/v3/domains/" + quote(host, safe=""),
            headers={"x-apikey": api_key},
            timeout=15,
            allow_redirects=False,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            result["available"]   = True
            result["malicious"]   = stats.get("malicious", 0)
            result["suspicious"]  = stats.get("suspicious", 0)
            result["harmless"]    = stats.get("harmless", 0)
            result["undetected"]  = stats.get("undetected", 0)
            result["reputation_score"] = data.get("reputation", 0)
            result["categories"]  = data.get("categories", {})
        elif resp.status_code == 429:
            result["error"] = "Rate limited (VT free tier: 4 req/min)"
        else:
            result["error"] = f"HTTP {resp.status_code}"
    except Exception as e:
        result["error"] = text_safe(str(e), limit=300)

    return result


def check_abuseipdb(ip: str, api_key: str) -> dict:
    """Query AbuseIPDB API v2 for IP reputation."""
    result: dict = {
        "available":        False,
        "abuse_score":      None,
        "total_reports":    0,
        "country":          None,
        "isp":              None,
        "usage_type":       None,
        "error":            None,
    }
    if not HAS_REQUESTS or not api_key or not ip:
        return result

    try:
        ip = str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        result["error"] = "invalid IP address — not sent to AbuseIPDB"
        return result

    try:
        resp = _requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=15,
            allow_redirects=False,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            result["available"]     = True
            result["abuse_score"]   = data.get("abuseConfidenceScore", 0)
            result["total_reports"] = data.get("totalReports", 0)
            result["country"]       = text_safe(data.get("countryCode") or "", limit=10)
            result["isp"]           = text_safe(data.get("isp") or "", limit=200)
            result["usage_type"]    = text_safe(data.get("usageType") or "", limit=200)
        elif resp.status_code == 429:
            result["error"] = "Rate limited"
        else:
            result["error"] = f"HTTP {resp.status_code}"
    except Exception as e:
        result["error"] = text_safe(str(e), limit=300)

    return result


# ══════════════════════════════════════════════════════════════════════════════
#  RECON MODULE 8: SCREENSHOT CAPTURE
# ══════════════════════════════════════════════════════════════════════════════

def capture_screenshot(domain: str, output_dir: str,
                       timeout: int = 15000) -> str | None:
    """
    Capture a screenshot of the domain's web interface using Playwright.
    Returns the file path on success, None on failure.
    """
    if not HAS_PLAYWRIGHT:
        return None

    host = normalise_target(domain)
    if host is None:
        return None
    domain = host

    def _vet_request(route) -> None:
        # Applied to every request the page makes, redirects included: the
        # browser may talk to the scanned host and to public hosts, nothing
        # else (no file:, no loopback / private / metadata addresses whose
        # content would end up embedded in the report as a screenshot).
        try:
            ok = _redirect_allowed(route.request.url, domain)
        except Exception:
            ok = False
        if ok:
            route.continue_()
        else:
            route.abort()

    os.makedirs(output_dir, exist_ok=True)
    safe_name = re.sub(r'[^\w\-.]', '_', domain)
    filepath  = os.path.join(output_dir, f"{safe_name}.png")

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage"],
            )
            context = browser.new_context(
                viewport={"width": 1280, "height": 900},
                ignore_https_errors=True,
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 Chrome/125.0.0.0 Safari/537.36"
                ),
            )
            context.route("**/*", _vet_request)
            page = context.new_page()
            # Try HTTPS first, fallback to HTTP
            for scheme in ("https", "http"):
                try:
                    page.goto(f"{scheme}://{domain}", timeout=timeout,
                              wait_until="domcontentloaded")
                    # Wait a moment for JS rendering
                    page.wait_for_timeout(2000)
                    page.screenshot(path=filepath, full_page=False)
                    browser.close()
                    return filepath
                except Exception:
                    continue
            browser.close()
    except Exception:
        pass
    return None


# ══════════════════════════════════════════════════════════════════════════════
#  RISK SCORING ENGINE
# ══════════════════════════════════════════════════════════════════════════════

def calculate_risk(recon: dict) -> tuple[int, list[str]]:
    """
    Compute an aggregate risk score (0-100) based on all recon findings.
    Returns (score, list_of_risk_factors).

    Higher scores indicate greater likelihood of malicious intent.
    """
    score   = 0
    factors: list[str] = []

    # ── TLS / Certificate ────────────────────────────────────────────────────
    tls = recon.get("tls", {})
    if tls.get("self_signed"):
        score += 20
        factors.append("Self-signed TLS certificate")
    elif tls.get("ca_risk") == "elevated":
        score += 12
        factors.append(f"Free/automated CA: {tls.get('issuer', 'unknown')}")
    elif tls.get("ca_risk") == "unverified":
        factors.append("Certificate issuer is self-asserted (chain not verified)")
    if tls.get("cert_age_days") is not None and tls["cert_age_days"] < 30:
        score += 10
        factors.append(f"Certificate issued {tls['cert_age_days']} days ago")

    # A host that speaks TLS but whose certificate cannot be read, or that
    # drops the inspection handshake, must not score better than one that
    # presents an ordinary invalid certificate: both conditions are entirely
    # under the host's control.
    validation = recon.get("tls_validation", {})
    tls_served = bool(tls.get("available") or tls.get("tls_served"))
    if tls_served and not validation.get("valid_chain"):
        score += 10
        factors.append("TLS certificate fails chain validation")
    if tls.get("tls_served") and not tls.get("available"):
        score += 15
        factors.append("TLS served but certificate withheld or unparseable")
    elif tls.get("parse_error"):
        score += 5
        factors.append(f"Malformed certificate: {tls['parse_error']}")

    # ── Domain registration age ──────────────────────────────────────────────
    # Newly registered domains are a hallmark of phishing/fraud infrastructure;
    # a legitimate brand's lookalike registered days ago is far more suspicious
    # than one that has existed for years. Older/unknown ages add nothing.
    age = recon.get("domain_age_days")
    if age is not None:
        if age < 30:
            score += 20
            factors.append(f"Domain registered {age} days ago — very recently")
        elif age < 90:
            score += 14
            factors.append(f"Domain registered {age} days ago — recently")
        elif age < 180:
            score += 9
            factors.append(f"Domain registered {age} days ago (under 6 months)")
        elif age < 365:
            score += 5
            factors.append(f"Domain registered {age} days ago (under a year)")

    # ── HTTP Content ─────────────────────────────────────────────────────────
    http = recon.get("http", {})
    if http.get("has_login_form"):
        score += 25
        factors.append("Login / credential form detected on page")
    if http.get("suspicious_title"):
        score += 15
        factors.append(f"Suspicious page title: \"{(http.get('title') or '')[:60]}\"")

    # Phishing toolkit detection
    phish_tools = {"GoPhish", "Evilginx", "HiddenEye", "SocialFish", "King Phisher"}
    detected_tools = phish_tools & set(http.get("technologies", []))
    if detected_tools:
        score += 30
        factors.append(f"Phishing toolkit detected: {', '.join(detected_tools)}")

    # Missing security headers (legit sites usually have some)
    sec = http.get("security_headers", {})
    missing = [h for h, v in sec.items() if v is None]
    if len(missing) >= 5 and http.get("reachable"):
        score += 5
        factors.append(f"Missing {len(missing)}/7 standard security headers")
    if http.get("redirect_blocked"):
        score += 10
        factors.append("Redirects to a non-public or non-HTTP destination "
                       f"(not followed): {http['redirect_blocked'][:80]}")

    # ── Email Security ───────────────────────────────────────────────────────
    email = recon.get("email_security", {})
    if email.get("mx_present") and not email.get("spf_present"):
        score += 12
        factors.append("MX active with no SPF record — can send spoofed email")
    if email.get("mx_present") and not email.get("dmarc_present"):
        score += 8
        factors.append("MX active with no DMARC — no email authentication enforcement")

    # ── Open Ports ───────────────────────────────────────────────────────────
    ports = recon.get("ports", [])
    open_nums = {p["port"] for p in ports}

    smtp_ports = open_nums & {25, 465, 587}
    if smtp_ports:
        score += 10
        factors.append(f"SMTP port(s) open: {sorted(smtp_ports)} — can send email directly")

    admin_ports = open_nums & {2082, 2083, 2086, 2087, 3306, 5432, 9090}
    if admin_ports:
        score += 8
        factors.append(f"Admin/database port(s) open: {sorted(admin_ports)}")

    if 3389 in open_nums:
        score += 8
        factors.append("RDP (3389) open — potential C2 or compromised host")

    # ── Reputation (if available) ────────────────────────────────────────────
    vt = recon.get("virustotal", {})
    if vt.get("available"):
        mal = vt.get("malicious", 0)
        sus = vt.get("suspicious", 0)
        if mal >= 5:
            score += 25
            factors.append(f"VirusTotal: {mal} engines flag as malicious")
        elif mal >= 1:
            score += 15
            factors.append(f"VirusTotal: {mal} engine(s) flag as malicious")
        if sus >= 3:
            score += 5
            factors.append(f"VirusTotal: {sus} engines flag as suspicious")

    abuseipdb = recon.get("abuseipdb", {})
    if abuseipdb.get("available"):
        abuse = abuseipdb.get("abuse_score", 0)
        if abuse >= 50:
            score += 20
            factors.append(f"AbuseIPDB confidence score: {abuse}%")
        elif abuse >= 10:
            score += 10
            factors.append(f"AbuseIPDB confidence score: {abuse}%")

    # Cap at 100
    score = min(score, 100)

    return score, factors


def risk_label(score: int) -> str:
    """Return a human-readable risk tier."""
    if score >= 75:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"
    else:
        return "LOW"


# ══════════════════════════════════════════════════════════════════════════════
#  FULL RECON PIPELINE
# ══════════════════════════════════════════════════════════════════════════════

def recon_domain(domain: str, detection_type: str, known_ips: list[str],
                 screenshot_dir: str | None, vt_key: str, abuseipdb_key: str,
                 brand_keywords: list[str],
                 known_creation_date: str | None = None,
                 known_registrar: str | None = None) -> dict:
    """Run the full recon pipeline on a single domain.

    `known_creation_date` / `known_registrar` let callers pass registration
    data already gathered by the detection engine (baseline / SIEM CSV / last
    scan) to avoid a redundant lookup; when absent, recon looks it up itself so
    the registration-age risk factor applies to ad-hoc targets too.
    """

    # Every later step turns this string into a URL authority, an API path
    # segment or terminal output, so it must be a plain hostname whatever the
    # caller (CLI loader, GUI, library use) passed in.
    host = normalise_target(domain)
    if host is None:
        raise ValueError(
            f"not a valid hostname: {text_safe(domain, limit=80)!r}")
    domain = host
    detection_type  = text_safe(detection_type or "Unknown", limit=60)
    known_ips       = _clean_ips(known_ips or [])
    known_creation_date = text_safe_or_none(known_creation_date, limit=200)
    known_registrar     = text_safe_or_none(known_registrar, limit=200)

    print(f"\n  ┌─ {domain} [{detection_type}]")

    # Resolve IPs if not already known
    ips = known_ips or resolve_ip(domain)
    primary_ip = ips[0] if ips else ""

    # Reverse DNS
    print(f"  │  Reverse DNS …", end="", flush=True)
    ptr = reverse_dns(primary_ip) if primary_ip else None
    print(f" {ptr or '—'}")

    # Registration age — a freshly registered lookalike is a strong risk signal.
    print(f"  │  Registration …", end="", flush=True)
    creation_date = known_creation_date
    registrar = known_registrar
    if not creation_date:
        reg = whois_lookup(domain)
        creation_date = reg.get("creation_date")
        registrar = registrar or reg.get("registrar")
    age_days = registration_age_days(creation_date)
    print(f" {creation_date or 'unknown'}"
          + (f" ({age_days}d old)" if age_days is not None else ""))

    # Port scan
    print(f"  │  Port scan ({len(SCAN_PORTS)} ports) …", end="", flush=True)
    ports = port_scan(domain)
    open_list = [f"{p['port']}/{p['service']}" for p in ports]
    print(f" {len(ports)} open" + (f" [{', '.join(open_list[:6])}]" if ports else ""))

    # TLS inspection
    print(f"  │  TLS certificate …", end="", flush=True)
    tls = tls_inspect(domain)
    # Verdict for the same handshake the certificate was read from.
    tls_val = tls_validation_from(tls)
    if tls["available"]:
        ca = tls["issuer"] or "unknown"
        risk_tag = f" [{tls['ca_risk']}]" if tls["ca_risk"] else ""
        print(f" {ca}{risk_tag}")
    else:
        print(f" not available")

    # HTTP fingerprint
    print(f"  │  HTTP fingerprint …", end="", flush=True)
    http = http_fingerprint(domain)
    if http["reachable"]:
        parts = []
        if http["server"]:
            parts.append(http["server"])
        if http["title"]:
            parts.append(f'"{http["title"][:40]}"')
        print(f" {http['status_code']} — {' | '.join(parts) or 'OK'}")
    else:
        print(f" unreachable")

    # Content: brand keyword detection.
    # Reuse the page body already downloaded by http_fingerprint rather than
    # issuing a second GET for the same URL.
    brand_hits = []
    if brand_keywords:
        body_lower = http.get("page_text_lower", "")
        for kw in brand_keywords:
            if kw.lower() in body_lower:
                brand_hits.append(kw)
    if brand_hits:
        print(f"  │  Brand keywords … {text_safe(', '.join(brand_hits[:5]), limit=200)}")

    # Email security
    print(f"  │  Email security …", end="", flush=True)
    email = email_security(domain)
    print(f" {email['assessment'][:50]}")

    # Reputation: VirusTotal
    # NOTE: the caller is responsible for inter-request pacing on the free tier
    # (see the --vt-delay handling in main()); we no longer sleep unconditionally
    # here, which previously wasted ~15s even after the final domain.
    vt = {}
    if vt_key:
        print(f"  │  VirusTotal …", end="", flush=True)
        vt = check_virustotal(domain, vt_key)
        if vt.get("available"):
            print(f" {vt['malicious']} malicious, {vt['suspicious']} suspicious")
        else:
            print(f" {vt.get('error', 'unavailable')}")

    # Reputation: AbuseIPDB
    abuseipdb = {}
    if abuseipdb_key and primary_ip:
        print(f"  │  AbuseIPDB …", end="", flush=True)
        abuseipdb = check_abuseipdb(primary_ip, abuseipdb_key)
        if abuseipdb.get("available"):
            print(f" score={abuseipdb['abuse_score']}%, "
                  f"reports={abuseipdb['total_reports']}, "
                  f"ISP={text_safe(abuseipdb.get('isp') or '?', limit=80)}")
        else:
            print(f" {abuseipdb.get('error', 'unavailable')}")

    # Screenshot
    screenshot_path = None
    if screenshot_dir:
        print(f"  │  Screenshot …", end="", flush=True)
        screenshot_path = capture_screenshot(domain, screenshot_dir)
        print(f" {'saved' if screenshot_path else 'failed'}")

    # Drop the transient full-page body used only for brand-keyword matching;
    # keeping it would bloat JSON reports (up to ~50KB per domain) and
    # duplicate content already summarised in title/technologies/etc.
    http.pop("page_text_lower", None)

    # Assemble recon result
    recon: dict = {
        "domain":          domain,
        "detection_type":  detection_type,
        "ip_addresses":    ips,
        "reverse_dns":     ptr,
        "creation_date":   creation_date,
        "domain_age_days": age_days,
        "registrar":       registrar,
        "ports":           ports,
        "tls":             tls,
        "tls_validation":  tls_val,
        "http":            http,
        "email_security":  email,
        "brand_keywords":  [text_safe(k, limit=80) for k in brand_hits],
        "virustotal":      vt,
        "abuseipdb":       abuseipdb,
        "screenshot":      screenshot_path,
    }

    # Risk scoring
    score, factors = calculate_risk(recon)
    recon["risk_score"]   = score
    recon["risk_label"]   = risk_label(score)
    recon["risk_factors"] = factors

    tier = risk_label(score)
    icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}[tier]
    print(f"  └─ Risk: {icon} {score}/100 ({tier})")

    return recon


# ══════════════════════════════════════════════════════════════════════════════
#  OUTPUT: JSON REPORT
# ══════════════════════════════════════════════════════════════════════════════

def save_json_report(results: list[dict], filepath: str) -> None:
    """Save full recon results as JSON."""
    report = {
        "tool":       "doppelsnare_recon",
        "version":    "1.0",
        "scan_date":  datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total":      len(results),
        "results":    results,
    }
    # backslashreplace: a report must never be lost (or left half-written)
    # because one remote-supplied character cannot be encoded.
    with open(filepath, "w", encoding="utf-8", errors="backslashreplace") as fh:
        json.dump(report, fh, indent=2, default=str, ensure_ascii=False)


# ══════════════════════════════════════════════════════════════════════════════
#  OUTPUT: CSV SUMMARY
# ══════════════════════════════════════════════════════════════════════════════

def save_csv_summary(results: list[dict], filepath: str) -> None:
    """Save a one-row-per-domain CSV for SIEM import."""
    fields = [
        "domain", "detection_type", "risk_score", "risk_label",
        "ip_addresses", "reverse_dns",
        "creation_date", "domain_age_days", "registrar", "open_ports",
        "tls_issuer", "tls_ca_risk", "tls_valid_chain", "cert_age_days",
        "http_status", "http_server", "page_title", "has_login_form",
        "suspicious_title", "technologies", "favicon_hash",
        "mx_present", "spf_present", "dmarc_present", "dmarc_policy",
        "email_assessment",
        "vt_malicious", "vt_suspicious", "abuseipdb_score",
        "brand_keywords_found", "risk_factors",
        "screenshot",
    ]
    with open(filepath, "w", newline="", encoding="utf-8",
              errors="backslashreplace") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for r in results:
            # csv_safe_row: almost every cell is text chosen by the scanned
            # host, and the file is meant to be opened in a spreadsheet.
            writer.writerow(csv_safe_row({
                "domain":              r["domain"],
                "detection_type":      r["detection_type"],
                "risk_score":          r["risk_score"],
                "risk_label":          r["risk_label"],
                "ip_addresses":        "|".join(r.get("ip_addresses", [])),
                "reverse_dns":         r.get("reverse_dns") or "",
                "creation_date":       r.get("creation_date") or "",
                "domain_age_days":     r.get("domain_age_days") if r.get("domain_age_days") is not None else "",
                "registrar":           r.get("registrar") or "",
                "open_ports":          "|".join(str(p["port"]) for p in r.get("ports", [])),
                "tls_issuer":          r.get("tls", {}).get("issuer") or "",
                "tls_ca_risk":         r.get("tls", {}).get("ca_risk") or "",
                "tls_valid_chain":     r.get("tls_validation", {}).get("valid_chain", ""),
                "cert_age_days":       r.get("tls", {}).get("cert_age_days") or "",
                "http_status":         r.get("http", {}).get("status_code") or "",
                "http_server":         r.get("http", {}).get("server") or "",
                "page_title":          r.get("http", {}).get("title") or "",
                "has_login_form":      r.get("http", {}).get("has_login_form", False),
                "suspicious_title":    r.get("http", {}).get("suspicious_title", False),
                "technologies":        "|".join(r.get("http", {}).get("technologies", [])),
                "favicon_hash":        r.get("http", {}).get("favicon_hash") or "",
                "mx_present":          r.get("email_security", {}).get("mx_present", False),
                "spf_present":         r.get("email_security", {}).get("spf_present", False),
                "dmarc_present":       r.get("email_security", {}).get("dmarc_present", False),
                "dmarc_policy":        r.get("email_security", {}).get("dmarc_policy") or "",
                "email_assessment":    r.get("email_security", {}).get("assessment") or "",
                "vt_malicious":        r.get("virustotal", {}).get("malicious") or "",
                "vt_suspicious":       r.get("virustotal", {}).get("suspicious") or "",
                "abuseipdb_score":     r.get("abuseipdb", {}).get("abuse_score") or "",
                "brand_keywords_found":"|".join(r.get("brand_keywords", [])),
                "risk_factors":        " | ".join(r.get("risk_factors", [])),
                "screenshot":          r.get("screenshot") or "",
            }))


# ══════════════════════════════════════════════════════════════════════════════
#  OUTPUT: HTML REPORT
# ══════════════════════════════════════════════════════════════════════════════

def save_html_report(results: list[dict], filepath: str) -> None:
    """Generate an analyst-ready HTML report with embedded screenshots."""
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Sort by risk score descending
    results = sorted(results, key=lambda r: r["risk_score"], reverse=True)

    rows_html = ""
    detail_html = ""

    for i, r in enumerate(results):
        score = r["risk_score"]
        label = r["risk_label"]
        color = {"CRITICAL":"#e74c3c","HIGH":"#e67e22","MEDIUM":"#f1c40f","LOW":"#2ecc71"}[label]
        d = html.escape(r["domain"])
        dtype = html.escape(r["detection_type"])

        # Summary table row
        tls_issuer = html.escape(r.get("tls",{}).get("issuer") or "—")
        http_title = html.escape((r.get("http",{}).get("title") or "—")[:50])
        login_flag = "⚠ YES" if r.get("http",{}).get("has_login_form") else "—"
        ports_str  = ", ".join(str(p["port"]) for p in r.get("ports",[]))
        ips_str    = html.escape(", ".join(r.get("ip_addresses",[])))
        email_a    = html.escape(r.get("email_security",{}).get("assessment","")[:40])

        rows_html += f"""
        <tr onclick="document.getElementById('detail-{i}').scrollIntoView({{behavior:'smooth'}})"
            style="cursor:pointer">
            <td><span style="display:inline-block;width:12px;height:12px;
                border-radius:50%;background:{color};margin-right:6px"></span>
                {score}</td>
            <td><strong>{d}</strong></td>
            <td>{dtype}</td>
            <td>{tls_issuer}</td>
            <td>{login_flag}</td>
            <td style="font-size:0.85em">{ports_str or '—'}</td>
        </tr>"""

        # Detail card
        factors_html = "".join(f"<li>{html.escape(f)}</li>" for f in r.get("risk_factors",[]))
        ports_detail = ""
        for p in r.get("ports",[]):
            banner = html.escape(p.get("banner","")[:80])
            ports_detail += f"<tr><td>{p['port']}</td><td>{p['service']}</td><td><code>{banner}</code></td></tr>"

        screenshot_html = ""
        if r.get("screenshot") and os.path.exists(r["screenshot"]):
            import base64
            with open(r["screenshot"], "rb") as sf:
                b64 = base64.b64encode(sf.read()).decode()
            screenshot_html = f"""
            <div style="margin-top:12px">
                <strong>Screenshot</strong><br>
                <img src="data:image/png;base64,{b64}"
                     style="max-width:100%;border:1px solid #ccc;border-radius:4px;margin-top:6px">
            </div>"""

        tls_info = r.get("tls", {})
        tls_html = f"""
        <tr><td>Issuer</td><td>{html.escape(tls_info.get('issuer') or '—')}</td></tr>
        <tr><td>Issuer Org</td><td>{html.escape(tls_info.get('issuer_org') or '—')}</td></tr>
        <tr><td>Subject CN</td><td>{html.escape(tls_info.get('subject_cn') or '—')}</td></tr>
        <tr><td>Valid From</td><td>{tls_info.get('not_before') or '—'}</td></tr>
        <tr><td>Valid Until</td><td>{tls_info.get('not_after') or '—'}</td></tr>
        <tr><td>Cert Age</td><td>{tls_info.get('cert_age_days','—')} days</td></tr>
        <tr><td>Self-Signed</td><td>{'Yes ⚠' if tls_info.get('self_signed') else 'No'}</td></tr>
        <tr><td>CA Risk</td><td>{tls_info.get('ca_risk') or '—'}</td></tr>
        <tr><td>Valid Chain</td><td>{'Yes' if r.get('tls_validation',{}).get('valid_chain') else 'No ⚠'}</td></tr>"""

        email_info = r.get("email_security", {})
        spf_val = html.escape(email_info.get("spf") or "—")
        dmarc_val = html.escape(email_info.get("dmarc") or "—")

        age_days = r.get("domain_age_days")
        reg_age = f" ({age_days} days old)" if age_days is not None else ""
        reg_str = html.escape((r.get("creation_date") or "unknown") + reg_age)
        registrar_str = html.escape(r.get("registrar") or "—")

        detail_html += f"""
        <div id="detail-{i}" style="border:2px solid {color};border-radius:8px;
             padding:16px;margin-bottom:24px;background:#fff">
            <h3 style="margin-top:0;color:{color}">{d}
                <span style="font-size:0.7em;background:{color};color:#fff;
                      padding:2px 8px;border-radius:4px;margin-left:8px">{label} — {score}/100</span></h3>
            <p style="color:#666;margin-top:-8px">{dtype} | IPs: {ips_str} | rDNS: {html.escape(r.get('reverse_dns') or '—')}</p>
            <p style="color:#666;margin-top:-4px">Registered: {reg_str} | Registrar: {registrar_str}</p>

            <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px">
                <div>
                    <strong>Risk Factors</strong>
                    <ul style="margin-top:4px;padding-left:20px">{factors_html or '<li>None identified</li>'}</ul>

                    <strong>TLS Certificate</strong>
                    <table class="detail">{tls_html}</table>
                </div>
                <div>
                    <strong>Open Ports</strong>
                    <table class="detail">
                        <tr><th>Port</th><th>Service</th><th>Banner</th></tr>
                        {ports_detail or '<tr><td colspan="3">No open ports detected</td></tr>'}
                    </table>

                    <strong>Email Security</strong>
                    <table class="detail">
                        <tr><td>MX</td><td>{'Active' if email_info.get('mx_present') else 'None'}</td></tr>
                        <tr><td>SPF</td><td style="font-size:0.8em;word-break:break-all">{spf_val}</td></tr>
                        <tr><td>DMARC</td><td style="font-size:0.8em;word-break:break-all">{dmarc_val}</td></tr>
                        <tr><td>Assessment</td><td>{html.escape(email_info.get('assessment') or '—')}</td></tr>
                    </table>
                </div>
            </div>

            <div style="margin-top:12px">
                <strong>HTTP</strong>:
                Status {r.get('http',{}).get('status_code','—')} |
                Server: {html.escape(r.get('http',{}).get('server') or '—')} |
                Title: "{http_title}" |
                Login form: {login_flag} |
                Techs: {html.escape(', '.join(r.get('http',{}).get('technologies',[])) or '—')} |
                Favicon MD5: <code>{r.get('http',{}).get('favicon_hash') or '—'}</code>
            </div>
            {screenshot_html}
        </div>"""

    page_html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>DoppelSnare Recon Report — {ts}</title>
<style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
           max-width: 1100px; margin: 0 auto; padding: 20px; background: #f5f5f5; color: #333; }}
    h1 {{ border-bottom: 3px solid #2c3e50; padding-bottom: 8px; }}
    table {{ border-collapse: collapse; width: 100%; margin-bottom: 16px; }}
    th, td {{ padding: 6px 10px; text-align: left; border-bottom: 1px solid #ddd; font-size: 0.9em; }}
    th {{ background: #2c3e50; color: #fff; }}
    tr:hover {{ background: #eef; }}
    table.detail {{ width: 100%; }}
    table.detail td:first-child {{ font-weight: 600; width: 120px; white-space: nowrap; }}
    .summary {{ background: #fff; padding: 16px; border-radius: 8px; margin-bottom: 24px;
                box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
    code {{ background: #f0f0f0; padding: 1px 4px; border-radius: 3px; font-size: 0.85em; }}
</style></head><body>
<h1>DoppelSnare Recon Report</h1>
<p>Generated: {ts} | Domains analysed: {len(results)}</p>

<div class="summary">
<h2>Summary</h2>
<table>
<tr><th>Risk</th><th>Domain</th><th>Type</th><th>TLS Issuer</th><th>Login Form</th><th>Open Ports</th></tr>
{rows_html}
</table>
</div>

<h2>Detailed Findings</h2>
{detail_html}

<p style="color:#999;font-size:0.8em;margin-top:40px">
    Generated by DoppelSnare Recon | {ts}
</p>
</body></html>"""

    with open(filepath, "w", encoding="utf-8", errors="backslashreplace") as fh:
        fh.write(page_html)


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════

BANNER = r"""
 ____                         _ ____
|  _ \  ___  _ __  _ __   ___| / ___| _ __   __ _ _ __ ___
| | | |/ _ \| '_ \| '_ \ / _ \ \___ \| '_ \ / _` | '__/ _ \
| |_| | (_) | |_) | |_) |  __/ |___) | | | | (_| | | |  __/
|____/ \___/| .__/| .__/ \___|_|____/|_| |_|\__,_|_|  \___|
            |_|   |_|                         R E C O N
"""


def main() -> None:
    ap = argparse.ArgumentParser(
        description="DoppelSnare Recon — Active domain reconnaissance",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
input sources (pick one):
  --baseline FILE    DoppelSnare baseline JSON
  --csv FILE         DoppelSnare SIEM lookup CSV
  --domains A,B,C    Comma-separated domain list
  --domain-file FILE One domain per line

examples:
  python doppelsnare_recon.py --baseline doppelsnare_baseline.json
  python doppelsnare_recon.py --csv siem_lookup.csv --screenshots ./shots
  python doppelsnare_recon.py --domains evil.com,bad.com --vt-key YOUR_KEY
  python doppelsnare_recon.py --domain-file targets.txt --html report.html
        """,
    )

    # Input sources
    inp = ap.add_argument_group("input")
    inp.add_argument("--baseline", metavar="FILE",
        help="DoppelSnare baseline JSON file")
    inp.add_argument("--csv", metavar="FILE",
        help="DoppelSnare SIEM lookup CSV file")
    inp.add_argument("--domains", metavar="LIST",
        help="Comma-separated domain list")
    inp.add_argument("--domain-file", metavar="FILE",
        help="Text file with one domain per line")

    # Output
    out = ap.add_argument_group("output")
    out.add_argument("--json", metavar="FILE", default=None,
        help="Save full JSON report (auto-named if omitted)")
    out.add_argument("--report-csv", metavar="FILE",
        help="Save CSV summary for SIEM import")
    out.add_argument("--html", metavar="FILE",
        help="Save HTML report with embedded screenshots")
    out.add_argument("--screenshots", metavar="DIR",
        help="Directory to save screenshots (requires playwright)")

    # API keys
    api = ap.add_argument_group("reputation APIs (optional)")
    api.add_argument("--vt-key", metavar="KEY",
        help="VirusTotal API key (free tier: 4 req/min)")
    api.add_argument("--vt-delay", type=float, default=15.5, metavar="SEC",
        help="Seconds to wait between VirusTotal calls (default: 15.5 for free "
             "tier's 4 req/min; set to 0 for paid keys)")
    api.add_argument("--abuseipdb-key", metavar="KEY",
        help="AbuseIPDB API key")

    # Options
    ap.add_argument("--brand-keywords", metavar="WORDS",
        help="Comma-separated brand keywords to detect in page content")
    ap.add_argument("--threads", type=int, default=10, metavar="N",
        help="Port scan threads per domain (default: 10)")

    args = ap.parse_args()

    # Never let an unencodable character abort a run part-way through.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass

    print(BANNER)

    # ── Dependency check ─────────────────────────────────────────────────────
    if not HAS_REQUESTS:
        print("  [!] requests not installed — HTTP fingerprinting disabled")
        print("      pip install requests")
    if not HAS_DNS:
        print("  [!] dnspython not installed — email security checks disabled")
        print("      pip install dnspython")
    if not HAS_PLAYWRIGHT:
        if args.screenshots:
            print("  [!] playwright not installed — screenshots disabled")
            print("      pip install playwright && playwright install chromium")
            args.screenshots = None

    # ── Load targets ─────────────────────────────────────────────────────────
    targets: list[dict] = []
    if args.baseline:
        targets = load_targets_from_baseline(args.baseline)
        print(f"  Input: {len(targets)} active domains from baseline '{args.baseline}'")
    elif args.csv:
        targets = load_targets_from_csv(args.csv)
        print(f"  Input: {len(targets)} active domains from CSV '{args.csv}'")
    elif args.domains:
        targets = load_targets_from_domains(args.domains)
        print(f"  Input: {len(targets)} domains from command line")
    elif args.domain_file:
        targets = load_targets_from_file(args.domain_file)
        print(f"  Input: {len(targets)} domains from '{args.domain_file}'")
    else:
        ap.error("No input specified. Use --baseline, --csv, --domains, or --domain-file")

    if not targets:
        print("  No targets to scan.")
        return

    # ── Parse brand keywords ─────────────────────────────────────────────────
    brand_kw = []
    if args.brand_keywords:
        brand_kw = [w.strip() for w in args.brand_keywords.split(",") if w.strip()]
        print(f"  Brand keywords: {text_safe(', '.join(brand_kw), limit=300)}")

    print(f"\n  Scanning {len(targets)} domain(s) …")
    print(f"  {'═' * 60}")

    # ── Run recon ────────────────────────────────────────────────────────────
    results: list[dict] = []
    failed: list[tuple[str, str]] = []
    use_vt = bool(args.vt_key)
    for idx, target in enumerate(targets):
        # One hostile or broken target must not cost the operator the results
        # for every other target: record the failure and carry on.
        try:
            recon = recon_domain(
                domain=target["domain"],
                detection_type=target["detection_type"],
                known_ips=target.get("ip_addresses", []),
                screenshot_dir=args.screenshots,
                vt_key=args.vt_key or "",
                abuseipdb_key=args.abuseipdb_key or "",
                brand_keywords=brand_kw,
                known_creation_date=target.get("creation_date"),
                known_registrar=target.get("registrar"),
            )
            results.append(recon)
        except Exception as exc:
            reason = text_safe(f"{type(exc).__name__}: {exc}", limit=200)
            failed.append((text_safe(target.get("domain", "?"), limit=80), reason))
            print(f"\n  [!] Recon failed: {reason}")

        # VirusTotal free-tier pacing: sleep BETWEEN calls only, never after
        # the final domain. Skip entirely when no VT key or delay is 0.
        if use_vt and args.vt_delay > 0 and idx < len(targets) - 1:
            time.sleep(args.vt_delay)

    # ── Print summary ────────────────────────────────────────────────────────
    results.sort(key=lambda r: r["risk_score"], reverse=True)

    print(f"\n  {'═' * 60}")
    print(f"  RECON SUMMARY — {len(results)} domains analysed")
    print(f"  {'═' * 60}")
    print(f"\n  {'Domain':<35} {'Risk':>6}  {'Label':<10} {'Login':<7} {'CA Risk':<10}")
    print(f"  {'─' * 75}")
    for r in results:
        d = r["domain"][:34]
        login = "⚠ YES" if r.get("http",{}).get("has_login_form") else "—"
        ca = r.get("tls",{}).get("ca_risk") or "—"
        icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}[r["risk_label"]]
        print(f"  {d:<35} {r['risk_score']:>4}  {icon} {r['risk_label']:<8} {login:<7} {ca}")

    crit = sum(1 for r in results if r["risk_label"] == "CRITICAL")
    high = sum(1 for r in results if r["risk_label"] == "HIGH")
    med  = sum(1 for r in results if r["risk_label"] == "MEDIUM")
    low  = sum(1 for r in results if r["risk_label"] == "LOW")
    print(f"\n  Breakdown: {crit} critical, {high} high, {med} medium, {low} low\n")
    if failed:
        print(f"  [!] {len(failed)} target(s) could NOT be analysed and are "
              "absent from the reports:")
        for name, reason in failed:
            print(f"        {name} — {reason}")
        print()

    # ── Save outputs ─────────────────────────────────────────────────────────
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    json_path = args.json or f"recon_report_{ts}.json"
    save_json_report(results, json_path)
    print(f"  [+] JSON report  : {json_path}")

    if args.report_csv:
        save_csv_summary(results, args.report_csv)
        print(f"  [+] CSV summary  : {args.report_csv}")

    if args.html:
        save_html_report(results, args.html)
        print(f"  [+] HTML report  : {args.html}")

    print()


if __name__ == "__main__":
    main()
