#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════╗
║                    DOPPELSNARE — COMMON                             ║
║   Shared DNS resolution and domain-parsing helpers                    ║
╚══════════════════════════════════════════════════════════════════════╝

Code shared by both DoppelSnare scripts:

    doppelsnare.py         — domain generation + DNS/WHOIS enrichment
    doppelsnare_recon.py   — active-domain reconnaissance

Both need to resolve DNS records against public resolvers and to break a raw
domain/URL into its registrable parts. That logic lived in both files with
subtly different resolver settings; it now lives here so a fix lands in one
place.

Depends only on the standard library plus optional dnspython — without it,
resolution degrades to the OS resolver (A records only), exactly as before.
"""

import json
import re
import socket
import threading
import urllib.error
import urllib.request
from datetime import datetime

# ── Optional dependencies ────────────────────────────────────────────────────

try:
    import dns.resolver
    import dns.exception
    HAS_DNS = True
except ImportError:
    HAS_DNS = False

try:
    import whois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False


# ══════════════════════════════════════════════════════════════════════════════
#  DNS RESOLUTION
# ══════════════════════════════════════════════════════════════════════════════

# Public recursive resolvers — avoids system-stub-resolver quirks and
# rate-limiting issues when firing hundreds of concurrent queries.
PUBLIC_NS = ["8.8.8.8", "1.1.1.1", "8.8.4.4", "9.9.9.9"]

_thread_local = threading.local()


def make_resolver(timeout: int = 5) -> "dns.resolver.Resolver":
    """
    Return a dnspython Resolver pointed at well-known public nameservers.

    Cached per-thread so we don't rebuild the resolver object on every query
    (each domain can trigger several record lookups; without caching that's a
    fresh resolver construction per lookup across thousands of domains).  A
    per-thread instance also keeps concurrent enrichment threads independent.
    """
    cached = getattr(_thread_local, "resolver", None)
    if cached is not None:
        return cached
    r = dns.resolver.Resolver()
    r.nameservers = PUBLIC_NS
    r.timeout     = timeout
    r.lifetime    = timeout * 3   # allow retries across the nameserver list
    _thread_local.resolver = r
    return r


def resolve(domain: str, rtype: str, timeout: int = 5) -> list[str]:
    """
    Resolve a DNS record type using public recursive resolvers.
    Returns an empty list on NXDOMAIN, NoAnswer, or any network failure.
    """
    if not HAS_DNS:
        return []
    try:
        r = make_resolver(timeout)
        # raise_on_no_answer=False prevents NoAnswer exceptions for empty
        # record sets (e.g. domain exists but has no MX record).
        answers = r.resolve(domain, rtype, raise_on_no_answer=False)
        return [str(a) for a in answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        return []
    except Exception:
        return []


def resolve_txt(domain: str, timeout: int = 5) -> list[str]:
    """
    Resolve TXT records, stripping the surrounding quotes dnspython includes.
    Used for SPF / DMARC / DKIM inspection.
    """
    return [txt.strip('"') for txt in resolve(domain, "TXT", timeout)]


def socket_resolve(domain: str) -> list[str]:
    """Fallback A/AAAA lookup via the OS resolver (no dnspython required)."""
    try:
        results = socket.getaddrinfo(domain, None)
        return list({r[4][0] for r in results})
    except socket.gaierror:
        return []


def reverse_dns(ip: str) -> str | None:
    """Perform a PTR lookup on an IP address; None if it has no reverse record."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror, OSError):
        return None


# ══════════════════════════════════════════════════════════════════════════════
#  DOMAIN PARSING
# ══════════════════════════════════════════════════════════════════════════════

# Common multi-part (public-suffix) TLDs. Not exhaustive, but covers the
# cases that would otherwise be mis-split (e.g. example.co.uk → name=example.co).
MULTI_TLDS = frozenset({
    "co.uk", "org.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "com.br", "net.br", "org.br", "gov.br",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "com.mx", "com.sg", "com.hk", "com.tw", "com.cn", "com.tr",
    "co.za", "org.za", "gov.za",
    "com.ua", "co.il", "com.ar", "com.co",
})


def parse_domain(raw: str) -> tuple[str, str, str]:
    """
    Return (name, tld, full_domain) from a raw domain/URL string.

    Handles scheme prefixes, paths, ports, a leading 'www.', and common
    multi-part TLDs (e.g. example.co.uk → name='example', tld='co.uk').
    """
    raw = raw.lower().strip()
    for scheme in ("https://", "http://"):
        if raw.startswith(scheme):
            raw = raw[len(scheme):]
    raw = raw.split("/")[0].split("?")[0].split(":")[0]   # strip path, query, port
    # Drop a leading www. so the registrable label is generated, not 'www.example'
    if raw.startswith("www."):
        raw = raw[4:]
    parts = raw.split(".")

    if len(parts) < 2:
        return raw, "com", raw + ".com"

    # Check for a two-label public suffix first (co.uk, com.au, …)
    if len(parts) >= 3:
        candidate_tld = ".".join(parts[-2:])
        if candidate_tld in MULTI_TLDS:
            return ".".join(parts[:-2]), candidate_tld, raw

    return ".".join(parts[:-1]), parts[-1], raw


# ══════════════════════════════════════════════════════════════════════════════
#  DOMAIN REGISTRATION (RDAP + WHOIS)
# ══════════════════════════════════════════════════════════════════════════════
#
# Registration metadata (registrar, creation/updated dates) via a three-tier
# fallback. Shared so both the detection engine (enrichment) and the recon
# engine (registration-age risk scoring) use one implementation.
#
# Strategy (in priority order):
#   1. RDAP over HTTPS (port 443) — structured JSON, modern standard. Uses
#      per-TLD endpoints from a built-in table; unknown TLDs fall back to the
#      rdap.org universal proxy.
#   2. Raw socket WHOIS (port 43) — plain-text fallback for TLDs not on RDAP.
#   3. python-whois library — last resort if both above fail.

# RDAP base URLs for common TLDs  (trailing slash required)
_RDAP_SERVERS: dict[str, str] = {
    "com":      "https://rdap.verisign.com/com/v1/",
    "net":      "https://rdap.verisign.com/net/v1/",
    "org":      "https://rdap.publicinterestregistry.org/rdap/",
    "info":     "https://rdap.afilias.net/rdap/",
    "biz":      "https://rdap.nic.biz/",
    "io":       "https://rdap.nic.io/",
    "co":       "https://rdap.nic.co/",
    "us":       "https://rdap.nic.us/",
    "app":      "https://rdap.nic.google/",
    "online":   "https://rdap.nic.online/",
    "site":     "https://rdap.nic.site/",
    "cloud":    "https://rdap.nic.cloud/",
    "services": "https://rdap.nic.services/",
    "support":  "https://rdap.nic.support/",
}

# WHOIS (port 43) servers — used when RDAP is unavailable
_WHOIS_SERVERS: dict[str, str] = {
    "com":      "whois.verisign-grs.com",
    "net":      "whois.verisign-grs.com",
    "org":      "whois.pir.org",
    "info":     "whois.afilias.net",
    "biz":      "whois.neulevel.biz",
    "io":       "whois.nic.io",
    "co":       "whois.nic.co",
    "us":       "whois.nic.us",
    "app":      "whois.nic.google",
    "online":   "whois.nic.online",
    "site":     "whois.nic.site",
    "cloud":    "whois.nic.cloud",
    "services": "whois.nic.services",
    "support":  "whois.nic.support",
}

_PRIVACY_PLACEHOLDERS = frozenset({
    "redacted for privacy", "not disclosed", "data protected",
    "withheld for privacy", "gdpr masked", "contact privacy inc.",
})


def rdap_lookup(domain: str, timeout: int = 10) -> dict:
    """
    Query an RDAP endpoint (HTTPS) for registration metadata.
    Returns a dict with registrar / creation_date / updated_date keys.
    Falls back to rdap.org universal proxy if the TLD-specific server fails.
    """
    result: dict = {"registrar": None, "creation_date": None, "updated_date": None}
    tld = domain.rsplit(".", 1)[-1].lower()

    urls_to_try: list[str] = []
    if tld in _RDAP_SERVERS:
        urls_to_try.append(_RDAP_SERVERS[tld] + "domain/" + domain)
    # Universal RDAP proxy as fallback (or primary for unknown TLDs)
    urls_to_try.append(f"https://rdap.org/domain/{domain}")

    for url in urls_to_try:
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "Accept": "application/rdap+json, application/json",
                    "User-Agent": "doppelsnare/1.0",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data: dict = json.loads(resp.read())

            # ── Registrar ────────────────────────────────────────────────────
            for entity in data.get("entities", []):
                if "registrar" in entity.get("roles", []):
                    # vcardArray[1] holds the actual vCard properties
                    vcard = entity.get("vcardArray", [None, []])[1]
                    for prop in vcard:
                        if prop[0] == "fn" and prop[3]:
                            val = prop[3].strip()
                            if val.lower() not in _PRIVACY_PLACEHOLDERS:
                                result["registrar"] = val
                            break
                    if result["registrar"]:
                        break

            # ── Dates ────────────────────────────────────────────────────────
            for event in data.get("events", []):
                action = event.get("eventAction", "").lower()
                date   = event.get("eventDate", "")
                # Trim to YYYY-MM-DD for readability
                short  = date[:10] if date else None
                if action == "registration" and not result["creation_date"]:
                    result["creation_date"] = short
                elif action == "last changed" and not result["updated_date"]:
                    result["updated_date"] = short

            # If we got at least something useful, stop trying URLs
            if any(result.values()):
                return result

        except (urllib.error.URLError, TimeoutError, ValueError,
                KeyError, IndexError, TypeError, AttributeError):
            # Expected failure modes when fetching/parsing an RDAP endpoint:
            # network/HTTP errors (HTTPError subclasses URLError), timeouts,
            # malformed JSON (JSONDecodeError subclasses ValueError), or an
            # unexpected response shape. Move on to the next URL. Genuine code
            # bugs (e.g. NameError) are deliberately NOT caught here.
            continue

    return result


def _raw_whois(domain: str, server: str, port: int = 43, timeout: int = 10) -> str:
    """Open a raw TCP connection to a WHOIS server and return the text response."""
    try:
        with socket.create_connection((server, port), timeout=timeout) as s:
            s.sendall(f"{domain}\r\n".encode())
            chunks: list[bytes] = []
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except Exception:
        return ""


def _whois_text_field(raw: str, *labels: str) -> str | None:
    """Extract the first matching field value from plain-text WHOIS output."""
    for label in labels:
        m = re.search(
            rf"^{re.escape(label)}\s*:\s*(.+)$",
            raw, re.MULTILINE | re.IGNORECASE,
        )
        if m:
            val = m.group(1).strip()
            if val and val.lower() not in _PRIVACY_PLACEHOLDERS:
                return val
    return None


def _whois_socket_lookup(domain: str) -> dict:
    """Port-43 WHOIS lookup. Returns partial result dict."""
    result: dict = {"registrar": None, "creation_date": None, "updated_date": None}
    tld = domain.rsplit(".", 1)[-1].lower()

    server = _WHOIS_SERVERS.get(tld)
    if not server:
        # Ask IANA for the authoritative WHOIS server
        iana_raw = _raw_whois(tld, "whois.iana.org", timeout=8)
        m = re.search(r"^whois:\s*(\S+)", iana_raw, re.MULTILINE | re.IGNORECASE)
        if m:
            server = m.group(1).strip()

    if not server:
        return result

    raw = _raw_whois(domain, server)
    if not raw:
        return result

    result["registrar"] = _whois_text_field(
        raw, "Registrar", "registrar", "Sponsoring Registrar",
    )
    result["creation_date"] = _whois_text_field(
        raw, "Creation Date", "Created On", "Created", "created",
        "Registration Time", "Registered",
    )
    result["updated_date"] = _whois_text_field(
        raw, "Updated Date", "Last Modified", "Last Updated On",
        "Last Updated", "modified", "Last Update",
    )
    return result


def whois_lookup(domain: str) -> dict:
    """
    Full registration metadata lookup with three-tier fallback:
      1. RDAP (HTTPS / port 443) — structured JSON, preferred
      2. Raw socket WHOIS (port 43) — plain-text fallback
      3. python-whois library — last resort
    Returns a dict with registrar / creation_date / updated_date keys (any of
    which may be None).
    """
    # Tier 1: RDAP
    result = rdap_lookup(domain)
    if any(result.values()):
        return result

    # Tier 2: port-43 WHOIS
    result = _whois_socket_lookup(domain)
    if any(result.values()):
        return result

    # Tier 3: python-whois
    if HAS_WHOIS:
        try:
            w = whois.whois(domain)
            result["registrar"] = result["registrar"] or getattr(w, "registrar", None)
            if not result["creation_date"]:
                cd = getattr(w, "creation_date", None)
                if isinstance(cd, list): cd = cd[0]
                result["creation_date"] = str(cd) if cd else None
            if not result["updated_date"]:
                ud = getattr(w, "updated_date", None)
                if isinstance(ud, list): ud = ud[0]
                result["updated_date"] = str(ud) if ud else None
        except Exception:
            pass

    return result


def registration_age_days(creation_date: str | None, now: datetime | None = None) -> int | None:
    """
    Days between a domain's registration date and now.

    Accepts the varied `creation_date` strings the lookups return — RDAP's
    'YYYY-MM-DD', python-whois's 'YYYY-MM-DD HH:MM:SS', or any string that
    begins with an ISO date. Returns None if no date can be parsed, and never
    returns a negative age (a future-dated registration clamps to 0).
    """
    if not creation_date:
        return None
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", str(creation_date))
    if not m:
        return None
    try:
        created = datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None
    delta = (now or datetime.now()) - created
    return max(delta.days, 0)
