"""
Security regression tests.

Each test pins the *secure* behaviour for one weakness found in the December
2026 security review (IDs in the test names refer to that review). They use
loopback sockets and monkeypatching only; nothing here contacts another host.

Run:  python -m pytest tests/test_security_regressions.py -q
"""
import csv
import datetime as dt
import gzip
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import doppelsnare as ds
import doppelsnare_common as common
import doppelsnare_recon as recon

ESC = "\x1b"


# ── helpers ──────────────────────────────────────────────────────────────────

class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass


def _serve(handler) -> int:
    srv = HTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def _tcp_server(on_conn) -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)

    def loop():
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=on_conn, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return sock.getsockname()[1]


def _page(body: bytes, headers: dict | None = None, favicon: bytes = b"ico"):
    class Page(_Quiet):
        def do_GET(self):
            data = favicon if self.path == "/favicon.ico" else body
            self.send_response(200)
            for k, v in (headers or {}).items():
                if self.path != "/favicon.ico":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    return _serve(Page)


def _csv_rows(path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _record(**http) -> dict:
    return {"domain": "lookalike.example", "detection_type": "File",
            "risk_score": 0, "risk_label": "LOW", "http": http}


# ── target validation (VULN-001, 014, 021) ───────────────────────────────────

@pytest.mark.parametrize("raw", [
    "evil.com/../../files/abc", "evil.com?x=1", "evil.com#f", "user@evil.com",
    "127.0.0.1", "127.0.0.1:8080", "evil.com:6379", "http://evil.com",
    "[::1]", "evil.com\x1b[2J", "evil .com", "localhost", "1.2.3.4.5", "", None,
    "a" * 64 + ".com", "-bad.com",
])
def test_normalise_target_rejects_everything_but_hostnames(raw):
    assert common.normalise_target(raw) is None


def test_normalise_target_canonicalises_hostnames():
    assert common.normalise_target(" Example.COM. ") == "example.com"
    assert common.normalise_target("münchen.de") == "xn--mnchen-3ya.de"


def test_loaders_drop_injected_targets(tmp_path, capsys):
    bad = "evil.com/../../files/abc"
    f = tmp_path / "t.txt"
    f.write_text(f"good.com\n{bad}\n127.0.0.1:9/x\nevil.com{ESC}[2J\n")
    assert [t["domain"] for t in recon.load_targets_from_file(str(f))] == ["good.com"]

    b = tmp_path / "b.json"
    b.write_text(json.dumps({"active_domains": {
        bad: {}, "ok.net": {"detection_type": f"T{ESC}[8m",
                            "ip_addresses": ["8.8.8.8", "evil/../x"],
                            "registrar": f"R{ESC}]0;x\x07"},
    }}))
    (t,) = recon.load_targets_from_baseline(str(b))
    assert t["domain"] == "ok.net" and t["ip_addresses"] == ["8.8.8.8"]
    assert ESC not in t["detection_type"] + t["registrar"]

    c = tmp_path / "s.csv"
    c.write_text(f"domain,is_active,ip\n{bad},true,\nfine.org,true,10.0.0.1|zzz\n")
    (t,) = recon.load_targets_from_csv(str(c))
    assert t["domain"] == "fine.org" and t["ip_addresses"] == ["10.0.0.1"]

    assert ESC not in capsys.readouterr().out      # the warnings are escaped too


def test_recon_domain_refuses_non_hostname():
    with pytest.raises(ValueError):
        recon.recon_domain("127.0.0.1:80/admin", "File", [], None, "", "", [])


def test_virustotal_request_is_pinned_to_the_domain_endpoint(monkeypatch):
    calls = []

    class Resp:
        status_code = 404

    def fake_get(url, **kw):
        calls.append((url, kw))
        return Resp()

    monkeypatch.setattr(recon._requests, "get", fake_get)
    r = recon.check_virustotal("evil.com/../../files/abc", "KEY")
    assert calls == [] and "invalid" in r["error"]

    recon.check_virustotal("Evil.com", "KEY")
    (url, kw), = calls
    assert url == "https://www.virustotal.com/api/v3/domains/evil.com"
    assert kw["allow_redirects"] is False

    calls.clear()
    recon.check_abuseipdb("1.2.3.4&x=1", "KEY")
    assert calls == []
    recon.check_abuseipdb("8.8.8.8", "KEY")
    assert calls[0][1]["allow_redirects"] is False


# ── HTTP fetch (VULN-002, 003, 004, 005, 006) ────────────────────────────────

def test_redirect_to_internal_service_is_not_followed():
    hits = []

    class Internal(_Quiet):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
    iport = _serve(Internal)

    class Suspect(_Quiet):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{iport}/admin/delete?id=1")
            self.send_header("Content-Length", "0")
            self.end_headers()
    sport = _serve(Suspect)

    r = recon.http_fingerprint(f"127.0.0.1:{sport}")
    assert hits == []
    assert r["reachable"] and r["status_code"] == 302
    assert r["redirect_blocked"] == f"http://127.0.0.1:{iport}/admin/delete?id=1"
    assert r["favicon_hash"] is None
    score, factors = recon.calculate_risk({"http": r})
    assert any("not followed" in f for f in factors)


@pytest.mark.parametrize("url,ok", [
    ("https://scanned.example/login", True),          # same host, standard port
    ("http://scanned.example:6379/", False),          # same host, other port
    ("http://127.0.0.1/", False),
    ("http://169.254.169.254/latest/meta-data/", False),
    ("http://[::1]/", False),
    ("file:///etc/passwd", False),
    ("gopher://scanned.example/", False),
])
def test_redirect_policy(url, ok, monkeypatch):
    monkeypatch.setattr(recon, "is_public_host", common.is_public_host)
    monkeypatch.setattr(common.socket, "getaddrinfo",
                        lambda h, *a, **k: [(2, 1, 6, "", (h.strip("[]"), 0))]
                        if h[0].isdigit() or ":" in h else
                        (_ for _ in ()).throw(socket.gaierror()))
    assert recon._redirect_allowed(url, "https://scanned.example") is ok


def test_body_is_capped_even_when_compressed():
    blob = gzip.compress(b"\0" * (8 * 1024 * 1024))
    assert len(blob) < 20_000
    port = _page(blob, {"Content-Encoding": "gzip"})
    r = recon.http_fingerprint(f"127.0.0.1:{port}")
    assert r["reachable"] and r["truncated"] is True
    assert r["content_length"] <= recon.HTTP_MAX_BODY
    assert r["favicon_hash"] is None       # no second request to a flooding host


def test_oversized_favicon_is_not_buffered_or_hashed():
    port = _page(b"<title>x</title>", favicon=b"\0" * (recon.HTTP_MAX_FAVICON + 4096))
    r = recon.http_fingerprint(f"127.0.0.1:{port}")
    assert r["title"] == "x" and r["favicon_hash"] is None


def test_slow_drip_cannot_outlast_the_deadline():
    class Drip(_Quiet):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            try:
                for _ in range(40):
                    self.wfile.write(b"a")
                    self.wfile.flush()
                    time.sleep(0.25)
            except Exception:
                pass
    port = _serve(Drip)
    t0 = time.monotonic()
    r = recon.http_fingerprint(f"127.0.0.1:{port}", timeout=1)
    assert time.monotonic() - t0 < 4.5          # was ~10 s (page) + ~10 s (favicon)
    assert r["truncated"] is True


def test_declared_charset_cannot_produce_unencodable_text(tmp_path):
    port = _page(b"<title>\\ud800 Sign in</title>",
                 {"Content-Type": "text/html; charset=unicode_escape",
                  "Server": "x\xed\xa0\x80"})
    r = recon.http_fingerprint(f"127.0.0.1:{port}")
    json.dumps(r, ensure_ascii=False).encode("utf-8")     # must not raise
    rec = _record(**r)
    recon.save_json_report([rec], str(tmp_path / "r.json"))
    recon.save_csv_summary([rec], str(tmp_path / "r.csv"))
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["total"] == 1


def test_analysis_regexes_are_linear_on_hostile_input():
    body = "<form " * 8000 + "<input " * 8000 + "<title>" * 4000
    hdrs = recon.header_text({"X": "Server" * 20000, "Y": "X-Powered-By" * 5000})
    assert len(hdrs) <= 8192
    t0 = time.perf_counter()
    for pat in recon.LOGIN_FORM_PATTERNS:
        recon.re.search(pat, body, recon.re.IGNORECASE)
    for pats in recon.TECH_SIGNATURES.values():
        for pat in pats:
            recon.re.search(pat, hdrs + "\n" + ("Server" * 3300), recon.re.IGNORECASE)
    recon.re.search(r'<title[^>]{0,200}>(.{0,300}?)</title>', body,
                    recon.re.IGNORECASE | recon.re.DOTALL)
    assert time.perf_counter() - t0 < 2.0


# ── output neutralisation (VULN-007, 009, 010, 020) ──────────────────────────

def test_text_safe_and_csv_safe():
    out = common.text_safe(f"a{ESC}[2J\x07\r\n‮\ud800b")
    assert out == "a\\x1b[2J\\x07\\r\\n\\u202e\\ud800b"
    out.encode("utf-8")
    for lead in ("=1+1", "+1", "-1", "@SUM(A1)", "\t=1", " =1"):
        assert common.csv_safe(lead).startswith("'")
    assert common.csv_safe("plain") == "plain" and common.csv_safe(7) == 7


def test_recon_csv_cells_cannot_be_formulas(tmp_path):
    rec = _record(title='=HYPERLINK("http://x","y")', server="=1+1")
    rec.update(reverse_dns="+cmd|' /C calc'!A0", registrar="@SUM(1)",
               tls={"issuer": "-2+3"})
    out = tmp_path / "r.csv"
    recon.save_csv_summary([rec], str(out))
    (row,) = _csv_rows(out)
    for col in ("page_title", "http_server", "reverse_dns", "registrar", "tls_issuer"):
        assert row[col].startswith("'"), col


def _enriched(**over):
    info = {"domain": "examp1e.com", "active": True, "resolves": True,
            "ip_addresses": ["8.8.8.8"], "ipv6_addresses": [],
            "name_servers": ["=cmd|'/Ccalc'!A0.attacker.com."],
            "mail_servers": ["+10 mx.attacker.com."],
            "registrar": '=HYPERLINK("http://x")', "creation_date": "@now",
            "updated_date": None}
    info.update(over)
    return {"Typosquatting": [info]}


def test_detection_csv_cells_cannot_be_formulas(tmp_path):
    siem, delta = tmp_path / "s.csv", tmp_path / "d.csv"
    ds.save_siem_csv(_enriched(), "example.com", str(siem))
    (row,) = _csv_rows(siem)
    for col in ("name_servers", "mail_servers", "registrar", "creation_date"):
        assert row[col].startswith("'"), col

    d = ds.compare_with_baseline(_enriched(), {"active_domains": {
        "=gone.com": {"detection_type": "+T", "first_seen": "=1"}}})
    ds.save_delta_csv(d, "example.com", str(delta))
    for row in _csv_rows(delta):
        for col in ("domain", "registrar", "name_servers", "first_seen"):
            assert not row[col].startswith(("=", "+", "-", "@")), (col, row[col])


def test_reports_and_console_escape_control_sequences(tmp_path, capsys):
    evil = f"Evil{ESC}[2J{ESC}[H Registrar"
    enriched = _enriched(registrar=evil, name_servers=[f"ns{ESC}]0;t\x07.x."])
    ds.print_active_result(enriched["Typosquatting"][0], "Typosquatting")
    delta = ds.compare_with_baseline(enriched, {
        "scan_date": f"2026{ESC}[8m",
        "active_domains": {f"old{ESC}[1A.com": {"first_seen": f"x{ESC}c", "last_seen": "y"}},
    })
    ds.print_delta_report(delta)
    txt = tmp_path / "r.txt"
    ds.save_txt_report({"Typosquatting": ["examp1e.com"]}, enriched, "example.com", str(txt))
    assert ESC not in capsys.readouterr().out
    assert ESC not in txt.read_text(encoding="utf-8")


def test_keywords_must_be_dns_label_text(tmp_path, capsys):
    f = tmp_path / "k.txt"
    f.write_text(f"# c\nbank\n=cmd|x\nsecure-pay\nbad word\nx{ESC}[2J\n")
    assert ds.load_keywords(str(f)) == ["bank", "secure-pay"]
    assert ESC not in capsys.readouterr().out


def test_one_failing_target_does_not_lose_the_batch(tmp_path, monkeypatch, capsys):
    def fake(domain, **kw):
        if domain == "a.com":
            raise UnicodeEncodeError("utf-8", "\ud800", 0, 1, "boom")
        return {"domain": domain, "detection_type": "Manual", "risk_score": 5,
                "risk_label": "LOW", "http": {}, "tls": {}}
    monkeypatch.setattr(recon, "recon_domain", fake)
    out = tmp_path / "r.json"
    monkeypatch.setattr(recon.sys, "argv",
                        ["recon", "--domains", "a.com,b.com", "--json", str(out)])
    recon.main()
    assert [r["domain"] for r in json.loads(out.read_text())["results"]] == ["b.com"]
    assert "could NOT be analysed" in capsys.readouterr().out


# ── activity and block indicators (VULN-008, 013) ────────────────────────────

def _fake_dns(monkeypatch, records: dict):
    monkeypatch.setattr(ds, "_resolve", lambda d, rtype="A": list(records.get(rtype, [])))
    monkeypatch.setattr(ds, "_socket_resolve", lambda d: [])
    monkeypatch.setattr(ds, "_whois_lookup", lambda d: {
        "registrar": None, "creation_date": None, "updated_date": None})


def test_mail_only_lookalike_is_active_and_critical(tmp_path, monkeypatch):
    _fake_dns(monkeypatch, {"MX": ["10 mx.evil.net."], "NS": ["ns1.evil.net."]})
    info = ds.enrich_domain("examp1e.com")
    assert info["active"] is True and info["resolves"] is False

    enriched = {"Typosquatting": [info]}
    siem, block, txt = (tmp_path / n for n in ("s.csv", "b.csv", "r.txt"))
    ds.save_siem_csv(enriched, "example.com", str(siem), active_only=True)
    assert _csv_rows(siem)[0]["severity"] == "critical"
    ds.save_blocklist_csv(enriched, "example.com", str(block))
    assert [r["indicator"] for r in _csv_rows(block)] == ["examp1e.com"]
    ds.save_txt_report({"Typosquatting": ["examp1e.com"]}, enriched, "example.com", str(txt))
    assert "REGISTERED, NO WEB" in txt.read_text(encoding="utf-8")
    assert ds.compare_with_baseline(enriched, {"active_domains": {}})["new"]


def test_unpublished_domain_is_still_inactive(monkeypatch):
    _fake_dns(monkeypatch, {})
    assert ds.enrich_domain("nope.example")["active"] is False


def test_blocklist_only_carries_public_unprotected_addresses(tmp_path):
    enriched = _enriched(
        ip_addresses=["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.1",
                      "8.8.8.8", "1.1.1.1", "9.9.9.9"],
        ipv6_addresses=["::1", "fe80::1", "2606:4700:4700::1111"],
        name_servers=[], mail_servers=[], registrar=None, creation_date=None)
    out = tmp_path / "b.csv"
    ds.save_blocklist_csv(enriched, "example.com", str(out),
                          protected_ips={"1.1.1.1"},
                          protected_nets=[ds.ipaddress.ip_network("9.9.9.0/24")])
    assert [r["indicator"] for r in _csv_rows(out)] == [
        "examp1e.com", "8.8.8.8", "2606:4700:4700::1111"]

    siem = tmp_path / "s.csv"
    ds.save_siem_csv(enriched, "example.com", str(siem), protected_ips={"1.1.1.1"})
    flags = {r["ip"]: r["ip_blockable"] for r in _csv_rows(siem)}
    assert flags["8.8.8.8"] == "true" and flags["127.0.0.1"] == "false"
    assert flags["1.1.1.1"] == "false"


def test_ipv6_change_is_reported_in_delta():
    cur = _enriched(ipv6_addresses=["2606:4700:4700::1111"], name_servers=[],
                    mail_servers=[], registrar=None)
    prev = {"active_domains": {"examp1e.com": {
        "ip_addresses": ["8.8.8.8"], "ipv6_addresses": ["2001:4860:4860::8888"]}}}
    (chg,) = ds.compare_with_baseline(cur, prev)["changed"]
    assert "ip" in chg["changes"]


def test_homograph_generator_never_emits_the_target_itself():
    for name in ("example", "paypal", "google", "hello"):
        for variant in ds.generate_idn_homograph(name, "com"):
            label = variant.rsplit(".", 1)[0]
            assert label.encode("idna").decode("ascii") != name, variant


# ── TLS (VULN-011, 012) ──────────────────────────────────────────────────────

def test_withheld_or_unparseable_certificate_is_not_a_clean_bill():
    assert recon._parse_der_cert_detail(b"\x30\x03\x02\x01\x01")[0] is None
    served = {"tls_served": True, "available": False, "chain_verified": False}
    score, factors = recon.calculate_risk(
        {"tls": served, "tls_validation": recon.tls_validation_from(served)})
    assert score >= 25 and any("withheld or unparseable" in f for f in factors)
    assert recon.calculate_risk({"tls": {"available": False}})[0] == 0   # no TLS at all


def _forged_cert(tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = lambda cn, org: x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name("lookalike.example", "Evil"))
            .issuer_name(name("DigiCert TLS RSA SHA256 2020 CA1", "DigiCert Inc"))
            .public_key(key.public_key()).serial_number(1234)
            .not_valid_before(now - dt.timedelta(days=900))
            .not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    pem = tmp_path / "c.pem"
    pem.write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption()))
    return str(pem)


def test_unverified_certificate_is_never_classified_by_its_issuer_name(tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(_forged_cert(tmp_path))

    def on_conn(c):
        try:
            with ctx.wrap_socket(c, server_side=True) as s:
                s.recv(1)
        except Exception:
            pass
    port = _tcp_server(on_conn)

    tls = recon.tls_inspect("127.0.0.1", port=port, timeout=3)
    assert tls["tls_served"] and tls["available"]
    assert tls["issuer"].startswith("DigiCert")
    assert tls["chain_verified"] is False
    assert tls["ca_risk"] == "unverified"                    # was "standard"
    assert recon.tls_validation_from(tls)["valid_chain"] is False
    score, _ = recon.calculate_risk(
        {"tls": tls, "tls_validation": recon.tls_validation_from(tls)})
    assert score >= 10


def test_short_ca_tokens_match_whole_words_only():
    assert recon._HIGH_RISK_CA_RE.search("r3 let's encrypt")
    assert recon._HIGH_RISK_CA_RE.search("e5")
    assert not recon._HIGH_RISK_CA_RE.search("verisign class 3 server3 ca")
    assert not recon._HIGH_RISK_CA_RE.search("the5 trust services")


def test_dmarc_policy_is_not_read_from_the_sp_tag(monkeypatch):
    monkeypatch.setattr(recon, "_dns_txt",
                        lambda n: ["v=DMARC1; sp=reject; p=none"] if n.startswith("_dmarc") else [])
    monkeypatch.setattr(recon, "_dns_resolve", lambda d, t="A": ["10 mx.x."])
    assert recon.email_security("x.example")["dmarc_policy"] == "none"


# ── WHOIS (VULN-015, 016, 018, 019) ──────────────────────────────────────────

@pytest.mark.parametrize("server", [
    "10.11.12.13", "127.0.0.1", "localhost", "169.254.169.254", "[::1]",
    "whois.nic.example:8080", "whois.nic.example/x", "",
])
def test_whois_referral_must_be_a_public_hostname(server, monkeypatch):
    monkeypatch.setattr(common.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("127.0.0.1", 0))])
    assert common.valid_whois_referral(server) is False


def test_forged_iana_referral_is_ignored(monkeypatch):
    asked = []

    def fake_raw(domain, server, *a, **k):
        asked.append(server)
        return "whois: 10.11.12.13\n" if server == "whois.iana.org" else "Registrar: X\n"
    monkeypatch.setattr(common, "_raw_whois", fake_raw)
    assert common._whois_socket_lookup("lookalike.zzzunknown")["registrar"] is None
    assert asked == ["whois.iana.org"]


def test_whois_reply_size_and_duration_are_bounded():
    def flood(c):
        try:
            c.recv(100)
            c.sendall(b"x" * (2 * 1024 * 1024))
        except Exception:
            pass
        c.close()
    out = common._raw_whois("examp1e.com", "127.0.0.1", port=_tcp_server(flood), timeout=2)
    assert len(out) == common._WHOIS_MAX_BYTES

    def drip(c):
        try:
            c.recv(100)
            for _ in range(40):
                c.sendall(b"a")
                time.sleep(0.25)
        except Exception:
            pass
        c.close()
    t0 = time.monotonic()
    common._raw_whois("examp1e.com", "127.0.0.1", port=_tcp_server(drip), timeout=1)
    assert time.monotonic() - t0 < 2.5


def test_tier3_never_uses_the_library_network_client(monkeypatch):
    import whois

    def boom(*a, **k):
        raise AssertionError("python-whois network client must not be called")
    monkeypatch.setattr(whois, "whois", boom)
    monkeypatch.setattr(common, "rdap_lookup", lambda d, timeout=10: {
        "registrar": None, "creation_date": None, "updated_date": None})
    monkeypatch.setattr(common, "_whois_fetch", lambda d: "No match for domain\n")
    assert common.whois_lookup("examp1e.com") == {
        "registrar": None, "creation_date": None, "updated_date": None}


def test_registration_fields_are_neutralised_at_the_source(monkeypatch):
    monkeypatch.setattr(common, "rdap_lookup", lambda d, timeout=10: {
        "registrar": ["Evil\x1b[2J", "x"], "creation_date": 20200101,
        "updated_date": None})
    r = common.whois_lookup("examp1e.com")
    assert r == {"registrar": "Evil\\x1b[2J", "creation_date": "20200101",
                 "updated_date": None}
