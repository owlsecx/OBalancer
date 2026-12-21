from __future__ import annotations

import contextlib
import json
import re
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from .colours import CY, DM, GR, OR, R, RD, SEP, YL, c
from .config import cfg
from .console import log_detect, log_dim, log_err, log_find, log_info, log_ok, log_sec, log_warn, prompt
from .data_tables import CDN_SIGNATURES, CNAME_CDN_PATTERNS, DNS_SERVERS, WAF_BLOCK_CODES, WAF_BLOCK_KEYWORDS, WAF_PROBES, WAF_SIGNATURES
from .deps import DNS_OK, OSSL_OK, REQ_OK, ossl, requests

if DNS_OK:
    import dns.resolver
    import dns.exception
from .identity import VERSION
from .io_helpers import _ask_save
from .results import _empty_results

class OBalancerDetector:

    def __init__(self) -> None:
        self.results: Dict[str, Any] = _empty_results()
        self._session: Optional["requests.Session"] = None
        self._scan_start: float = 0.0

    # ── session ──────────────────────────────────────────────
    def _get_session(self) -> "requests.Session":
        if self._session is None:
            s = requests.Session()
            s.headers.update({"User-Agent": cfg["ua"]})
            s.verify  = cfg["verify_tls"]
            self._session = s
        return self._session

    def _close_session(self) -> None:
        if self._session:
            with contextlib.suppress(Exception):
                self._session.close()
            self._session = None

    # ── HTTP helpers ─────────────────────────────────────────
    def _get(self, url: str, suffix: str = "", raise_on_error: bool = False) \
            -> Optional["requests.Response"]:
        try:
            return self._get_session().get(
                url + suffix,
                timeout=cfg["timeout"],
                allow_redirects=cfg["follow_redirects"],
            )
        except requests.exceptions.SSLError as e:
            self.results["errors"].append(f"SSL: {e}")
        except requests.exceptions.ConnectionError as e:
            self.results["errors"].append(f"Connection: {e}")
        except requests.exceptions.Timeout:
            self.results["errors"].append(f"Timeout: {url}{suffix}")
        except Exception as e:
            self.results["errors"].append(str(e))
        if raise_on_error:
            raise RuntimeError(f"Cannot reach {url}")
        return None

    def _best_url(self, host: str) -> Optional[str]:
        """Try https first, fall back to http."""
        for proto in ("https", "http"):
            r = self._get(f"{proto}://{host}")
            if r is not None:
                return f"{proto}://{host}"
        return None

    @staticmethod
    def _norm_host(target: str) -> str:
        t = target.strip()
        if t.startswith(("http://", "https://")):
            parsed = urlparse(t)
            t = parsed.netloc or parsed.path
        return t.lower().rstrip("/")

    # ── DNS LB ───────────────────────────────────────────────
    def detect_dns_lb(self, host: str) -> bool:
        log_sec("DNS LOAD BALANCING DETECTION")
        print(SEP)
        if not DNS_OK:
            log_err("dnspython not installed.  pip install dnspython")
            return False

        per_resolver: Dict[str, Dict[str, Any]] = {}
        all_ipv4:     Set[str] = set()
        all_ipv6:     Set[str] = set()
        all_cname:    Set[str] = set()
        ttl_vals:     List[int] = []
        _dns_lock = threading.Lock()

        def _query_one(srv_ip: str, srv_label: str) -> None:
            res = dns.resolver.Resolver(configure=False)
            res.nameservers  = [srv_ip]
            res.timeout      = cfg["timeout"]
            res.lifetime     = cfg["timeout"] * 2
            entry: Dict[str, Any] = {"ipv4": [], "ipv6": [], "cname": [], "ttl": []}
            local_ttl: List[int] = []
            for rtype in ("A", "AAAA", "CNAME"):
                try:
                    ans = res.resolve(host, rtype)
                    for rec in ans:
                        val = str(rec).rstrip(".")
                        if rtype == "A":
                            entry["ipv4"].append(val)
                        elif rtype == "AAAA":
                            entry["ipv6"].append(val)
                        elif rtype == "CNAME":
                            entry["cname"].append(val)
                    if hasattr(ans, "rrset") and ans.rrset:
                        local_ttl.append(ans.rrset.ttl)
                        entry["ttl"].append(ans.rrset.ttl)
                except (dns.exception.DNSException, Exception):
                    pass
            with _dns_lock:
                per_resolver[f"{srv_ip} ({srv_label})"] = entry
                all_ipv4.update(entry["ipv4"])
                all_ipv6.update(entry["ipv6"])
                all_cname.update(entry["cname"])
                ttl_vals.extend(local_ttl)
            ipv4_str = ", ".join(entry["ipv4"]) or "—"
            log_dim(f"{srv_ip:<18} ({srv_label:<22})  A={ipv4_str}")

        with ThreadPoolExecutor(max_workers=min(cfg["threads"], len(DNS_SERVERS))) as ex:
            futs = [ex.submit(_query_one, ip, lbl) for ip, lbl in DNS_SERVERS]
            for f in as_completed(futs):
                with contextlib.suppress(Exception):
                    f.result()

        # NS records (single resolver)
        ns_list: List[str] = []
        try:
            res_ns = dns.resolver.Resolver(configure=False)
            res_ns.nameservers = ["1.1.1.1"]
            res_ns.timeout = cfg["timeout"]
            ans_ns = res_ns.resolve(host, "NS")
            ns_list = sorted({str(r).rstrip(".") for r in ans_ns})
        except Exception:
            pass
        self.results["ns"] = ns_list
        if ns_list:
            log_info(f"NS records:  {c(YL, ', '.join(ns_list[:6]))}")

        # Passive CDN via CNAME patterns
        cname_cdn: List[str] = []
        for cn in all_cname:
            for pat, name in CNAME_CDN_PATTERNS:
                if re.search(pat, cn, re.I):
                    if name not in cname_cdn:
                        cname_cdn.append(name)
                        log_detect(f"CDN via CNAME:  {c(GR, name)}  ({cn})")
        if cname_cdn:
            existing = list(self.results.get("cdn") or [])
            for n in cname_cdn:
                if n not in existing:
                    existing.append(n)
            self.results["cdn"] = existing
            evid = dict(self.results.get("cdn_evidence") or {})
            for n in cname_cdn:
                evid.setdefault(n, []).append("cname_pattern")
            self.results["cdn_evidence"] = evid

        self.results["dns"]["per_resolver"] = per_resolver
        self.results["dns"]["ipv4"]         = sorted(all_ipv4)
        self.results["dns"]["ipv6"]         = sorted(all_ipv6)
        self.results["dns"]["cname"]        = sorted(all_cname)
        self.results["dns"]["ttl_values"]   = sorted(set(ttl_vals))
        print(SEP)

        if not any(e["ipv4"] for e in per_resolver.values()):
            log_err("No A records received from any resolver.")
            return False

        # ── Detect LB type ──────────────────────────────────
        ipv4_responses = [
            tuple(sorted(e["ipv4"])) for e in per_resolver.values() if e["ipv4"]
        ]
        unique_sets   = [set(e["ipv4"]) for e in per_resolver.values() if e["ipv4"]]
        ordered_lists = [tuple(e["ipv4"]) for e in per_resolver.values() if e["ipv4"]]

        lb_type = ""

        if len(all_ipv4) > 1:
            log_info(f"Unique IPv4 addresses:  {c(GR, str(len(all_ipv4)))}")
            for ip in sorted(all_ipv4):
                log_find("IP", ip)

            # Round-robin: same set but different ordering across resolvers
            if len(set(ordered_lists)) > 1 and len(set(ipv4_responses)) == 1:
                lb_type = "Round-Robin DNS"

            # Geographic: disjoint IP sets from different resolvers
            elif any(
                unique_sets[i].isdisjoint(unique_sets[j])
                for i in range(len(unique_sets))
                for j in range(i + 1, len(unique_sets))
            ):
                lb_type = "Geographic DNS (Anycast / GeoDNS)"

            else:
                lb_type = "Multiple A Records"

            # Low-TTL heuristic (<= 60 s → strongly suggests LB)
            if ttl_vals and min(ttl_vals) <= 60:
                lb_type += " [low-TTL]"
                log_warn(f"Low TTL detected ({min(ttl_vals)}s) — likely active rotation.")

        elif len(all_ipv4) == 1:
            log_info(f"Single IPv4 resolved:  {c(CY, next(iter(all_ipv4)))}")

        if all_cname:
            log_info(f"CNAME chain:  {c(YL, '  →  '.join(sorted(all_cname)))}")

        if lb_type:
            self.results["dns"]["lb_detected"] = True
            self.results["dns"]["lb_type"]     = lb_type
            log_detect(f"DNS LB Detected:  {c(GR, lb_type)}")
            return True

        log_info("No DNS load balancing detected.")
        return False

    # ── HTTP LB ──────────────────────────────────────────────
    def detect_http_lb(self, host: str) -> bool:
        log_sec("HTTP LOAD BALANCING DETECTION")
        print(SEP)
        if not REQ_OK:
            log_err("requests not installed."); return False

        base_url = self._best_url(host)
        if not base_url:
            log_err(f"Cannot reach  {host}"); return False

        self.results["http"]["url"] = base_url
        n = cfg["requests_per_check"]
        log_info(f"Sending {n} requests to  {c(CY, base_url)}")

        server_hdrs:  Set[str] = set()
        via_hdrs:     Set[str] = set()
        x_cache_hdrs: Set[str] = set()
        cf_rays:      Set[str] = set()
        etags:        Set[str] = set()
        cookies:      Set[str] = set()
        rtts:         List[float] = []
        status_codes: Set[int] = set()

        for i in range(n):
            t0 = time.perf_counter()
            r  = self._get(base_url)
            rtt = time.perf_counter() - t0

            if r is None:
                continue

            rtts.append(rtt)
            status_codes.add(r.status_code)
            h = {k.lower(): v for k, v in r.headers.items()}

            if "server"     in h: server_hdrs.add(h["server"])
            if "via"        in h: via_hdrs.add(h["via"])
            if "x-cache"    in h: x_cache_hdrs.add(h["x-cache"])
            if "cf-ray"     in h: cf_rays.add(h["cf-ray"])
            if "etag"       in h: etags.add(h["etag"])
            for ck_name in r.cookies.keys():
                cookies.add(str(ck_name))
            raw_sc = r.headers.get("Set-Cookie") or r.headers.get("set-cookie")
            if raw_sc:
                # Single header value; also split on comma only when it looks like a new cookie
                for part in re.split(r",(?=[^ ;]+=)", raw_sc):
                    name = part.split("=", 1)[0].strip()
                    if name:
                        cookies.add(name)

            sys.stdout.write(
                f"\r  {YL}[>>]{R}  {i+1}/{n}  "
                f"status={r.status_code}  rtt={rtt*1000:.0f}ms   "
            )
            sys.stdout.flush()
            time.sleep(cfg["delay"])

        print()
        print(SEP)

        avg_rtt = sum(rtts) / len(rtts) if rtts else 0.0
        var_rtt = (
            (sum((t - avg_rtt) ** 2 for t in rtts) / len(rtts)) ** 0.5
            if rtts else 0.0
        )

        self.results["http"].update({
            "server_headers":  sorted(server_hdrs),
            "via_headers":     sorted(via_hdrs),
            "x_cache":         sorted(x_cache_hdrs),
            "cf_rays":         sorted(cf_rays),
            "etags":           sorted(etags),
            "cookies":         sorted(cookies),
            "avg_rtt_ms":      round(avg_rtt * 1000, 2),
            "rtt_variance_ms": round(var_rtt * 1000, 2),
            "status_codes":    sorted(status_codes),
        })

        lb_type   = ""
        evidences: List[str] = []

        if len(server_hdrs) > 1:
            lb_type = "Multiple Server Headers"
            evidences.append(f"Server headers: {', '.join(sorted(server_hdrs))}")
            log_info(f"Distinct Server headers:  {c(GR, str(len(server_hdrs)))}")
            for s in sorted(server_hdrs):
                log_find("Server", s)

        if via_hdrs:
            lb_type = lb_type or "Via Header (Proxy/LB)"
            evidences.append(f"Via: {', '.join(sorted(via_hdrs))}")
            log_info("Via header(s) present → proxy / load balancer")
            for v in sorted(via_hdrs):
                log_find("Via", v)

        if x_cache_hdrs:
            lb_type = lb_type or "X-Cache (Caching LB)"
            evidences.append(f"X-Cache: {', '.join(sorted(x_cache_hdrs))}")
            log_info("X-Cache header present")
            for x in sorted(x_cache_hdrs):
                log_find("X-Cache", x)

        if cf_rays:
            lb_type = lb_type or "Cloudflare CDN/LB"
            evidences.append(f"CF-Ray: {len(cf_rays)} distinct values")
            log_info("CF-Ray headers present")

        if len(cookies) > 1:
            lb_type = lb_type or "Cookie-Based Stickiness"
            evidences.append(f"Cookie names: {', '.join(sorted(cookies))}")
            log_info(f"Multiple Set-Cookie names:  {c(GR, str(len(cookies)))}")
            for ck in sorted(cookies):
                log_find("Cookie", ck)

        if len(etags) > 1:
            lb_type = lb_type or "ETag Variance (likely multiple backends)"
            evidences.append(f"{len(etags)} distinct ETags across requests")
            log_warn(f"ETag variance across requests ({len(etags)} unique values)")

        if not lb_type and rtts:
            cv = var_rtt / avg_rtt if avg_rtt > 0 else 0
            if cv > 0.25:
                lb_type  = "RTT Variance (multiple backends)"
                evidences.append(
                    f"RTT avg={avg_rtt*1000:.0f}ms  σ={var_rtt*1000:.0f}ms  CV={cv:.2f}"
                )
                log_warn(
                    f"High RTT variance:  avg={avg_rtt*1000:.0f}ms  "
                    f"σ={var_rtt*1000:.0f}ms  CV={cv:.2f}"
                )

        if lb_type:
            self.results["http"]["lb_detected"] = True
            self.results["http"]["lb_type"]     = lb_type
            log_detect(f"HTTP LB Detected:  {c(GR, lb_type)}")
            return True

        log_info(
            f"No clear HTTP LB detected.  "
            f"(avg RTT {avg_rtt*1000:.0f}ms,  σ {var_rtt*1000:.0f}ms)"
        )
        return False

    # ── CDN ──────────────────────────────────────────────────
    def detect_cdn(self, host: str) -> List[str]:
        log_sec("CDN DETECTION  (12+ fingerprints)")
        print(SEP)
        if not REQ_OK:
            log_err("requests not installed."); return []

        base_url = self._best_url(host)
        if not base_url:
            log_err(f"Cannot reach  {host}"); return []

        r = self._get(base_url)
        if r is None:
            log_err("No response for CDN check."); return []

        h_low: Dict[str, str] = {k.lower(): v.lower() for k, v in r.headers.items()}
        server_val = h_low.get("server", "")
        cookie_names = [
            ck.split("=")[0].strip().lower()
            for ck in r.cookies.keys()
        ]

        found:    List[str] = []
        evidence: Dict[str, List[str]] = {}

        for cdn_name, sigs in CDN_SIGNATURES.items():
            hits: List[str] = []

            for hdr in sigs.get("headers", []):
                if hdr in h_low:
                    hits.append(f"header:{hdr}")

            for srv in sigs.get("server", []):
                if srv in server_val:
                    hits.append(f"server:{srv}")

            for ck in sigs.get("cookies", []):
                if any(ck in n for n in cookie_names):
                    hits.append(f"cookie:{ck}")

            if hits:
                found.append(cdn_name)
                evidence[cdn_name] = hits
                log_detect(f"CDN Detected:  {c(GR, cdn_name)}")
                for h in hits:
                    log_find("Evidence", h)

        self.results["cdn"]         = found
        self.results["cdn_evidence"] = evidence

        if not found:
            log_info("No CDN detected.")

        return found

    # ── WAF ──────────────────────────────────────────────────
    def detect_waf(self, host: str) -> str:
        log_sec("WAF DETECTION")
        print(SEP)
        if not REQ_OK:
            log_err("requests not installed."); return ""

        base_url = self._best_url(host)
        if not base_url:
            log_err(f"Cannot reach  {host}"); return ""

        # Passive header fingerprint first (no attack payloads)
        baseline = self._get(base_url)
        if baseline is not None:
            h_str0 = " ".join(f"{k.lower()}:{v.lower()}" for k, v in baseline.headers.items())
            for name, sigs in WAF_SIGNATURES.items():
                if any(s in h_str0 for s in sigs):
                    log_detect(f"WAF Detected (passive header):  {c(GR, name)}")
                    return self._save_waf(name, {
                        "probe": "none", "method": "passive_header",
                        "status": baseline.status_code,
                    })

        if not cfg.get("waf_probes_enabled", True):
            log_info("Active WAF probes disabled in settings — passive only.")
            log_info("No WAF detected.")
            return ""

        log_warn("Active probes send benign attack-pattern query strings (authorised use only).")
        go = prompt("Continue with active WAF probes? [y/N]", "n").lower()
        if go not in ("y", "yes"):
            log_info("Active probes skipped.")
            return ""

        log_dim(f"Sending {len(WAF_PROBES)} probe payloads …")
        waf_name  = ""
        waf_evid: Dict[str, Any] = {}

        # Baseline already fetched
        baseline_status = baseline.status_code if baseline else 200

        for probe_type, probe_suffix in WAF_PROBES:
            r = self._get(base_url, probe_suffix)
            if r is None:
                continue

            h_str  = " ".join(f"{k.lower()}:{v.lower()}" for k, v in r.headers.items())
            body   = (r.text or "").lower()[:4096]

            # Header fingerprint → most reliable
            for name, sigs in WAF_SIGNATURES.items():
                if any(s in h_str for s in sigs):
                    waf_name = name
                    waf_evid = {
                        "probe":  probe_type,
                        "method": "header_fingerprint",
                        "status": r.status_code,
                    }
                    log_detect(f"WAF Detected (header):  {c(GR, name)}")
                    log_find("Probe type", probe_type)
                    log_find("Status",     str(r.status_code))
                    return self._save_waf(waf_name, waf_evid)

            # Status code + keyword in body
            if r.status_code in WAF_BLOCK_CODES:
                kw = next((k for k in WAF_BLOCK_KEYWORDS if k in body), None)
                if kw:
                    waf_name = "Generic WAF"
                    waf_evid = {
                        "probe":   probe_type,
                        "method":  "block_response",
                        "status":  r.status_code,
                        "keyword": kw,
                    }
                    log_detect(f"WAF Detected (block):  {c(YL, 'Generic WAF')}")
                    log_find("Probe type",  probe_type)
                    log_find("Status code", str(r.status_code))
                    log_find("Keyword",     kw)
                    return self._save_waf(waf_name, waf_evid)

            # Significant status change from baseline
            if baseline_status not in WAF_BLOCK_CODES \
                    and r.status_code in WAF_BLOCK_CODES:
                waf_name = "Possible WAF (status deviation)"
                waf_evid = {
                    "probe":    probe_type,
                    "method":   "status_deviation",
                    "baseline": baseline_status,
                    "probe_status": r.status_code,
                }
                log_warn(
                    f"Status deviation:  baseline={baseline_status}  "
                    f"probe={r.status_code}  ({probe_type})"
                )

            time.sleep(0.3)

        if waf_name:
            return self._save_waf(waf_name, waf_evid)

        log_info("No WAF detected.")
        return ""

    def _save_waf(self, name: str, evidence: Dict) -> str:
        self.results["waf"]          = name
        self.results["waf_evidence"] = evidence
        return name

    # ── TLS Inspection ───────────────────────────────────────
    def detect_tls(self, host: str) -> Dict[str, Any]:
        log_sec("TLS / SSL INSPECTION")
        print(SEP)
        tls = self.results["tls"]

        # Check if HTTPS is available
        r = self._get(f"https://{host}")
        if r is None:
            log_warn("HTTPS not available or TLS handshake failed.")
            return tls

        tls["enabled"] = True

        # HSTS
        hsts_hdr = r.headers.get("Strict-Transport-Security", "")
        tls["hsts"] = bool(hsts_hdr)
        if hsts_hdr:
            log_find("HSTS", hsts_hdr[:80])

        # Native ssl module — always available
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname  = False
            ctx.verify_mode     = ssl.CERT_NONE
            port = 443
            with socket.create_connection((host, port), timeout=cfg["timeout"]) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    tls["version"] = ssock.version() or ""
                    cipher = ssock.cipher()
                    tls["cipher"]  = cipher[0] if cipher else ""
                    cert_der = ssock.getpeercert(binary_form=True)

            log_find("TLS version", tls["version"])
            log_find("Cipher",      tls["cipher"])

            # Parse cert with pyOpenSSL if available
            if OSSL_OK and cert_der:
                x509 = ossl.load_certificate(ossl.FILETYPE_ASN1, cert_der)
                subj = x509.get_subject()
                tls["cert_cn"] = subj.CN or ""

                # SANs
                for i in range(x509.get_extension_count()):
                    ext = x509.get_extension(i)
                    if ext.get_short_name() == b"subjectAltName":
                        sans = [
                            part.strip().replace("DNS:", "")
                            for part in str(ext).split(",")
                        ]
                        tls["cert_san"] = sans

                issuer = x509.get_issuer()
                tls["cert_issuer"] = issuer.CN or issuer.O or ""

                expiry_bytes = x509.get_notAfter()
                if expiry_bytes:
                    expiry_str = expiry_bytes.decode()
                    try:
                        exp_dt = datetime.strptime(expiry_str, "%Y%m%d%H%M%SZ").replace(
                            tzinfo=timezone.utc
                        )
                        tls["cert_expiry"]  = exp_dt.isoformat()
                        tls["cert_expired"] = exp_dt < datetime.now(timezone.utc)
                    except ValueError:
                        tls["cert_expiry"] = expiry_str

                log_find("Cert CN",      tls["cert_cn"])
                log_find("Cert Issuer",  tls["cert_issuer"])
                log_find("Cert Expiry",  tls["cert_expiry"])
                if tls["cert_san"]:
                    log_find("SANs", ", ".join(tls["cert_san"][:5]))
                if tls["cert_expired"]:
                    log_err("Certificate is EXPIRED!")
                else:
                    log_ok("Certificate is valid.")

            else:
                # Fallback: use requests' built-in cert info
                cert_info = r.raw.connection.sock.getpeercert() if hasattr(
                    r.raw, "connection"
                ) and hasattr(r.raw.connection, "sock") else {}
                if cert_info:
                    for field in cert_info.get("subject", []):
                        for k, v in field:
                            if k == "commonName":
                                tls["cert_cn"] = v
                    tls["cert_issuer"] = dict(
                        field[0] for field in cert_info.get("issuer", [])
                        if field
                    ).get("commonName", "")
                    exp = cert_info.get("notAfter", "")
                    tls["cert_expiry"] = exp
                    log_find("Cert CN", tls["cert_cn"])

        except ssl.SSLError as e:
            log_warn(f"SSL error: {e}")
            self.results["warnings"].append(f"TLS: {e}")
        except (OSError, socket.error) as e:
            log_warn(f"Socket error: {e}")
            self.results["warnings"].append(f"TLS socket: {e}")
        except Exception as e:
            log_warn(f"TLS inspection error: {e}")
            self.results["warnings"].append(f"TLS: {e}")

        return tls

    # ── GeoIP ────────────────────────────────────────────────
    def detect_geoip(self, host: str) -> List[Dict[str, str]]:
        log_sec("GEOIP LOOKUP")
        print(SEP)
        if not REQ_OK:
            log_err("requests not installed."); return []

        ips = list(self.results["dns"]["ipv4"])
        if not ips:
            # resolve now if DNS wasn't run
            try:
                raw = socket.getaddrinfo(host, None, socket.AF_INET)
                ips = list({r[4][0] for r in raw})
            except Exception:
                pass

        if not ips:
            log_warn("No IPs to geolocate."); return []

        geo_results: List[Dict[str, str]] = []

        for ip in ips[:8]:  # cap at 8 to avoid API rate limits
            try:
                r = requests.get(
                    f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,"
                    "city,org,isp,as,query",
                    timeout=cfg["timeout"],
                )
                if r.status_code == 200:
                    data = r.json()
                    if data.get("status") == "success":
                        entry = {
                            "ip":      data.get("query", ip),
                            "country": data.get("country", ""),
                            "region":  data.get("regionName", ""),
                            "city":    data.get("city", ""),
                            "org":     data.get("org", ""),
                            "isp":     data.get("isp", ""),
                            "asn":     data.get("as", ""),
                        }
                        geo_results.append(entry)
                        log_info(
                            f"{c(CY, ip)}  →  "
                            f"{entry['city']}, {entry['country']}  "
                            f"[{entry['org']}]"
                        )
                    else:
                        log_warn(f"GeoIP lookup failed for {ip}")
            except Exception as e:
                log_warn(f"GeoIP error for {ip}: {e}")
            time.sleep(0.5)  # respect ip-api rate limit

        self.results["geoip"] = geo_results
        return geo_results

    # ── Infrastructure score ─────────────────────────────────
    def compute_score(self) -> Dict[str, Any]:
        r = self.results
        score = 0
        factors: List[str] = []
        if r["dns"]["lb_detected"]:
            score += 20
            factors.append("DNS LB")
        if r["http"]["lb_detected"]:
            score += 20
            factors.append("HTTP LB")
        if r["cdn"]:
            score += 20
            factors.append("CDN:" + ",".join(r["cdn"][:3]))
        if r["waf"]:
            score += 20
            factors.append("WAF:" + r["waf"])
        if r["tls"]["enabled"]:
            score += 10
            factors.append("TLS")
            if r["tls"].get("hsts"):
                score += 5
                factors.append("HSTS")
            if r["tls"].get("cert_expired"):
                score -= 15
                factors.append("expired cert")
        if len(r["dns"].get("ipv4") or []) >= 3:
            score += 5
            factors.append("multi-A")
        if r.get("geoip") and len({g.get("country") for g in r["geoip"]}) > 1:
            score += 10
            factors.append("multi-geo")
        score = max(0, min(100, score))
        if score >= 70:
            label = "HARDENED / EDGE-HEAVY"
        elif score >= 40:
            label = "DISTRIBUTED"
        elif score >= 20:
            label = "BASIC LB/CDN"
        else:
            label = "SIMPLE / DIRECT"
        out = {"value": score, "label": label, "factors": factors}
        self.results["score"] = out
        return out

    # ── Full Scan ────────────────────────────────────────────
    def full_scan(self, host: str) -> None:
        self._reset(host)
        self._scan_start = time.perf_counter()

        self.detect_dns_lb(host);   print()
        self.detect_http_lb(host);  print()
        self.detect_cdn(host);      print()
        self.detect_waf(host);      print()
        self.detect_tls(host);      print()
        self.detect_geoip(host);    print()
        self.compute_score()

        self.results["duration_sec"] = round(
            time.perf_counter() - self._scan_start, 2
        )
        self.print_summary()

    # ── Reset ─────────────────────────────────────────────────
    def _reset(self, host: str = "") -> None:
        self.results = _empty_results()
        self.results["target"]    = host
        self.results["timestamp"] = datetime.now(timezone.utc).isoformat()
        self._close_session()

    # ── Summary ──────────────────────────────────────────────
    def print_summary(self) -> None:
        log_sec("SCAN SUMMARY")
        print(SEP)

        def yn(val: Any) -> str:
            return c(GR, "YES ✔") if val else c(RD, "NO  ✗")

        r = self.results
        log_info(f"Target      :  {c(CY,  r['target'])}")
        log_info(f"Timestamp   :  {c(DM,  r['timestamp'])}")
        if r.get("duration_sec"):
            log_info(f"Duration    :  {c(DM,  str(r['duration_sec']) + 's')}")
        print()

        # DNS
        dns = r["dns"]
        log_info(
            f"DNS LB      :  {yn(dns['lb_detected'])}"
            + (f"  ({c(YL, dns['lb_type'])})" if dns["lb_type"] else "")
        )
        for ip in dns["ipv4"]:
            log_find("IPv4", ip)
        for ip in dns["ipv6"][:4]:
            log_find("IPv6", ip)
        if dns["cname"]:
            log_find("CNAME", "  →  ".join(dns["cname"]))

        # HTTP
        http = r["http"]
        log_info(
            f"HTTP LB     :  {yn(http['lb_detected'])}"
            + (f"  ({c(YL, http['lb_type'])})" if http["lb_type"] else "")
        )
        if http["avg_rtt_ms"]:
            log_find("Avg RTT", f"{http['avg_rtt_ms']} ms  "
                     f"(σ {http['rtt_variance_ms']} ms)")

        # CDN
        cdns = r["cdn"]
        log_info(
            f"CDN         :  {yn(bool(cdns))}"
            + (f"  ({c(YL, ', '.join(cdns))})" if cdns else "")
        )

        # WAF
        waf = r["waf"]
        log_info(
            f"WAF         :  {yn(bool(waf))}"
            + (f"  ({c(YL, waf)})" if waf else "")
        )

        # TLS
        tls = r["tls"]
        log_info(
            f"TLS/HTTPS   :  {yn(tls['enabled'])}"
            + (f"  ({c(YL, tls['version'])} / {tls['cipher'][:40]})"
               if tls["enabled"] else "")
        )
        if tls["enabled"]:
            log_find("HSTS",       "Enabled" if tls["hsts"] else "Disabled")
            if tls["cert_cn"]:
                log_find("Cert CN", tls["cert_cn"])
            if tls["cert_expired"]:
                log_find("Cert",    c(RD, "EXPIRED"))

        # GeoIP
        if r["geoip"]:
            print()
            log_info("GeoIP Results:")
            for g in r["geoip"]:
                log_find(
                    g["ip"],
                    f"{g['city']}, {g['country']}  [{g['org']}]"
                )

        # Score
        sc = r.get("score") or {}
        if sc.get("label"):
            print()
            log_info(
                f"Infra score :  {c(OR, str(sc.get('value', 0)))}/100  "
                f"—  {c(YL, sc.get('label', ''))}"
            )
            if sc.get("factors"):
                log_find("Factors", ", ".join(sc["factors"]))

        # Errors / Warnings
        if r["errors"]:
            print()
            log_warn(f"Errors:  {len(r['errors'])}")
            for e in r["errors"][:5]:
                log_dim(e)
        if r["warnings"]:
            log_warn(f"Warnings:  {len(r['warnings'])}")

        print(SEP)

    # ── Export JSON ──────────────────────────────────────────
    def export_json(self) -> Optional[str]:
        if not self.results["target"]:
            log_warn("No scan results to export."); return None

        safe_host   = re.sub(r"[^\w\-_]", "_", self.results["target"])
        ts          = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"obalancer_{safe_host}_{ts}.json"

        log_info("Choose where to save the JSON report …")
        fn = _ask_save(
            title="Save OBalancer JSON Report",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            default_name=default_name,
        )
        if not fn:
            log_warn("Export cancelled."); return None
        if not fn.lower().endswith(".json"):
            fn += ".json"

        try:
            with open(fn, "w", encoding="utf-8") as f:
                json.dump(self.results, f, indent=2, default=str, ensure_ascii=False)
            log_ok(f"JSON saved  →  {c(CY, fn)}")
            return fn
        except OSError as e:
            log_err(f"Export failed: {e}")
            return None

    # ── Export TXT ───────────────────────────────────────────
    def export_txt(self) -> Optional[str]:
        if not self.results["target"]:
            log_warn("No scan results to export."); return None

        safe_host    = re.sub(r"[^\w\-_]", "_", self.results["target"])
        ts           = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"obalancer_{safe_host}_{ts}.txt"

        log_info("Choose where to save the TXT report …")
        fn = _ask_save(
            title="Save OBalancer TXT Report",
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt")],
            default_name=default_name,
        )
        if not fn:
            log_warn("Export cancelled."); return None
        if not fn.lower().endswith(".txt"):
            fn += ".txt"

        lines = [
            f"OBalancer {VERSION}  —  {self.results['timestamp']}",
            f"Target: {self.results['target']}",
            "=" * 64,
        ]

        dns = self.results["dns"]
        lines.append(f"DNS LB: {'YES  — ' + dns['lb_type'] if dns['lb_detected'] else 'NO'}")
        for ip in dns["ipv4"]: lines.append(f"  IPv4: {ip}")
        for ip in dns["ipv6"]: lines.append(f"  IPv6: {ip}")

        http = self.results["http"]
        lines.append(
            f"HTTP LB: {'YES  — ' + http['lb_type'] if http['lb_detected'] else 'NO'}"
        )
        lines.append(
            f"  RTT avg={http['avg_rtt_ms']}ms  σ={http['rtt_variance_ms']}ms"
        )

        lines.append(
            f"CDN: {', '.join(self.results['cdn']) if self.results['cdn'] else 'None'}"
        )
        lines.append(f"WAF: {self.results['waf'] or 'None'}")
        sc = self.results.get('score') or {}
        if sc.get('label'):
            lines.append(f"Score: {sc.get('value', 0)}/100 — {sc.get('label')}")
            if sc.get('factors'):
                lines.append(f"  Factors: {', '.join(sc['factors'])}")

        tls = self.results["tls"]
        lines.append(
            f"TLS: {'YES — ' + tls['version'] + ' / ' + tls['cipher'] if tls['enabled'] else 'NO'}"
        )
        if tls["cert_cn"]:
            lines.append(f"  Cert CN: {tls['cert_cn']}")
        if tls["cert_expiry"]:
            lines.append(f"  Cert Expiry: {tls['cert_expiry']}")

        for g in self.results.get("geoip", []):
            lines.append(f"GeoIP {g['ip']}: {g['city']}, {g['country']} [{g['org']}]")

        if self.results["errors"]:
            lines.append(f"\nErrors ({len(self.results['errors'])}):")
            for e in self.results["errors"]:
                lines.append(f"  {e}")

        try:
            with open(fn, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            log_ok(f"TXT saved  →  {c(CY, fn)}")
            return fn
        except OSError as e:
            log_err(f"Export failed: {e}")
            return None


# ═══════════════════════════════════════════════════════════════
#  SHARED INSTANCE
# ═══════════════════════════════════════════════════════════════

detector = OBalancerDetector()
