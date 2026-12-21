from __future__ import annotations

from typing import Dict, List, Tuple

CFG_TYPES: Dict[str, type] = {
    "timeout":             int,
    "threads":             int,
    "requests_per_check":  int,
    "delay":               float,
    "follow_redirects":    bool,
    "verify_tls":          bool,
}

DNS_SERVERS: List[Tuple[str, str]] = [
    ("8.8.8.8",        "Google Primary"),
    ("8.8.4.4",        "Google Secondary"),
    ("1.1.1.1",        "Cloudflare Primary"),
    ("1.0.0.1",        "Cloudflare Secondary"),
    ("208.67.222.222", "OpenDNS"),
    ("9.9.9.9",        "Quad9"),
    ("149.112.112.112","Quad9 Secondary"),
    ("64.6.64.6",      "Verisign"),
]

CDN_SIGNATURES: Dict[str, Dict[str, List[str]]] = {
    "Cloudflare": {
        "headers":  ["cf-ray", "cf-cache-status", "cf-request-id", "cf-connecting-ip"],
        "server":   ["cloudflare"],
        "cookies":  ["__cfduid", "__cf_bm"],
    },
    "Akamai": {
        "headers":  ["x-akamai-transformed", "x-check-cacheable", "x-akamai-request-id",
                     "akamai-cache-status"],
        "server":   ["akamaighost", "akamai"],
        "cookies":  ["ak_bmsc"],
    },
    "Fastly": {
        "headers":  ["x-fastly-request-id", "x-served-by", "x-cache-hits",
                     "fastly-restarts"],
        "server":   ["fastly"],
        "cookies":  [],
    },
    "CloudFront": {
        "headers":  ["x-amz-cf-id", "x-amz-cf-pop"],
        "server":   ["cloudfront"],
        "cookies":  [],
    },
    "Incapsula": {
        "headers":  ["x-iinfo", "x-cdn"],
        "server":   ["incapsula"],
        "cookies":  ["incap_ses", "visid_incap"],
    },
    "Sucuri": {
        "headers":  ["x-sucuri-id", "x-sucuri-cache"],
        "server":   ["sucuri"],
        "cookies":  [],
    },
    "StackPath": {
        "headers":  ["x-stackpath-id", "x-sp-status", "x-sp-pop"],
        "server":   ["stackpath"],
        "cookies":  [],
    },
    "BunnyCDN": {
        "headers":  ["bunny-request-id", "cdn-pullzone"],
        "server":   ["bunnycdn"],
        "cookies":  [],
    },
    "KeyCDN": {
        "headers":  ["x-edge-ip", "x-cache"],
        "server":   ["keycdn"],
        "cookies":  [],
    },
    "Varnish": {
        "headers":  ["x-varnish", "x-hits"],
        "server":   ["varnish"],
        "cookies":  [],
    },
    "Nginx": {
        "headers":  [],
        "server":   ["nginx"],
        "cookies":  [],
    },
    "Azure CDN": {
        "headers":  ["x-msedge-ref", "x-azure-ref"],
        "server":   ["ecd"],
        "cookies":  [],
    },
    "Google Cloud CDN": {
        "headers":  ["x-goog-generation", "x-guploader-uploadid", "x-cloud-trace-context"],
        "server":   ["gws", "gfe"],
        "cookies":  [],
    },
    "AWS ELB/ALB": {
        "headers":  ["x-amzn-trace-id", "x-amzn-requestid"],
        "server":   ["awselb", "awselb/2.0"],
        "cookies":  ["awsalb", "awsalbcors"],
    },
    "Imperva CDN": {
        "headers":  ["x-cdn", "x-iinfo"],
        "server":   ["imperva"],
        "cookies":  ["nlbi_", "visid_incap"],
    },
}

# CNAME patterns for passive CDN detection (no HTTP required)
CNAME_CDN_PATTERNS: List[Tuple[str, str]] = [
    (r"\.cloudflare\.net\.?$", "Cloudflare"),
    (r"\.akamaiedge\.net\.?$|\.akamai\.net\.?$", "Akamai"),
    (r"\.fastly\.net\.?$|\.fastlylb\.net\.?$", "Fastly"),
    (r"\.cloudfront\.net\.?$", "CloudFront"),
    (r"\.azureedge\.net\.?$|\.azurefd\.net\.?$", "Azure CDN"),
    (r"\.googleusercontent\.com\.?$|\.googledomains\.com\.?$", "Google Cloud CDN"),
    (r"\.incapdns\.net\.?$", "Incapsula"),
    (r"\.stackpathdns\.com\.?$|\.stackpathcdn\.com\.?$", "StackPath"),
    (r"\.b-cdn\.net\.?$", "BunnyCDN"),
    (r"\.edgekey\.net\.?$|\.edgesuite\.net\.?$", "Akamai"),
    (r"\.trafficmanager\.net\.?$", "Azure Traffic Manager"),
    (r"\.amazonaws\.com\.?$", "AWS"),
]


WAF_SIGNATURES: Dict[str, List[str]] = {
    "Cloudflare":    ["cloudflare-nginx", "cf-ray", "__cfduid", "cf_chl_"],
    "AWS WAF":       ["x-amz-cf-id", "x-amzn-requestid", "awselb"],
    "ModSecurity":   ["mod_security", "modsecurity", "noyb", "owasp"],
    "F5 BIG-IP":     ["bigip", "big-ip", "f5-"],
    "Imperva":       ["incapsula", "x-iinfo", "incap_ses"],
    "Sucuri":        ["sucuri", "x-sucuri"],
    "Barracuda":     ["barracuda", "barra_counter_session"],
    "FortiWeb":      ["fortigate", "fortiwaf", "forticloud"],
    "Radware":       ["radware", "x-rdwr-"],
    "Wallarm":       ["wallarm"],
    "SonicWall":     ["sonicwall", "sonicfw"],
    "Wordfence":     ["wordfence"],
    "Akamai WAF":    ["x-akamai-transformed", "ak_bmsc"],
}

WAF_PROBES: List[Tuple[str, str]] = [
    ("path_traversal", "?test=../../../../etc/passwd"),
    ("sqli",           "?id=1' OR '1'='1' --"),
    ("xss",            "?q=<script>alert(document.domain)</script>"),
    ("sqli_time",      "?id=1 AND SLEEP(0)--"),
    ("lfi",            "?file=/proc/self/environ"),
    ("rce",            "?cmd=;id;"),
]

WAF_BLOCK_CODES = {400, 403, 406, 419, 429, 503}
WAF_BLOCK_KEYWORDS = [
    "blocked", "waf", "firewall", "denied", "access denied",
    "forbidden", "illegal request", "security", "attack",
    "malicious", "threat", "intrusion",
]
