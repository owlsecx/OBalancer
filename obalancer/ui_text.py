from __future__ import annotations

from .colours import BD, CY, DM, MG, R, WH, YL, c
from .identity import DEV, SITE, TOOL_NAME, VERSION, YEAR

BANNER = f"""
{CY}
   ██████╗ ██████╗  █████╗ ██╗      █████╗ ███╗   ██╗ ██████╗███████╗██████╗
  ██╔═══██╗██╔══██╗██╔══██╗██║     ██╔══██╗████╗  ██║██╔════╝██╔════╝██╔══██╗
  ██║   ██║██████╔╝███████║██║     ███████║██╔██╗ ██║██║     █████╗  ██████╔╝
  ██║   ██║██╔══██╗██╔══██║██║     ██╔══██║██║╚██╗██║██║     ██╔══╝  ██╔══██╗
  ╚██████╔╝██████╔╝██║  ██║███████╗██║  ██║██║ ╚████║╚██████╗███████╗██║  ██║
   ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝╚══════╝╚═╝  ╚═╝
{R}  {c(MG, BD + TOOL_NAME + R + MG + '  —  Load Balancing & Infrastructure Detector' + R)}
  {c(DM, f'{DEV}  ·  {SITE}  ·  {YEAR}  ·  v{VERSION}')}
"""

MENU_BOX = f"""
{CY}╔══════════════════════════════════════════════════════════════════╗
║  {c(YL+BD, 'OBalancer v1.0  —  Module Reference')}{'':>28}{CY}║
╠══════════════════════════════════════════════════════════════════╣
║                                                                  ║
║  {c(CY,'┌─ DETECTION')}{'':>52}{CY}║
║  {c(WH,'  [1]  Full Scan')}     DNS + HTTP + CDN + WAF + TLS + Geo  {CY}║
║  {c(WH,'  [2]  DNS LB')}        DNS load balancing detection        {CY}║
║  {c(WH,'  [3]  HTTP LB')}       HTTP load balancing detection       {CY}║
║  {c(WH,'  [4]  CDN Detect')}    CDN fingerprinting (12+ providers)  {CY}║
║  {c(WH,'  [5]  WAF Detect')}    Web Application Firewall probe      {CY}║
║  {c(WH,'  [6]  TLS Inspect')}   TLS/SSL certificate & cipher info   {CY}║
║  {c(WH,'  [7]  GeoIP')}         IP geolocation for resolved IPs     {CY}║
║                                                                  ║
║  {c(CY,'┌─ RESULTS')}{'':>54}{CY}║
║  {c(WH,'  [8]  View Results')}  Show last scan summary              {CY}║
║  {c(WH,'  [9]  Export JSON')}   Save results to JSON file           {CY}║
║  {c(WH,'  [10] Export TXT')}    Save human-readable report          {CY}║
║  {c(WH,'  [11] Scorecard')}    Infrastructure hardness score       {CY}║
║                                                                  ║
║  {c(YL,'  [H] Help    [S] Settings    [0] Exit')}{'':>24}{CY}║
╚══════════════════════════════════════════════════════════════════╝{R}
"""

HELP_BOX = f"""
{CY}╔══════════════════════════════════════════════════════════════════════════╗
║  {c(YL+BD, 'OBalancer v1.0  —  Full Help Guide')}{'':>36}{CY}║
╠══════════════════════════════════════════════════════════════════════════╣
║                                                                          ║
║  {c(MG+BD, 'WHAT IS OBalancer?')}{'':>53}{CY}║
║  {c(WH, '  Detects load balancers, CDNs, WAFs, TLS config, and')}{'':>20}{CY}║
║  {c(WH, '  geographic distribution for any domain/host.')}{'':>25}{CY}║
║                                                                          ║
║  {c(CY,'┌─ MODULE [1]  Full Scan')}{'':>49}{CY}║
║  {c(WH,'    Runs ALL modules in sequence (DNS→HTTP→CDN→WAF→TLS→GeoIP).')}{'':>9}{CY}║
║  {c(WH,'    Best starting point. Results stored for export.')}{'':>20}{CY}║
║                                                                          ║
║  {c(CY,'┌─ MODULE [2]  DNS Load Balancing')}{'':>40}{CY}║
║  {c(WH,'    Queries 8 public resolvers (Google, Cloudflare, Quad9…).')}{'':>10}{CY}║
║  {c(WH,'    Detects: Round-Robin, GeoDNS/Anycast, low-TTL rotation.')}{'':>10}{CY}║
║  {c(WH,'    Requires: dnspython  (pip install dnspython)')}{'':>22}{CY}║
║                                                                          ║
║  {c(CY,'┌─ MODULE [3]  HTTP Load Balancing')}{'':>39}{CY}║
║  {c(WH,'    Sends multiple requests, watches Server/Via/X-Cache')}{'':>16}{CY}║
║  {c(WH,'    headers, ETag variance, cookie stickiness, RTT spread.')}{'':>12}{CY}║
║  {c(WH,'    Requires: requests  (pip install requests)')}{'':>23}{CY}║
║                                                                          ║
║  {c(CY,'┌─ MODULE [4]  CDN Detection')}{'':>45}{CY}║
║  {c(WH,'    Fingerprints 12+ CDN providers by headers, server field')}{'':>11}{CY}║
║  {c(WH,'    and cookies: Cloudflare, Akamai, Fastly, CloudFront,')}{'':>15}{CY}║
║  {c(WH,'    Incapsula, Sucuri, StackPath, BunnyCDN, KeyCDN, Varnish,')}{'':>10}{CY}║
║  {c(WH,'    Nginx, Azure CDN.')}{'':>52}{CY}║
║                                                                          ║
║  {c(CY,'┌─ MODULE [5]  WAF Detection')}{'':>45}{CY}║
║  {c(WH,'    Sends 6 probe payloads (SQLi, XSS, LFI, RCE, path')}{'':>18}{CY}║
║  {c(WH,'    traversal, time-based SQLi). Fingerprints 13 WAF vendors')}{'':>9}{CY}║
║  {c(WH,'    including Cloudflare, AWS WAF, ModSecurity, F5, Imperva.')}{'':>10}{CY}║
║                                                                          ║
║  {c(CY,'┌─ MODULE [6]  TLS Inspection')}{'':>44}{CY}║
║  {c(WH,'    Retrieves TLS version, cipher suite, certificate CN,')}{'':>15}{CY}║
║  {c(WH,'    SANs, issuer, expiry date and HSTS status.')}{'':>23}{CY}║
║  {c(WH,'    Enhanced with: pyOpenSSL  (pip install pyOpenSSL)')}{'':>19}{CY}║
║                                                                          ║
║  {c(CY,'┌─ MODULE [7]  GeoIP Lookup')}{'':>46}{CY}║
║  {c(WH,'    Geolocates all resolved IPs via ip-api.com.')}{'':>24}{CY}║
║  {c(WH,'    Shows country, region, city, ISP and ASN.')}{'':>25}{CY}║
║                                                                          ║
║  {c(CY,'┌─ MODULES [8][9][10]  Results & Export')}{'':>33}{CY}║
║  {c(WH,'    [8] View summary table in terminal.')}{'':>33}{CY}║
║  {c(WH,'    [9] Export full results to a JSON file (file dialog).')}{'':>14}{CY}║
║  {c(WH,'    [10] Export human-readable TXT report (file dialog).')}{'':>14}{CY}║
║                                                                          ║
║  {c(CY,'┌─ [S] SETTINGS')}{'':>57}{CY}║
║  {c(WH,'    Adjust timeout, threads, request count, delay,')}{'':>21}{CY}║
║  {c(WH,'    redirect behavior, TLS verify, and output directory.')}{'':>16}{CY}║
║                                                                          ║
║  {c(YL+BD,'  REQUIREMENTS')}{'':>58}{CY}║
║  {c(WH,'    pip install dnspython requests urllib3')}{'':>31}{CY}║
║  {c(WH,'    Optional: pip install pyOpenSSL')}{'':>37}{CY}║
║                                                                          ║
║  {c(DM,'  Author: khaled.s.haddad   Website: owlsec.org   v1.0')}{'':>15}{CY}║
╚══════════════════════════════════════════════════════════════════════════╝{R}
"""
