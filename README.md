<h1 align="center">🦉 OBalancer</h1>

<p align="center"><b>Load Balancing & Infrastructure Detector</b><br/>
DNS LB · HTTP LB · CDN · WAF · TLS · GeoIP</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWeb"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY.** Probe only infrastructure you own or are
> explicitly permitted to assess. OBalancer sends live DNS, HTTP and TLS
> requests to the target.

## 📌 Overview

OBalancer is an **infrastructure recon console** that fingerprints how a site is
served. It runs **multi-resolver DNS load-balancer analysis** (round-robin and
geographic spread), **HTTP load-balancer** detection (header variance, cookies,
RTT, ETag), **CDN** fingerprinting across a dozen providers, **WAF** probing and
header detection, **TLS** cipher/certificate/HSTS inspection, and **GeoIP**
lookups. Results feed a scorecard and can be exported to **JSON / TXT**. It runs
as an interactive console.

## 💭 Why I built this

Working out whether a host sits behind a load balancer, a CDN or a WAF usually
means juggling `dig` against several resolvers, curl header diffs, `openssl
s_client`, and a few online lookup sites. I wanted one console that asks the
target the same questions from every angle — many resolvers, repeated HTTP
probes, CDN and WAF fingerprints, the TLS stack, and geolocation — then rolls it
all into a scorecard and a clean JSON/TXT report.

## ✨ Features

- **DNS LB** — multi-resolver A/AAAA analysis, round-robin & geographic detection
- **HTTP LB** — header variance, cookie, RTT and ETag analysis
- **CDN** — fingerprints 12+ CDN providers (headers + CNAME patterns)
- **WAF** — active probes and header-based WAF detection
- **TLS** — cipher suite, certificate and HSTS inspection
- **GeoIP** — IP geolocation enrichment
- **Export** — JSON / TXT reports and an infrastructure scorecard
- Interactive console TUI with built-in help

## 📥 Install

```bash
git clone https://github.com/owlsecx/OBalancer.git
cd OBalancer
pip install .           # installs the `OBalancer` command + dnspython/requests/urllib3
pip install '.[tls]'    # optional: richer TLS/certificate details via pyOpenSSL
# or: python3 -m obalancer
```

Requires **dnspython**, **requests** and **urllib3**; **pyOpenSSL** is optional
(enhanced TLS details).

## 🚀 Usage

```bash
OBalancer              # interactive console
OBalancer --version
```

Pick a module from the menu, enter a target host, and review the detection
output; results can be exported to JSON/TXT or rolled into a scorecard.

## 🗂️ Project layout

A Python package (`obalancer/`): `colours`, `deps`, `identity`, `ui_text`,
`console`, `config`, `data_tables`, `results`, `io_helpers`, `detector`,
`actions`, `menu`, `cli` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OBalancer/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
