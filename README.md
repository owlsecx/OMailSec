<h1 align="center">🦉 OMailSec</h1>

<p align="center"><b>Email Authentication &amp; Transport Security Auditor</b><br/>
SPF · DKIM · DMARC · MTA-STS · TLS-RPT · DANE/TLSA · BIMI · MX · spoofability · CWE · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OMailSec/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Audit email domains you own or are permitted to
> assess. OMailSec performs read-only DNS lookups and HTTPS policy fetches only;
> it sends no email and changes nothing.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OMailSec audits a domain's **email-security posture** from its DNS and policy
records. It parses and evaluates **SPF** (recursive `include` expansion with
lookup counting), **DKIM** (selector discovery, tag parsing, RSA key decode from
DER/PKCS#1), **DMARC** (policy, report URIs, alignment), **MTA-STS**, **TLS-RPT**,
**DANE/TLSA** and **BIMI**, plus **MX** and an overall **spoofability verdict**.
It runs **live** via `dig` / `nslookup` (and HTTPS for MTA-STS policy) or fully
**offline** from pasted records or JSON. Findings carry severity and references
with a **score** and **grade**, OMailSec suggests the **records** to publish, and
reports export to HTML, TXT, Markdown, JSON, CSV and SARIF.

## 💭 Why I built this

SPF, DKIM, DMARC, MTA-STS, DANE and BIMI are each a small spec, but together they
decide whether anyone can spoof your domain — and the gaps are subtle: an SPF
record over ten lookups, `p=none` left forever, a DKIM key that's actually 512
bits, a DMARC `rua` nobody reads. I wanted one offline-capable tool that reads
all of them the way a receiver does, counts the SPF lookups, decodes the DKIM key
to check its real size, renders a single spoofability verdict with the exact
records to fix it, and emits SARIF for CI — on the standard library alone.

## ✨ Features

- **SPF** — parse, recursive `include` expansion, 10-lookup limit, `all` qualifier, flatten hint
- **DKIM** — selector discovery, tag parsing, RSA key decode (DER/PKCS#1) + real key size
- **DMARC** — policy, `pct`, alignment (`aspf`/`adkim`), report URIs and their authorisation, policy inherited from the parent domain
- **Transport** — MTA-STS, TLS-RPT, DANE/TLSA parsing and matching
- **BIMI** + **MX**, and an overall **spoofability verdict**
- **Live or offline** — `dig`/`nslookup` + HTTPS, or pasted records / JSON; a failed lookup is reported as failed, never as a missing record
- **Several domains** at once, with one overview
- **Comparison** with an earlier report — changed records, new and resolved findings
- **Score & grade**, recommended records, `--demo` self-test
- Export: **HTML** (one self-contained page) **· TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OMailSec.git
cd OMailSec
pip install .          # installs the `OMailSec` command
# or: python3 -m omailsec
```

## 🚀 Usage

```bash
OMailSec                                              # interactive menu
OMailSec -d example.com                                # live audit
OMailSec -d example.com --offline                      # DNS-free (needs records)
OMailSec -d example.com --spf "v=spf1 ..." --dmarc "v=DMARC1; p=reject; ..."
OMailSec --parse records.txt --json
OMailSec -d example.com --format sarif -o mail.sarif
OMailSec -d example.com,example.org -o mail.html       # several domains, one page
OMailSec --domains list.txt --min-grade B              # exit code 2 below B
OMailSec -d example.com --baseline last.json           # what changed since then
OMailSec --compare old.json new.json -o diff.html
OMailSec --list-rules | --demo
```

## 🗂️ Project layout

A Python package (`omailsec/`): `colours`, `constants`, `ui_primitives`,
`config_store`, `finding_model`, `rule_registry`, `finding`, `bundle`, `dns`,
`resolver`, the analyzers (`spf`, `dkim`, `dmarc`, `mtasts`, `dane`, `bimi`,
`mx`, `verdict`), `scoring`, `audit`, `demo`, `records`, `rendering`,
`compare`, `htmlkit`, `exports`, `interrupt`, `interactive`, `menu`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OMailSec/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
