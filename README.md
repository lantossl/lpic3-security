# LPIC-3 Security Study Guide

An independent study guide for **LPIC-3 Security (Exam 303-300, Version 3.0)**.

**Read the documentation:** https://lantossl.github.io/lpic3-security/

The guide provides technical explanations, practical laboratory exercises, troubleshooting scenarios, key facts, authoritative references, and exam-style practice questions covering the complete LPIC-3 Security syllabus.

## Topics

- **331 - Cryptography:** X.509 and PKI, TLS and Apache, encrypted file systems, DNSSEC and DNS cryptography
- **332 - Host Security:** Host hardening, intrusion detection, auditing, integrity monitoring, and resource control
- **333 - Access Control:** Discretionary access control, POSIX ACLs, SELinux, AppArmor, and Smack
- **334 - Network Security:** Network hardening, RADIUS, intrusion detection, packet filtering, NAT, and firewall technologies
- **335 - Threats and Vulnerability Assessment:** Common vulnerabilities and threats, penetration testing, Nmap, and Metasploit

## Study the documentation

The published version is available through [GitHub Pages](https://lantossl.github.io/lpic3-security/).

The source files are in the [`docs/`](docs/) directory. Start with [`docs/index.md`](docs/index.md) or [`docs/how-to-use-this-guide.md`](docs/how-to-use-this-guide.md).

## Local preview

The documentation is built with Zensical.

```bash
python3 -m venv .venv
.venv/bin/pip install zensical
.venv/bin/zensical serve
```

Open the local URL displayed by Zensical. To create a static build:

```bash
.venv/bin/zensical build --clean
```

The generated site is written to `site/`.

## Practical use

Use an isolated laboratory or virtual machines when testing the commands and configurations in this repository. Some exercises can modify certificates, firewall rules, audit policies, disk encryption, or system security settings. Always verify the target host before running administrative commands.

This is a personal educational project. It is not affiliated with, endorsed by, or maintained by Linux Professional Institute (LPI).
