# LPIC-3 Security Study Guide

Welcome to this independent learning resource for the **LPIC-3 Security certification (Exam 303-300, Version 3.0)**.

## About this study guide

This guide provides technical lessons, practical laboratory exercises, real-world troubleshooting scenarios, and exam-style questions (both multiple-choice and fill-in-the-blank) aligned with the official Linux Professional Institute (LPI) objectives.

### Core Study Principles

- **Follow official objectives:** Work through the examination topics systematically.
- **Hands-on practice:** Execute all configurations in an isolated lab environment.
- **Troubleshoot deliberately:** Break configurations on purpose to understand error signatures and diagnostics.
- **Self-assessment:** Test yourself with exam-style questions without looking at the solutions first.

---

## Guide Structure & Table of Contents

- [**How to Use This Study Guide**](how-to-use-this-guide.md) — Preparation strategy, lab topology recommendations, exam priorities, and study planning.

The guide contains 14 objective-focused lessons across the five official 303-300 syllabus topics. Each lesson combines conceptual explanations, command examples, practical laboratories, troubleshooting scenarios, key facts, authoritative references, and exam-style practice questions.

### Topic 331: Cryptography

- [**331.1 — X.509 Certificates and Public Key Infrastructures (PKI)**](331-Cryptography/331-1-x509-certificates-pki.md) *(Weight: 5)*  
  X.509 structure and extensions, trust models, OpenSSL CA operations, CSR processing, certificate issuance, CRL and OCSP revocation, Certificate Transparency, Let's Encrypt / ACME, and CFSSL.

- [**331.2 — X.509 Certificates for Encryption, Signing and Authentication**](331-Cryptography/331-2-certificates-for-signing-and-authentication.md) *(Weight: 4)*  
  TLS protocol versions and cipher suites, Apache HTTPD `mod_ssl` configuration, SNI virtual hosts, HSTS implementation, mutual TLS (mTLS) with client certificates, OCSP stapling, and OpenSSL diagnostic testing (`s_client` / `s_server`).

- [**331.3 — Encrypted File Systems**](331-Cryptography/331-3-encrypted-file-systems.md) *(Weight: 3)*  
  Block device vs. filesystem encryption, dm-crypt with LUKS1 and LUKS2, `cryptsetup`, `cryptmount`, `/etc/crypttab`, eCryptfs encrypted directories and PAM integration, Clevis, TPM2, and Tang (NBDE).

- [**331.4 — DNS and Cryptography**](331-Cryptography/331-4-dns-and-cryptography.md) *(Weight: 5)*  
  DNSSEC architecture, BIND 9 implementation, KSK/ZSK key generation (`dnssec-keygen`), zone signing (`dnssec-signzone`), authenticated denial of existence with NSEC and salted NSEC3, DS and trust anchors, TSIG, DANE/TLSA, and DoT/DoH.

### Topic 332: Host Security

- [**332.1 — Host Hardening**](332-Host-Security/332-1-host-hardening.md) *(Weight: 5)*  
  BIOS/UEFI and GRUB 2 security, service reduction, Linux capabilities (`getcap`, `setcap`, `capsh`), ASLR, DEP/NX, Exec-Shield, USBGuard device authorization, OpenSSH certificate authorities, chroot isolation, systemd sandboxing, Meltdown/Spectre mitigations, polkit, and virtualization vs. containerization security boundaries.

- [**332.2 — Host Intrusion Detection**](332-Host-Security/332-2-host-intrusion-detection.md) *(Weight: 5)*
  Linux Audit and `auditd`, audit rules and reporting, `pam_tty_audit`, `chkrootkit`, `rkhunter`, Linux Malware Detect, package integrity verification, AIDE, cron-based automation, and OpenSCAP awareness.

- [**332.3 — Resource Control**](332-Host-Security/332-3-resource-control.md) *(Weight: 3)*
  Process resource limits, `/etc/security/limits.conf`, PAM limits, cgroup v1 and v2, controllers and process membership, systemd slices/scopes/services, CPU/memory/process/I/O limits, `cgmanager`, and `libcgroup`.

### Topic 333: Access Control

- [**333.1 — Discretionary Access Control (DAC)**](333-Access-Control/333-1-discretional-access-control.md) *(Weight: 3)*
  Linux ownership and permission evaluation, SetUID/SetGID and sticky bits, POSIX ACLs, default ACLs and masks, ACL inheritance, `getfacl`, `setfacl`, extended attributes, and their principal namespaces.

- [**333.2 — Mandatory Access Control (MAC)**](333-Access-Control/333-2-mandatory-access-control.md) *(Weight: 5)*
  DAC, MAC, RBAC and Type Enforcement concepts, SELinux contexts and policy architecture, modes, file contexts, Booleans, users and roles, denial diagnosis, persistent mappings, AppArmor, and Smack.

### Topic 334: Network Security

- [**334.1 — Network Hardening**](334-Network-Security/334-1-network-hardening.md) *(Weight: 4)*
  WPA2/WPA3 security, IEEE 802.1X and EAP, FreeRADIUS, packet capture and analysis, rogue DHCP/RA detection, RA Guard, DHCP snooping, Kismet, aircrack-ng, and bettercap.

- [**334.2 — Network Intrusion Detection**](334-Network-Security/334-2-network-intrusion-detection.md) *(Weight: 4)*
  Bandwidth monitoring, ntop/ntopng, NetFlow/sFlow/IPFIX, Snort IDS/IPS rule design and operation, rule feeds and feed management, OpenVAS/Greenbone architecture, NASL, and vulnerability scanning.

- [**334.3 — Packet Filtering**](334-Network-Security/334-3-packet-filtering.md) *(Weight: 5)*
  Firewall architectures and DMZ design, iptables/ip6tables, Netfilter packet processing, standard modules and targets, connection tracking, NAT, IP sets, nftables/nft, ebtables, and conntrackd.

### Topic 335: Threats and Vulnerability Assessment

- [**335.1 — Common Security Vulnerabilities and Threats**](335-Threats-and-Vulnerabilities/335-1-common-security-vulnerabilities-and-threats.md) *(Weight: 2)*
  Malware and rootkits, keyloggers, denial of service, Man-in-the-Middle attacks, ARP/NDP forgery, rogue infrastructure, address spoofing, memory corruption, injection attacks, XSS, CSRF, privilege escalation, credential attacks, phishing, social engineering, and honeypots.

- [**335.2 — Penetration Testing**](335-Threats-and-Vulnerabilities/335-2-penetration-testing.md) *(Weight: 3)*
  Penetration-testing concepts and legal boundaries, test phases, passive and active reconnaissance, enumeration and exploitation, privilege escalation, Metasploit, Nmap scan techniques and NSE, Kali Linux, Armitage, and SET.

---

## Documentation Conventions

- **Official scope:** Lessons distinguish examinable objectives and legacy technologies from modern alternatives.
- **Practical verification:** Examples include commands, configuration files, logs, diagnostics, and troubleshooting steps.
- **Exam preparation:** Each lesson includes key facts and exam-style multiple-choice or fill-in-the-blank questions.
- **Independent study:** This project is an independent learning resource and is not affiliated with or endorsed by Linux Professional Institute.




