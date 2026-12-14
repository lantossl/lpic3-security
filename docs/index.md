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




