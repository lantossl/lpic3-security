# How to Use This Study Guide

The **LPIC-3 Security (Exam 303-300)** is an advanced certification that assumes solid Linux system administration knowledge (equivalent to LPIC-2). It should be approached as a structured, in-depth security specialization rather than an introductory Linux tutorial.

The critical distinction is that LPIC-3 Security tests more than the ability to configure security tools. It requires candidates to understand security architecture, cryptography, network security, access control, auditing, and how to implement, verify, and troubleshoot these mechanisms in enterprise environments.

A successful preparation strategy combines three elements:

1. **Systematic study of the official exam objectives.**
2. **A dedicated practical security lab** where technologies are configured hands-on.
3. **Intentional failure analysis** — explaining and diagnosing misconfigurations without relying on live documentation.

---

## 1. Understand the Exam Structure

The current examination is **303-300, Version 3.0** (the previous 303-200 version is obsolete).

According to LPI, the examination features:
- **Duration:** 90 minutes.
- **Length:** 60 questions.
- **Format:** Multiple-choice (single and multiple-response) and fill-in-the-blank questions.
- **Languages:** English and Japanese.
- **Prerequisite:** An active LPIC-2 certification is required to receive the LPIC-3 Security credential. Refer to the [official LPI 303 Overview](https://www.lpi.org/our-certifications/lpic-3-303-overview/).

The official syllabus covers five major topic areas:

| Topic | Subject | Weight | Important Objectives |
|---|---|---|---|
| 331 | Cryptography | 20 | PKI, OpenSSL, X.509, TLS, DNSSEC, LUKS, eCryptfs |
| 332 | Host Security | 24 | Host hardening, auditd, AIDE, systemd sandboxing |
| 333 | Access Control | 26 | POSIX ACLs, SELinux, FreeIPA, PAM, MAC/DAC |
| 334 | Network Security | 30 | iptables/ip6tables, nftables, OpenVPN, WireGuard, Snort, RADIUS |
| 335 | Threats & Vulnerabilities | 20 | Vulnerability assessment (OpenVAS), Nmap, penetration testing |

### Recommended Priority by Examination Weight

**Very High Priority:**
- X.509 certificates and PKI (331.1 — Weight 5)
- DNSSEC and BIND cryptography (331.4 — Weight 5)
- Host hardening (332.1 — Weight 5)
- Host intrusion detection & file integrity (332.3 — Weight 5)
- SELinux (333.3 — Weight 5)
- Packet filtering with iptables / nftables (334.1 — Weight 5)

**High Priority:**
- TLS & certificate authentication with Apache (331.2 — Weight 4)
- Network intrusion detection (334.3 — Weight 4)
- VPN technologies (334.2 — Weight 4)
- Mandatory and discretionary access control (333.1, 333.2)
- PAM and authentication (333.4)

**Medium Priority:**
- Encrypted filesystems (331.3 — Weight 3)
- General cryptography (331.5 — Weight 3)
- Vulnerability assessment & port scanning (335.1, 335.2)

For exact details, see the [official 303-300 examination objectives](https://www.lpi.org/our-certifications/exam-303-objectives/).

---

## 2. Build a Practical Laboratory

Do not study Linux security purely in the abstract. Build a small virtualized or containerized environment to practice hands-on deployment and fault-finding.

### Suggested Topology

```text
                  Internet
                     |
                Firewall VM
                     |
               Internal network
                     |
          +----------+----------+
          |          |          |
        Debian     Rocky      Security
        Server     Linux         VM
          |          |          |
       OpenVPN     SELinux    Nmap
       WireGuard   auditd     Snort
       OpenSSL     AIDE       OpenVAS
       BIND        USBGuard
```

You do not need to run every machine simultaneously:

- **Debian 12+:** Ideal for general Linux security, OpenSSL PKI, eCryptfs, and network services.
- **Rocky Linux 9+:** Essential for mastering SELinux, auditd, and RHEL-family administration.
- **Security VM (e.g. Kali or Debian):** For network analysis, port scanning, and vulnerability assessment tools.

### Core Practical Exercises

| Area | Recommended Practical Exercise |
|---|---|
| **PKI** | Create your own Root & Intermediate CA, issue certificates, revoke them, and generate/verify CRLs. |
| **TLS** | Configure Apache with mutual TLS (mTLS) client certificate authentication and OCSP stapling. |
| **DNSSEC** | Sign a BIND zone with KSK/ZSK keys and configure DNSSEC validation. |
| **Storage Encryption** | Encrypt block devices with LUKS1 and LUKS2, configure `/etc/crypttab`, test non-root mounting with `cryptmount`, and configure eCryptfs home directories. |
| **Host Hardening** | Harden OpenSSH, GRUB2, kernel sysctl parameters, and systemd service sandboxing (`ProtectSystem=`, `CapabilityBoundingSet=`). |
| **Auditing & Integrity** | Write custom `auditd` rules to monitor sensitive files and audit administrative actions. Initialize and verify AIDE databases. |
| **SELinux** | Configure targeted policies, manage port/file contexts with `semanage`, and troubleshoot AVC denials using `audit2why` and `audit2allow`. |
| **Firewalls** | Write stateful packet filtering, NAT, and connection-tracking rules with `iptables` and `nftables`. |
| **VPNs** | Deploy site-to-site WireGuard, OpenVPN, and IPsec/strongSwan tunnels. |
| **Intrusion Detection** | Configure Snort rule sets and inspect alert logs against simulated traffic. |

!!! tip "Crucial Practice: Deliberate Fault Injection"
    Never stop at just making a configuration work. Deliberately break it and learn how to diagnose the error output:
    1. Deploy an Apache HTTPS virtual host.
    2. Change the DocumentRoot to a custom path under SELinux.
    3. Observe the `403 Forbidden` error.
    4. Search `/var/log/audit/audit.log` for the AVC denial.
    5. Resolve the context with `semanage fcontext` and `restorecon` without turning off SELinux.

---

## 3. Pay Particular Attention to Legacy Technologies

LPIC-3 exams emphasize technologies that remain critical in long-term enterprise deployments, even if modern installations favor newer alternatives:

| Exam Focus (Examinable) | Modern Production Alternative | Study Approach |
|---|---|---|
| **iptables / ip6tables** | nftables | Master both; learn iptables tables, chains, and match syntax thoroughly. |
| **LUKS1** | LUKS2 | Understand LUKS1 header structure, keyslot limits (8 slots), and `cryptsetup` commands. |
| **eCryptfs** | fscrypt / systemd-homed | Learn eCryptfs commands (`ecryptfs-setup-private`, PAM integration). |
| **OpenSSL CA command** | Smallstep / CFSSL / Vault | Understand `openssl ca`, `index.txt`, and OpenSSL configuration files. |
| **OpenVPN** | WireGuard | Master both OpenVPN configuration and WireGuard peer keys. |

---

## 4. Recommended Study Schedule

Allocate approximately 8–10 weeks (8–10 hours per week):

| Week | Subject Area | Primary Focus |
|---|---|---|
| **1** | Cryptography | OpenSSL, X.509 structure, CA operations, CSRs, CRL, OCSP |
| **2** | Cryptography & TLS | Apache mod_ssl, mTLS, SNI, HSTS, openssl s_client / s_server |
| **3** | Storage Encryption | dm-crypt, LUKS1/LUKS2, /etc/crypttab, cryptmount, eCryptfs, Clevis/Tang |
| **4** | DNS Cryptography | DNSSEC, dnssec-keygen, dnssec-signzone, TSIG, DANE |
| **5** | Host Security | SSH & GRUB hardening, Linux capabilities, systemd sandboxing |
| **6** | Auditing & Integrity | auditd rules and logs, AIDE, chroot, host IDS |
| **7** | Access Control | POSIX ACLs, extended attributes, SELinux policy and troubleshooting |
| **8** | Network Security | iptables, ip6tables, nftables, connection tracking, RADIUS |
| **9** | VPNs & NIDS | OpenVPN, WireGuard, IPsec, Snort rule syntax |
| **10** | Threats & Review | Nmap scan types, OpenVAS, fill-in-the-blank practice, mock exams |

Maintain a study notebook of:
- Exact command syntax, options, and subcommands.
- Key configuration files and their directory paths.
- Daemon names and associated systemd units.
- Standard port numbers and protocols.

---

## 5. Study Materials & References

Start with authoritative documentation before third-party courses:

1. [LPIC-3 Security Certification Overview](https://www.lpi.org/our-certifications/lpic-3-303-overview/)
2. [Official 303-300 Examination Objectives](https://www.lpi.org/our-certifications/exam-303-objectives/)
3. [LPI Learning Materials](https://www.lpi.org/our-certifications/getting-started/)

---

## 6. Effective Self-Study & Assessment Strategy

To maximize retention and exam readiness, structure each objective into four distinct phases:

### A. Theoretical Foundation
For each objective, master the underlying architecture, cryptographic primitives, and design trade-offs before touching the keyboard. Understand *why* an extension or mechanism exists, not just its name.

### B. Practical Implementation
Perform every task manually in your lab:
- Generate keys and CSRs manually.
- Build configuration files from scratch rather than copy-pasting full templates.
- Observe the files created by tools on disk (e.g. `/etc/crypttab`, `/etc/cryptmount/cmtab`, `/etc/letsencrypt/`).

### C. Troubleshooting & Verification
Validate deployments with command-line tools:
- Use `openssl s_client -connect ...` with various flags (`-servername`, `-cert`, `-CAfile`, `-crl_check`).
- Use `cryptsetup luksDump` to inspect LUKS headers.
- Inspect system logs (`journalctl`, `/var/log/audit/audit.log`).

### D. Examination Simulation
Test yourself under exam conditions:
- **Multiple-choice questions:** Read every answer choice and articulate why the wrong choices are incorrect.
- **Fill-in-the-blank practice:** Practice typing exact directive names, command switches, and file paths without shell tab-completion.

