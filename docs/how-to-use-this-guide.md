# How to use this study guide

Since you already have LPIC-2 and substantial Linux system administration experience, I would approach the **LPIC-3 Security (Exam 303)** as a structured specialization rather than starting with introductory Linux material.

The important distinction is that LPIC-3 Security tests more than your ability to configure Linux security tools. It expects you to understand security architecture, cryptography, network security, access control, auditing, and how to implement and troubleshoot these mechanisms in a production environment.

I recommend combining three approaches:

1. Study the official exam objectives systematically.
2. Build a practical security lab where you implement the technologies.
3. Practise explaining and troubleshooting the configurations without relying on documentation.

## 1. Understand the current exam structure

As of December 2026, the current examination is **303-300, version 3.0**. The previous 303-200 version is obsolete.

According to LPI, the examination has:
- 90 minutes.
- 60 questions.
- Multiple-choice and fill-in-the-blank questions.
- English and Japanese availability.
- An active LPIC-2 certification requirement for receiving LPIC-3 Security certification. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/lpic-3-303-overview/?utm_source=chatgpt.com)

The official syllabus contains six major areas:

| Topic | Subject | Important objectives |
|---|---|---|
| 331 | Cryptography | PKI, OpenSSL, X.509, DNSSEC, LUKS |
| 332 | Host Security | Hardening, auditd, AIDE, systemd security |
| 333 | Access Control | ACL, SELinux, MAC/DAC |
| 334 | Network Security | Firewalls, VPN, IDS, RADIUS |
| 335 | Threats and Vulnerabilities | Vulnerability assessment, penetration testing |

I would prioritize the topics according to their examination weights.

### My recommended priority

**Very high priority:**
- X.509 certificates and PKI.
- DNSSEC.
- Host hardening.
- Host intrusion detection.
- SELinux.
- iptables and ip6tables.

**High priority:**
- TLS and certificate authentication.
- Network intrusion detection.
- VPN technologies.
- Network hardening.
- Mandatory and discretionary access control.

**Medium priority:**
- Encrypted filesystems.
- Resource control and cgroups.
- Penetration testing.
- ACLs and extended attributes.

The individual objective weights are particularly useful here. For example, X.509 PKI, DNSSEC, host hardening, host intrusion detection and SELinux each have a weight of 5. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)

## 2. Build a practical laboratory

I would use a small virtualized environment rather than trying to learn everything theoretically.

You could build most of this on your existing Linux virtualization environment.

My suggested topology:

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
        Server     Linux       VM
          |          |          |
       OpenVPN     SELinux    Nmap
       WireGuard   auditd     Snort
       OpenSSL     AIDE       OpenVAS
       BIND        USBGuard
```

You don't need all these machines running simultaneously.

I would use:

- Debian 12/13 for general Linux security.
- Rocky Linux 9 for SELinux and RHEL-family administration.
- A dedicated security VM for network analysis and penetration-testing tools.

### Practical exercises

Here are the exercises I would actually perform.

| Area | Practical exercise |
|---|---|
| PKI | Create your own CA, issue certificates, revoke certificates and verify certificate chains. |
| TLS | Configure Apache with mutual TLS authentication. |
| DNSSEC | Create a signed DNS zone and configure DNSSEC validation. |
| LUKS | Encrypt a disk, configure automatic mounting and experiment with recovery procedures. |
| Host hardening | Harden SSH, GRUB and systemd services. |
| Capabilities | Remove unnecessary Linux capabilities from services. |
| Auditing | Create auditd rules to monitor sensitive files and administrative activities. |
| Integrity | Configure AIDE and investigate detected file modifications. |
| SELinux | Configure a custom service policy and troubleshoot AVC denials. |
| ACL | Implement complex directory permissions using POSIX ACLs. |
| Firewall | Implement stateful filtering, NAT and IPv6 firewall rules. |
| VPN | Configure site-to-site WireGuard, OpenVPN and IPsec connections. |
| IDS | Configure Snort and investigate captured traffic. |
| Vulnerability assessment | Perform authorized Nmap scans and examine OpenVAS findings. |

One important recommendation: don't just configure something successfully. Break it deliberately and learn how to diagnose the resulting failure.

For example, with SELinux:
1. Deploy an Apache service.
2. Change its document root.
3. Observe the access failure.
4. Investigate the AVC denial.
5. Correct the file context.
6. Verify that the service works without disabling SELinux.

That kind of exercise develops precisely the knowledge you need as a security-oriented Linux administrator.

## 3. Pay particular attention to older technologies

There is something important about LPIC-3 exams: the syllabus does not necessarily reflect what you would choose for a new production deployment today.

For example:

| Exam technology | Modern operational counterpart |
|---|---|
| iptables | nftables |
| LUKS1 | LUKS2 |
| eCryptfs | LUKS and fscrypt |
| OpenVPN | WireGuard |
| Traditional audit tools | auditd integrated with modern SIEM |
| Traditional systemd restrictions | Modern systemd sandboxing |

You should understand both worlds.

For examination purposes, don't skip iptables just because you normally use nftables. Similarly, learn the LUKS1 commands and concepts even if your own systems use LUKS2.

This is particularly relevant to your existing Linux administration experience.

## 4. Recommended study schedule

I would allocate approximately 8 weeks, assuming 8–10 hours of study per week.

| Week | Subject | Main objective |
|---|---|---|
| 1 | Cryptography | OpenSSL, PKI, X.509, TLS |
| 2 | Cryptography | DNSSEC, BIND, LUKS |
| 3 | Host security | Hardening, capabilities, systemd |
| 4 | Host security | auditd, AIDE, intrusion detection |
| 5 | Access control | SELinux, ACL, extended attributes |
| 6 | Network security | iptables, RADIUS, traffic analysis |
| 7 | Network security | VPN, Snort, OpenVAS |
| 8 | Threats and vulnerabilities | Nmap, penetration testing, revision |

At the end of each week, try to answer questions without consulting documentation.

I would also maintain a small notebook containing:
- Important configuration files.
- Commands and their parameters.
- Service names and their purposes.
- Network ports and protocols.
- Troubleshooting procedures.
- Differences between similar technologies.

## 5. Study materials

I would start with the official LPI documentation rather than purchasing a random certification course.

**Essential resources:**

1. [LPIC-3 Security certification overview](https://www.lpi.org/our-certifications/lpic-3-303-overview/?utm_source=chatgpt.com)
2. [Official 303-300 examination objectives](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)
3. [LPI learning materials and preparation resources](https://www.lpi.org/our-certifications/getting-started/?utm_source=chatgpt.com)

The examination objectives should be your master checklist. Every individual knowledge area should eventually be something you can explain and, where applicable, demonstrate.

## 6. How I would prepare with ChatGPT

I think we could make the preparation considerably more effective by treating it as a structured technical training programme.

I suggest the following approach:

**A. Theory**

We take one examination objective at a time. I explain the underlying technology, architecture, relevant Linux commands and configuration files.

**B. Practical laboratory**

I give you a practical assignment. You implement it on Debian or Rocky Linux and provide the commands, configuration or output.

**C. Troubleshooting**

I introduce deliberately incorrect configurations. You investigate and explain the problem.

**D. Examination simulation**

I generate questions following the LPIC-3 examination style, including:
- Multiple-choice questions.
- Multiple-answer questions.
- Fill-in-the-blank questions.
- Command-line questions.
- Configuration and troubleshooting scenarios.

I would also keep track of your performance by examination objective so that we can concentrate on weaker areas.

---

## My recommendation

Given your experience with Linux administration, Ansible, Wazuh, Grafana, Docker and infrastructure security, I wouldn't spend much time on basic Linux administration.

I would concentrate particularly on:

1. PKI and certificate management.
2. DNSSEC.
3. SELinux.
4. Linux auditing and integrity monitoring.
5. Systemd security and Linux capabilities.
6. Netfilter and VPN architecture.

These are areas where practical experience and deeper theoretical knowledge need to come together.

**One question before we start:** Would you prefer to prepare for the examination entirely in English, including technical explanations and mock exams, or would you prefer Hungarian explanations with English examination questions?

I would recommend the second approach initially if your main objective is to pass the English-language examination.
