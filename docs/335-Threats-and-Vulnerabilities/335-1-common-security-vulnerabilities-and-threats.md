# 335.1 — Common Security Vulnerabilities and Threats

(Official LPI objective) (Weight: 2) (Exam 303-300 · Version 3.0)

**Topic 335: Threats and Vulnerability Assessment**

Today's lesson begins the final topic of the LPIC-3 Security syllabus.

The emphasis changes here. Until now, we have primarily examined defensive technologies and their implementation. This topic requires you to understand how attacks work, identify the weaknesses they exploit, and evaluate the effectiveness of security controls.

The official LPI objective 335.1 specifies five knowledge areas\:

1. Threats against individual nodes.
2. Threats against networks.
3. Threats against applications.
4. Threats against credentials and confidentiality.
5. Honeypots.

The official terminology list includes Trojans, viruses, rootkits, keyloggers, DoS/DDoS, Man-in-the-Middle attacks, ARP/NDP forgery, rogue access points, routers and DHCP servers, address spoofing, buffer overflows, SQL and code injection, XSS, CSRF, privilege escalation, brute-force attacks, rainbow tables, phishing and social engineering. [Linux Professional Institute (LPI)Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)

We will cover all of these, with particular attention to their practical implications for Linux infrastructure.

---

## 1\. Learning objectives

By the end of this lesson, you should be able to\:

- Distinguish threats, vulnerabilities, exploits and risks.
- Explain the differences between viruses, worms, Trojans and rootkits.
- Identify common host-compromise techniques.
- Explain how keyloggers compromise credentials.
- Understand DoS and DDoS attacks and their operational consequences.
- Explain Man-in-the-Middle attacks and address spoofing.
- Recognize ARP and NDP manipulation.
- Identify rogue DHCP servers, routers and wireless access points.
- Explain buffer overflows and memory-corruption vulnerabilities.
- Distinguish SQL injection, command injection and other code-injection attacks.
- Explain reflected, stored and DOM-based XSS.
- Understand CSRF and its relationship with browser authentication.
- Explain privilege escalation and common attack paths.
- Understand brute-force attacks, password hashing and rainbow tables.
- Recognize phishing and other social-engineering techniques.
- Explain the purpose, architecture and limitations of honeypots.
- Identify appropriate Linux tools and defensive controls for investigating these threats.

---

## 2\. Understanding the security threat model

Before examining individual attacks, it is important to distinguish several terms that are often used interchangeably.

| Term | Meaning |
|--------|--------|
| Asset | Something valuable that needs protection |
| Threat | Something capable of causing harm |
| Threat actor | An individual or organization that may carry out an attack |
| Vulnerability | A weakness that can be exploited |
| Exploit | A method or mechanism that takes advantage of a vulnerability |
| Attack vector | The route or mechanism used to reach a target |
| Risk | The potential for loss resulting from a threat exploiting a vulnerability |
| Impact | The consequence of a successful attack |
| Mitigation | A measure that reduces the likelihood or impact of an attack |

Consider a Linux application server.

- Asset: customer database.
- Threat: unauthorized access.
- Vulnerability: SQL injection in the application.
- Attack vector: malicious HTTP request.
- Exploit: crafted input interpreted as SQL syntax.
- Impact: disclosure or modification of customer information.
- Mitigation: parameterized queries, least privilege and monitoring.

This distinction is important because eliminating a vulnerability and reducing a risk are not necessarily the same thing.

For example, a vulnerable service might be isolated behind a firewall. The vulnerability still exists, but its exposure and associated risk may be reduced.

### 2.1 The CIA triad

Most security threats can be classified according to their effect on three fundamental security properties.

**Confidentiality**

Prevent unauthorized disclosure

**Integrity**

Prevent unauthorized modification

**Availability**

Maintain reliable access

Examples\:

- Keylogger: confidentiality.
- Unauthorized modification of `/etc/sudoers`\: integrity.
- DDoS against an API: availability.

An attack can affect multiple properties simultaneously.

A ransomware incident, for example, can compromise confidentiality through data theft, integrity through data modification and availability through encryption.

---

## 3\. Threats against individual nodes

An individual node may be a physical Linux server, workstation, virtual machine or container.

Node-level attacks frequently aim to execute unauthorized code, obtain elevated privileges, persist after reboot or conceal malicious activity.

### 3.1 Malware

Malware is a general term for software or firmware intended to perform unauthorized or harmful operations.

It can compromise\:

- Confidentiality.
- Integrity.
- Availability.

Important malware categories include viruses, worms, Trojans, rootkits and spyware.

These categories are not necessarily mutually exclusive. A single malware family can exhibit several characteristics.

#### Virus

A virus is malicious code that replicates by inserting itself into other executable files or programs.

Its defining characteristic is the requirement for a host object or equivalent mechanism for propagation.

Typical characteristics\:

- Infects executable files or other host objects.
- May modify existing files.
- May remain dormant until an infected program executes.
- Can spread through shared files, removable media or software distribution.

A virus is not necessarily network-propagating by itself.

#### Worm

A worm is self-replicating malware that can spread between systems without requiring a user to manually execute an infected host file on each destination.

Common propagation mechanisms include\:

- Exploitation of network services.
- Weak credentials.
- Unpatched vulnerabilities.
- Misconfigured remote administration interfaces.

The distinction between a virus and a worm is particularly important for examination questions.

A worm can spread autonomously across a network, while a traditional virus infects host objects.

#### Trojan horse

A Trojan is malicious software disguised as legitimate or desirable software.

It relies on deception to persuade a user or administrator to execute it.

Examples include\:

- A fake administration utility.
- A modified software package.
- A malicious script presented as a system maintenance tool.
- A compromised application installer.

A Trojan does not have to replicate itself.

This is the principal distinction from viruses and worms.

#### Rootkit

A rootkit is designed to conceal malicious activity and maintain unauthorized access.

NIST describes rootkits as tools or collections of files that can alter standard system functionality in a stealthy manner. [CSRC](https://csrc.nist.gov/glossary/term/rootkit?utm_source=chatgpt.com)[CSRC](https://csrc.nist.gov/glossary/term/malware?utm_source=chatgpt.com)

Rootkits can operate at different levels\:

| Type | Location or mechanism |
|--------|--------|
| User-space rootkit | Replaces or manipulates user-space programs and libraries |
| Kernel rootkit | Modifies or hooks kernel functionality |
| Bootkit | Compromises boot components |
| Firmware rootkit | Targets firmware below the operating system |

A user-space rootkit might manipulate the output of commands such as\:

```
ps
ls
netstat
```



A kernel-level rootkit may interfere with system calls or kernel data structures.

This creates a significant forensic problem: the compromised operating system may lie about its own state.

For example, a malicious process may not appear in the output of `ps`\.

#### Rootkit detection

Useful tools include\:

```
rkhunter --check
```



```
chkrootkit
```



Additional checks\:

```
lsmod
```



```
ss -tulpn
```



```
find /etc/systemd/system -type f
```



However, none of these commands guarantees that a rootkit will be detected.

A compromised kernel can manipulate the results of local inspection tools.

For serious incidents, compare against trusted external evidence\:

- Boot from trusted recovery media.
- Examine the filesystem offline.
- Verify package integrity.
- Compare hashes against known-good sources.
- Examine kernel and boot-chain integrity.
- Rebuild from trusted installation media when compromise is confirmed.

**Operational principle\:** Once a system has been compromised at root level, you should not assume that its local administrative tools provide trustworthy evidence.

### 3.2 Keyloggers

A keylogger records keystrokes or other input to capture sensitive information.

It may target\:

- Passwords.
- SSH passphrases.
- Administrative commands.
- Financial information.
- Session credentials.

Keyloggers can operate through\:

1. Malicious user-space software.
2. Kernel-level interception.
3. Hardware devices.
4. Browser or application compromise.

On Linux, suspicious processes and persistence mechanisms should be investigated.

Useful commands\:

```
ps auxf
```



```
lsof -nP
```



```
systemctl list-unit-files --state=enabled
```



```
auditctl -l
```



Potential indicators include unexpected processes, modified libraries, suspicious systemd services and unusual access to input devices.

However, access to `/dev/input/event*` is not automatically malicious. Desktop environments and legitimate input-management services also need access.

#### Defensive measures

- Restrict local administrative access.
- Use application allowlisting where practical.
- Apply timely security updates.
- Protect privileged credentials.
- Use MFA, preferably phishing-resistant authentication.
- Monitor executable and service changes.
- Use trusted boot and integrity verification.

---

## 4\. Threats against networks

Network attacks target communication paths, infrastructure services, network protocols and the devices responsible for forwarding traffic.

### 4.1 Denial of Service — DoS

A Denial of Service attack attempts to prevent legitimate users from accessing a resource.

The target might be\:

- A web server.
- A DNS server.
- A VPN gateway.
- A network link.
- An authentication service.
- A database.

NIST defines DoS in terms of preventing authorized access or delaying time-critical operations. [CSRC](https://csrc.nist.gov/glossary/term/denial_of_service?utm_source=chatgpt.com)

#### Common DoS mechanisms

**Resource exhaustion**

An attacker consumes CPU, memory, process slots or file descriptors.

**Connection exhaustion**

A service receives more connection attempts than it can handle.

**Bandwidth exhaustion**

The available network capacity becomes saturated.

**Application-layer exhaustion**

Expensive application operations consume resources disproportionately.

An important distinction is that a large volume of traffic is not required for every DoS attack. A relatively small number of expensive application requests can exhaust a poorly designed service.

### 4.2 Distributed Denial of Service — DDoS

A DDoS attack uses multiple distributed systems to attack a target.



The participating systems are often called bots or zombies. Together they may form a botnet.

Possible attack types\:

| Type | Target |
|--------|--------|
| Volumetric | Network bandwidth |
| Protocol | Network or transport-layer resources |
| Application | Application processing capacity |

#### Reflection and amplification

Some DDoS attacks exploit publicly accessible services that respond to requests.

The attacker sends requests with a spoofed source address corresponding to the victim.

The services send their responses to the victim instead of the attacker.

Amplification occurs when the response is substantially larger than the request.

Potentially abused protocols include\:

- DNS.
- NTP.
- CLDAP.
- Memcached.

#### Defensive measures

At the Linux server level\:

```
ss -s
```



Inspect socket statistics\:

```
ss -ant
```



Inspect resource usage\:

```
uptime
```



```
free -h
```



```
sar -n DEV 1
```



Possible mitigations include\:

- Rate limiting.
- Connection limits.
- Reverse proxies.
- Load balancing.
- Upstream traffic filtering.
- Anycast-based distribution.
- DDoS mitigation services.
- Application-level request controls.

A host firewall cannot solve every DDoS problem.

If the upstream network link is saturated, filtering packets on the destination server is too late. The traffic must be mitigated upstream.

---

## 5\. Man-in-the-Middle attacks

A Man-in-the-Middle (MitM) attack occurs when an attacker positions themselves between two communicating parties and can observe, manipulate or relay their communications.



The attacker may attempt to\:

- Read sensitive data.
- Modify messages.
- Inject malicious content.
- Steal authentication credentials.
- Impersonate one of the communicating parties.

### 5.1 Common attack mechanisms

- ARP spoofing.
- DNS manipulation.
- Rogue wireless access points.
- Compromised routers.
- TLS certificate impersonation.
- Malicious proxies.
- IP routing manipulation.

#### Example: insecure HTTP

Suppose an administrator accesses a management portal using plain HTTP.

An attacker with access to the communication path may be able to observe session cookies or modify responses.

The attacker could potentially inject a fake login page or capture authentication information.

HTTPS protects the communication using TLS, provided certificate validation is performed correctly.

However, TLS does not protect against every form of endpoint compromise.

If the user's workstation is infected with a keylogger, HTTPS cannot prevent the keylogger from recording the password before encryption.

This is a useful security distinction\:

**Transport encryption protects data in transit, not necessarily data at either endpoint.**

### 5.2 ARP spoofing

ARP resolves IPv4 addresses into link-layer MAC addresses on local networks.

For example\:

```
192.168.10.1 -> AA:BB:CC:DD:EE:FF
```



ARP does not provide cryptographic authentication.

An attacker can send forged ARP messages claiming that their MAC address belongs to another IP address, such as the default gateway.

This can cause systems to send traffic through the attacker.

Possible consequences\:

- Traffic interception.
- Traffic modification.
- Denial of service.
- Credential theft when unencrypted protocols are used.

#### Linux inspection

```
ip neigh show
```



Monitor neighbor changes\:

```
ip monitor neigh
```



Inspect ARP packets\:

```
tcpdump -eni eth0 arp
```



Possible defenses\:

- Dynamic ARP Inspection on managed switches.
- DHCP snooping.
- Static ARP entries for selected critical infrastructure, where operationally appropriate.
- Network segmentation.
- Monitoring unexpected MAC/IP changes.
- Encryption of application traffic.

Static ARP entries are not a practical universal solution in large dynamic networks.

### 5.3 NDP forgery

IPv6 uses Neighbor Discovery Protocol (NDP), based on ICMPv6.

NDP performs functions including\:

- Neighbor discovery.
- Address resolution.
- Router discovery.
- Duplicate address detection.

It replaces important ARP functionality and adds further capabilities.

An attacker can manipulate NDP messages to impersonate neighbors or routers.

For example, a forged Router Advertisement may cause a host to use an attacker-controlled router.

Useful Linux commands\:

```
ip -6 neigh show
```



```
ip -6 route show
```



```
tcpdump -ni eth0 icmp6
```



Defensive measures include\:

- RA Guard on suitable managed switches.
- DHCPv6 Guard where applicable.
- Monitoring unexpected router advertisements.
- Network segmentation.
- Secure network infrastructure configuration.

RA Guard implementations should be evaluated carefully, particularly in relation to IPv6 extension-header handling and switch capabilities.

---

## 6\. Rogue network infrastructure

Not every network attack involves exploiting a software vulnerability.

Sometimes the attacker introduces an unauthorized network device.

### 6.1 Rogue access point

A rogue access point is an unauthorized wireless access point connected to or impersonating an organization's network.

It may be introduced intentionally by an attacker or unintentionally by an employee.

Potential consequences\:

- Unauthorized network access.
- Traffic interception.
- Credential theft.
- Bypassing enterprise network controls.

An evil twin is a particularly deceptive variant.

It imitates a legitimate wireless network, often using the same SSID.

A user may connect to the malicious access point believing it is the genuine corporate or public Wi-Fi network.

#### Defenses

- Enterprise wireless authentication.
- WPA3-Enterprise where supported.
- 802.1X authentication.
- Certificate validation for EAP-TLS.
- Wireless intrusion detection.
- Monitoring for unauthorized access points.
- Physical network-port controls.

### 6.2 Rogue DHCP server

DHCP dynamically provides network configuration.

A DHCP server can provide\:

- IP addresses.
- Subnet masks.
- Default gateways.
- DNS servers.
- Lease information.

A rogue DHCP server may provide malicious configuration.

For example, it might instruct clients to use an attacker-controlled DNS server or default gateway.

#### DHCP starvation

An attacker exhausts a DHCP server's address pool by generating many lease requests.

This can prevent legitimate devices from obtaining addresses.

#### Defensive measures

- DHCP snooping.
- Port security.
- Network access control.
- Monitoring unexpected DHCP offers.
- Separating trusted and untrusted network segments.

Inspect DHCP traffic\:

```
tcpdump -ni eth0 'udp port 67 or udp port 68'
```



### 6.3 Rogue router

A rogue router may advertise itself as a default gateway.

In IPv6, Router Advertisements can introduce an unauthorized default router.

In IPv4, DHCP option 3 commonly supplies the default gateway.

Both mechanisms can redirect network traffic.

Monitor routing changes\:

```
ip monitor route
```



For IPv6\:

```
ip -6 route
```



---

## 7\. MAC and IP address spoofing

Address spoofing involves falsifying an address to impersonate another system or conceal the actual origin of traffic.

### 7.1 MAC address spoofing

A MAC address identifies a network interface at Layer 2.

Linux allows an interface's MAC address to be changed\:

```
ip link set dev eth0 down
ip link set dev eth0 address 02:11:22:33:44:55
ip link set dev eth0 up
```



This example uses a locally administered unicast address.

MAC spoofing can be used to\:

- Impersonate another device.
- Bypass simplistic MAC-based controls.
- Evade basic network identification.
- Exploit weak switch port-security configurations.

A MAC address is not a cryptographic identity.

### 7.2 IP address spoofing

IP spoofing involves forging the source IP address in a packet.

It is particularly useful in attacks where the attacker does not need to receive a response.

Examples include\:

- Reflection attacks.
- Some forms of DoS.
- Attempts to bypass weak source-address-based access controls.

Ingress and egress filtering can reduce spoofed traffic.

BCP 38 and BCP 84 describe network practices for source-address validation.

A key operational lesson\:

Never rely exclusively on a source IP address to authenticate a user or device.

---

## 8\. Application vulnerabilities

Application-level attacks are particularly important because a correctly configured operating system and firewall do not automatically make an application secure.

The application itself must correctly process untrusted input.

### 8.1 Buffer overflow

A buffer overflow occurs when a program writes more data into a buffer than the allocated memory can hold.

Consider a program that allocates space for 32 characters but accepts an input of 500 characters without checking its length.

The excess data may overwrite adjacent memory.

Depending on the implementation and protections, this can cause\:

- Application crashes.
- Data corruption.
- Information disclosure.
- Unauthorized code execution.
- Control-flow manipulation.

#### Stack-based buffer overflow

The vulnerable buffer is located on the stack.

A successful exploit may attempt to overwrite nearby stack data, potentially including control information.

#### Heap-based buffer overflow

The vulnerable buffer is allocated on the heap.

Memory corruption may affect adjacent heap objects or allocator metadata.

#### Modern mitigations

| Mitigation | Purpose |
|--------|--------|
| ASLR | Randomizes memory layout |
| DEP/NX | Prevents execution from non-executable memory regions |
| Stack canaries | Detect certain stack corruption |
| PIE | Allows executable code location randomization |
| RELRO | Protects selected relocation structures |
| Fortify Source | Adds certain compile-time/runtime checks |
| CFI | Restricts invalid control-flow transfers |

Inspect a binary's security properties\:

```
checksec --file=/usr/bin/ssh
```



The `checksec` utility may need to be installed separately.

Inspect ELF metadata\:

```
readelf -h /path/to/program
```



Inspect GNU properties\:

```
readelf -n /path/to/program
```



These mitigations make exploitation harder, but they do not remove the underlying programming defect.

The correct solution is to eliminate unsafe memory handling.

### 8.2 SQL injection

SQL injection occurs when untrusted input becomes part of SQL syntax rather than being handled strictly as data.

Imagine an application constructing a query through string concatenation\:

```
query = "SELECT * FROM users WHERE username = '" + username + "'"
```



The application is trusting the input to remain a normal username.

An attacker may provide specially constructed input that changes the meaning of the query.

Potential consequences include\:

- Unauthorized data access.
- Authentication bypass.
- Data modification.
- Data deletion.
- Administrative database operations.

#### Prevention

Use parameterized queries.

Conceptually\:

```
cursor.execute(    "SELECT * FROM users WHERE username = ?",    (username,))
```



The exact placeholder syntax depends on the database driver.

The important principle is that SQL structure and data values must be handled separately.

Other defenses\:

- Least-privilege database accounts.
- Input validation.
- Restricted database network access.
- Application security testing.
- Avoiding verbose database errors in public responses.

OWASP strongly recommends parameterized queries rather than relying on manual escaping. [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet?utm_source=chatgpt.com)[OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html?utm_source=chatgpt.com)

### 8.3 Command injection

Command injection occurs when untrusted data is interpreted as part of an operating-system command.

Consider\:

```
import osos.system("ping -c 1 " + hostname)
```



If `hostname` is not properly constrained, the application may execute unintended commands.

This is particularly dangerous when the application runs with elevated privileges.

#### Prevention

Prefer APIs that do not invoke a shell.

For example\:

```
import subprocesssubprocess.run(    ["ping", "-c", "1", hostname],    check=True,    shell=False)
```



Additional controls\:

- Strict input validation.
- Allowlisting.
- Least privilege.
- Restricted execution environments.
- Avoiding unnecessary shell invocation.

This is an important distinction\:

SQL injection manipulates database query syntax.

Command injection manipulates operating-system command execution.

Both are forms of injection vulnerabilities.

---

## 9\. Cross-Site Scripting — XSS

XSS occurs when an application causes untrusted content to be interpreted as executable script in a user's browser.

It can affect the confidentiality and integrity of browser sessions.

There are three principal categories.

### 9.1 Reflected XSS

The malicious input is included in an immediate server response.

For example, an application reflects an untrusted search term into HTML without appropriate output encoding.

The victim must generally visit a specially crafted URL or submit a manipulated request.

### 9.2 Stored XSS

The malicious content is stored by the application.

Examples include\:

- Forum posts.
- User profiles.
- Comments.
- Product descriptions.
- Support tickets.

Other users execute the content when viewing the affected page.

Stored XSS is particularly dangerous because it can affect multiple users over time.

### 9.3 DOM-based XSS

DOM-based XSS occurs when client-side JavaScript processes untrusted data and inserts it into the document in an unsafe manner.

The vulnerability may exist entirely in browser-side code.

### 9.4 XSS defenses

The correct defense depends on the output context.

Important measures include\:

- Context-aware output encoding.
- Safe templating systems.
- Avoiding unsafe DOM APIs.
- Sanitizing permitted HTML.
- Content Security Policy.
- Secure cookie attributes.

A useful cookie configuration is\:

```
Secure
HttpOnly
SameSite
```



These attributes have different purposes\:

| Attribute | Purpose |
|--------|--------|
| Secure | Cookie transmitted over secure channels |
| HttpOnly | Prevents ordinary JavaScript access to the cookie |
| SameSite | Restricts certain cross-site cookie transmission |

Note that `HttpOnly` does not eliminate XSS. It reduces the ability of injected JavaScript to directly read the cookie.

OWASP's XSS Prevention Cheat Sheet is an authoritative practical reference. [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html?utm_source=chatgpt.com)

---

## 10\. Cross-Site Request Forgery — CSRF

CSRF tricks a user's browser into sending an authenticated request to a service without the user's intended authorization.

The victim may already be logged in.

The browser automatically attaches relevant session credentials to the request, depending on cookie policy and request context.

For example\:

An administrator is logged into a management application.

They visit an unrelated malicious website.

That website attempts to cause the browser to submit an unauthorized request to the management application.

If the application does not verify the request's legitimacy, the operation might succeed.

### 10.1 CSRF versus XSS

These vulnerabilities are frequently confused.

| XSS | CSRF |
|--------|--------|
| Injects executable content into a trusted application context | Abuses an authenticated browser to send an unwanted request |
| Often targets browser execution and session confidentiality | Often targets unauthorized state changes |
| Requires an injection or unsafe content-handling weakness | Can exploit normal browser credential handling |
| Can sometimes bypass CSRF protections | May be mitigated with CSRF tokens and request validation |

XSS can also undermine CSRF defenses, so the two are not completely independent.

### 10.2 CSRF prevention

Use\:

- Cryptographically unpredictable CSRF tokens.
- Server-side token validation.
- SameSite cookie settings.
- Origin or Referer validation as an additional measure.
- Reauthentication for highly sensitive operations.
- Proper HTTP method semantics.

A CSRF token must be associated with the relevant session or request context and validated by the server.

Simply adding a token field to a form without checking it provides no protection.

---

## 11\. Privilege escalation

Privilege escalation occurs when an attacker gains permissions beyond those originally assigned.

Two principal categories exist.

### 11.1 Vertical privilege escalation

The attacker gains a higher privilege level.

Example\:

```
Unprivileged user
       |
       v
Local vulnerability
       |
       v
Root privileges
```



Possible causes\:

- Kernel vulnerabilities.
- SUID program vulnerabilities.
- Incorrect sudo configuration.
- Excessive Linux capabilities.
- Insecure service permissions.
- Writable systemd unit files.
- Application vulnerabilities.

### 11.2 Horizontal privilege escalation

The attacker gains access to another user's resources without necessarily gaining higher system privileges.

Example\:

An ordinary application user gains access to another customer's records because the application does not correctly enforce object-level authorization.

This is an important distinction: not every privilege-escalation vulnerability leads to root access.

### 11.3 Linux-specific investigation

Inspect SUID files\:

```
find / -xdev -type f -perm -4000 2>/dev/null
```



Inspect SGID files\:

```
find / -xdev -type f -perm -2000 2>/dev/null
```



Inspect file capabilities\:

```
getcap -r / 2>/dev/null
```



Inspect sudo privileges\:

```
sudo -l
```



Inspect writable systemd unit directories\:

```
find /etc/systemd/system -type f -writable
```



These are inventory and audit commands, not proof that a vulnerability exists.

#### Linux capabilities

Linux capabilities divide traditional root privileges into separate units.

For example\:

- `CAP_NET_ADMIN`
- `CAP_NET_RAW`
- `CAP_SYS_ADMIN`
- `CAP_DAC_OVERRIDE`

An application with excessive capabilities may have a much greater attack surface than necessary.

Inspect capabilities\:

```
getcap -r /usr/bin 2>/dev/null
```



This connects directly with the earlier LPIC objective 332.1 on host hardening.

#### SUID and privilege escalation

A SUID executable runs with the effective UID of its owner.

If a vulnerable SUID-root application permits unauthorized operations, it may become a path to root privileges.

Modern Linux security controls such as `no_new_privs`, namespaces, seccomp and systemd sandboxing can reduce exposure.

---

## 12\. Credential attacks

Credentials are attractive targets because they provide access without necessarily requiring exploitation of a software vulnerability.

### 12.1 Brute-force attacks

A brute-force attack systematically attempts possible passwords or authentication values.

For example, an exposed SSH service may receive repeated authentication attempts.

Possible attack sources include\:

- Automated botnets.
- Compromised servers.
- Dedicated password-guessing infrastructure.

#### Online brute force

Attempts are submitted directly to an authentication service.

Examples\:

- SSH.
- Web login.
- VPN.
- RDP.
- Database authentication.

Defenses include\:

- Rate limiting.
- Account lockout policies, with careful consideration of denial-of-service risks.
- MFA.
- Strong passwords.
- Network access restrictions.
- Monitoring failed authentication events.

Linux SSH logs can be inspected using\:

```
journalctl -u ssh
```



On some distributions the service is named `sshd`\:

```
journalctl -u sshd
```



Authentication logs may also be available in\:

```
/var/log/auth.log
/var/log/secure
```



depending on the distribution.

### 12.2 Offline password attacks

An attacker may obtain password hashes from a compromised system or database.

They can then attempt to recover passwords without interacting with the original authentication service.

This is more difficult to defend against using online rate limiting because the cracking takes place offline.

The quality of password storage becomes critical.

### 12.3 Password hashing

Passwords should not be stored in plaintext or reversibly encrypted form.

A password hash should be generated using a password-hashing function designed to make guessing expensive.

Examples include\:

- Argon2id.
- scrypt.
- bcrypt.
- PBKDF2.

Modern password storage should use\:

- Unique salts.
- Appropriate work factors.
- Memory-hard algorithms where supported.
- Secure password reset procedures.

A salt is a random value stored with the password hash.

Its purpose is to ensure that identical passwords produce different stored hashes and to prevent efficient reuse of precomputed hash tables.

### 12.4 Rainbow tables

A rainbow table is a precomputed structure used to accelerate the recovery of plaintext values from hashes.

It relies on the ability to reuse precomputed calculations against hashes generated using the same underlying function and parameters.

Unique salts substantially undermine this approach because the attacker cannot efficiently reuse one precomputed table against many differently salted passwords.

However, salting does not make weak passwords uncrackable.

An attacker can still perform dictionary or brute-force guessing against individual salted hashes.

This distinction is important for the examination\:

- Salt: defeats straightforward reuse of precomputed hash tables.
- Slow password hashing: increases the cost of each password guess.
- Memory-hard hashing: increases memory requirements for large-scale guessing.
- MFA: adds another authentication factor.

---

## 13\. Phishing and social engineering

Technical controls cannot eliminate every security threat.

Attackers frequently exploit human behavior.

### 13.1 Phishing

Phishing is a deceptive attempt to obtain sensitive information or persuade a victim to perform an action.

Typical examples\:

- Fake password-reset messages.
- Impersonation of IT support.
- Fraudulent payment instructions.
- Fake cloud-service login pages.
- Malicious document attachments.

NIST describes phishing as a technique for deceiving individuals into disclosing sensitive information through fraudulent communications or websites. [CSRC](https://csrc.nist.gov/glossary/term/phishing?utm_source=chatgpt.com)

### 13.2 Spear phishing

Spear phishing targets a particular individual or organization.

The attacker may research the victim's\:

- Job role.
- Employer.
- Business partners.
- Current projects.
- Internal terminology.

This makes the message more convincing than generic phishing.

### 13.3 Whaling

Whaling is a form of targeted phishing directed at senior executives or other high-value individuals.

### 13.4 Pretexting

Pretexting involves inventing a believable situation to persuade someone to disclose information or perform an action.

For example, an attacker impersonates an employee from the IT department and requests temporary access to an administrative system.

### 13.5 Baiting

Baiting uses an attractive offer or object to encourage risky behavior.

A familiar example is a supposedly useful USB device left in an office.

### 13.6 Business Email Compromise

Business Email Compromise (BEC) involves impersonating or compromising business email accounts to manipulate financial transactions or sensitive business processes.

It may not involve malware at all.

#### Defenses

- MFA, preferably phishing-resistant.
- FIDO2/WebAuthn authentication.
- Email authentication mechanisms such as SPF, DKIM and DMARC.
- Independent verification of financial instructions.
- Security awareness training.
- Least-privilege access.
- Separation of duties.
- Incident reporting procedures.

An important operational principle\:

Never treat an email's displayed sender name as proof of identity.

---

## 14\. Honeypots

(Explicitly included in objective 335.1)

A honeypot is a deliberately exposed or instrumented system designed to attract, detect or study unauthorized activity.

It is not primarily intended to provide production services.

Its purpose is to generate information about threats and attacker behavior.



### 14.1 Honeypot types

| Type | Purpose |
|--------|--------|
| Low-interaction | Simulates limited services and responses |
| High-interaction | Provides a more realistic environment for observing behavior |
| Research honeypot | Studies attacker techniques and campaigns |
| Production honeypot | Supports detection and defensive monitoring |

#### Low-interaction honeypot

A low-interaction honeypot might simulate an SSH service or a vulnerable network service.

It does not provide a complete operating system environment.

Advantages\:

- Lower risk.
- Lower resource consumption.
- Easier deployment.
- Simpler monitoring.

Disadvantages\:

- Limited attacker interaction.
- Less detailed information.
- More easily recognized by sophisticated attackers.

#### High-interaction honeypot

A high-interaction honeypot provides a more realistic environment.

It may allow an attacker to interact with a real operating system or application.

Advantages\:

- More detailed attack observations.
- Better understanding of attacker behavior.
- Potentially richer forensic evidence.

Disadvantages\:

- Greater security risk.
- More complex isolation.
- Higher operational cost.

### 14.2 Honeypot deployment architecture

A honeypot should be isolated from production infrastructure.

A sensible design includes\:

- Dedicated network segment.
- Strict outbound filtering.
- No access to production credentials.
- Centralized logging.
- Monitoring of all inbound and outbound traffic.
- Restricted administrative access.
- Controlled snapshots and recovery procedures.

A compromised honeypot must not become a platform for attacking other systems.

### 14.3 Honeypot versus honeynet

A honeypot is an individual decoy system or service.

A honeynet is a network of honeypots and associated infrastructure designed to observe more complex attacks.

### 14.4 Examples of honeypot software

- Cowrie — SSH/Telnet interaction and credential-attempt collection.
- Dionaea — designed to capture malware and observe exploitation attempts.
- T-Pot — combines multiple honeypot services and monitoring components.

Honeypots are useful for threat intelligence, but their observations should not be treated as a complete picture of the threat landscape.

An attacker may recognize and avoid a honeypot.

---

## 15\. Practical laboratory

These exercises use defensive investigation and safe simulations.

Do not conduct attacks against third-party systems. Use isolated VMs and deliberately vulnerable training applications.

### Lab A — Identify suspicious host behavior

On a disposable Debian or Ubuntu VM\:

Collect a baseline.

```
hostnamectl
```



```
ps auxf
```



```
ss -tulpn
```



```
systemctl --type=service --state=running
```



```
find /etc/systemd/system -type f -ls
```



Record\:

- Running processes.
- Listening services.
- Enabled systemd units.
- Unexpected network listeners.

The purpose is to establish a baseline that can later be compared with observed changes.

### Lab B — Monitor authentication failures

On a test VM, inspect SSH authentication events.

```
journalctl -u ssh --since "1 hour ago"
```



If the service is named `sshd`\:

```
journalctl -u sshd --since "1 hour ago"
```



Look for\:

- Repeated failed authentication.
- Invalid users.
- Unexpected source addresses.
- Authentication outside normal operational hours.

Generate a small number of intentional failed logins against your own isolated VM, then inspect the resulting events.

Do not run automated password-guessing tools against public systems.

### Lab C — Examine ARP and NDP behavior

Inspect IPv4 neighbor information\:

```
ip neigh show
```



Inspect IPv6 neighbors\:

```
ip -6 neigh show
```



Capture ARP\:

```
sudo tcpdump -eni eth0 arp
```



Capture NDP-related ICMPv6\:

```
sudo tcpdump -ni eth0 icmp6
```



Identify\:

- ARP requests.
- ARP replies.
- Neighbor Solicitations.
- Neighbor Advertisements.
- Router Advertisements.

The objective is to recognize normal network behavior so that unexpected changes can be investigated.

### Lab D — Understand application injection vulnerabilities

Use an isolated OWASP Juice Shop instance or another intentionally vulnerable training application.

Study the following defensive questions\:

1. Where does the application accept untrusted input?
2. Is the input used in a SQL query?
3. Is the input inserted into HTML?
4. Is it passed to an operating-system command?
5. Does the application distinguish authentication from authorization?
6. Are security-relevant operations protected against CSRF?

Do not expose the training application to the Internet.

The objective is to identify the vulnerable trust boundaries and understand the corresponding fixes.

### Lab E — File integrity baseline

Install AIDE if it is not already available.

On Debian/Ubuntu\:

```
sudo apt install aide
```



Initialize the database using the distribution's documented procedure.

Typically\:

```
sudo aideinit
```



Then inspect the generated database and compare it with the active configuration.

AIDE can help detect unexpected modifications to\:

- Executables.
- System libraries.
- Configuration files.
- Security-sensitive directories.

It is not a complete rootkit detector. Its effectiveness depends on the integrity of the baseline and the system running the comparison.

---

## 16\. Troubleshooting and incident scenarios

### Scenario 1 — An unexpected process is running as root

You discover an unfamiliar process with UID 0.

Investigation\:

```
ps -fp PID
```



```
readlink -f /proc/PID/exe
```



```
lsof -p PID
```



```
cat /proc/PID/status
```



Questions to investigate\:

- Which executable started the process?
- Is it associated with a legitimate systemd unit?
- Has the executable changed?
- Which network connections does it maintain?
- Which files has it accessed?
- Does it have unusual capabilities?

Do not immediately terminate the process if a serious security incident is suspected. First consider evidence preservation and containment requirements.

### Scenario 2 — Several users report unexpected SSH authentication failures

Possible explanations\:

- Password-spraying campaign.
- Brute-force attempts.
- Misconfigured automation.
- Expired credentials.
- Unauthorized account enumeration.

Investigate\:

```
journalctl -u ssh
```



```
lastb
```



```
faillock --user username
```



The availability of `faillock` and its behavior depend on PAM configuration and distribution.

Correlate events by\:

- Source IP.
- Username.
- Timestamp.
- Authentication method.
- Number of affected systems.

A password-spraying attack differs from traditional brute force because the attacker tries a small number of common passwords against many accounts rather than many passwords against one account.

### Scenario 3 — Users report intermittent DNS and gateway changes

Potential causes\:

- Rogue DHCP server.
- Rogue router advertisement.
- Network configuration automation.
- Misconfigured DHCP relay.
- Compromised router.

Investigate\:

```
ip route
```



```
resolvectl status
```



```
ip -6 route
```



Capture DHCP\:

```
tcpdump -ni eth0 'udp port 67 or udp port 68'
```



Capture IPv6 router advertisements\:

```
tcpdump -ni eth0 'icmp6'
```



Identify which device is providing the unexpected network information.

### Scenario 4 — A web application returns unexpected database errors

Potential causes\:

- SQL injection.
- Database permission failures.
- Application query defects.
- Incorrect input validation.
- Database connectivity problems.

Review application code for dynamically constructed SQL.

Check whether parameters are bound separately from the query.

Do not assume that hiding database error messages eliminates SQL injection. It only reduces information disclosure.

### Scenario 5 — A Linux server becomes unexpectedly slow

Possible causes\:

- Cryptomining malware.
- Resource-exhaustion DoS.
- Compromised service.
- Excessive application requests.
- Kernel or filesystem problems.

Inspect\:

```
top
```



```
vmstat 1
```



```
iostat -xz 1
```



```
ss -s
```



```
journalctl -p warning
```



Correlate CPU, memory, disk and network behavior.

A sudden CPU increase is not sufficient evidence of malware. Establish a baseline and investigate the process responsible.

---

## 17\. Key facts and terminology to remember

| Term | Essential distinction |
|--------|--------|
| Virus | Infects host objects and replicates |
| Worm | Self-replicates across systems |
| Trojan | Disguises malicious functionality as legitimate software |
| Rootkit | Conceals malicious activity and maintains access |
| Keylogger | Records input to capture sensitive information |
| DoS | Denies or delays legitimate access |
| DDoS | Distributed denial of service |
| MitM | Intercepts or manipulates communication |
| ARP spoofing | Forges IPv4-to-MAC associations |
| NDP forgery | Manipulates IPv6 Neighbor Discovery |
| Rogue AP | Unauthorized wireless access point |
| Rogue DHCP | Unauthorized DHCP configuration source |
| IP spoofing | Falsifies source IP information |
| MAC spoofing | Changes or impersonates a link-layer address |
| Buffer overflow | Writes beyond allocated buffer boundaries |
| SQL injection | Untrusted input alters SQL query structure |
| Command injection | Untrusted input alters OS command execution |
| XSS | Injects executable content into a browser context |
| CSRF | Causes an authenticated browser to perform an unintended action |
| Vertical escalation | Gains higher privileges |
| Horizontal escalation | Gains access to another user's resources |
| Brute force | Systematic credential guessing |
| Rainbow table | Precomputed hash-recovery structure |
| Phishing | Deceptive acquisition of information or actions |
| Social engineering | Manipulation of human behavior |
| Honeypot | Decoy system or service for detection and observation |
| Honeynet | Network of honeypots |

### Particularly important examination distinctions

1. A virus generally infects a host object; a worm can propagate independently.
2. A Trojan relies on deception and does not necessarily replicate.
3. A rootkit is concerned with stealth and persistence.
4. A DoS attack can originate from one source; a DDoS attack is distributed.
5. ARP applies to IPv4 neighbor resolution; NDP is used by IPv6.
6. Rogue DHCP servers can provide malicious gateway and DNS settings.
7. SQL injection affects database query interpretation.
8. Command injection affects operating-system command execution.
9. XSS attacks browser execution contexts.
10. CSRF abuses authenticated browser requests.
11. Vertical privilege escalation increases privilege level.
12. Rainbow tables exploit precomputed hash calculations; unique salts prevent straightforward table reuse.
13. Honeypots are decoys, not ordinary production services.

---

## 18. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

Which of the following best describes the primary purpose of a rootkit?

A. To encrypt files and demand payment for their recovery.

B. To conceal malicious activity and maintain privileged access to a compromised system.

C. To capture network traffic for later analysis.

D. To identify and patch vulnerable software automatically.

??? success "Reveal Answer"
    **Answer: B — To conceal malicious activity and maintain privileged access.**

    A rootkit is designed to hide its presence and often provides persistent privileged access. It may conceal processes, files, network connections, or modifications to system components.

### Question 2

An attacker sends forged ARP replies on a local network, associating the attacker's MAC address with the IP address of the default gateway. What type of attack is this?

A. DNS cache poisoning.

B. ARP spoofing.

C. IP fragmentation attack.

D. TCP session hijacking.

??? success "Reveal Answer"
    **Answer: B — ARP spoofing.**

    ARP spoofing (also called ARP poisoning) manipulates the mapping between IP addresses and MAC addresses. It can allow an attacker to intercept or modify traffic between network hosts, commonly as part of a man-in-the-middle attack.

### Question 3

Which of the following are examples of application-layer vulnerabilities or attacks? (Choose THREE.)

A. SQL injection.

B. Cross-site scripting (XSS).

C. Cross-site request forgery (CSRF).

D. ARP spoofing.

??? success "Reveal Answer"
    **Answer: A, B and C.**

    SQL injection exploits insufficiently protected database queries. XSS injects malicious scripts into web content viewed by other users. CSRF tricks an authenticated user's browser into performing an unwanted action. ARP spoofing operates at the local network layer rather than being an application-layer vulnerability.

### Question 4

True or False: Using a unique cryptographic salt for each password significantly reduces the effectiveness of precomputed rainbow tables.

A. True.

B. False.

C. Only when passwords contain special characters.

D. Only when the password hash is generated with MD5.

??? success "Reveal Answer"
    **Answer: A — True.**

    A unique salt changes the input used to calculate each password hash. Consequently, an attacker cannot efficiently reuse a single precomputed rainbow table against many differently salted password hashes. Strong, slow password-hashing algorithms such as Argon2id, bcrypt or scrypt provide additional protection.

### Question 5

What is the primary purpose of deploying a honeypot?

A. To provide a highly available replacement for production services.

B. To detect, observe and study unauthorized activity by presenting an attractive decoy system or service.

C. To automatically block all incoming network connections.

D. To distribute encryption keys securely between network hosts.

??? success "Reveal Answer"
    **Answer: B — To detect, observe and study unauthorized activity.**

    A honeypot is a decoy system or service intended to attract attackers. Its activity can provide information about attack techniques, tools and behavior. It is not a substitute for production infrastructure or a general-purpose security control.

---

## 19\. Authoritative references

**Official examination scope**

\- [LPI — LPIC-3 Security 303-300 official objectives, version 3.0](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)\. The authoritative source for objective numbering and scope.

**Malware and threat terminology**

- [NIST — Malware glossary](https://csrc.nist.gov/glossary/term/malware?utm_source=chatgpt.com)\.
- [NIST — Rootkit glossary](https://csrc.nist.gov/glossary/term/rootkit?utm_source=chatgpt.com)\.
- [NIST — Denial of Service glossary](https://csrc.nist.gov/glossary/term/denial_of_service?utm_source=chatgpt.com)\.
- [NIST — Phishing glossary](https://csrc.nist.gov/glossary/term/phishing?utm_source=chatgpt.com)\.

**Application security**

- [OWASP — SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet?utm_source=chatgpt.com)\.
- [OWASP — Cross-Site Scripting Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html?utm_source=chatgpt.com)\.
- [OWASP — Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html?utm_source=chatgpt.com)\.

**Network security**

- [RFC 826 — Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826)\.
- [RFC 4861 — Neighbor Discovery for IPv6](https://www.rfc-editor.org/rfc/rfc4861)\.
- [RFC 2827 — Network Ingress Filtering](https://www.rfc-editor.org/rfc/rfc2827)\.

**Linux investigation**

- [auditd manual](https://man7.org/linux/man-pages/man8/auditd.8.html)\.
- [AIDE documentation](https://aide.github.io/)\.
- [chkrootkit project](https://www.chkrootkit.org/)\.
- [Rootkit Hunter project](https://www.rkhunter.dev/)\.

---

## Progress

**Topic 335 — Threats and Vulnerability Assessment**

**335.1 — Common Security Vulnerabilities and Threats**

(Completed)

---

**Next objective**

**335.2 — Penetration Testing**

(Next)

Topic 335 · Weight 3

**Practical mastery target\:** Be able to identify the attack category from its symptoms, explain the underlying vulnerability, distinguish similar attack types, and select appropriate detection and mitigation mechanisms.

The next lesson covers penetration-testing methodology, legal and ethical boundaries, Nmap scanning, NSE, Metasploit architecture and the distinction between reconnaissance, enumeration, exploitation and post-exploitation.
