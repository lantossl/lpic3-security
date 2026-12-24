# 335.2 — Penetration Testing

(Official LPI objective) (Weight: 3) (Exam 303-300 · Version 3.0)

**Topic 335: Threats and Vulnerability Assessment**

This lesson follows objective 335.1, Common Security Vulnerabilities and Threats.

Penetration testing is the practical application of much of what we have studied so far. Instead of merely identifying possible weaknesses, a penetration tester systematically investigates whether security controls can be bypassed and whether vulnerabilities can be used to achieve unauthorized access.

For a Linux systems administrator, penetration testing is particularly useful for validating assumptions about\:

- Network segmentation.
- Firewall rules.
- Exposed services.
- Authentication mechanisms.
- Service configurations.
- Privilege boundaries.
- Application security.
- Monitoring and intrusion detection.

The official LPI objective 335.2 has a weight of 3 and specifies the following knowledge areas\:

1. Concepts of penetration testing and ethical hacking.
2. Legal implications of penetration testing.
3. Phases of penetration tests, including active and passive information gathering, enumeration, gaining access, privilege escalation, access maintenance and covering tracks.
4. Metasploit architecture and components, including module types and integration with other security tools.
5. Nmap network and host scanning, including scan methods, version detection and operating-system recognition.
6. Nmap Scripting Engine and execution of existing scripts.
7. Awareness of Kali Linux, Armitage and the Social Engineer Toolkit (SET). [Linux Professional Institute (LPI)](https://www.lpi.org/it/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)[LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com)

This lesson follows that scope without introducing additional examination objectives.

---

## 1\. Learning objectives

By the end of this lesson, you should be able to\:

- Explain the purpose and methodology of penetration testing.
- Distinguish penetration testing from vulnerability scanning and security auditing.
- Explain the difference between black-box, white-box and grey-box testing.
- Understand the legal and operational boundaries of an authorized penetration test.
- Describe the traditional phases of penetration testing in the correct sequence.
- Explain passive and active reconnaissance.
- Use Nmap to discover hosts and identify exposed services.
- Understand TCP SYN, TCP connect, UDP, FIN, NULL and Xmas scans.
- Perform service-version detection and operating-system fingerprinting.
- Interpret Nmap port states.
- Understand the Nmap Scripting Engine and its script categories.
- Understand Metasploit's architecture and module types.
- Understand the relationship between exploits, payloads, handlers and sessions.
- Recognize the roles of Kali Linux, Armitage and SET.
- Validate firewall and network-security configurations using controlled testing.

---

## 2\. Penetration testing fundamentals

### 2.1 What is penetration testing?

A penetration test is an authorized security assessment in which a tester attempts to identify and validate vulnerabilities by simulating realistic attack techniques.

Unlike a conventional vulnerability scan, a penetration test can establish whether a discovered weakness actually allows an attacker to compromise a system or access protected resources.

Consider a Linux server with the following configuration\:

```plaintext
Internet
   |
   |
Firewall
   |
   +---- TCP/22  SSH
   |
   +---- TCP/443 HTTPS
   |
   +---- TCP/3306 MySQL
```



A firewall audit might establish that TCP/3306 is not supposed to be accessible from the Internet.

A penetration test can verify whether that assumption is correct from an external network.

It can also investigate whether\:

- SSH authentication can be bypassed.
- An exposed web application contains exploitable vulnerabilities.
- A service is running an outdated version.
- A web application allows access to unauthorized records.
- A compromised service account can obtain root privileges.

The distinction is important\:

**A penetration test evaluates the security of a system through controlled attempts to exploit weaknesses, rather than merely identifying potential weaknesses.**

### 2.2 Penetration testing versus vulnerability scanning

| Characteristic | Vulnerability scanning | Penetration testing |
|--------|--------|--------|
| Primary purpose | Identify potential weaknesses | Validate security weaknesses |
| Typical method | Automated checks | Manual and automated techniques |
| Exploitation | Usually avoided | May be performed when authorized |
| False positives | Can be significant | Findings are often validated |
| Business impact | Usually limited | Can be higher |
| Typical output | Vulnerability list | Validated findings and attack paths |

A vulnerability scanner may report that a server appears to run an outdated SSH implementation.

A penetration tester investigates whether the version, configuration and surrounding conditions actually expose an exploitable weakness.

A version banner alone does not prove that a vulnerability exists.

For example, Debian and Ubuntu often backport security fixes without changing the upstream version number displayed by a service.

This is particularly relevant when interpreting Nmap results.

### 2.3 Types of penetration tests

Three common testing models describe how much information the tester receives before starting.

**Black-box testing**

(Minimal prior knowledge)

The tester receives little or no internal information and must discover the target's externally visible attack surface.

---

**White-box testing**

(Full or extensive knowledge)

The tester receives information such as architecture diagrams, source code, network configurations and credentials.

---

**Grey-box testing**

(Partial knowledge)

The tester receives selected internal information, such as a standard user account or an application architecture overview.

### Black-box example

You are asked to assess a public-facing Linux server.

You know only its hostname.

You must discover\:

- Its IP address.
- Exposed ports.
- Running services.
- Application technologies.
- Potential vulnerabilities.

### White-box example

You receive\:

- Firewall rules.
- Nginx configuration.
- SSH configuration.
- Application source code.
- Database architecture.
- Test credentials.

You can directly evaluate security controls and identify weaknesses that might not be visible externally.

### Grey-box example

You receive a standard user account on an application.

You investigate whether the account can access other users' data or obtain privileges beyond its assigned role.

---

## 3\. Legal and ethical implications

(Critical operational requirement)

Penetration testing must be explicitly authorized.

Technical ability to scan or access a system does not establish legal permission to do so.

This is especially important when testing\:

- Public IP addresses.
- Cloud infrastructure.
- Third-party hosting.
- Shared network infrastructure.
- Customer environments.
- Production services.

### 3.1 Rules of engagement

A professional penetration test should have a written agreement defining its boundaries.

The rules of engagement should specify\:

| Item | Description |
|--------|--------|
| Authorization | Who has approved the assessment |
| Scope | Which hosts, networks and applications may be tested |
| Exclusions | Systems that must not be touched |
| Testing window | Permitted dates and times |
| Permitted techniques | Scanning, exploitation, social engineering, etc. |
| Restrictions | Activities such as DoS or destructive testing |
| Emergency contact | Person responsible for stopping the test |
| Evidence handling | How sensitive information is stored |
| Reporting | Required findings and deliverables |

For cloud infrastructure, authorization from the customer may not be sufficient if the activity violates the provider's acceptable-use rules.

The relevant cloud-provider penetration-testing policy must also be considered.

### 3.2 Data protection

Penetration testing can expose\:

- Password hashes.
- Private keys.
- Personal information.
- Database records.
- Internal network diagrams.
- Application secrets.

Collected information must be handled according to the agreed engagement terms and applicable data-protection requirements.

A tester should collect only the evidence needed to substantiate findings.

### 3.3 Destructive testing

Some techniques can cause service disruption or data loss.

Examples include\:

- Denial-of-service testing.
- Aggressive exploitation.
- Filesystem modification.
- Destructive payload execution.
- Uncontrolled privilege escalation.

Unless explicitly authorized and safely coordinated, these activities should be excluded.

**Exam distinction\:** Ethical hacking is not simply hacking performed with good intentions. Authorization, defined scope and accountability are essential.

---

## 4\. Phases of penetration testing

LPI explicitly includes the phases of penetration testing in this objective.

A traditional model contains the following stages.

### Penetration-testing lifecycle

1. **Information gathering**

   Discover information about the target.
2. **Enumeration**

   Identify specific services, users, resources and configurations.
3. **Gaining access**

   Validate vulnerabilities and establish controlled access.
4. **Privilege escalation**

   Determine whether higher privileges can be obtained.
5. **Access maintenance**

   Assess whether unauthorized access could persist.
6. **Covering tracks**

   Understand how an attacker might conceal activity and evaluate the effectiveness of logging and monitoring.

The actual professional engagement also includes preparation, reporting and remediation verification. The sequence above is the traditional attack-oriented phase list specifically reflected in the LPI objective.

### 4.1 Information gathering

Information gathering is the process of collecting information about a target before attempting exploitation.

It has two principal forms.

### Passive reconnaissance

Passive reconnaissance gathers information without directly interacting with the target's systems.

Examples\:

- Public DNS records.
- Public certificate information.
- Search-engine results.
- Public Git repositories.
- WHOIS/RDAP information.
- Public documentation.
- Public job advertisements that reveal technologies.

Possible tools and resources\:

```bash
whois example.com
```



```bash
dig example.com
```



```bash
dig MX example.com
```



```bash
dig TXT example.com
```



These commands query external infrastructure, so strictly speaking, they are not all passive from the perspective of the queried DNS infrastructure. They do not necessarily contact the target host itself.

A useful distinction is between passive collection of publicly available information and direct interaction with the target's own infrastructure.

### Active reconnaissance

Active reconnaissance directly interacts with the target.

Examples\:

- Port scanning.
- Service detection.
- HTTP requests.
- DNS queries to target-controlled servers.
- Network discovery.
- Application probing.

Nmap is the principal tool specifically required by this objective.

Active reconnaissance can generate security alerts and may be logged by firewalls, intrusion-detection systems and application servers.

### 4.2 Enumeration

Enumeration is a more detailed investigation of discovered services and resources.

Suppose Nmap reports\:

```plaintext
22/tcp open ssh
80/tcp open http
443/tcp open https
```



Enumeration investigates what is actually running on those ports.

Questions include\:

- Which SSH implementation is running?
- Which web server is installed?
- Which version is exposed?
- Is the HTTP server redirecting to HTTPS?
- Does the application reveal its technology stack?
- Are unexpected virtual hosts exposed?
- Are unnecessary services enabled?

Enumeration is more specific than simply discovering open ports.

### 4.3 Gaining access

This phase validates whether identified vulnerabilities can actually be exploited.

Possible techniques include\:

- Exploiting a vulnerable application.
- Abusing weak authentication.
- Exploiting insecure service configurations.
- Using application authorization defects.

For an authorized Linux test, an example might be verifying whether an intentionally vulnerable test application allows an unauthenticated user to execute a controlled command.

Successful exploitation does not automatically mean the tester should proceed to unrestricted access.

The test should stop at the agreed evidence threshold.

### 4.4 Privilege escalation

After gaining an initial foothold, the tester evaluates whether the obtained privileges can be increased.

For Linux systems, typical investigation areas include\:

- SUID executables.
- Sudo permissions.
- Linux capabilities.
- Writable service configuration files.
- Insecure systemd units.
- Kernel vulnerabilities.
- Exposed credentials.
- Incorrect file permissions.

Useful administrative inspection commands\:

```bash
sudo -l
```



```bash
find / -xdev -type f -perm -4000 2>/dev/null
```



```bash
getcap -r / 2>/dev/null
```



The objective is to establish whether the security boundary between the initial account and more privileged accounts is effective.

### 4.5 Access maintenance

This phase evaluates whether an attacker could retain access after the initial compromise.

Persistence mechanisms might involve\:

- Unauthorized SSH keys.
- Modified systemd services.
- Scheduled tasks.
- Modified shell initialization files.
- Compromised application credentials.

In a professional test, persistence should normally be demonstrated with a harmless, reversible mechanism rather than a real backdoor.

For example, a controlled test might establish whether an unauthorized SSH public key would be accepted in a disposable environment.

### 4.6 Covering tracks

This phase concerns methods attackers may use to conceal their activities.

Examples include\:

- Removing log entries.
- Modifying timestamps.
- Hiding files.
- Disabling audit services.
- Manipulating monitoring agents.

For defenders, the important question is whether such activity would be detected.

A penetration test should not destroy evidence or erase production logs.

Instead, the tester should assess\:

- Whether logs are forwarded centrally.
- Whether log integrity is protected.
- Whether audit records are accessible to the compromised account.
- Whether security alerts are generated.
- Whether unauthorized changes are detected.

For example\:

```bash
systemctl status auditd
```



```bash
systemctl status rsyslog
```



```bash
journalctl -u ssh --since today
```



**Important\:** The examination includes covering tracks as an attack phase. In a real engagement, destructive log tampering is not automatically permitted.

---

## 5\. Nmap — Network Mapper

(Major practical component of objective 335.2)

Nmap is an open-source network exploration and security auditing utility.

It is designed to identify\:

- Live hosts.
- Open ports.
- Available services.
- Service versions.
- Operating systems.
- Network filtering behavior.

Official documentation: [Nmap Reference Guide](https://nmap.org/book/man.html?utm_source=chatgpt.com)\.

### 5.1 Installation

Debian and Ubuntu\:

```bash
sudo apt update
sudo apt install nmap
```



Check the version\:

```bash
nmap --version
```



Nmap is also available on Kali Linux.

### 5.2 Basic syntax

```bash
nmap [scan_type] [options] target
```



Examples of target specifications\:

```bash
nmap 192.168.10.10
```



```bash
nmap 192.168.10.0/24
```



```bash
nmap server.example.com
```



```bash
nmap 192.168.10.10-20
```



A target can be\:

- An IP address.
- A hostname.
- A network range.
- A list of targets.

### 5.3 Host discovery

Host discovery determines which systems appear to be active.

Basic command\:

```bash
nmap -sn 192.168.10.0/24
```



The `-sn` option performs host discovery without a port scan.

On a local Ethernet network, Nmap can use ARP discovery.

On other networks, it may use different discovery probes depending on privileges and configuration.

### Disable host discovery

```bash
nmap -Pn 192.168.10.10
```



`-Pn` treats the target as online and skips normal host discovery.

This is useful when firewalls block discovery probes but permit access to specific services.

However, scanning all ports of a large network with `-Pn` can be unnecessarily expensive.

### 5.4 Port scanning

Nmap's central function is identifying the state of TCP and UDP ports.

### Default scan

```bash
nmap 192.168.10.10
```



By default, Nmap scans its commonly used TCP ports.

### Scan selected ports

```bash
nmap -p 22,80,443 192.168.10.10
```



### Scan all TCP ports

```bash
nmap -p- 192.168.10.10
```



### Scan the most common ports

```bash
nmap --top-ports 100 192.168.10.10
```



### Scan TCP and UDP

```bash
sudo nmap -sS -sU -p T:22,80,443,U:53,123 192.168.10.10
```



The explicit port specification makes the test more controlled than scanning every TCP and UDP port.

### 5.5 Nmap port states

Nmap uses six principal port states.

| State | Meaning |
|--------|--------|
| open | An application is accepting connections or packets |
| closed | The port is accessible, but no application is listening |
| filtered | A firewall or other network obstacle prevents Nmap from determining the state |
| unfiltered | The port is accessible, but Nmap cannot determine whether it is open or closed |
| open&#124;filtered | Nmap cannot distinguish between open and filtered |
| closed&#124;filtered | Nmap cannot distinguish between closed and filtered; primarily associated with the IP ID idle-scan method |

These states are observations from the scanner's perspective.

For example, `filtered` does not prove that a host firewall is responsible. An upstream firewall or network device may be filtering the traffic.

Likewise, `open` does not necessarily mean that the service is vulnerable.

---

## 6\. Nmap scan methods

Understanding scan methods is particularly important for the examination.

### 6.1 TCP SYN scan — `-sS`

```bash
sudo nmap -sS 192.168.10.10
```



This is often called a half-open scan.

The scanner sends a TCP SYN packet.

Typical responses\:

**Port open**

(SYN)  (SYN/ACK)

The scanner sends a reset rather than completing the connection.

---

**Port closed**

(SYN)  (RST)

The target rejects the connection attempt.

---

**Port filtered**

(SYN)  (No response / ICMP error)

Nmap may classify the port as filtered.

Advantages\:

- Usually fast.
- Does not complete the normal TCP handshake.
- Provides reliable results in many environments.

It generally requires raw-packet privileges.

### 6.2 TCP connect scan — `-sT`

```bash
nmap -sT 192.168.10.10
```



This uses the operating system's `connect()` system call.

Unlike the SYN scan, it completes the TCP handshake when a connection succeeds.

Advantages\:

- Works without raw-packet privileges.
- Uses ordinary operating-system networking APIs.

Disadvantages\:

- Establishes full connections.
- May generate more application-level logs.
- Can be more noticeable to the target.

If you run Nmap as an ordinary user, it may select a TCP connect scan automatically.

### 6.3 UDP scan — `-sU`

```bash
sudo nmap -sU 192.168.10.10
```



UDP is connectionless.

Nmap must interpret responses and ICMP error messages to infer port states.

Typical behavior\:

| Observation | Possible classification |
|--------|--------|
| UDP response | open |
| ICMP port unreachable | closed |
| No response | open&#124;filtered |
| ICMP administratively prohibited | filtered |

UDP scanning is frequently slower than TCP scanning because many open UDP services do not respond to empty probes.

Examples of UDP services include DNS, NTP, SNMP and DHCP.

### 6.4 FIN scan — `-sF`

```bash
sudo nmap -sF 192.168.10.10
```



Sends TCP FIN packets.

Under traditional TCP behavior\:

- Closed ports generally respond with RST.
- Open ports generally do not respond.
- Filtered ports may also fail to respond.

Therefore, the scan cannot reliably distinguish open from filtered ports.

### 6.5 NULL scan — `-sN`

```bash
sudo nmap -sN 192.168.10.10
```



Sends a TCP packet with no control flags set.

The expected behavior is similar to FIN scanning.

### 6.6 Xmas scan — `-sX`

```bash
sudo nmap -sX 192.168.10.10
```



Sets FIN, PSH and URG flags.

It is called an Xmas scan because multiple TCP flags are illuminated.

Its expected response behavior is also similar to FIN and NULL scanning.

### Important limitations

FIN, NULL and Xmas scans are based on TCP behavior and RFC 793-era assumptions.

Modern operating systems, stateful firewalls and middleboxes may behave differently.

These techniques should not be considered universally reliable or inherently stealthy.

### 6.7 TCP ACK scan — `-sA`

```bash
sudo nmap -sA 192.168.10.10
```



An ACK scan is primarily used to investigate firewall filtering behavior.

It is not designed to determine whether a TCP port is open.

Typical interpretations\:

- RST response: unfiltered.
- No response or certain ICMP errors: filtered.

This is a common examination trap.

**An ACK scan cannot reliably distinguish open from closed ports.**

---

## 7\. Service and version detection

Finding an open port is only the first step.

You also need to identify the service listening on that port.

Use\:

```bash
nmap -sV 192.168.10.10
```



Nmap sends application-specific probes and compares responses against its service-signature database.

Example output\:

```plaintext
PORT    STATE SERVICE VERSION
22/tcp  open  ssh     OpenSSH 9.x
80/tcp  open  http    nginx 1.x
443/tcp open  ssl/http nginx 1.x
```



The actual versions depend on the target.

The `-sV` option is useful because services frequently operate on non-standard ports.

For example, an SSH service might listen on TCP/2222 rather than TCP/22.

Nmap can still identify it as SSH through protocol detection.

Official explanation: [Nmap service detection technique](https://nmap.org/book/vscan-technique.html?utm_source=chatgpt.com)\.

### 7.1 Version-detection intensity

Nmap supports different version-detection intensities.

```bash
nmap -sV --version-intensity 0 192.168.10.10
```



The valid intensity range is 0–9.

A higher intensity generally means more probes and potentially better identification, but also more traffic and a greater chance of interacting with unusual services.

The default intensity is 7.

A useful alternative is\:

```bash
nmap -sV --version-light 192.168.10.10
```



Or\:

```bash
nmap -sV --version-all 192.168.10.10
```



`--version-light` uses less intensive probing, while `--version-all` uses all available version probes.

---

## 8\. Operating-system detection

Nmap can attempt to identify the operating system by analyzing how the target responds to specially constructed network probes.

Use\:

```bash
sudo nmap -O 192.168.10.10
```



Nmap analyzes characteristics of the target's TCP/IP implementation.

These characteristics can include\:

- TCP response behavior.
- TCP window sizes.
- IP characteristics.
- TCP options.
- Sequence-number behavior.
- Responses to different probe packets.

The results are compared with Nmap's operating-system fingerprint database.

### Combined scan

```bash
sudo nmap -sS -sV -O 192.168.10.10
```



This combines\:

- TCP SYN scanning.
- Service-version detection.
- Operating-system detection.

You can also use\:

```bash
sudo nmap -A 192.168.10.10
```



The `-A` option enables several advanced features, including\:

- OS detection.
- Version detection.
- Script scanning.
- Traceroute.

Use it only where the additional probing is appropriate.

### Limitations of OS detection

Operating-system detection is not always definitive.

Results can be affected by\:

- Firewalls.
- NAT.
- TCP proxies.
- Network middleboxes.
- Virtualization.
- Customized TCP/IP stacks.
- Incomplete responses.

A result such as `Linux 5.x` should be interpreted as a fingerprint-based estimate, not guaranteed proof of the installed kernel version.

---

## 9\. Nmap Scripting Engine — NSE

(Explicitly required by objective 335.2)

The Nmap Scripting Engine allows Nmap to execute scripts to automate additional network-discovery, service-identification and security-assessment tasks.

NSE scripts are primarily written in Lua.

They are distributed with Nmap and can also be developed by users.

Official documentation: [Nmap Scripting Engine reference](https://nmap.org/book/nse.html?utm_source=chatgpt.com)\.

### 9.1 NSE script categories

Important categories include\:

| Category | Purpose |
|--------|--------|
| auth | Authentication-related operations |
| broadcast | Discover hosts and services through broadcast requests |
| brute | Test authentication using brute-force techniques |
| default | Scripts selected by the default script set |
| discovery | Gather information about targets |
| dos | Test denial-of-service weaknesses |
| exploit | Attempt exploitation of vulnerabilities |
| external | Interact with external systems |
| fuzzer | Send unusual or malformed input |
| intrusive | Potentially disruptive or intrusive operations |
| malware | Investigate suspected malware-related behavior |
| safe | Scripts considered unlikely to cause disruption |
| version | Enhance service-version detection |
| vuln | Identify or test known vulnerabilities |

Not all categories are mutually exclusive.

A script can belong to more than one category.

### 9.2 Run default scripts

```bash
nmap -sC 192.168.10.10
```



Equivalent\:

```bash
nmap --script default 192.168.10.10
```



The default category selects scripts considered useful for ordinary scanning.

However, do not assume that every default script is completely passive.

Always inspect the script documentation and behavior before running it against sensitive infrastructure.

### 9.3 Run a specific script

Example\:

```bash
nmap --script http-title -p 80,443 192.168.10.10
```



This attempts to retrieve HTTP page titles.

Another example\:

```bash
nmap --script ssh-hostkey -p 22 192.168.10.10
```



This retrieves SSH host-key information.

### 9.4 Select scripts by category

```bash
nmap --script safe 192.168.10.10
```



Select discovery scripts\:

```bash
nmap --script discovery 192.168.10.10
```



Select vulnerability-related scripts\:

```bash
nmap --script vuln 192.168.10.10
```



The last command requires special caution.

Some vulnerability scripts actively test targets and may have operational consequences.

Never assume that a script is harmless merely because it is included in Nmap.

### 9.5 Script arguments

Some scripts accept additional parameters.

The general syntax is\:

```bash
nmap --script script-name --script-args key=value target
```



Example\:

```bash
nmap --script http-title --script-args http.useragent="Security-Audit" 192.168.10.10
```



The available arguments depend on the selected script.

### 9.6 Locate and inspect NSE scripts

Find the installed script directory\:

```bash
nmap --datadir
```



On many Linux distributions, the scripts are located under\:

```plaintext
/usr/share/nmap/scripts/
```



List scripts\:

```bash
ls /usr/share/nmap/scripts/
```



Find a specific script\:

```bash
find /usr/share/nmap/scripts -name '*ssh*'
```



Read its documentation\:

```bash
nmap --script-help ssh-hostkey
```



This is particularly useful when preparing a controlled assessment.

### 9.7 Update NSE scripts

On Debian and Ubuntu, NSE scripts are normally supplied by the distribution's Nmap package.

Update the package\:

```bash
sudo apt update
sudo apt install --only-upgrade nmap
```



Nmap also supports\:

```bash
sudo nmap --script-updatedb
```



This updates the local script database after scripts have been added or changed.

It does not download the latest scripts from the Internet.

This distinction is important.

---

## 10\. Nmap output and reporting

A professional security assessment must preserve reproducible results.

Nmap supports several output formats.

### Normal output

```bash
nmap -oN scan.txt 192.168.10.10
```



### XML output

```bash
nmap -oX scan.xml 192.168.10.10
```



XML is useful for automated processing and integration with other security tools.

### Grepable output

```bash
nmap -oG scan.gnmap 192.168.10.10
```



This is a legacy output format.

It remains relevant for examination familiarity and older scripts, but XML or other structured formats are generally preferable for new automation.

### All formats simultaneously

```bash
nmap -oA audit-results 192.168.10.10
```



This produces\:

```plaintext
audit-results.nmap
audit-results.xml
audit-results.gnmap
```



### Timing and performance

Nmap offers six predefined timing templates.

| Option | Description |
|--------|--------|
| `-T0` | Paranoid |
| `-T1` | Sneaky |
| `-T2` | Polite |
| `-T3` | Normal |
| `-T4` | Aggressive |
| `-T5` | Insane |

For example\:

```bash
nmap -T3 192.168.10.10
```



A higher timing template generally increases scan speed but may also increase traffic and reduce reliability on slow or unstable networks.

`-T5` is not automatically the best choice for professional assessments.

---

## 11\. Metasploit Framework

(Explicitly required by objective 335.2)

Metasploit Framework is an extensible penetration-testing framework used to investigate and validate security vulnerabilities.

It provides\:

- Exploit modules.
- Payload modules.
- Auxiliary modules.
- Post-exploitation modules.
- Encoders.
- NOP generators.
- Evasion modules.
- Integration facilities for other security tools.

Official documentation: [Metasploit — Running Modules](https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html?utm_source=chatgpt.com)\.

### 11.1 Metasploit architecture

The primary user interface is `msfconsole`\.

Start it with\:

```bash
msfconsole
```



A simplified architecture\:

**msfconsole**

Primary command-line interface

**Modules**

Exploit, auxiliary, post, payload, encoder, NOP, evasion

**Libraries**

Framework functionality and shared components

**Sessions**

Managed interactions with compromised test systems

**Data services**

Database-backed storage and workspace information where configured

Metasploit can use a database backend to store\:

- Hosts.
- Services.
- Vulnerabilities.
- Credentials.
- Loot.
- Sessions.

PostgreSQL is commonly used for this purpose.

The database is useful for maintaining information across longer engagements.

However, the framework can also be used without a configured database.

### 11.2 Metasploit module types

This is one of the most important parts of the objective.

| Module type | Purpose |
|--------|--------|
| Auxiliary | Information gathering, scanning and other supporting tasks |
| Exploit | Exploits a vulnerability |
| Payload | Code or functionality executed following successful exploitation |
| Post | Performs actions after access has been established |
| Encoder | Transforms payload bytes, often to handle bad characters |
| NOP | Generates no-operation instructions |
| Evasion | Attempts to reduce detection by security controls |

### Auxiliary modules

Auxiliary modules perform tasks that do not necessarily result in exploitation.

Examples\:

- Port scanning.
- Service enumeration.
- Information gathering.
- Protocol analysis.
- Certain vulnerability checks.

A useful distinction is that an auxiliary module does not need to deliver a payload.

### Exploit modules

Exploit modules target a particular vulnerability.

Examples include\:

- A vulnerable network service.
- A vulnerable web application.
- An insecure protocol implementation.
- A software memory-corruption vulnerability.

The exploit module is responsible for attempting to take advantage of the weakness.

### Payload modules

A payload defines what happens following successful exploitation.

Examples include\:

- Opening a controlled command session.
- Establishing a reverse connection.
- Providing a Meterpreter session.

Payloads can be staged or single.

**Single payload\:** The complete payload is delivered in one unit.

**Staged payload\:** A smaller initial component establishes communication and subsequently retrieves or executes a larger stage.

The distinction is relevant because staged payloads have separate stager and stage components.

Official reference: [Metasploit — How payloads work](https://docs.metasploit.com/docs/using-metasploit/basics/how-payloads-work.html?utm_source=chatgpt.com)\.

### Post modules

Post modules operate after an existing session has been established.

They may\:

- Collect system information.
- Enumerate users.
- Inspect services.
- Gather application information.
- Assess the current privilege level.

In an authorized test, post modules help establish the actual impact of a successful compromise.

### Encoder modules

Encoders transform payload data.

Historically, they have been used to avoid problematic bytes that might break a particular exploit.

An encoder does not guarantee antivirus or endpoint-security evasion.

This is a common misconception.

### NOP modules

NOP stands for No Operation.

NOP instructions can be used in exploit development to create a sequence of instructions that do not perform meaningful operations before execution reaches the intended payload.

### Evasion modules

Evasion modules attempt to avoid detection by security controls.

Their presence is one reason penetration-testing frameworks must be used carefully and within explicitly authorized environments.

### 11.3 Important Metasploit commands

Start the framework\:

```bash
msfconsole
```



Search modules\:

```plaintext
msf6 > search ssh
```



Filter by module type\:

```plaintext
msf6 > search type:auxiliary
```



Inspect a module\:

```plaintext
msf6 > info auxiliary/scanner/ssh/ssh_version
```



Select a module\:

```plaintext
msf6 > use auxiliary/scanner/ssh/ssh_version
```



Display options\:

```plaintext
msf6 auxiliary(scanner/ssh/ssh_version) > show options
```



Show available payloads for a selected exploit\:

```plaintext
show payloads
```



Display the currently configured options\:

```plaintext
show options
```



Return to the main prompt\:

```plaintext
back
```



Display active sessions\:

```plaintext
sessions
```



Exit\:

```plaintext
exit
```



The exact availability and naming of modules can change between Metasploit releases.

For exam preparation, understand the architecture and module roles rather than memorizing the availability of individual exploits.

### 11.4 Auxiliary scanner example

The following example performs service-version enumeration against a test SSH service.

In `msfconsole`\:

```plaintext
search type:auxiliary ssh_version
```



Then inspect the matching module and its options.

A typical scanner module uses a target address and port.

The important point is that the module is performing information gathering, not exploiting a vulnerability.

### 11.5 Integration with other security tools

Metasploit can work with information collected by external tools.

A typical workflow might be\:

1. Nmap discovers hosts and services.
2. Nmap identifies service versions.
3. Results are saved in XML.
4. The information is imported into a penetration-testing framework or another assessment platform.
5. Relevant vulnerabilities are investigated.
6. Authorized validation is performed.

This avoids repeating discovery work and provides a more consistent view of the target environment.

---

## 12\. Kali Linux, Armitage and SET

These three technologies are explicitly named in the LPI objective as awareness-level topics.

### 12.1 Kali Linux


Kali Linux is a Debian-based distribution designed for penetration testing, security auditing, digital forensics and related security work.

It provides a large collection of security tools.

Examples include\:

- Nmap.
- Metasploit.
- Wireshark.
- Burp Suite.
- John the Ripper.
- Aircrack-ng.

Kali is not fundamentally different from other Linux distributions in its underlying operating-system concepts.

Its distinguishing feature is its selection of security-oriented packages and configurations.

Official documentation: [What is Kali Linux?](https://www.kali.org/docs/introduction/what-is-kali-linux/?utm_source=chatgpt.com)\.

### Operational considerations

For a professional security environment\:

- Use a dedicated VM or workstation.
- Keep the system updated.
- Separate assessment networks.
- Protect captured credentials and evidence.
- Avoid exposing unnecessary services.
- Use snapshots to restore test environments.

Kali is a toolkit distribution, not a security guarantee.

### 12.2 Armitage


Armitage is a graphical interface for Metasploit.

Its functions include\:

- Visualizing targets.
- Managing penetration-testing sessions.
- Interacting with Metasploit modules.
- Supporting collaborative penetration-testing workflows.

Armitage historically provided a graphical alternative to `msfconsole`\.

The LPI syllabus explicitly includes awareness of it.

The practical examination priority, however, should remain Metasploit's module architecture and command-line operation.

Its current packaging and compatibility should not be assumed identical across Kali releases.

Kali's package documentation: [Armitage package information](https://www.kali.org/tools/armitage/?trk=article-ssr-frontend-pulse_little-text-block&utm_source=chatgpt.com)\.

### 12.3 Social Engineer Toolkit — SET


Social Engineer Toolkit (SET) is an open-source framework intended for authorized social-engineering security assessments.

It can support testing scenarios involving\:

- Phishing simulations.
- Credential-harvesting awareness exercises.
- Social-engineering scenarios.
- Malicious-document simulations.
- Client-side attack simulations.

SET is designed to help security professionals evaluate human and organizational security weaknesses.

It should only be used with explicit authorization and controlled test accounts.

The Kali package documentation identifies the current tool and its installation package: [Kali SET tool documentation](https://www.kali.org/tools/set/?utm_source=chatgpt.com)\.

---

## 13\. Practical laboratory

The following labs are designed for a controlled environment.

### Lab assumptions

Use two isolated virtual machines\:

**Attacker VM** (Kali Linux or Debian)

Nmap, optional Metasploit, tcpdump

---

**Target VM** (Debian 12 / Ubuntu)

SSH and Nginx test services

---

**Network**

Host-only or isolated internal virtual network; no production connectivity.

Example addresses\:

```plaintext
Attacker: 192.168.56.10
Target:   192.168.56.20
```



Do not use these example addresses if they conflict with your existing virtual network.

### Lab A — Discover the target

From the attacker VM\:

```bash
nmap -sn 192.168.56.0/24
```



Expected outcome\:

The target VM should appear as an active host.

Then scan its selected TCP ports\:

```bash
nmap -sS -p 22,80,443 192.168.56.20
```



If you are running as an ordinary user\:

```bash
nmap -sT -p 22,80,443 192.168.56.20
```



Compare the results.

Questions\:

- Which ports are open?
- Which are closed?
- Which are filtered?
- Does the result match the target firewall configuration?

### Lab B — Identify services

Execute\:

```bash
nmap -sV 192.168.56.20
```



Then\:

```bash
sudo nmap -O 192.168.56.20
```



Finally\:

```bash
sudo nmap -sS -sV -O 192.168.56.20
```



Compare\:

- Port information.
- Service identification.
- Version information.
- OS fingerprinting.

Do not assume that the version string identifies the complete security status of the service.

Check the target package information independently\:

```bash
dpkg -l | grep -E 'openssh-server|nginx'
```



### Lab C — Compare TCP scan methods

Run\:

```bash
sudo nmap -sS -p 22,80 192.168.56.20
```



Then\:

```bash
nmap -sT -p 22,80 192.168.56.20
```



Observe the target VM's logs\:

```bash
sudo journalctl -u ssh --since "10 minutes ago"
```



For additional visibility, capture traffic on the target\:

```bash
sudo tcpdump -ni eth0 'tcp port 22 or tcp port 80'
```



You should be able to identify the difference between\:

- A SYN scan that does not complete the TCP handshake.
- A connect scan that completes the connection when the port is open.

The exact logging behavior depends on the application and operating system.

### Lab D — NSE discovery

Run\:

```bash
nmap --script-help ssh-hostkey
```



Then\:

```bash
nmap --script ssh-hostkey -p 22 192.168.56.20
```



Try\:

```bash
nmap --script http-title -p 80 192.168.56.20
```



Review the output.

Investigate the script files under\:

```plaintext
/usr/share/nmap/scripts/
```



Identify\:

- The script name.
- Its category.
- Whether it uses authentication.
- Whether it performs intrusive actions.
- Which ports it targets.

### Lab E — Metasploit reconnaissance

Install Metasploit in your dedicated test environment if necessary.

Start\:

```bash
msfconsole
```



Search\:

```plaintext
search type:auxiliary ssh
```



Inspect a relevant scanner\:

```plaintext
info auxiliary/scanner/ssh/ssh_version
```



Then inspect its options.

The objective is to understand how Metasploit organizes modules and how auxiliary scanners complement Nmap.

No exploitation is required for this exercise.

---

## 14\. Troubleshooting Nmap

### Scenario 1 — Nmap reports every host as down

Command\:

```bash
nmap -sn 192.168.56.0/24
```



Possible causes\:

- Wrong network interface.
- Incorrect subnet.
- VM is powered off.
- Firewall blocks discovery probes.
- Network isolation is misconfigured.

Investigate\:

```bash
ip addr
```



```bash
ip route
```



```bash
ip neigh
```



Try scanning a known target directly\:

```bash
nmap -Pn 192.168.56.20
```



If this works, host discovery was likely the problem rather than complete network inaccessibility.

### Scenario 2 — Nmap reports a port as filtered

Example\:

```plaintext
22/tcp filtered ssh
```



Possible explanations\:

- Host firewall silently drops packets.
- Upstream firewall filters traffic.
- Network ACL blocks the scan.
- Routing is incorrect.
- The target is not responding.

Compare results from different network locations.

For example, compare scanning from\:

- The same subnet.
- A different VLAN.
- An external test network.

This helps determine where filtering occurs.

### Scenario 3 — Nmap reports an unexpected service version

Possible explanations\:

- Service running on a non-standard port.
- Reverse proxy.
- Load balancer.
- TCP wrapper.
- Modified service banner.
- Version detection ambiguity.

Validate independently on the target\:

```bash
systemctl status nginx
```



```bash
nginx -v
```



For SSH\:

```bash
sshd -V
```



Note that `sshd -V` writes version information to standard error on common OpenSSH implementations.

Compare the scanner's results with the installed package version and security advisories.

### Scenario 4 — OS detection is inaccurate

Possible causes\:

- Firewall interference.
- NAT.
- TCP proxy.
- Virtualized network stack.
- Insufficient fingerprint responses.

Try\:

```bash
sudo nmap -O --osscan-guess 192.168.56.20
```



The option increases the willingness to provide a best-guess identification.

It does not guarantee accuracy.

### Scenario 5 — NSE script produces unexpected results

Inspect\:

```bash
nmap --script-help script-name
```



Check\:

- Script arguments.
- Target port.
- Required privileges.
- Script category.
- Script dependencies.

Verify that the script database is current\:

```bash
sudo nmap --script-updatedb
```



Remember that this rebuilds the local script database, not the Nmap installation itself.

---

## 15\. Key facts and examination terminology

### Penetration-testing methodology

| Term | Meaning |
|--------|--------|
| Passive reconnaissance | Gathering information without direct interaction with the target |
| Active reconnaissance | Direct interaction with target infrastructure |
| Enumeration | Detailed discovery of services, users and resources |
| Exploitation | Validating a vulnerability by taking advantage of it |
| Privilege escalation | Obtaining greater privileges |
| Persistence | Maintaining access over time |
| Covering tracks | Concealing evidence of activity |

### Nmap options

| Option | Meaning |
|--------|--------|
| `-sn` | Host discovery without port scanning |
| `-Pn` | Skip host discovery |
| `-sS` | TCP SYN scan |
| `-sT` | TCP connect scan |
| `-sU` | UDP scan |
| `-sF` | FIN scan |
| `-sN` | NULL scan |
| `-sX` | Xmas scan |
| `-sA` | ACK scan |
| `-p` | Select ports |
| `-p-` | Scan all TCP ports |
| `-sV` | Service and version detection |
| `-O` | Operating-system detection |
| `-A` | Enable several advanced detection features |
| `-sC` | Run default NSE scripts |
| `--script` | Select NSE scripts |
| `-T0`–`-T5` | Timing templates |
| `-oN` | Normal output |
| `-oX` | XML output |
| `-oG` | Grepable output |
| `-oA` | Save all principal output formats |

### Metasploit module types

| Type | Key function |
|--------|--------|
| Auxiliary | Scanning and supporting tasks |
| Exploit | Exploits a vulnerability |
| Payload | Executes following exploitation |
| Post | Operates after compromise |
| Encoder | Transforms payload data |
| NOP | Generates no-operation instructions |
| Evasion | Attempts to avoid security detection |

---

## 16. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

Which Nmap option performs a TCP SYN scan?

A. `-sT`

B. `-sU`

C. `-sS`

D. `-sV`

??? success "Reveal Answer"
    **Answer: C — `-sS`.**

    The `-sS` option performs a TCP SYN scan, often called a half-open scan. Nmap sends SYN packets and analyzes the responses without completing the normal TCP three-way handshake. Root or equivalent privileges are generally required for this scan type.

### Question 2

During an Nmap UDP scan, a port is reported as open|filtered. What does this state indicate?

A. The port is definitely open and accepting UDP traffic.

B. The port is definitely closed.

C. Nmap cannot determine whether the port is open or filtered because it received no response that resolves the ambiguity.

D. The target host is not reachable.

??? success "Reveal Answer"
    **Answer: C — Nmap cannot distinguish between open and filtered.**

    UDP services frequently do not respond to unexpected or empty UDP probes. Firewalls may also silently discard packets. As a result, Nmap may be unable to determine whether the port is open or whether a filtering device is blocking the probe.

### Question 3

Which Nmap option enables service and version detection on discovered ports?

A. `-O`

B. `-sV`

C. `-Pn`

D. `-n`

??? success "Reveal Answer"
    **Answer: B — `-sV`.**

    The `-sV` option probes discovered open ports to identify the services and, where possible, their versions. By comparison, `-O` attempts operating-system detection, `-Pn` skips host discovery, and `-n` disables DNS resolution.

### Question 4

Which type of Metasploit module is primarily intended to run additional actions on a system after access has already been obtained?

A. Auxiliary module.

B. Encoder module.

C. Post module.

D. NOP module.

??? success "Reveal Answer"
    **Answer: C — Post module.**

    Metasploit Post modules perform post-exploitation activities on an already compromised system. Examples include gathering system information, inspecting user accounts and collecting additional information about the target environment.

### Question 5

What is an important security consideration when using Nmap's NSE vulnerability detection scripts?

A. All NSE scripts are passive and cannot affect the target system.

B. NSE scripts only identify operating-system versions.

C. Some scripts can be intrusive and may affect the target, so their behavior and potential impact should be reviewed before execution.

D. NSE scripts can only be executed against localhost.

??? success "Reveal Answer"
    **Answer: C — Some scripts can be intrusive.**

    The Nmap Scripting Engine (NSE) supports a wide range of scripts, including discovery, enumeration and vulnerability detection. Scripts in the `vuln` category can perform intrusive checks. Always review individual scripts and obtain authorization before testing systems.

---

## 17\. Authoritative references and further reading

The following documentation is particularly relevant to the practical aspects of this objective.

**LPI examination scope**

- [LPI — Official LPIC-3 Security 303-300 objectives, version 3.0](https://www.lpi.org/it/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)\.
- [LPIC-3 Security certification overview](https://www.lpi.org/our-certifications/lpic-3-303-overview/?utm_source=chatgpt.com)\.

**Nmap**

- [Nmap Reference Guide](https://nmap.org/book/man.html?utm_source=chatgpt.com) — command-line options and scan methods.
- [Nmap scanning phases](https://nmap.org/book/nmap-phases.html?utm_source=chatgpt.com) — discovery, version detection and OS detection.
- [Nmap Scripting Engine](https://nmap.org/book/nse.html?utm_source=chatgpt.com) — script architecture and categories.
- [Nmap port-scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html)\.
- [Nmap version detection](https://nmap.org/book/man-version-detection.html)\.

**Metasploit**

- [Metasploit — Running modules](https://docs.metasploit.com/docs/using-metasploit/basics/using-metasploit.html?utm_source=chatgpt.com)\.
- [Metasploit — How payloads work](https://docs.metasploit.com/docs/using-metasploit/basics/how-payloads-work.html?utm_source=chatgpt.com)\.
- [Metasploit codebase architecture](https://docs.metasploit.com/docs/development/get-started/navigating-and-understanding-metasploits-codebase.html?utm_source=chatgpt.com)\.
- [Metasploit module types](https://help.metasploit.com/Content/framework/about-msf.html?utm_source=chatgpt.com)\.

**Security distributions and tools**

- [Kali Linux official introduction](https://www.kali.org/docs/introduction/what-is-kali-linux/?utm_source=chatgpt.com)\.
- [Armitage package documentation](https://www.kali.org/tools/armitage/?trk=article-ssr-frontend-pulse_little-text-block&utm_source=chatgpt.com)\.
- [Social Engineer Toolkit — Kali documentation](https://www.kali.org/tools/set/?utm_source=chatgpt.com)\.

---

## Progress

**Topic 335 — Threats and Vulnerability Assessment**

**335.1 — Common Security Vulnerabilities and Threats**

(Completed)

**335.2 — Penetration Testing**

(Completed)

---

**Topic 335 completion**

All objectives completed.

The official version 3.0 syllabus ends with objective 335.2. There is no 335.3 objective.

**Next learning step\:** The complete LPIC-3 Security 303-300 syllabus has now been covered sequentially, from objective 331.1 through 335.2. The next useful activity is a cumulative examination review, with particular emphasis on practical command-line exercises, configuration troubleshooting and the relationships between cryptography, host security, access control, network security and vulnerability assessment.
