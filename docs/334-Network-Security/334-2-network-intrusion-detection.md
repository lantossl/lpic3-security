# 334.2 — Network Intrusion Detection

(Official LPI objective) (Weight: 4) (Exam 303-300 · Version 3.0)

**Topic 334: Network Security**

Today's lesson follows the previous objective, 334.1 Network Hardening, and covers the next objective in the official LPI syllabus: **334.2 Network Intrusion Detection**\.

The official objective specifies three principal knowledge areas\:

1. Implement bandwidth usage monitoring.
2. Configure and use Snort, including rule management.
3. Configure and use OpenVAS, including NASL.

The official utility list includes `ntop`, `snort`, `snort-stat`, `pulledpork.pl`, `/etc/snort/*`, `openvas-adduser`, `openvas-rmuser`, `openvas-nvt-sync`, `openvassd`, `openvas-mkcert`, `openvas-feed-update` and `/etc/openvas/*`\. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)[LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com)

An important distinction for this lesson: the LPI syllabus includes several older OpenVAS and Snort administration commands. We will cover their intended functions while also examining modern Snort 3 and Greenbone Community Edition architecture. The legacy commands should not be assumed to exist in current installations.

---

## 1\. Learning objectives

By the end of this lesson, you should be able to\:

- Distinguish network monitoring, intrusion detection, intrusion prevention and vulnerability scanning.
- Explain the architecture of a network IDS.
- Understand the differences between signature-based and anomaly-based detection.
- Configure and test Snort rules.
- Understand Snort rule headers, actions and rule options.
- Use Snort in packet-capture and live-monitoring modes.
- Explain the purpose of rule feeds and rule-management utilities.
- Identify false positives, false negatives and detection blind spots.
- Explain bandwidth monitoring using ntop and modern ntopng.
- Understand NetFlow, sFlow and IPFIX.
- Explain OpenVAS/Greenbone architecture.
- Understand vulnerability tests and NASL.
- Synchronize vulnerability feeds and maintain scanner data.
- Configure and execute authorized vulnerability scans.
- Interpret vulnerability scanner results and understand their limitations.

---

## 2\. Network monitoring versus intrusion detection

Before looking at individual tools, it is important to distinguish four different security functions.

| Function | Primary purpose | Example |
|--------|--------|--------|
| Network monitoring | Understand traffic and performance | ntopng |
| Intrusion detection | Identify suspicious activity | Snort IDS |
| Intrusion prevention | Detect and block malicious traffic | Snort IPS |
| Vulnerability scanning | Identify potential weaknesses | OpenVAS |

These systems provide complementary information.

For example, consider a Linux web server that suddenly starts communicating with hundreds of external addresses.

- A bandwidth monitor may show an unusual increase in outbound traffic.
- A network IDS may identify suspicious connections or protocol patterns.
- A vulnerability scanner may identify an outdated application or exposed service.
- Host-based monitoring may identify the process responsible.

No individual tool provides the entire picture.

### 2.1 IDS architecture

A typical network intrusion detection deployment looks like this\:

**Production network**

Servers, clients and network infrastructure

Traffic visibility

**SPAN port**

Switch traffic mirror

**Network TAP**

Physical traffic copy

**Snort IDS**

Packet decoding, protocol inspection and rule matching

**Security event management**

Alerts, logging, correlation and incident investigation

The network interface used by an IDS generally needs to observe traffic without becoming an ordinary endpoint in the communication path.

A SPAN port or network TAP is therefore commonly used.

#### SPAN versus TAP

**SPAN — Switched Port Analyzer**

A managed switch copies selected traffic to a monitoring port.

Advantages\:

- No additional physical TAP required.
- Flexible traffic selection.
- Convenient for laboratory environments.

Limitations\:

- Oversubscription can cause packet loss.
- Some switches have restrictions on mirrored traffic.
- VLAN tags or other frame information may be altered depending on configuration.

**Network TAP**

A physical device copies network traffic to monitoring equipment.

Advantages\:

- Dedicated traffic observation.
- Can provide better visibility than a heavily loaded SPAN configuration.
- Some TAPs provide separate directional outputs.

Limitations\:

- Additional hardware.
- Physical installation.
- Capacity and aggregation must be considered.

For a high-throughput production IDS, the capture architecture is just as important as the detection software.

---

## 3\. Bandwidth monitoring with ntop

The official LPI objective includes `ntop`\.

The original ntop project and modern ntopng are related but should not be treated as identical software.

**ntopng** is the modern traffic-monitoring platform commonly used for network visibility and bandwidth analysis.

It supports\:

- Passive packet capture.
- Flow collection.
- Host-level traffic statistics.
- Application and protocol identification.
- Historical traffic analysis.
- Network infrastructure monitoring through SNMP.
- Network security metrics.

The upstream documentation describes its ability to monitor traffic using packet capture and flow protocols such as NetFlow, sFlow and IPFIX. [ntopng User's Guide](https://www.ntop.org/guides/ntopng/what_is_ntopng.html?utm_source=chatgpt.com)[ntop](https://www.ntop.org/products/traffic-analysis/ntopng/?utm_source=chatgpt.com)

### 3.1 Packet-based monitoring

In packet-based monitoring, ntopng receives copies of packets from an interface.

For example\:

```
sudo ntopng -i eth1
```



This starts ntopng using `eth1` as an input interface, assuming the installed version and configuration support that invocation.

The interface might be\:

- A physical Ethernet interface.
- A virtual interface.
- A mirrored traffic interface.
- An interface connected to a network TAP.

Check available interfaces\:

```
ip -br link
```



The monitoring host needs sufficient processing capacity to inspect the traffic.

### 3.2 Flow-based monitoring

Instead of sending individual packets, network devices can export summarized flow information.

Three important protocols\:

| Protocol | Description |
|--------|--------|
| NetFlow | Flow export technology originally developed by Cisco |
| sFlow | Statistical packet sampling and flow monitoring |
| IPFIX | IETF-standardized IP Flow Information Export |

A flow typically identifies traffic using information such as\:

- Source IP address.
- Destination IP address.
- Source port.
- Destination port.
- Transport protocol.
- Additional metadata.

Flow records can contain\:

- Number of packets.
- Number of bytes.
- Start and end timestamps.
- TCP flags.
- Input and output interfaces.

A flow record does not necessarily contain the actual application payload.

#### NetFlow versus sFlow

NetFlow implementations can export aggregated flow records, depending on version and configuration.

sFlow uses statistical sampling of packets and interface counters.

This distinction matters\:

- Flow export can provide information about traffic conversations.
- Sampling reduces the monitoring load but may miss short-lived or low-volume events.
- Packet capture offers deeper visibility but requires more bandwidth and processing capacity.

### 3.3 Bandwidth calculation

Bandwidth is a rate, not simply a byte counter.

Suppose an interface records\:

- 100 MB at 10:00:00.
- 160 MB at 10:00:10.

The difference is 60 MB over 10 seconds.

\[
\text{Throughput} =
\frac{\text{Bytes}_{2}-\text{Bytes}_{1}}{\Delta t}
\]

\[
= \frac{60 \times 8}{10}
= 48\text{ Mbit/s}
\]

Here the decimal MB convention is used.

Be careful when interpreting units\:

- Mbps: megabits per second.
- MB/s: megabytes per second.

One byte contains eight bits.

ntopng calculates throughput from successive traffic observations and displays statistics for hosts, interfaces and other network entities. [ntopng v.7.1.261018 documentation](https://www.ntop.org/guides/ntopng/basic_concepts/stats.html?utm_source=chatgpt.com)

### 3.4 Useful monitoring metrics

For security investigations, monitor more than total bandwidth.

Useful metrics include\:

| Metric | Possible security relevance |
|--------|--------|
| Total inbound bytes | Unexpected external traffic |
| Total outbound bytes | Possible data exfiltration |
| Number of active flows | Scanning or connection flooding |
| New destination addresses | Unexpected external communication |
| DNS request volume | Suspicious domain activity |
| TCP SYN rate | Connection flooding or scanning |
| UDP traffic volume | Potential amplification activity |
| Traffic by application | Unexpected protocols |
| Traffic by host | Identifying unusually active systems |

A sudden increase in bandwidth is not necessarily an attack. It could also be\:

- A backup job.
- Software updates.
- Database replication.
- A scheduled file transfer.

Traffic monitoring provides evidence, not automatic conclusions.

### 3.5 Example operational design

For a production Linux environment, a reasonable architecture is\:

1. Export interface and flow information from routers and switches.
2. Collect flows centrally.
3. Use ntopng for host and application visibility.
4. Send relevant alerts to a centralized monitoring or security platform.
5. Correlate unusual bandwidth consumption with IDS events.

This reduces dependence on packet capture at every individual node.

---

## 4\. Snort — network intrusion detection and prevention



**Snort**

Snort is a network IDS/IPS.

It analyzes network traffic and compares observed packets and protocol behavior against configured detection rules.

It can be used in\:

- Passive IDS mode.
- Inline IPS mode.
- Packet-capture analysis.
- Network security testing.

The distinction between IDS and IPS is fundamental.

#### IDS

An intrusion detection system observes traffic and generates alerts.

It normally does not directly block the traffic.

#### IPS

An intrusion prevention system can take action against detected traffic.

Depending on the configuration, it may drop packets or block flows.

An inline IPS must be positioned in the traffic path.

A passive IDS can operate using a SPAN port or TAP.

### 4.1 Snort processing architecture

A simplified Snort processing pipeline\:

The detection engine is particularly important because rules determine what constitutes suspicious traffic.

### 4.2 Snort 2 versus Snort 3

The official LPI objective does not restrict the candidate to a particular Snort major version.

However, current Snort development centers on Snort 3.

There are meaningful differences.

| Feature | Snort 2 | Snort 3 |
|--------|--------|--------|
| Configuration | Traditional configuration syntax | Lua configuration |
| Rule syntax | Traditional Snort rule syntax | Updated rule syntax |
| Configuration file | `snort.conf` | Commonly `snort.lua` |
| Architecture | Earlier processing architecture | Updated modular, multithreaded architecture |
| Rule management | Legacy tooling commonly used | Modern rule tooling and configuration |
| Compatibility | Legacy deployments | Current upstream development |

Snort 3 uses Lua for its main configuration. [Snort 3 Rule Writing Guide](https://docs.snort.org/start/configuration?highlight=c\&utm_source=chatgpt.com)[Snort](https://snort.org/snort3?utm_source=chatgpt.com)

For examination purposes, recognize the older `/etc/snort/*` configuration layout and the `pulledpork.pl` utility.

For practical deployments, verify which Snort generation and package your distribution actually supplies.

### 4.3 Snort installation

On Debian or Ubuntu, first check the available package\:

```
apt-cache policy snort snort3
```



Package names and repository availability differ between releases.

For a Snort 3 installation, follow the upstream installation documentation rather than assuming that a package named `snort` contains Snort 3.

Verify the binary\:

```
snort -V
```



Display help\:

```
snort --help
```



Check configuration options\:

```
snort -T -c /etc/snort/snort.lua
```



The `-T` option tests the configuration without starting normal packet processing.

The actual configuration path depends on installation method.

### 4.4 Snort rule structure

A Snort rule has two principal sections\:

1. Rule header.
2. Rule body.

Example\:

```
alert tcp $EXTERNAL_NET any -> $HOME_NET 22
(
    msg:"SSH connection observed";
    sid:1000001;
    rev:1;
)
```



This is a simple example of a rule header and options.

The general structure is\:

```
action protocol source_ip source_port direction destination_ip destination_port (options)
```



#### Rule header

The header determines\:

- Action.
- Protocol.
- Source address.
- Source port.
- Direction.
- Destination address.
- Destination port.

#### Rule body

The body defines detection conditions and metadata.

Common options include\:

| Option | Function |
|--------|--------|
| `msg` | Alert message |
| `sid` | Signature identifier |
| `rev` | Rule revision |
| `content` | Match a byte sequence |
| `nocase` | Case-insensitive content matching |
| `flow` | Specify connection direction/state |
| `flags` | Match TCP flags |
| `threshold` | Control alert frequency |
| `classtype` | Classify the event |
| `reference` | Link to external vulnerability information |
| `metadata` | Additional rule metadata |

Snort 3's official rule guide describes the header and body distinction and the rule-processing model. [Snort 3 Rule Writing Guide](https://docs.snort.org/rules/?utm_source=chatgpt.com)

### 4.5 Rule actions

Common Snort 3 actions include\:

| Action | Meaning |
|--------|--------|
| `alert` | Generate an alert |
| `log` | Log matching traffic |
| `pass` | Allow matching traffic without further rule evaluation |
| `drop` | Drop the matching packet in IPS operation |
| `block` | Block the packet and subsequent packets in the flow |

Additional actions include `react`, `reject` and `rewrite`\.

The actual behavior depends on the operating mode and configuration.

For example, a `drop` rule in a passive IDS deployment cannot be assumed to block traffic on the production network.

Snort's official action documentation explains these distinctions. [Snort 3 Rule Writing Guide](https://docs.snort.org/rules/headers/actions?utm_source=chatgpt.com)

### 4.6 Important rule variables

A common configuration includes\:

```
HOME_NET
EXTERNAL_NET
```



These variables define the protected network and the external network.

For example\:

```
HOME_NET = 192.0.2.0/24
```



The example network is reserved for documentation.

Incorrect network definitions can make rules ineffective.

If `HOME_NET` is incorrectly configured, the IDS might\:

- Fail to detect relevant traffic.
- Generate irrelevant alerts.
- Classify traffic in the wrong direction.
- Miss attacks against protected systems.

### 4.7 A practical custom rule

For a controlled laboratory, create a rule that detects a known test string in HTTP traffic.

Snort 3 example\:

```
alert http (
    msg:"LAB test string detected";
    flow:to_server,established;
    content:"LPIC3-LAB-TEST";
    nocase;
    sid:1000001;
    rev:1;
)
```



Save it as\:

```
local.rules
```



Load it through your Snort 3 Lua configuration.

For example\:

```
ips =
{
    include = '/etc/snort/local.rules'
}
```



The precise structure depends on the base configuration and the installed Snort 3 release.

Validate\:

```
snort -T -c /etc/snort/snort.lua
```



Run the test against a controlled HTTP server and a test client.

Remember that HTTP over TLS encrypts application payloads. A network IDS cannot generally inspect the plaintext HTTP request body without an appropriate decryption or inspection architecture.

This is an important limitation in modern environments.

### 4.8 Snort rule identifiers

The `sid` option identifies a rule.

Local rules commonly use identifiers in the 1,000,000 and above range.

The `rev` option identifies the revision of the rule.

For example\:

```
sid:1000001;
rev:3;
```



This allows rule changes to be tracked without changing the rule's fundamental identity.

Do not reuse an existing SID for an unrelated custom rule.

### 4.9 Snort rule management

Rules must be maintained continuously.

A detection system with obsolete rules may miss newer attacks.

Common rule sources include\:

- Community rules.
- Vendor rules.
- Custom local rules.
- Research or threat-intelligence rules.

A production rule-management workflow should include\:

1. Downloading rules from trusted sources.
2. Verifying their integrity.
3. Reviewing changes.
4. Testing syntax and behavior.
5. Deploying them.
6. Monitoring false positives.
7. Recording rule versions.

#### PulledPork

The LPI objective explicitly mentions\:

```
pulledpork.pl
```



PulledPork is a historical Snort rule-management tool.

Its purpose is to download, process and manage Snort rule sets.

A traditional deployment may use\:

```
/etc/snort/pulledpork.conf
```



and a command resembling\:

```
pulledpork.pl -c /etc/snort/pulledpork.conf
```



Exact options and configuration syntax depend on the PulledPork version.

PulledPork is associated with older Snort rule-management workflows. Do not assume it is the recommended rule-update mechanism for current Snort 3 deployments.

For modern deployments, use the rule-distribution and update mechanisms supported by the selected Snort version and rule provider.

#### snort-stat

The objective also names\:

```
snort-stat
```



This is associated with historical Snort alert/statistics reporting workflows.

Understand its purpose: summarizing Snort activity and alert information.

It should not be confused with the Snort detection engine itself.

Availability and exact behavior are distribution- and package-dependent.

---

## 5\. Snort operational modes and troubleshooting

### 5.1 Validate configuration

Before starting Snort\:

```
snort -T -c /etc/snort/snort.lua
```



This checks whether the configuration can be loaded.

A syntax error in a Lua configuration file can prevent the IDS from starting.

### 5.2 Process a PCAP file

A common Snort 3 test\:

```
snort -c /etc/snort/snort.lua \
  -r investigation.pcap
```



This processes an existing packet capture.

It is useful for\:

- Rule testing.
- Reproducing alerts.
- Incident investigation.
- Comparing rule revisions.

### 5.3 Live capture

A simplified live-capture command\:

```
sudo snort -c /etc/snort/snort.lua -i eth1
```



The interface must have suitable packet-capture access.

In production, a dedicated monitoring interface is generally preferable.

### 5.4 Output configuration

Snort can produce alerts and logs in several formats.

Depending on version and configuration, outputs may include\:

- Console alerts.
- Unified2.
- JSON.
- PCAP.
- Other configured output formats.

JSON is particularly useful for integration with centralized logging systems.

A typical architecture sends IDS alerts to\:

- Syslog.
- A log collector.
- SIEM.
- A security event processing pipeline.

### 5.5 False positives and false negatives

**False positive\:** legitimate traffic is reported as malicious.

Example\:

A rule detects a string used in an ordinary application request.

**False negative\:** malicious traffic is not detected.

Example\:

An attacker modifies the payload so it no longer matches a simple signature.

Reasons for false negatives include\:

- Missing rules.
- Obsolete rules.
- Encrypted traffic.
- Packet loss.
- Incomplete network visibility.
- Incorrect HOME\_NET definitions.
- Fragmentation or evasion techniques.
- Application protocol ambiguity.

A high-quality IDS deployment needs both accurate rules and reliable traffic visibility.

---

## 6\. OpenVAS and Greenbone Vulnerability Management



**OpenVAS**

OpenVAS is a vulnerability-scanning engine within the Greenbone vulnerability management ecosystem.

The modern Greenbone Community Edition contains several components\:

- Greenbone Vulnerability Manager (`gvmd`\).
- OpenVAS Scanner.
- `ospd-openvas`\.
- Greenbone Security Assistant (`gsad`\).
- Vulnerability-test feeds.
- SCAP data.
- CERT data.

The scanner performs vulnerability tests against target systems.

The management component coordinates scans and stores results.

The web interface provides a user-facing management environment.

The current Greenbone architecture describes the communication between these components and the use of vulnerability-test feeds. [greenbone.github.io](https://greenbone.github.io/docs/latest/index.html?utm_source=chatgpt.com)[Greenbone Community Documentation](https://greenbone.github.io/docs/latest/architecture.html?utm_source=chatgpt.com)

### 6.1 OpenVAS architecture

**Greenbone Security Assistant**

Web interface — gsad

GMP

**Greenbone Vulnerability Manager**

gvmd — scan management and result storage

OSP

**OpenVAS Scanner**

ospd-openvas and scanner engine

**Target systems**

Services, operating systems and applications

#### GMP

Greenbone Management Protocol.

It is used to communicate with the vulnerability-management component.

#### OSP

Open Scanner Protocol.

It is used for communication with scanner components.

These protocols should not be confused.

---

## 7\. NASL — Network Attack Scripting Language

NASL is an important exam topic.

It stands for Network Attack Scripting Language.

It is used to write vulnerability tests for OpenVAS.

A NASL script is designed to detect specific weaknesses in remote systems.

NASL provides functions for\:

- Network communication.
- Service identification.
- Vulnerability detection.
- Protocol interaction.
- Reporting results.

A vulnerability test may\:

1. Connect to a target service.
2. Identify the service version.
3. Examine configuration or protocol responses.
4. Compare the observed behavior with a known vulnerability.
5. Generate a finding.

NASL is not simply a general-purpose shell scripting language.

It is a language and runtime designed for vulnerability testing.

### 7.1 Vulnerability tests

Greenbone uses Vulnerability Tests (VTs).

Historically, these were called Network Vulnerability Tests (NVTs).

NASL scripts are an important part of the VT ecosystem.

A test can identify vulnerabilities based on\:

- Service banners.
- Protocol responses.
- Application behavior.
- Version information.
- Configuration weaknesses.
- Other observable characteristics.

A finding should not automatically be interpreted as proof that a system is exploitable.

Some checks are based on version information and may be affected by vendor backports or inaccurate service banners.

### 7.2 NASL example

The following is an illustrative, non-deployable NASL-style example showing the general structure of a vulnerability test\:

```
if (get_port_state(80)) {
    report = "HTTP service is reachable";
    log_message(port:80, data:report);
}
```



This example is intentionally simplified and should not be treated as a complete vulnerability test for a current Greenbone release.

NASL includes built-in functions for network operations, service detection and reporting.

A production VT must also handle\:

- Target identification.
- Timeouts.
- Unexpected responses.
- False-positive conditions.
- Appropriate reporting.
- Safe execution.

### 7.3 NASL and modern Greenbone

An important current architectural development is the Notus Scanner.

Notus improves local security checks by comparing installed software information against known vulnerable versions.

This replaces many older NASL-based local security checks.

The Greenbone documentation describes this transition and explains that NASL-based remote vulnerability tests remain an important part of the scanner ecosystem. [Greenbone Community Documentation](https://greenbone.github.io/docs/latest/architecture.html?utm_source=chatgpt.com)[Greenbone Community Documentation](https://greenbone.github.io/docs/latest/glossary.html?utm_source=chatgpt.com)

For the exam, understand NASL and its historical role in OpenVAS.

For modern operational work, understand the distinction between NASL-based vulnerability tests and Notus-based local vulnerability checks.

---

## 8\. OpenVAS installation and feed management

The traditional OpenVAS installation process and modern Greenbone Community Edition deployment are different.

Older distributions commonly used individual OpenVAS packages.

Modern Greenbone installations use a larger integrated component architecture.

### 8.1 Traditional utilities in the LPI syllabus

The following commands are explicitly listed in the official objective.

| Command | Historical purpose |
|--------|--------|
| `openvas-adduser` | Add a scanner user |
| `openvas-rmuser` | Remove a scanner user |
| `openvas-nvt-sync` | Synchronize NVT scripts |
| `openvassd` | OpenVAS scanner daemon |
| `openvas-mkcert` | Create certificates |
| `openvas-feed-update` | Update scanner-related feeds |

These are legacy administration utilities.

Their availability depends on the historical OpenVAS version and distribution packaging.

Do not expect these commands to work on a modern Greenbone Community Edition installation.

For the exam, recognize their functions.

For current operations, use the documented Greenbone feed synchronization and service management mechanisms.

### 8.2 Modern Greenbone feed synchronization

Modern Greenbone installations use\:

```
greenbone-feed-sync
```



A typical command is\:

```
sudo greenbone-feed-sync
```



The feed contains different types of information\:

- Vulnerability tests.
- CVE and CPE information.
- CERT advisories.
- Scan configurations.
- Port lists.
- Report formats.

Feed synchronization involves downloading information and loading it into the relevant services and databases.

The Greenbone documentation emphasizes that downloading data and loading it into the scanner and management components are separate parts of synchronization. [Greenbone Community Documentation](https://greenbone.github.io/docs/latest/22.4/source-build/feed-sync.html?utm_source=chatgpt.com)

This distinction matters.

A successful download does not necessarily mean the scanner is already using the new data.

### 8.3 Feed synchronization troubleshooting

Common problems\:

- DNS resolution failure.
- Network connectivity failure.
- Insufficient disk space.
- Incorrect permissions.
- Incomplete synchronization.
- Scanner services not processing downloaded data.
- Incompatible feed and software versions.

Useful checks\:

```
df -h
```



```
df -i
```



```
systemctl --failed
```



```
journalctl -p warning -b
```



On a Greenbone installation, inspect the specific component logs as well.

Do not assume all Greenbone installations use identical service names or paths.

---

## 9\. Vulnerability scanning methodology

A vulnerability scanner does not simply scan ports and declare a system secure or insecure.

A structured scan normally includes several stages.

### 9.1 Asset identification

Identify the target systems.

Examples\:

- Linux servers.
- Web applications.
- Database servers.
- Network appliances.
- Virtual machines.

The scanner should not be given an unrestricted target range without authorization.

### 9.2 Port and service discovery

The scanner identifies reachable services.

Examples\:

- SSH.
- HTTP.
- HTTPS.
- SMTP.
- Database services.

Service identification helps determine which vulnerability tests are relevant.

### 9.3 Vulnerability testing

The scanner executes relevant tests against the identified services and systems.

Tests may check\:

- Known vulnerable software versions.
- Weak protocol configurations.
- Missing patches.
- Exposed administrative services.
- Known application vulnerabilities.
- TLS configuration weaknesses.

### 9.4 Result classification

Findings are generally assigned severity levels.

Greenbone commonly uses CVSS-based severity assessments.

CVSS is not a direct measure of business risk.

For example, a vulnerability with a high CVSS score may be less urgent than a moderate vulnerability affecting an internet-facing critical system with known exploitation.

A proper risk assessment considers\:

- Technical severity.
- Exploit availability.
- Exposure.
- Asset criticality.
- Business impact.
- Existing compensating controls.

### 9.5 Remediation and verification

After remediation\:

1. Apply the relevant patch or configuration change.
2. Verify the service is functioning.
3. Run another scan.
4. Compare results.
5. Document unresolved findings.

A vulnerability scanner should be part of an ongoing security-management process, not a one-time activity.

---

## 10\. Safe practical laboratory

The following laboratory is designed for an isolated environment.

Use\:

- One Debian or Ubuntu VM as a test server.
- One Linux VM as a monitoring/scanner host.
- A private virtual network.
- No production IP ranges.
- No external systems without explicit authorization.

### Lab A — Install ntopng or inspect flow monitoring

Check the installed package\:

```
apt-cache policy ntopng
```



If installed\:

```
sudo systemctl status ntopng
```



Identify available interfaces\:

```
ip -br link
```



Inspect interface counters\:

```
ip -s link show
```



Observe traffic\:

```
sudo ntopng -i eth1
```



Use the interface connected to the isolated lab network.

Generate traffic using an ordinary HTTP request\:

```
curl http://<LAB_SERVER_IP>/
```



Observe\:

- Source host.
- Destination host.
- Bytes transmitted.
- Bytes received.
- Application protocol.
- Traffic direction.

Calculate throughput from two observations and compare it with the displayed value.

### Lab B — Snort rule validation

Install a suitable Snort 3 build using the official documentation.

Check\:

```
snort -V
```



Create a local rule\:

```
alert tcp any any -> any any (
    msg:"LPIC3 LAB test signature";
    content:"LPIC3-SECURITY-TEST";
    sid:1000001;
    rev:1;
)
```



Load it through the Snort 3 configuration.

Validate\:

```
snort -T -c /etc/snort/snort.lua
```



Generate an HTTP request containing the test string against your local test server.

Inspect the resulting alert.

**Important\:** If the test uses HTTPS, the IDS will not normally see the plaintext string. Use unencrypted HTTP in the isolated lab for this particular exercise.

### Lab C — Offline PCAP inspection

Capture a small test session\:

```
sudo tcpdump -i eth1 -nn -s 0 -w lab.pcap
```



Generate HTTP and DNS traffic.

Stop the capture.

Run\:

```
snort -c /etc/snort/snort.lua -r lab.pcap
```



Observe which rules match.

Then modify the test rule and compare the results.

This exercise teaches an important operational technique: reproduce detection problems using PCAP files before changing a production IDS.

### Lab D — Vulnerability scanning

Deploy a disposable target VM with a deliberately exposed test service.

Install a modern Greenbone Community Edition deployment using the official documentation.

Synchronize feeds\:

```
sudo greenbone-feed-sync
```



Allow sufficient time for the initial synchronization.

Configure\:

- One target: the isolated test VM.
- One port list.
- One scan configuration.
- One scan task.

Run the scan.

Inspect\:

- Detected services.
- Vulnerability findings.
- Severity.
- CVE identifiers.
- Detection method.
- Recommended remediation.

Do not scan the production network or public IP addresses without authorization.

### Lab E — Understand feed freshness

Record the current feed state and compare it with a later synchronization.

Investigate\:

- Whether new vulnerability tests have been downloaded.
- Whether scanner services have loaded the updated data.
- Whether the scanner can execute the newly available tests.

This demonstrates why feed synchronization is not just a file-download operation.

---

## 11\. Troubleshooting scenarios

### Scenario 1 — Snort starts but produces no alerts

Possible causes\:

1. Incorrect interface.
2. Missing rule inclusion.
3. Incorrect HOME\_NET.
4. Traffic not visible to the IDS.
5. Incorrect rule conditions.
6. Encrypted application traffic.
7. Packet loss.

Start with\:

```
ip -br link
```



Validate configuration\:

```
snort -T -c /etc/snort/snort.lua
```



Check whether the rules are loaded.

Inspect the packet capture independently with tcpdump.

If tcpdump cannot see the traffic, Snort cannot inspect it either.

### Scenario 2 — Snort generates too many alerts

This usually indicates poor rule tuning.

Investigate\:

- Repeated legitimate application behavior.
- Incorrect network definitions.
- Overly broad content matches.
- Missing flow conditions.
- Incorrect thresholds.
- Duplicate rules.

Do not simply disable the entire rule category.

Instead, identify the specific rule and determine whether the event is genuinely malicious.

### Scenario 3 — Snort misses an attack

Possible causes\:

- Obsolete rules.
- Missing traffic visibility.
- Packet loss.
- Incorrect configuration.
- Encryption.
- Fragmentation.
- Evasion techniques.

Compare the packet capture with the rule conditions.

Check the rule version and whether the relevant vulnerability is covered by the installed rule set.

### Scenario 4 — ntopng shows substantially less traffic than the interface counters

Possible causes\:

- Monitoring only one interface.
- SPAN port oversubscription.
- Packet drops.
- Flow sampling.
- Missing traffic direction.
- Incorrect interface selection.

Compare\:

```
ip -s link show eth1
```



with ntopng interface statistics.

Remember that sampled flow information is not equivalent to a complete packet capture.

### Scenario 5 — Greenbone reports no vulnerabilities on an obviously outdated server

Possible causes\:

- Feed not synchronized.
- Scan configuration unsuitable.
- Service not detected.
- Firewall blocking scanner access.
- Missing credentials.
- Incorrect target selection.
- Version detection failure.

Inspect the scanner logs and verify the service is reachable.

Check feed synchronization status.

Do not interpret an empty vulnerability report as proof that a server is secure.

### Scenario 6 — Greenbone feed synchronization succeeds, but results do not change

Possible causes\:

- New feed data not loaded.
- Services not restarted or processing updates.
- Scanner and feed versions incompatible.
- Scan task using outdated or unsuitable configuration.

Verify both feed download and component processing.

---

## 12\. Key facts to remember for the exam

### Network monitoring

- ntopng provides traffic and bandwidth visibility.
- NetFlow, sFlow and IPFIX provide flow information.
- Packet capture and flow monitoring are different approaches.
- Bandwidth is calculated as a data-volume difference divided by elapsed time.
- Sampling may cause small or short-lived events to be missed.

### Snort

- Snort is an IDS and IPS.
- Passive IDS does not normally block traffic.
- Inline IPS can block malicious traffic.
- Snort rules contain a header and body.
- `sid` identifies a rule.
- `rev` identifies its revision.
- `HOME_NET` identifies the protected network.
- Snort 3 uses Lua configuration.
- PulledPork is a legacy rule-management tool.
- `snort-stat` is associated with historical statistics reporting.
- Rule updates and validation are essential operational tasks.

### OpenVAS

- OpenVAS is part of the Greenbone vulnerability-management ecosystem.
- NASL is used to implement vulnerability tests.
- Vulnerability tests identify potential weaknesses.
- Feed synchronization is essential.
- The scanner engine and management system are separate components.
- CVSS severity does not replace business-risk assessment.
- Notus provides a modern approach to local software vulnerability checks.
- Legacy commands such as `openvas-nvt-sync` and `openvassd` may not exist in current Greenbone deployments.

---

## 13. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

Which of the following is primarily used for bandwidth and network traffic monitoring?

A. OpenVAS

B. ntopng

C. FreeRADIUS

D. AIDE

??? success "Reveal Answer"
    **Answer: B — ntopng**

    ntopng monitors network traffic and provides statistics about hosts, protocols, flows and throughput. OpenVAS is a vulnerability scanner, FreeRADIUS provides AAA, and AIDE is a host integrity-monitoring tool.

### Question 2

What is the primary difference between an IDS and an IPS?

A. IDS encrypts traffic; IPS decrypts traffic.

B. IDS detects suspicious traffic; IPS can additionally block it.

C. IDS monitors only UDP; IPS monitors only TCP.

D. IDS is host-based; IPS is always network-based.

??? success "Reveal Answer"
    **Answer: B**

    An IDS primarily detects and reports suspicious activity. An IPS can actively prevent traffic from reaching its destination.

### Question 3

Which part of a Snort rule specifies the action, protocol, source, destination and direction?

A. Rule header.

B. Rule body.

C. Rule SID.

D. Rule revision.

??? success "Reveal Answer"
    **Answer: A**

    The header determines the traffic to which the rule applies and the action to take. The body contains detection options and metadata.

### Question 4

What is the purpose of the `sid` option in a Snort rule?

A. Specify the source IP address.

B. Specify the signature identifier.

C. Specify the TCP sequence number.

D. Specify the destination interface.

??? success "Reveal Answer"
    **Answer: B**

    SID means signature identifier. It uniquely identifies a rule within the applicable rule set.

### Question 5

Which configuration technology is used by Snort 3?

A. XML.

B. YAML.

C. Lua.

D. TOML.

??? success "Reveal Answer"
    **Answer: C — Lua**

    Snort 3 uses Lua-based configuration, unlike the traditional Snort 2 configuration model.

### Question 6

Which tool is explicitly associated with historical Snort rule management?

A. PulledPork.

B. AIDE.

C. rkhunter.

D. auditctl.

??? success "Reveal Answer"
    **Answer: A — PulledPork**

    PulledPork is a historical Snort rule-management tool used to download and process rule sets.

### Question 7

What does NASL stand for in the OpenVAS ecosystem?

A. Network Access Security Layer.

B. Network Attack Scripting Language.

C. Network Application Scanning Library.

D. Network Authentication Security Language.

??? success "Reveal Answer"
    **Answer: B**

    NASL is the scripting language historically used for writing network vulnerability tests in the OpenVAS ecosystem.

### Question 8

What is the purpose of vulnerability-test feed synchronization?

A. Update the operating-system kernel.

B. Download and update vulnerability tests and related security information.

C. Replace the scanner database with a backup.

D. Encrypt all network connections.

??? success "Reveal Answer"
    **Answer: B**

    Greenbone feeds provide vulnerability tests and related security information, including CVE and CPE data and management objects. The downloaded information must also be processed by the relevant components.

### Question 9

Which protocol is standardized for exporting IP flow information?

A. IPFIX.

B. SMTP.

C. RADIUS.

D. SNMPv1.

??? success "Reveal Answer"
    **Answer: A — IPFIX**

    IPFIX is the IETF-standardized IP Flow Information Export protocol. It supports the export of network flow records.

### Question 10

A vulnerability scanner reports no vulnerabilities on an outdated server. What is the most appropriate conclusion?

A. The server is definitely secure.

B. The scanner should be trusted without further investigation.

C. Verify feed freshness, scan configuration, target reachability and detection coverage.

D. Disable the firewall.

??? success "Reveal Answer"
    **Answer: C**

    A scan result depends on the scanner's data, configuration, visibility and detection capabilities. An empty report does not prove the absence of vulnerabilities.

    ---

## 14\. Authoritative documentation

The following references are particularly useful for deeper study and practical implementation.

1\. **LPI — Official LPIC-3 Security 303-300 objectives, version 3.0\:** [Official examination syllabus](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)\. This remains the authoritative source for the examinable scope.

2\. **Snort 3 — Official rule-writing guide\:** [Snort rule structure and options](https://docs.snort.org/rules/?utm_source=chatgpt.com)\.

3\. **Snort 3 — Configuration guide\:** [Lua configuration and modules](https://docs.snort.org/start/configuration?highlight=c&utm_source=chatgpt.com)\.

4\. **Snort — Official rule actions\:** [Alert, drop, block and other actions](https://docs.snort.org/rules/headers/actions?utm_source=chatgpt.com)\.

5\. **Greenbone Community Edition\:** [Official documentation](https://greenbone.github.io/docs/latest/index.html?utm_source=chatgpt.com)\.

6\. **Greenbone architecture\:** [Scanner and management architecture](https://greenbone.github.io/docs/latest/architecture.html?utm_source=chatgpt.com)\.

7\. **Greenbone feed synchronization\:** [Feed update procedure](https://greenbone.github.io/docs/latest/22.4/source-build/feed-sync.html?utm_source=chatgpt.com)\.

8\. **ntopng documentation\:** [Monitoring architecture and supported inputs](https://www.ntop.org/guides/ntopng/what_is_ntopng.html?utm_source=chatgpt.com)\.

9\. **ntopng statistics\:** [Traffic counters and throughput calculation](https://www.ntop.org/guides/ntopng/basic_concepts/stats.html?utm_source=chatgpt.com)\.

---

### Progress

**Topic 334 — Network Security**

(Completed) **334.1 — Network Hardening**

(Completed) **334.2 — Network Intrusion Detection**

---

**Next objective**

(Next) **334.3 — Packet Filtering**

**Practical checkpoint\:** Configure a local Snort rule, validate the configuration, and test it against a PCAP file. Then examine a Greenbone vulnerability report and explain the relationship between the scanner, vulnerability-test feed, NASL, CVE and CVSS.

The most important operational distinction from today's lesson is this: **Snort detects suspicious behavior in network traffic, whereas OpenVAS identifies potential vulnerabilities in systems and services.** An effective security architecture needs both continuous detection and systematic vulnerability assessment.
