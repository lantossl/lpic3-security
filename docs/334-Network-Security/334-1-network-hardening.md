# 334.1 — Network Hardening

(Official LPI objective) (Weight: 4) (Exam 303-300 · Version 3.0)

**Topic 334: Network Security**

This lesson covers the official LPI objective **334.1 — Network Hardening**\. Its scope includes wireless security, FreeRADIUS, packet analysis with Wireshark and tcpdump, Kismet, rogue router advertisements and DHCP messages, and awareness of aircrack-ng and bettercap. [LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com)[Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)

The objective combines several areas that are often treated separately in production environments\:

- Network access control.
- Wireless network security.
- Centralized authentication.
- Traffic inspection and incident investigation.
- Detection of unauthorized network infrastructure.
- Layer 2 and Layer 3 security controls.

For an infrastructure engineer, the important skill is understanding how these mechanisms work together. A secure wireless access point, for example, is not sufficient if an unauthorized DHCP server can distribute malicious network configuration to clients.

---

## 1\. Learning objectives

By the end of this lesson, you should be able to\:

1. Explain the security properties and weaknesses of common wireless authentication mechanisms.
2. Distinguish WPA2-Personal, WPA2-Enterprise, WPA3-Personal and WPA3-Enterprise.
3. Explain IEEE 802.1X, EAP, RADIUS and their relationship.
4. Configure a basic FreeRADIUS authentication environment.
5. Understand RADIUS clients, shared secrets, authentication and accounting.
6. Use `radtest`, `radclient` and FreeRADIUS debug mode.
7. Capture and inspect traffic with tcpdump, tshark and Wireshark.
8. Distinguish packet capture filters from Wireshark display filters.
9. Identify suspicious DHCPv4, DHCPv6 and IPv6 Router Advertisement traffic.
10. Explain the purpose of RA Guard, DHCP snooping and related protections.
11. Understand Kismet's role in wireless monitoring.
12. Recognize the intended use of aircrack-ng and bettercap without confusing them with passive monitoring tools.

---

## 2\. Wireless network security

### 2.1 Wireless networks introduce a different threat model

A wired Ethernet network usually provides a degree of physical access control: an attacker needs access to a cable, switch port or other physical infrastructure.

Wireless networks expose radio communications beyond the physical perimeter.

An attacker within radio range may be able to\:

- Discover access points.
- Observe broadcast management traffic.
- Attempt authentication.
- Impersonate an access point.
- Create a rogue access point.
- Attempt to exploit weak authentication.
- Interfere with communications.
- Observe unencrypted traffic.

The security of a wireless network depends on more than encryption.

It involves\:

1. Authentication.
2. Encryption.
3. Integrity protection.
4. Key management.
5. Access-point configuration.
6. Client configuration.
7. Monitoring and detection.
8. Protection of the wired network behind the access point.

A well-configured wireless network should prevent an unauthenticated station from obtaining network access and should protect communications after authentication.

### 2.2 WEP — legacy and insecure

Wired Equivalent Privacy (WEP) was an early wireless security mechanism.

It uses RC4 encryption and a relatively short initialization vector.

Its design has serious cryptographic weaknesses. Practical attacks can recover WEP keys from captured wireless traffic.

WEP is obsolete and must not be used.

For the exam, recognize WEP as an insecure legacy technology.

### 2.3 WPA and TKIP

Wi-Fi Protected Access (WPA) was introduced as an interim improvement over WEP.

It used TKIP (Temporal Key Integrity Protocol).

TKIP improved the key-management and integrity mechanisms compared with WEP, but it is also obsolete.

WPA/TKIP should not be considered an acceptable modern security configuration.

### 2.4 WPA2 and CCMP

WPA2 is based on IEEE 802.11i.

Its commonly used encryption and integrity mechanism is\:

**CCMP — Counter Mode with Cipher Block Chaining Message Authentication Code Protocol.**

CCMP uses AES.

WPA2 can operate in two principal modes\:

- Personal mode, using a pre-shared key.
- Enterprise mode, using 802.1X authentication and an authentication server such as RADIUS.

WPA2 remains widely deployed, but configuration quality matters.

A weak personal passphrase can be vulnerable to offline guessing if an attacker obtains the necessary authentication exchange.

Enterprise mode offers stronger identity management and individual user credentials.

### 2.5 WPA3

WPA3 improves wireless authentication and security.

Important features include\:

- SAE for WPA3-Personal.
- Improved resistance to offline password-guessing attacks.
- Protected Management Frames (PMF) requirements in WPA3 configurations.
- Stronger security options in WPA3-Enterprise.

### SAE — Simultaneous Authentication of Equals

SAE is a password-authenticated key exchange protocol based on the Dragonfly exchange.

It replaces the traditional WPA2-Personal PSK authentication approach.

The objective is to make passive capture of authentication exchanges less useful for offline password guessing.

SAE does not make weak passwords magically safe, but it substantially improves the authentication design.

### Protected Management Frames

Protected Management Frames are specified by IEEE 802.11w and incorporated into later Wi-Fi security standards.

They protect selected management frames, helping mitigate attacks such as forged deauthentication and disassociation messages.

The three PMF configuration states are commonly described as\:

- Disabled.
- Capable.
- Required.

WPA3 requires PMF support and use according to the applicable WPA3 mode.

### WPA3-Enterprise

WPA3-Enterprise uses 802.1X/EAP authentication and provides enterprise-grade security options.

A particularly strong configuration is the 192-bit security mode, which requires compatible clients and infrastructure.

Do not assume every WPA3-Enterprise deployment uses the 192-bit mode.

### 2.6 Wireless security comparison

| Technology | Main cryptographic mechanism | Current status |
|--------|--------|--------|
| WEP | RC4 | Insecure, obsolete |
| WPA | TKIP | Obsolete |
| WPA2 | AES-CCMP | Still widely deployed |
| WPA3-Personal | SAE | Preferred modern personal mode |
| WPA2/WPA3-Enterprise | 802.1X/EAP with RADIUS | Preferred enterprise identity model |

A mixed WPA2/WPA3 transition network can help support older clients, but transition modes may introduce downgrade and compatibility considerations. Where the client population allows it, a clearly defined modern security mode is preferable.

---

## 3\. IEEE 802.1X, EAP and RADIUS

This is one of the most important parts of the objective.

### 3.1 The three participants in 802.1X

IEEE 802.1X provides port-based network access control.

It distinguishes three entities\:

**Supplicant**

Client device requesting network access

EAP over LAN (EAPOL)

**Authenticator**

Switch or wireless access point

RADIUS / EAP encapsulation

**Authentication server**

FreeRADIUS or another RADIUS server

### Supplicant

The client requesting network access.

Examples\:

- Laptop.
- Smartphone.
- Managed workstation.
- Network device.

### Authenticator

The network device controlling access.

Examples\:

- Wireless access point.
- Ethernet switch.

The authenticator does not necessarily validate the user's password itself. It forwards authentication exchanges to the authentication server.

### Authentication server

The server that makes the authentication decision.

FreeRADIUS is a common Linux implementation.

### 3.2 EAP

EAP means Extensible Authentication Protocol.

It is an authentication framework, not a single authentication method.

Different EAP methods provide different authentication mechanisms.

Examples include\:

| EAP method | Description |
|--------|--------|
| EAP-TLS | Certificate-based mutual authentication |
| PEAP | EAP inside a TLS-protected tunnel |
| EAP-TTLS | TLS tunnel carrying an inner authentication method |
| EAP-MD5 | Legacy method without the security properties expected of modern enterprise wireless authentication |

EAP-TLS is particularly attractive in managed enterprise environments because it can authenticate both the client and the authentication server using certificates.

### Important EAP-TLS security requirements

A client must validate the authentication server's certificate.

Otherwise, a rogue access point or authentication server may attempt to impersonate legitimate infrastructure.

A robust EAP-TLS deployment should\:

- Validate the server certificate chain.
- Validate the expected server identity.
- Use trusted CA certificates.
- Protect client private keys.
- Use suitable certificate lifetimes and revocation procedures.
- Restrict which CA-issued certificates are accepted.
- Monitor certificate expiry and authentication failures.

Simply installing a CA certificate is not sufficient if clients do not also validate the server name or expected identity.

### 3.3 RADIUS

RADIUS stands for Remote Authentication Dial-In User Service.

It is used for centralized authentication, authorization and accounting.

The three major functions are often summarized as AAA\:

- Authentication.
- Authorization.
- Accounting.

Typical RADIUS UDP ports\:

| Port | Function |
|--------|--------|
| UDP 1812 | Authentication |
| UDP 1813 | Accounting |
| UDP 3799 | Dynamic Authorization / CoA |

Older RADIUS deployments may use UDP 1645 and 1646.

These are legacy port assignments; 1812 and 1813 are the standard modern assignments.

### RADIUS authentication flow

A simplified sequence\:

1. The client associates with the wireless access point.
2. The access point requests authentication.
3. The client and access point exchange EAP messages.
4. The access point encapsulates the EAP exchange in RADIUS packets.
5. FreeRADIUS processes the request.
6. The authentication server returns an appropriate response.
7. The access point allows or denies access.

Common RADIUS response codes include\:

- Access-Accept.
- Access-Reject.
- Access-Challenge.

Access-Challenge is particularly important when an authentication method requires additional exchanges.

### 3.4 RADIUS shared secrets

A RADIUS client and server share a secret.

The client is normally identified by its source IP address in the RADIUS server configuration.

The shared secret is used in RADIUS packet authentication and protection mechanisms.

For example, a client definition might look like\:

```
client access_point_01 {
    ipaddr = 192.0.2.10
    secret = replace-with-a-long-random-secret
}
```



The example IP address is reserved for documentation.

Security recommendations\:

- Use a long, unique random secret for each client.
- Do not reuse the secret across unrelated devices.
- Restrict access to configuration files.
- Protect configuration backups.
- Restrict the RADIUS service to known clients.
- Monitor authentication failures.
- Use a protected transport when RADIUS crosses untrusted networks.

Traditional RADIUS over UDP does not encrypt the complete packet. Its legacy security mechanisms should not be confused with modern end-to-end TLS protection.

RADIUS over TLS, commonly called RadSec, is an alternative for deployments requiring protected RADIUS transport.

---

## 4\. FreeRADIUS administration

FreeRADIUS is a widely used open-source RADIUS implementation.

The LPI objective explicitly names FreeRADIUS and its associated tools.

### 4.1 Common files and directories

Typical RHEL-family paths include\:

```
/etc/raddb/
```



Common files\:

```
/etc/raddb/radiusd.conf
/etc/raddb/clients.conf
/etc/raddb/users
/etc/raddb/mods-enabled/
/etc/raddb/sites-enabled/
```



Debian-family installations commonly use\:

```
/etc/freeradius/
```



The exact directory structure depends on distribution and FreeRADIUS version.

The exam objective names `/etc/raddb/*`, so recognize this conventional path even if your own Debian or Ubuntu lab uses `/etc/freeradius/`\.

### 4.2 Main configuration areas

| File or directory | Purpose |
|--------|--------|
| `radiusd.conf` | Main daemon configuration |
| `clients.conf` | Defines permitted RADIUS clients |
| `users` | Legacy flat-file user definitions |
| `mods-enabled/` | Enabled modules |
| `sites-enabled/` | Enabled virtual servers |
| `certs/` | Certificate-related configuration and material |

FreeRADIUS 3.x uses a modular configuration architecture.

Authentication processing commonly includes sections such as\:

- `authorize`
- `authenticate`
- `accounting`
- `post-auth`

These sections are part of the virtual-server configuration.

### 4.3 Install FreeRADIUS

For a Debian or Ubuntu test VM\:

```
sudo apt update
sudo apt install freeradius freeradius-utils
```



For RHEL-family systems, package names and repositories vary by release. Check the distribution's supported FreeRADIUS packages before installing.

Check the service\:

```
sudo systemctl status freeradius
```



On RHEL-family systems the service may be named `radiusd`\.

### 4.4 Define a local RADIUS client

For a lab, use loopback only.

In `clients.conf`, configure a local client using a unique secret.

For example\:

```
client localhost {
    ipaddr = 127.0.0.1
    secret = lab-only-secret-change-this
}
```



Do not use this sample secret outside a disposable lab.

### 4.5 Configure a test user

A simple local authentication test can use a flat-file user entry.

In the `users` file, a typical FreeRADIUS 3.x entry may look like\:

```
testuser Cleartext-Password := "lab-password"
```



This is suitable only for a controlled lab.

In a production deployment, authentication should use an appropriate backend, such as\:

- LDAP.
- Active Directory integration.
- SQL.
- Certificate-based EAP authentication.
- Other supported identity systems.

Do not use a flat file containing plaintext passwords as a general enterprise authentication design.

### 4.6 Run FreeRADIUS in debug mode

This is one of the most useful troubleshooting commands\:

```
sudo systemctl stop freeradius
sudo freeradius -X
```



On some distributions\:

```
sudo radiusd -X
```



Debug mode runs the server in the foreground and prints detailed request-processing information.

It is especially useful for diagnosing\:

- Unknown RADIUS clients.
- Incorrect shared secrets.
- Missing users.
- Authentication module failures.
- Invalid EAP configuration.
- Certificate problems.
- Incorrect virtual-server configuration.

Do not run a debug instance while the normal service is already listening on the same ports.

### 4.7 Test with radtest

A typical test\:

```
radtest testuser lab-password 127.0.0.1 0 lab-only-secret-change-this
```



The command sends a RADIUS authentication request.

Expected successful response\:

```
Access-Accept
```



An unsuccessful authentication may return\:

```
Access-Reject
```



A timeout does not necessarily mean the password is wrong. It may indicate\:

- Firewall filtering.
- Incorrect client IP.
- Incorrect shared secret.
- Server not listening.
- Server responding from an unexpected source address.

The FreeRADIUS documentation explains the importance of correctly defining RADIUS clients and shared secrets. [Documentation](https://www.freeradius.org/documentation/freeradius-server/3.2.9/tutorials/new_client.html?utm_source=chatgpt.com)[FreeRADIUS Wiki](https://wiki.freeradius.org/config/Radclient?utm_source=chatgpt.com)

### 4.8 Test with radclient

`radclient` is more flexible than `radtest`\.

It can send different RADIUS packet types and arbitrary attribute/value pairs.

Example\:

```
echo 'User-Name = testuser, User-Password = lab-password' |
  radclient 127.0.0.1:1812 auth lab-only-secret-change-this
```



The principal commands are\:

```
auth
acct
status
coa
disconnect
```



For example\:

```
echo 'User-Name = testuser' |
  radclient 127.0.0.1:1812 status lab-only-secret-change-this
```



This can test whether a server responds to a Status-Server request, if configured to support it.

The official FreeRADIUS documentation describes `radclient` as a tool for sending RADIUS packets and inspecting responses. [FreeRADIUS Wiki](https://wiki.freeradius.org/config/Radclient?utm_source=chatgpt.com)[FreeRADIUS](https://www.freeradius.org/radiusd/man/radclient.html?utm_source=chatgpt.com)

### 4.9 Additional RADIUS utilities

The objective includes\:

| Utility | Purpose |
|--------|--------|
| `radiusd` | RADIUS server daemon |
| `radmin` | Administrative interface |
| `radtest` | Simple authentication test client |
| `radclient` | Flexible RADIUS packet client |
| `radlast` | Displays recent RADIUS accounting information |
| `radwho` | Displays active RADIUS users |

Not every modern distribution package includes all utilities by default.

---

## 5\. Packet analysis with tcpdump

Network hardening requires the ability to observe what actually happens on the wire.

`tcpdump` is a command-line packet capture utility using libpcap.

It is useful for\:

- Troubleshooting network connectivity.
- Investigating DNS.
- Examining DHCP exchanges.
- Checking RADIUS traffic.
- Detecting unexpected network services.
- Investigating suspicious traffic.
- Collecting evidence for later analysis.

### 5.1 Identify interfaces

```
ip link show
```



List capture interfaces\:

```
sudo tcpdump -D
```



Capture on a specific interface\:

```
sudo tcpdump -i eth0
```



Capture on all supported interfaces\:

```
sudo tcpdump -i any
```



The `any` interface can be useful for troubleshooting, although packet-link-layer details and duplicate observations may differ from capturing a single physical interface.

### 5.2 Capture DNS traffic

```
sudo tcpdump -i eth0 -nn 'udp port 53'
```



The `-nn` option prevents name and service resolution.

This is useful because name resolution can otherwise introduce extra traffic and make output less clear.

### 5.3 Capture RADIUS traffic

```
sudo tcpdump -i eth0 -nn 'udp port 1812 or udp port 1813'
```



This allows you to inspect authentication and accounting packet exchanges.

Be aware that RADIUS traffic can contain sensitive metadata and authentication-related attributes.

Capture files should be treated as sensitive security data.

### 5.4 Capture DHCPv4 traffic

```
sudo tcpdump -i eth0 -nn 'udp port 67 or udp port 68'
```



DHCPv4 normally uses\:

- UDP 67 for servers.
- UDP 68 for clients.

### 5.5 Capture IPv6 Router Advertisements

```
sudo tcpdump -i eth0 -nn 'icmp6 and ip6[40] == 134'
```



The ICMPv6 type value 134 represents Router Advertisement.

A more general capture is\:

```
sudo tcpdump -i eth0 -nn icmp6
```



The broader filter is useful during initial investigation because it includes Router Solicitation, Neighbor Solicitation, Neighbor Advertisement and other ICMPv6 messages.

### 5.6 Save captures

```
sudo tcpdump -i eth0 -nn -s 0 -w network-investigation.pcap
```



Important options\:

| Option | Meaning |
|--------|--------|
| `-i` | Interface |
| `-D` | List interfaces |
| `-nn` | Disable name and port resolution |
| `-s 0` | Capture full packet length supported by the capture mechanism |
| `-w` | Write capture to a file |
| `-r` | Read a capture file |
| `-c` | Stop after a specified number of packets |
| `-v`, `-vv`, `-vvv` | Increase protocol decoding verbosity |

Read a capture\:

```
tcpdump -nn -r network-investigation.pcap
```



### 5.7 Capture filter syntax

tcpdump uses the Berkeley Packet Filter (BPF) syntax implemented by libpcap.

Examples\:

```
host 192.0.2.10
```



```
src host 192.0.2.10
```



```
dst net 192.0.2.0/24
```



```
tcp port 443
```



```
udp port 1812
```



```
icmp6
```



Combine expressions\:

```
tcpdump -i eth0 -nn \
  'host 192.0.2.10 and (tcp port 22 or tcp port 443)'
```



A capture filter reduces the traffic recorded by the capture process.

It is not the same as a Wireshark display filter.

---

## 6\. Wireshark and tshark

Wireshark provides graphical packet analysis.

`tshark` is its command-line counterpart.

Both are useful when a capture needs protocol decoding, filtering and statistics.

### 6.1 Capture versus display filters

This distinction is frequently tested.

| Feature | Capture filter | Display filter |
|--------|--------|--------|
| When applied | Before or during capture setup | After packets are captured |
| Purpose | Reduce captured traffic | Select packets shown |
| Syntax | libpcap/BPF | Wireshark display-filter language |
| Example | `tcp port 443` | `tcp.port == 443` |
| Can be changed during analysis? | Not for an already-running capture | Yes |

For example\:

Capture filter\:

```
udp port 1812
```



Display filter\:

```
radius
```



Or\:

```
udp.port == 1812
```



Wireshark's documentation explicitly distinguishes these two filter languages. [Wireshark Wiki](https://wiki.wireshark.org/CaptureFilters?utm_source=chatgpt.com)[Wireshark](https://www.wireshark.org/docs/man-pages/wireshark-filter.html?utm_source=chatgpt.com)[Wireshark](https://www.wireshark.org/docs/wsug_html/?utm_source=chatgpt.com)

### 6.2 Useful Wireshark display filters

| Filter | Purpose |
|--------|--------|
| `dns` | DNS packets |
| `dhcp` | DHCPv4 packets, depending on dissector naming/version |
| `bootp` | DHCPv4/BOOTP traffic |
| `dhcpv6` | DHCPv6 |
| `icmpv6.type == 134` | IPv6 Router Advertisements |
| `icmpv6.type == 133` | IPv6 Router Solicitations |
| `radius` | RADIUS packets |
| `tcp.port == 443` | TCP traffic using port 443 |
| `ip.addr == 192.0.2.10` | IPv4 packets involving an address |
| `wlan` | Wireless LAN protocol traffic |

Protocol field names can vary with dissector and Wireshark version. Use the display-filter autocomplete and field reference when a filter is not recognized.

### 6.3 Command-line analysis with tshark

Read a capture file\:

```
tshark -r network-investigation.pcap
```



Apply a display filter\:

```
tshark -r network-investigation.pcap \
  -Y 'udp.port == 1812'
```



Display selected fields\:

```
tshark -r network-investigation.pcap \
  -Y 'dns' \
  -T fields \
  -e frame.time \
  -e ip.src \
  -e ip.dst \
  -e dns.qry.name
```



Capture packets with a capture filter\:

```
sudo tshark -i eth0 \
  -f 'udp port 67 or udp port 68'
```



Here `-f` specifies a capture filter.

The `-Y` option specifies a display filter.

Remember this distinction.

### 6.4 Statistics

Wireshark and tshark can generate statistics from captures.

Useful analysis areas include\:

- Protocol hierarchy.
- Conversations.
- Endpoints.
- I/O graphs.
- Expert information.
- DNS statistics.
- TCP stream analysis.

For command-line protocol hierarchy\:

```
tshark -r network-investigation.pcap -q -z io,phs
```



For conversations\:

```
tshark -r network-investigation.pcap -q -z conv,tcp
```



For DNS statistics\:

```
tshark -r network-investigation.pcap -q -z dns,tree
```



The exact available statistics depend on the installed tshark version and supported dissectors.

---

## 7\. Detecting rogue DHCP servers

DHCP automatically distributes network configuration.

This makes it a useful service, but also a potential attack vector.

An unauthorized DHCP server may provide clients with\:

- A malicious default gateway.
- An attacker-controlled DNS server.
- An incorrect subnet mask.
- Incorrect routes.
- An unauthorized domain search suffix.
- Other configuration options.

A rogue DHCP server may cause denial of service or redirect traffic through an attacker-controlled system.

The attack can be accidental as well as malicious. An incorrectly connected home router or laboratory server may unintentionally become a rogue DHCP server.

### 7.1 DHCPv4 operation

DHCPv4 commonly follows the DORA sequence\:

1. Discover.
2. Offer.
3. Request.
4. Acknowledge.

### DHCPv4 DORA exchange

**1**

**DHCPDISCOVER**

Client searches for a DHCP server.

**2**

**DHCPOFFER**

Server proposes an address and configuration.

**3**

**DHCPREQUEST**

Client requests the offered configuration.

**4**

**DHCPACK**

Server confirms the lease.

The client normally sends DHCPDISCOVER as a broadcast because it does not yet know the DHCP server.

A rogue server can respond to the same discovery.

If its offer is accepted, the client may use malicious configuration.

### 7.2 Detecting multiple DHCP offers

Capture DHCP traffic\:

```
sudo tcpdump -i eth0 -nn -vv \
  'udp port 67 or udp port 68'
```



Look for\:

- More than one DHCPOFFER for a single discovery.
- Unexpected server identifiers.
- Unexpected gateway addresses.
- Unexpected DNS servers.
- Unexpected lease duration.
- Unexpected network parameters.

A Wireshark display filter\:

```
bootp
```



Inspect the DHCP server identifier and offered options.

### 7.3 DHCP snooping

DHCP snooping is a Layer 2 switch security feature.

It distinguishes trusted and untrusted switch ports.

Typically\:

- Ports connected to authorized DHCP servers are trusted.
- Ports connected to ordinary clients are untrusted.

The switch can reject DHCP server messages arriving from untrusted ports.

DHCP snooping can also build a binding table containing\:

- MAC address.
- Assigned IP address.
- VLAN.
- Switch interface.
- Lease information.

This information can support other security mechanisms, such as Dynamic ARP Inspection and IP Source Guard.

**Important\:** DHCP snooping is generally implemented on managed switches, not by a standard Linux DHCP client.

---

## 8\. Rogue IPv6 Router Advertisements

IPv6 introduces an additional network-configuration mechanism: Router Advertisements.

A host may learn its default router and other network parameters from IPv6 Router Advertisement messages.

These messages are part of Neighbor Discovery Protocol (NDP).

An attacker or misconfigured device may send unauthorized RAs.

The consequences can include\:

- Redirecting traffic to an unauthorized router.
- Providing incorrect prefixes.
- Changing route preferences.
- Causing connectivity problems.
- Facilitating on-path attacks.

RFC 9099 provides operational security guidance for IPv6 networks and discusses both rogue RAs and rogue DHCP servers. [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9099.pdf?utm_source=chatgpt.com#page=12)

### 8.1 Router Solicitation and Router Advertisement

Two important ICMPv6 message types\:

| Message | ICMPv6 type | Purpose |
|--------|--------|--------|
| Router Solicitation | 133 | Host asks routers to advertise |
| Router Advertisement | 134 | Router advertises network configuration |
| Neighbor Solicitation | 135 | Address resolution and reachability |
| Neighbor Advertisement | 136 | Neighbor response and announcement |

A host may send an RS message to the all-routers multicast address.

A router responds with an RA containing relevant network configuration.

### 8.2 Inspect Router Advertisements

Capture ICMPv6 traffic\:

```
sudo tcpdump -i eth0 -nn -vv icmp6
```



Filter only RAs\:

```
sudo tcpdump -i eth0 -nn \
  'icmp6 and ip6[40] == 134'
```



In Wireshark\:

```
icmpv6.type == 134
```



Inspect\:

- Source IPv6 address.
- Source MAC address.
- Router lifetime.
- Prefix information.
- Route information.
- DNS-related options, if present.
- Other configuration options.

A legitimate RA source should normally be a link-local IPv6 address belonging to an authorized router.

However, simply checking the source address is not sufficient. An attacker may use a link-local address and a spoofed MAC address.

### 8.3 RA Guard

RA Guard is a Layer 2 protection mechanism.

It allows network administrators to restrict which switch ports may send Router Advertisement messages.

For example\:

- Router-facing ports are trusted to send RAs.
- Ordinary client-facing ports are not trusted to send RAs.

The switch drops unauthorized RAs received on untrusted ports.

RA Guard must be implemented carefully. RFC 9099 discusses its limitations, including situations involving multiple legitimate routers and incomplete or fragmented IPv6 packets. [rfc-editor.org](https://www.rfc-editor.org/rfc/rfc9099.pdf?utm_source=chatgpt.com#page=12)

A correctly implemented RA Guard should account for IPv6 extension headers and fragmentation rather than relying on simplistic packet matching.

### 8.4 ndpmon

The LPI objective includes `ndpmon`\.

NDPMon is designed to monitor IPv6 Neighbor Discovery messages and detect suspicious changes or announcements.

It can help identify\:

- Unexpected router advertisements.
- Unexpected neighbor announcements.
- Suspicious address-to-MAC mappings.
- Changes to network neighbor information.

It is a monitoring and detection mechanism, not a replacement for switch-level RA Guard.

For production networks, consider using switch protections and network monitoring together.

---

## 9\. Kismet — wireless monitoring

Kismet is a wireless network detector, sniffer and monitoring system.

It can identify and collect information about wireless devices and networks.

It is useful for\:

- Wireless network discovery.
- Detecting unexpected access points.
- Identifying devices.
- Observing wireless management traffic.
- Capturing wireless traffic.
- Wireless intrusion detection.

Kismet is primarily a passive monitoring tool.

The official project documentation describes Kismet as a wireless sniffer, WIDS and packet-capture tool. [Kismet](https://www.kismetwireless.net/docs/readme/intro/kismet/?utm_source=chatgpt.com)[Kismet](https://www.kismetwireless.net/docs/readme/intro/passive_capture/?utm_source=chatgpt.com)

### 9.1 Monitor mode

Raw wireless packet capture generally requires monitor mode.

Monitor mode allows a wireless interface to observe 802.11 frames rather than operating only as a normal associated client.

Check supported interface modes\:

```
iw list
```



Look for\:

```
Supported interface modes:
    * managed
    * monitor
```



Not all wireless adapters and drivers support monitor mode equally well.

### 9.2 Managed mode versus monitor mode

| Mode | Purpose |
|--------|--------|
| Managed | Normal client operation |
| Monitor | Observe wireless frames |
| AP | Operate as an access point |
| Mesh | Participate in an 802.11 mesh network |

Monitor mode is important for wireless security analysis because normal managed mode does not provide equivalent visibility into all frames.

### 9.3 Wireless channel considerations

A monitor-mode interface normally observes one channel at a time.

Channel hopping can help discover networks across multiple channels, but it reduces the time spent listening on any individual channel.

This can result in missed packets.

Capture quality depends on\:

- Adapter capabilities.
- Driver support.
- Frequency band.
- Channel width.
- Signal strength.
- Interference.
- Antenna placement.
- Capture configuration.

Kismet's documentation explains that wireless capture is more complicated than wired capture because the receiver may not observe every packet that another station can receive. [Kismet](https://www.kismetwireless.net/docs/readme/intro/passive_capture/?utm_source=chatgpt.com)[Kismet](https://www.kismetwireless.net/docs/api/wifi_scanningmode/?utm_source=chatgpt.com)

### 9.4 Kismet architecture

Kismet can run as\:

- A headless capture and monitoring service.
- A system with its web-based interface.
- A distributed monitoring environment with remote capture sources.

Its output can include packet capture data and other wireless observations.

A Kismet installation can help identify an unauthorized AP advertising an unexpected SSID or operating on an unexpected channel.

It cannot, by itself, conclusively prove that an access point is malicious. Compare observed devices with an authorized inventory.

### 9.5 Safe operational example

On a dedicated lab wireless adapter\:

```
iw dev
```



Identify the interface.

Check capabilities\:

```
iw list
```



Start Kismet according to the installed package's service or command-line configuration.

Inspect its web interface and record\:

- SSID.
- BSSID.
- Channel.
- Encryption.
- Signal level.
- Observed clients, where available.

Do not capture traffic from networks without authorization.

---

## 10\. Aircrack-ng and bettercap

The LPI objective requires awareness of these tools.

They are not substitutes for Kismet.

### 10.1 Aircrack-ng

Aircrack-ng is a suite of wireless network auditing tools.

It includes utilities for\:

- Capturing wireless traffic.
- Analyzing wireless security.
- Testing authentication and encryption configurations.
- Auditing wireless key security.

It is commonly associated with wireless penetration testing and security assessments.

It should be used only against networks for which explicit authorization exists.

For this objective, understand its purpose and how it differs from passive wireless monitoring.

### 10.2 bettercap

bettercap is a network attack and monitoring framework.

It supports network reconnaissance and security testing, including capabilities involving\:

- Network discovery.
- ARP-based network attacks.
- Network traffic manipulation.
- Wireless monitoring and testing.
- Local network reconnaissance.

It can be used in authorized penetration tests to assess exposure to on-path attacks and network impersonation.

It is not a network hardening control in itself.

Its presence in a security environment does not automatically improve security. It is a tool for assessing and demonstrating security weaknesses.

---

## 11\. Practical laboratory

The following exercises assume a disposable Linux VM and an isolated lab network.

Do not run the rogue DHCP or router-advertisement exercises on a production LAN.

### Lab A — Install packet analysis tools

On Debian/Ubuntu\:

```
sudo apt update
sudo apt install tcpdump tshark wireshark
```



Check versions\:

```
tcpdump --version
tshark --version
```



List interfaces\:

```
sudo tcpdump -D
```



### Lab B — Capture DNS traffic

Run\:

```
sudo tcpdump -i any -nn -s 0 \
  'udp port 53' \
  -w dns-lab.pcap
```



In another terminal, generate DNS queries\:

```
getent hosts example.com
```



Stop the capture and inspect\:

```
tcpdump -nn -r dns-lab.pcap
```



Then\:

```
tshark -r dns-lab.pcap -Y dns
```



Questions to answer\:

- Which system generated the query?
- What destination was used?
- Was the response successful?
- Was UDP or TCP used?

### Lab C — Compare capture and display filters

Create a capture containing multiple protocols.

Then compare\:

```
tshark -r dns-lab.pcap -Y 'dns'
```



with\:

```
tshark -r dns-lab.pcap -Y 'udp.port == 53'
```



Notice that a display filter does not modify the original capture.

Now use a capture filter in a new capture\:

```
sudo tcpdump -i any -nn \
  'udp port 53' \
  -w dns-only.pcap
```



The second capture contains only packets matching the capture filter.

### Lab D — Local FreeRADIUS authentication

Install FreeRADIUS and its utilities.

Stop the service\:

```
sudo systemctl stop freeradius
```



Configure a localhost RADIUS client and a lab test user.

Start the server in debug mode\:

```
sudo freeradius -X
```



From another terminal\:

```
radtest testuser lab-password 127.0.0.1 0 lab-only-secret-change-this
```



Observe the request and response.

Then deliberately test\:

1. An unknown username.
2. An incorrect password.
3. An incorrect shared secret.
4. A request from an undefined RADIUS client.

Record the differences between Access-Reject and a timeout.

### Lab E — Inspect DHCPv4

On an isolated client network, capture\:

```
sudo tcpdump -i eth0 -nn -vv \
  'udp port 67 or udp port 68'
```



Renew a DHCP lease on the test client.

On a systemd-networkd-managed host, a controlled link reconfiguration may be required. On NetworkManager, use the appropriate connection reload or reconnect mechanism.

Inspect\:

- DHCPDISCOVER.
- DHCPOFFER.
- DHCPREQUEST.
- DHCPACK.

Identify the DHCP server identifier and the default gateway offered.

### Lab F — Inspect IPv6 Router Advertisements

Capture\:

```
sudo tcpdump -i eth0 -nn -vv icmp6
```



Look for\:

- Router Solicitation.
- Router Advertisement.
- Source link-local address.
- Router lifetime.
- Prefix information.

In Wireshark, use\:

```
icmpv6.type == 134
```



Compare the observed router with the expected router inventory.

### Lab G — Kismet wireless discovery

Use a dedicated monitor-mode-capable adapter.

Check\:

```
iw list
```



Inspect current interfaces\:

```
iw dev
```



Start Kismet using the installed package's documented configuration.

Identify authorized and unknown access points.

Do not attempt to capture traffic from third-party networks.

---

## 12\. Troubleshooting scenarios

### Scenario 1 — FreeRADIUS does not respond

Symptoms\:

- `radtest` times out.
- FreeRADIUS service appears active.

Possible causes\:

- UDP 1812 blocked.
- RADIUS server listening on the wrong address.
- Client not defined in `clients.conf`\.
- Incorrect source address.
- Service listening on a different port.

Check\:

```
sudo ss -lunp | grep 1812
```



Check the service\:

```
sudo systemctl status freeradius
```



Run debug mode\:

```
sudo freeradius -X
```



Capture packets\:

```
sudo tcpdump -i lo -nn udp port 1812
```



A timeout is not equivalent to a failed password.

### Scenario 2 — FreeRADIUS reports an unknown client

Cause\:

The source IP address of the request does not match an allowed client definition.

Inspect\:

```
/etc/raddb/clients.conf
```



or the distribution-specific equivalent.

Check the actual packet source address\:

```
sudo tcpdump -i any -nn udp port 1812
```



The IP address configured in `clients.conf` must correspond to the address from which the RADIUS server receives the request.

### Scenario 3 — Wireshark shows no DHCP offers

Possible causes\:

- The wrong interface is being monitored.
- DHCP traffic is not present.
- A switch or VLAN boundary prevents visibility.
- The capture filter is incorrect.
- The client has not initiated a DHCP exchange.

Check\:

```
ip link
ip route
```



Capture without a restrictive filter\:

```
sudo tcpdump -i eth0 -nn -vv
```



Then apply a DHCP filter after confirming the correct interface.

### Scenario 4 — A wireless client cannot connect to WPA3

Possible causes\:

- Client does not support SAE.
- Access point is configured for WPA3-only.
- PMF compatibility problem.
- Driver or firmware limitation.
- Incorrect credentials.
- Incorrect authentication-server configuration in Enterprise mode.

Check the access-point logs and client supplicant logs.

For a Linux client using wpa\_supplicant\:

```
sudo journalctl -u wpa_supplicant
```



The actual service name may differ depending on the distribution and network-management stack.

### Scenario 5 — An unexpected IPv6 default route appears

Possible cause\:

A rogue or misconfigured router is sending RAs.

Inspect\:

```
ip -6 route
```



Capture\:

```
sudo tcpdump -i eth0 -nn -vv \
  'icmp6 and ip6[40] == 134'
```



Identify the RA source and compare it with the authorized router inventory.

Do not immediately disable IPv6. Determine whether the announcement is legitimate and then apply appropriate Layer 2 controls.

### Scenario 6 — Kismet does not capture wireless packets

Possible causes\:

- Adapter does not support monitor mode.
- Driver lacks monitor-mode support.
- Interface is being controlled by NetworkManager or another process.
- Incorrect channel configuration.
- Hardware does not support the required frequency band.
- Insufficient permissions.

Check\:

```
iw list
iw dev
```



Remember that monitor-mode support is a hardware and driver capability, not merely a software configuration setting.

---

## 13\. Key facts and terminology

| Term | Meaning |
|--------|--------|
| WPA2 | Wireless security based on IEEE 802.11i |
| WPA3 | Newer Wi-Fi security generation |
| CCMP | AES-based wireless encryption and integrity mechanism |
| SAE | Password-authenticated key exchange used by WPA3-Personal |
| PMF | Protected Management Frames |
| 802.1X | Port-based network access control |
| EAP | Extensible Authentication Protocol |
| EAP-TLS | Certificate-based EAP authentication |
| RADIUS | Centralized AAA protocol |
| AAA | Authentication, Authorization, Accounting |
| Access-Accept | RADIUS authentication success response |
| Access-Reject | RADIUS authentication failure response |
| Access-Challenge | RADIUS requests additional authentication interaction |
| DORA | DHCP Discover, Offer, Request, Acknowledge |
| DHCP snooping | Switch feature restricting unauthorized DHCP server messages |
| RA | IPv6 Router Advertisement |
| RS | IPv6 Router Solicitation |
| RA Guard | Switch protection against unauthorized RAs |
| NDP | IPv6 Neighbor Discovery Protocol |
| Kismet | Wireless monitoring and intrusion-detection tool |
| Aircrack-ng | Wireless security auditing suite |
| bettercap | Network reconnaissance and security testing framework |
| BPF | Berkeley Packet Filter |
| PCAP | Packet capture format |
| Capture filter | Limits packets recorded |
| Display filter | Limits packets shown during analysis |

### Commands to remember

```
tcpdump -D
tcpdump -i eth0 -nn
tcpdump -i eth0 -nn -w capture.pcap
tcpdump -nn -r capture.pcap
tshark -r capture.pcap
tshark -r capture.pcap -Y 'dns'
radtest
radclient
radiusd -X
radwho
radlast
radmin
iw list
iw dev
```



---

## 14. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

Which wireless security mechanism is used by WPA3-Personal?

A. TKIP

B. SAE

C. WEP

D. EAP-MD5

??? success "Reveal Answer"
    **Answer: B — SAE**

    SAE is a password-authenticated key exchange mechanism used by WPA3-Personal. It improves resistance to offline password-guessing attacks compared with traditional WPA2-Personal PSK authentication.

### Question 2

Which three entities participate in IEEE 802.1X authentication?

A. Client, DNS server, DHCP server

B. Supplicant, authenticator, authentication server

C. Router, firewall, proxy

D. Client, CA, OCSP responder

??? success "Reveal Answer"
    **Answer: B**

    The supplicant requests network access, the authenticator controls access, and the authentication server performs the authentication decision.

### Question 3

Which UDP ports are conventionally used by RADIUS authentication and accounting?

A. 53 and 54

B. 1812 and 1813

C. 443 and 444

D. 500 and 4500

??? success "Reveal Answer"
    **Answer: B**

    UDP 1812 is used for authentication and UDP 1813 for accounting. UDP 3799 is commonly used for Dynamic Authorization.

### Question 4

A RADIUS server reports that a request comes from an unknown client. What should be checked first?

A. The client's DNS search suffix.

B. The source IP address and the RADIUS client definition.

C. The client's filesystem permissions.

D. The server's default route metric.

??? success "Reveal Answer"
    **Answer: B**

    FreeRADIUS must recognize the requesting device as an authorized client. Its source address must match the configured client definition.

### Question 5

Which tcpdump filter captures DHCPv4 traffic?

A. `tcp port 67`

B. `udp port 67 or udp port 68`

C. `icmp6`

D. `tcp port 1812`

??? success "Reveal Answer"
    **Answer: B**

    DHCPv4 uses UDP ports 67 and 68.

### Question 6

What is the difference between a capture filter and a Wireshark display filter?

A. Both are identical.

B. Capture filters select packets before recording; display filters select packets shown during analysis.

C. Display filters permanently delete packets.

D. Capture filters are only available in Wireshark's GUI.

??? success "Reveal Answer"
    **Answer: B**

    Capture filters use libpcap/BPF syntax. Display filters use Wireshark's own protocol-field filtering language.

### Question 7

Which ICMPv6 message type represents a Router Advertisement?

A. 133

B. 134

C. 135

D. 136

??? success "Reveal Answer"
    **Answer: B — 134**

    Type 133 is Router Solicitation, type 134 is Router Advertisement, type 135 is Neighbor Solicitation, and type 136 is Neighbor Advertisement.

### Question 8

What is the principal purpose of DHCP snooping?

A. Encrypt DHCP messages.

B. Prevent unauthorized DHCP server messages from untrusted switch ports.

C. Replace DNS.

D. Prevent all IPv6 traffic.

??? success "Reveal Answer"
    **Answer: B**

    DHCP snooping is a Layer 2 switch feature that distinguishes trusted and untrusted ports and can block unauthorized DHCP server responses.

### Question 9

What is the purpose of RA Guard?

A. Encrypt IPv6 traffic.

B. Restrict Router Advertisement messages to authorized switch ports.

C. Disable IPv6 Neighbor Discovery.

D. Replace DHCPv6.

??? success "Reveal Answer"
    **Answer: B**

    RA Guard helps prevent unauthorized devices from advertising themselves as IPv6 routers. It must be implemented with attention to IPv6 extension headers and fragmentation.

### Question 10

Which statement about Kismet is correct?

A. It is primarily a RADIUS authentication server.

B. It is a wireless monitoring and packet-capture system.

C. It replaces the Linux routing subsystem.

D. It is a DHCP server.

??? success "Reveal Answer"
    **Answer: B**

    Kismet is a wireless monitoring and intrusion-detection tool. Raw 802.11 packet capture normally requires monitor-mode-capable hardware and driver support.

    ---

## 15\. Authoritative references

1. **LPI — LPIC-3 Security, exam 303-300, version 3.0\:** [Official exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)\. The authoritative source for the objective scope.
2. **FreeRADIUS 3.2 documentation\:** [Adding a RADIUS client](https://www.freeradius.org/documentation/freeradius-server/3.2.9/tutorials/new_client.html?utm_source=chatgpt.com) and [radclient documentation](https://wiki.freeradius.org/config/Radclient?utm_source=chatgpt.com)\.
3. **Wireshark User's Guide\:** [Wireshark documentation](https://www.wireshark.org/docs/wsug_html/?utm_source=chatgpt.com)\.
4. **Wireshark display-filter reference\:** [Display filter syntax](https://www.wireshark.org/docs/man-pages/wireshark-filter.html?utm_source=chatgpt.com)\.
5. **Kismet documentation\:** [Kismet overview](https://www.kismetwireless.net/docs/readme/intro/kismet/?utm_source=chatgpt.com) and [Passive capture](https://www.kismetwireless.net/docs/readme/intro/passive_capture/?utm_source=chatgpt.com)\.
6. **RFC 9099\:** [Operational Security Considerations for IPv6 Networks](https://www.rfc-editor.org/rfc/rfc9099.pdf?utm_source=chatgpt.com#page=12)\.
7. **tcpdump manual\:** [tcpdump(1)](https://www.tcpdump.org/manpages/tcpdump.1.html)\.
8. **IEEE 802.1X\:** [Port-Based Network Access Control](https://standards.ieee.org/standard/802_1X-2020.html)\.
9. **RFC 6614\:** [RADIUS over TLS](https://www.rfc-editor.org/rfc/rfc6614)\.

---

## Progress

**Topic 334 — Network Security**

(Completed) **334.1 — Network Hardening**

---

**Next objective**

(Next) **334.2 — Network Intrusion Detection**

**Practical checkpoint\:** Capture a DHCPv4 exchange and an IPv6 Router Advertisement on an isolated lab interface. Identify the DHCP server identifier, default gateway, RA source address and advertised prefix. Then use a Wireshark display filter to isolate the relevant packets and explain how DHCP snooping and RA Guard would prevent unauthorized network configuration.

The central operational lesson is that network hardening requires both prevention and visibility. RADIUS controls who may join the network, wireless security protects the radio link, and packet analysis helps establish what actually happened when those controls fail.
