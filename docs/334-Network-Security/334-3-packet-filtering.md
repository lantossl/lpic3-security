# 334.3 — Packet Filtering

(Official LPI objective) (Weight: 5) (Exam 303-300 · Version 3.0)

**Topic 334: Network Security**

Today's lesson covers the third objective of Topic 334, following 334.1 Network Hardening and 334.2 Network Intrusion Detection.

Packet filtering is one of the most important practical security capabilities of a Linux system administrator. It requires understanding not only firewall rules but also kernel packet-processing paths, connection tracking, NAT, routing, IPv4/IPv6 differences and the interaction between multiple firewall management systems.

The official LPI syllabus specifies the following knowledge areas for 334.3\:

1. Common firewall architectures, including DMZ.
2. iptables and ip6tables, including standard modules, tests and targets.
3. IPv4 and IPv6 packet filtering.
4. Connection tracking and NAT.
5. IP sets and their use in netfilter rules.
6. Awareness of nftables and nft.
7. Awareness of ebtables.
8. Awareness of conntrackd.

The official utility list includes\:

- `iptables`
- `ip6tables`
- `iptables-save`
- `iptables-restore`
- `ip6tables-save`
- `ip6tables-restore`
- `ipset`

These are the authoritative examination boundaries. [LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com)[Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)

An important distinction throughout this lesson: iptables is explicitly examinable, even though nftables is the modern native Linux packet-filtering framework. You need to understand both.

---

## 1\. Learning objectives

By the end of this lesson, you should be able to\:

- Explain the Linux Netfilter architecture and packet-processing hooks.
- Distinguish the `filter`, `nat`, `mangle`, `raw` and `security` tables.
- Explain the difference between INPUT, OUTPUT and FORWARD chains.
- Design a stateful firewall with a default-deny policy.
- Configure IPv4 and IPv6 filtering independently.
- Understand iptables rule matching, targets and extensions.
- Implement connection tracking using `conntrack`\.
- Explain NEW, ESTABLISHED, RELATED, INVALID and UNTRACKED states.
- Implement SNAT, DNAT, masquerading and port forwarding.
- Configure and use IP sets.
- Save, restore and validate firewall rules.
- Explain nftables, ebtables and conntrackd.
- Troubleshoot routing, filtering, NAT and connection-tracking problems.

---

## 2\. Firewall architecture

A firewall is not simply a list of permitted ports.

It is a security boundary that controls communication between different trust zones.

A useful enterprise architecture separates networks according to their security requirements.

### 2.1 Typical network segmentation

Consider an organization with three principal network zones\:

- Internal network.
- DMZ.
- External network.

**Internet / Untrusted network**

External clients and networks

### Perimeter firewall

**DMZ**

Public web servers, reverse proxies, mail gateways

**Internal network**

Databases, identity services, management systems

Separate interfaces, routing policies and filtering rules

**Internal services**

Restricted application and data services

The important security principle is that a compromised DMZ server must not automatically provide access to the internal network.

For example, a public web server may need to communicate with a database server, but only on the required database port and only in the required direction.

A firewall architecture should enforce this explicitly.

### 2.2 Firewall placement

There are several common deployment models.

| Architecture | Characteristics |
|--------|--------|
| Host-based firewall | Filtering on each Linux server |
| Perimeter firewall | Controls communication between external and internal networks |
| Three-legged firewall | Separate external, DMZ and internal interfaces |
| Distributed firewall | Multiple firewalls enforcing policies across different network segments |
| Transparent firewall | Filters bridged traffic without requiring normal IP routing |

A host-based firewall remains useful even when a perimeter firewall exists.

The two provide different security boundaries.

For example, if an attacker compromises another server inside the same internal VLAN, a perimeter firewall might never inspect that communication. Host-based filtering can still restrict it.

---

## 3\. Netfilter architecture

The Linux kernel provides packet-filtering functionality through Netfilter.

iptables is a user-space administration interface for configuring parts of this functionality.

The distinction is important\:

- Netfilter is the kernel framework.
- iptables is a traditional rule-management interface.
- nftables is the newer native packet-filtering subsystem and interface.

Netfilter processes packets at specific points in the networking stack called hooks.

### 3.1 The five principal hooks

The five commonly encountered IPv4/IPv6 hooks are\:

| Hook | Purpose |
|--------|--------|
| PREROUTING | Incoming packets before routing decision |
| INPUT | Packets destined for the local system |
| FORWARD | Packets routed through the system |
| OUTPUT | Packets generated locally |
| POSTROUTING | Packets after routing, before transmission |

These hooks are fundamental to understanding firewall behavior.

#### Incoming packet

A packet arriving on an interface generally follows\:

```
Network interface
       |
       v
  PREROUTING
       |
       v
  Routing decision
       |
       +------ Local destination ------+
       |                               |
       v                               v
     INPUT                         Local socket

       +------ Routed destination -----+
                       |
                       v
                    FORWARD
                       |
                       v
                  POSTROUTING
                       |
                       v
                 Output interface
```



#### Locally generated packet

A packet generated by a local process follows\:

```
Local process
      |
      v
   OUTPUT
      |
      v
 Routing decision
      |
      v
 POSTROUTING
      |
      v
Network interface
```



This explains why a firewall rule in INPUT does not control packets being forwarded through the host.

Likewise, a FORWARD rule does not control ordinary incoming SSH connections to the firewall itself.

### 3.2 The five traditional iptables tables

The traditional iptables framework provides five principal tables.

| Table | Primary purpose |
|--------|--------|
| filter | Packet acceptance and rejection |
| nat | Network address translation |
| mangle | Packet and header modification |
| raw | Connection-tracking exemptions and early processing |
| security | Mandatory access-control-related packet handling |

The tables are not separate firewalls. They are different processing facilities attached to the Netfilter hooks.

#### filter

The default table.

It provides the usual built-in chains\:

- INPUT
- FORWARD
- OUTPUT

Example\:

```
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
```



#### nat

Used for address translation.

Typical chains\:

- PREROUTING
- INPUT
- OUTPUT
- POSTROUTING

The NAT table is consulted primarily when a new connection is established. Connection tracking maintains the translation for subsequent packets.

#### mangle

Used for packet modifications, such as\:

- Changing packet marks.
- Modifying Type of Service or DSCP-related fields.
- Manipulating TTL.
- Supporting policy-routing designs.

#### raw

Used for operations before normal connection tracking.

The NOTRACK target is a historical example.

#### security

Used for mandatory access-control-related packet processing, including SELinux-related packet security markings.

The security table is processed after the filter table in the traditional iptables framework.

The official iptables manual describes these tables and their chain functions. [Arch manual pages](https://man.archlinux.org/man/iptables.8?utm_source=chatgpt.com)[Linux manual page](https://man7.org/linux/man-pages/man8/ip6tables.8.html?utm_source=chatgpt.com)

---

## 4\. iptables fundamentals

iptables manages rules in chains.

Each rule contains\:

1. Matching conditions.
2. An action or target.

For example\:

```
iptables -A INPUT \
    -p tcp \
    -s 192.0.2.10 \
    --dport 22 \
    -j ACCEPT
```



This rule accepts TCP packets originating from `192.0.2.10` and destined for local TCP port 22.

The address is from the documentation-only IPv4 range.

### 4.1 Common command options

| Option | Meaning |
|--------|--------|
| `-A` | Append rule |
| `-I` | Insert rule |
| `-D` | Delete rule |
| `-R` | Replace rule |
| `-L` | List rules |
| `-F` | Flush rules |
| `-N` | Create chain |
| `-X` | Delete user-defined chain |
| `-P` | Set built-in chain policy |
| `-Z` | Zero counters |
| `-t` | Select table |
| `-p` | Match protocol |
| `-s` | Match source address |
| `-d` | Match destination address |
| `-i` | Match input interface |
| `-o` | Match output interface |
| `-j` | Jump to target |

Examples\:

```
iptables -L -n -v
```



List rules with counters and without reverse DNS resolution.

```
iptables -t nat -L -n -v
```



Display NAT rules.

```
iptables -S
```



Display rules in a command-oriented format.

```
iptables -Z
```



Reset counters.

### 4.2 Rule evaluation order

iptables evaluates rules in order.

Consider\:

```
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp -j DROP
```



The first rule accepts SSH.

The second drops other TCP traffic.

If the rules are reversed, the second rule drops all TCP traffic before the SSH rule is reached.

This is why rule ordering matters.

A matching rule can\:

- Accept a packet.
- Drop it.
- Reject it.
- Jump to another chain.
- Return to the calling chain.
- Continue processing, depending on the target.

### 4.3 Built-in policies

The three filter table chains normally have these default policies\:

- INPUT
- FORWARD
- OUTPUT

For example\:

```
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT
```



This represents a default-deny inbound and forwarding policy.

However, setting a policy to DROP before installing the required ACCEPT rules can immediately disconnect a remote administrator.

Always prepare and validate the ruleset before applying a restrictive policy remotely.

---

## 5\. Standard matches and extensions

The LPI objective explicitly expects knowledge of standard modules, tests and targets.

iptables extensions provide additional matching and packet-processing capabilities.

### 5.1 Protocol and port matching

TCP\:

```
iptables -A INPUT -p tcp --dport 443 -j ACCEPT
```



UDP\:

```
iptables -A INPUT -p udp --dport 53 -j ACCEPT
```



ICMP\:

```
iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT
```



Multiple ports\:

```
iptables -A INPUT \
    -p tcp \
    -m multiport \
    --dports 22,80,443 \
    -j ACCEPT
```



The `multiport` extension allows matching multiple non-consecutive ports.

### 5.2 Interface matching

Allow SSH only through a management interface\:

```
iptables -A INPUT \
    -i eth1 \
    -p tcp \
    --dport 22 \
    -j ACCEPT
```



This is useful in systems with separate management and production interfaces.

### 5.3 Address-range matching

The `iprange` module supports matching ranges of IPv4 addresses.

Example\:

```
iptables -A INPUT \
    -m iprange \
    --src-range 192.0.2.10-192.0.2.20 \
    -j ACCEPT
```



### 5.4 TCP flags

The TCP match extension can inspect TCP flags.

Example\:

```
iptables -A INPUT \
    -p tcp \
    --tcp-flags SYN,ACK SYN \
    -j ACCEPT
```



This matches packets with SYN set and ACK clear.

TCP flags include\:

- SYN
- ACK
- FIN
- RST
- PSH
- URG
- ECE
- CWR

A SYN packet commonly initiates a TCP connection.

Do not mistake this match for a complete connection-security policy. Stateful connection tracking is generally more appropriate for determining connection state.

### 5.5 Rate limiting

The `limit` module implements token-bucket rate limiting.

Example\:

```
iptables -A INPUT \
    -p icmp \
    --icmp-type echo-request \
    -m limit \
    --limit 5/second \
    --limit-burst 10 \
    -j ACCEPT
```



This allows a burst of packets and then limits the sustained matching rate.

It is useful for controlling some classes of traffic but is not a comprehensive DDoS mitigation mechanism.

### 5.6 Recent module

The `recent` extension maintains information about recently observed source addresses.

Example\:

```
iptables -A INPUT \
    -p tcp \
    --dport 22 \
    -m recent \
    --name SSH \
    --set
```



This records a matching source address in a named recent list.

Subsequent rules can inspect the list\:

```
iptables -A INPUT \
    -p tcp \
    --dport 22 \
    -m recent \
    --name SSH \
    --update \
    --seconds 60 \
    --hitcount 10 \
    -j DROP
```



This can implement simple rate-based restrictions.

For production authentication protection, combine network controls with application-level protections such as SSH authentication restrictions and rate-limiting systems.

---

## 6\. Targets

A target defines what happens when a rule matches.

Important targets include\:

| Target | Function |
|--------|--------|
| ACCEPT | Accept packet |
| DROP | Silently discard packet |
| REJECT | Discard and send an error response |
| RETURN | Return from a user-defined chain |
| LOG | Log a matching packet |
| SNAT | Translate source address |
| DNAT | Translate destination address |
| MASQUERADE | Dynamic source NAT |
| MARK | Set packet mark |
| CONNMARK | Save or restore connection marks |
| NOTRACK | Exclude packets from normal connection tracking |

#### DROP versus REJECT

DROP silently discards a packet.

REJECT sends an appropriate error response.

For example\:

```
iptables -A INPUT -p tcp --dport 23 -j DROP
```



or\:

```
iptables -A INPUT -p tcp --dport 23 -j REJECT --reject-with tcp-reset
```



The choice depends on the security architecture.

DROP can make service discovery slower because the sender waits for a timeout.

REJECT gives a quicker response but reveals that the destination is actively rejecting traffic.

---

## 7\. Stateful filtering and connection tracking

(High-priority examination area)

Stateless filtering evaluates packets individually.

Stateful filtering uses information about communication flows.

Linux provides connection tracking through the Netfilter connection-tracking subsystem, commonly called conntrack.

It maintains information about network connections.

This is fundamental to stateful firewalling and NAT.

### 7.1 Connection states

The most important iptables conntrack states are\:

| State | Meaning |
|--------|--------|
| NEW | Packet is starting a connection or otherwise matches the NEW state |
| ESTABLISHED | Packet belongs to a connection for which traffic has been seen in both directions |
| RELATED | Packet is associated with an existing connection |
| INVALID | Packet cannot be associated with a valid tracked connection |
| UNTRACKED | Packet has been explicitly excluded from connection tracking |

A subtle point: NEW does not simply mean that the first packet of every TCP connection has SYN set. It is a connection-tracking classification, not a direct TCP flag test.

### 7.2 Typical stateful firewall rule

A common rule is\:

```
iptables -A INPUT \
    -m conntrack \
    --ctstate ESTABLISHED,RELATED \
    -j ACCEPT
```



This accepts packets belonging to established or related connections.

Then permit new inbound SSH connections\:

```
iptables -A INPUT \
    -p tcp \
    --dport 22 \
    -m conntrack \
    --ctstate NEW \
    -j ACCEPT
```



Drop invalid packets\:

```
iptables -A INPUT \
    -m conntrack \
    --ctstate INVALID \
    -j DROP
```



These rules form the foundation of many stateful firewall policies.

### 7.3 Why RELATED matters

Some protocols establish additional connections as part of an existing communication.

For example, traditional FTP can create separate data connections.

Connection-tracking helpers can recognize related flows and classify them as RELATED.

However, automatic helper assignment is restricted in modern kernels and should not be assumed.

Explicit helper assignment is generally preferable where required.

For example, the `CT` target can assign a helper in the raw table.

This is relevant because blindly enabling legacy protocol helpers can introduce security risks.

### 7.4 Inspect connection tracking

The `conntrack` utility is useful for operational troubleshooting.

Examples\:

```
sudo conntrack -L
```



List tracked connections.

```
sudo conntrack -L -p tcp
```



List TCP connections.

```
sudo conntrack -S
```



Display connection-tracking statistics.

The kernel maintains a finite connection-tracking table.

Inspect its current usage\:

```
cat /proc/sys/net/netfilter/nf_conntrack_count
```



Maximum entries\:

```
cat /proc/sys/net/netfilter/nf_conntrack_max
```



If the table becomes full, new connections may fail to be tracked.

This can cause apparently unrelated network failures.

---

## 8\. Network Address Translation

NAT modifies packet addresses and sometimes ports.

The two main forms are\:

- SNAT — Source Network Address Translation.
- DNAT — Destination Network Address Translation.

### 8.1 SNAT

SNAT changes the source IP address of outgoing packets.

Example\:

An internal server\:

```
192.168.10.10
```



communicates with an external server.

The firewall changes the source address to\:

```
198.51.100.10
```



This is commonly implemented in POSTROUTING.

```
iptables -t nat -A POSTROUTING \
    -s 192.168.10.0/24 \
    -o eth0 \
    -j SNAT \
    --to-source 198.51.100.10
```



The address `198.51.100.10` is documentation-only.

SNAT is appropriate when the translated public address is known and relatively static.

### 8.2 MASQUERADE

MASQUERADE is a specialized form of source NAT designed for dynamically assigned interface addresses.

Example\:

```
iptables -t nat -A POSTROUTING \
    -s 192.168.10.0/24 \
    -o eth0 \
    -j MASQUERADE
```



Typical use cases\:

- Home routers.
- Dynamic ISP connections.
- Mobile networks.
- VPN gateways.

Compared with explicit SNAT, MASQUERADE determines the outgoing interface address dynamically.

### 8.3 DNAT

DNAT changes the destination address.

Suppose an external client connects to\:

```
198.51.100.10:443
```



The firewall forwards the connection to\:

```
192.168.20.10:8443
```



Example\:

```
iptables -t nat -A PREROUTING \
    -i eth0 \
    -p tcp \
    --dport 443 \
    -j DNAT \
    --to-destination 192.168.20.10:8443
```



However, DNAT alone does not permit the forwarded traffic.

You also need appropriate forwarding rules.

```
iptables -A FORWARD \
    -i eth0 \
    -o eth1 \
    -p tcp \
    -d 192.168.20.10 \
    --dport 8443 \
    -m conntrack \
    --ctstate NEW,ESTABLISHED \
    -j ACCEPT
```



And a return-traffic rule\:

```
iptables -A FORWARD \
    -i eth1 \
    -o eth0 \
    -m conntrack \
    --ctstate ESTABLISHED,RELATED \
    -j ACCEPT
```



The return path must traverse the same appropriate NAT/connection-tracking state, or the topology must otherwise ensure symmetric handling.

### 8.4 Enable IP forwarding

A Linux host must be configured to route packets.

Temporarily enable IPv4 forwarding\:

```
sysctl -w net.ipv4.ip_forward=1
```



Persistently\:

```
# /etc/sysctl.d/90-router.conf
net.ipv4.ip_forward = 1
```



Apply\:

```
sysctl --system
```



IPv6 forwarding uses\:

```
net.ipv6.conf.all.forwarding = 1
```



Do not confuse IPv4 NAT with IPv6 routing.

IPv6 networks normally use routed prefixes rather than NAT as a basic requirement for Internet access.

---

## 9\. IPv6 filtering with ip6tables

The LPI objective explicitly includes IPv4 and IPv6 packet filtering.

This is important because a firewall that protects only IPv4 can leave IPv6 services exposed.

The traditional tools are\:

```
iptables
ip6tables
```



Their syntax is largely similar, but the address families and available matches differ.

For example, allow IPv6 SSH\:

```
ip6tables -A INPUT \
    -p tcp \
    --dport 22 \
    -j ACCEPT
```



Allow established and related traffic\:

```
ip6tables -A INPUT \
    -m conntrack \
    --ctstate ESTABLISHED,RELATED \
    -j ACCEPT
```



Inspect rules\:

```
ip6tables -L -n -v
```



### 9.1 ICMPv6 is essential

A common operational mistake is to block all ICMPv6 traffic.

ICMPv6 is required for important network functions, including\:

- Neighbor Discovery.
- Router Advertisements.
- Packet Too Big messages.
- Destination Unreachable messages.
- Echo requests and replies.

IPv6 Path MTU Discovery depends on ICMPv6 Packet Too Big messages.

Blocking them can cause connections to establish successfully but fail when larger packets are transmitted.

IPv6 firewalls must therefore permit the ICMPv6 messages required by the network architecture.

Do not blindly copy IPv4 ICMP policies into IPv6.

### 9.2 IPv6 and NAT

IPv6 normally uses globally routable addresses and stateful filtering rather than IPv4-style NAT.

The absence of NAT does not mean the absence of security.

A correct IPv6 firewall should\:

- Permit required inbound services.
- Permit established return traffic.
- Permit essential ICMPv6.
- Restrict unsolicited inbound connections.
- Account for router advertisements and neighbor discovery.
- Apply consistent policies to all interfaces.

---

## 10\. IP sets

IP sets provide efficient management of groups of network addresses and related values.

Instead of creating hundreds or thousands of individual firewall rules, you can maintain a kernel-level set and match packets against it.

The official LPI syllabus specifically includes ipset.

### 10.1 Create a set

Create a set containing IPv4 addresses\:

```
ipset create blocked_hosts hash:ip
```



Add addresses\:

```
ipset add blocked_hosts 192.0.2.10
ipset add blocked_hosts 192.0.2.20
```



List\:

```
ipset list blocked_hosts
```



### 10.2 Match an IP set in iptables

```
iptables -A INPUT \
    -m set \
    --match-set blocked_hosts src \
    -j DROP
```



This drops incoming packets whose source address is in the set.

The `src` argument specifies that the source address is matched.

For destination matching\:

```
iptables -A OUTPUT \
    -m set \
    --match-set blocked_hosts dst \
    -j DROP
```



### 10.3 Common set types

| Set type | Purpose |
|--------|--------|
| `hash:ip` | Individual IP addresses |
| `hash:net` | Network prefixes |
| `hash:ip,port` | Address and port combinations |
| `hash:net,port` | Network and port combinations |
| `bitmap:port` | Port ranges |

Example\:

```
ipset create blocked_networks hash:net
ipset add blocked_networks 192.0.2.0/24
```



### 10.4 Persistent IP sets

Save\:

```
ipset save > /etc/ipset.conf
```



Restore\:

```
ipset restore < /etc/ipset.conf
```



The exact persistence mechanism depends on the distribution and firewall management framework.

An IP set can be updated independently of the rules that reference it.

This is especially useful for dynamic blocklists.

#### Security advantage

Suppose you need to block 50,000 malicious addresses.

Creating 50,000 individual iptables rules is inefficient and difficult to maintain.

An IP set allows a single rule to reference a large collection.

This is a central reason for using ipset.

---

## 11\. Saving and restoring firewall configurations

The LPI syllabus explicitly includes\:

```
iptables-save
iptables-restore
ip6tables-save
ip6tables-restore
```



These tools are important for persistent firewall configuration.

### 11.1 Save IPv4 rules

```
iptables-save > /etc/iptables/rules.v4
```



### 11.2 Restore IPv4 rules

```
iptables-restore < /etc/iptables/rules.v4
```



### 11.3 Save IPv6 rules

```
ip6tables-save > /etc/iptables/rules.v6
```



### 11.4 Restore IPv6 rules

```
ip6tables-restore < /etc/iptables/rules.v6
```



Unlike manually executing hundreds of individual commands, restore processes a ruleset from a file.

This is useful for controlled configuration deployment.

However, a ruleset restore does not automatically make the configuration persistent across reboot. A service or system startup mechanism must load the files.

Distribution differences matter\:

- Debian commonly uses `iptables-persistent` and `netfilter-persistent`\.
- RHEL-family systems commonly use firewalld.
- Modern systems may use native nftables.
- Container platforms may manage their own firewall rules.

Avoid mixing independent firewall managers without understanding their ownership and ordering.

---

## 12\. nftables — modern packet filtering



**nftables**

nftables is the modern native Linux packet-filtering framework.

Its user-space administration command is\:

```
nft
```



It replaces the traditional iptables, ip6tables, arptables and ebtables administration model with a unified ruleset architecture.

The LPI objective requires awareness of nftables and nft, rather than advanced configuration expertise.

Nevertheless, understanding its basic structure is essential for current Linux administration.

### 12.1 Basic nftables structure

nftables organizes configuration into\:

- Families.
- Tables.
- Chains.
- Rules.
- Sets.
- Maps.

A table is a logical container for chains and related objects.

A base chain attaches to a Netfilter hook.

For example\:

```
table inet filter {
    chain input {
        type filter hook input priority 0;
        policy drop;

        ct state established,related accept
        iif lo accept
        tcp dport 22 accept
    }
}
```



The `inet` family allows a single ruleset to handle both IPv4 and IPv6.

This is one of the major differences from traditional separate iptables and ip6tables rule management.

### 12.2 Inspect nftables

```
nft list ruleset
```



Check syntax without applying\:

```
nft -c -f /etc/nftables.conf
```



Apply a ruleset\:

```
nft -f /etc/nftables.conf
```



Flush rules\:

```
nft flush ruleset
```



Be extremely careful with the last command on production systems.

### 12.3 iptables-nft versus iptables-legacy

This is a particularly important modern operational distinction.

On some distributions, the command\:

```
iptables
```



does not use the historical iptables kernel interface.

It may instead use the nftables backend.

Check\:

```
iptables -V
```



You might see\:

```
iptables v1.8.x (nf_tables)
```



This means iptables commands are using the nftables kernel API through the compatibility layer.

Alternatively\:

```
iptables v1.8.x (legacy)
```



indicates the legacy backend.

The Debian documentation describes this compatibility mechanism and the `iptables-nft` and `iptables-legacy` alternatives. [Debian Manpages](https://manpages.debian.org/bookworm/iptables/iptables-nft-restore.8.en.html?utm_source=chatgpt.com)[Debian Manpages](https://manpages.debian.org/bookworm/iptables/iptables-nft.8.en.html?utm_source=chatgpt.com)

**Important\:** Do not manage the same firewall independently through both native nftables and iptables without understanding how their rules interact.

A ruleset can contain rules installed by multiple tools, and flushing one ruleset does not necessarily remove everything installed through another backend.

---

## 13\. ebtables and bridge filtering

ebtables is used for Ethernet frame filtering in Linux bridge environments.

Unlike iptables, which primarily operates on IP packets, ebtables operates at Layer 2.

This is relevant for\:

- Linux bridges.
- Virtual machine networking.
- Bridged container networks.
- MAC-address-based filtering.

For example, a bridge can filter frames based on\:

- Source MAC address.
- Destination MAC address.
- Ethernet protocol.
- VLAN information.

The modern nftables framework also supports bridge-family filtering.

The LPI objective requires awareness of ebtables, not detailed mastery.

A key distinction\:

- iptables: IP packet filtering.
- ebtables: Ethernet frame filtering.
- nftables: Unified framework supporting multiple protocol families, including bridge.

---

## 14\. conntrackd

conntrackd is a connection-tracking synchronization daemon.

It is useful in high-availability firewall architectures.

Consider two Linux firewalls\:

- Firewall A is active.
- Firewall B is standby.

If Firewall A fails, Firewall B may take over.

Without connection-state synchronization, existing connections may be disrupted because the standby firewall does not know about the active firewall's tracked connections.

conntrackd can synchronize connection-tracking state between systems.

Typical purposes include\:

- High-availability firewall clusters.
- State synchronization.
- Connection continuity during failover.
- Replication of connection-tracking information.

It is not the same as the kernel connection-tracking subsystem itself.

The distinction is\:

| Component | Purpose |
|--------|--------|
| conntrack | Kernel connection-tracking functionality and userspace inspection |
| conntrackd | Synchronization of connection state between systems |

---

## 15\. Practical laboratory

(Recommended hands-on exercises)

Use an isolated virtual network.

Suggested topology\:

**External VM**

192.0.2.10

**Internal VM**

192.168.20.10

**Linux firewall VM**

eth0: 192.0.2.1

eth1: 192.168.20.1

Use isolated virtual networks and documentation/test addresses as appropriate. Do not connect this topology directly to production.

### Lab A — Inspect the Netfilter environment

On the firewall VM\:

```
iptables -V
ip6tables -V
nft --version
```



Inspect existing rules\:

```
iptables-save
ip6tables-save
nft list ruleset
```



Check kernel forwarding\:

```
sysctl net.ipv4.ip_forward
sysctl net.ipv6.conf.all.forwarding
```



Identify whether your system uses iptables-legacy or iptables-nft.

Record the results.

### Lab B — Implement a basic stateful firewall

First, save the existing configuration\:

```
iptables-save > /root/iptables.before
```



For this lab, allow SSH from the management network and established traffic.

Example\:

```
iptables -N LAB_INPUT
iptables -A LAB_INPUT \
    -m conntrack \
    --ctstate ESTABLISHED,RELATED \
    -j ACCEPT

iptables -A LAB_INPUT \
    -i lo \
    -j ACCEPT

iptables -A LAB_INPUT \
    -p tcp \
    --dport 22 \
    -m conntrack \
    --ctstate NEW \
    -j ACCEPT

iptables -A LAB_INPUT -j DROP
```



Attach the custom chain\:

```
iptables -I INPUT 1 -j LAB_INPUT
```



This is an instructional ruleset, not a complete production policy. It assumes the management SSH path is permitted and that no other required services need access.

Inspect counters\:

```
iptables -L -n -v
```



Generate traffic and observe which rules match.

Restore your original state when finished\:

```
iptables-restore < /root/iptables.before
```



### Lab C — Implement NAT

Enable forwarding\:

```
sysctl -w net.ipv4.ip_forward=1
```



Configure masquerading\:

```
iptables -t nat -A POSTROUTING \
    -s 192.168.20.0/24 \
    -o eth0 \
    -j MASQUERADE
```



Allow forwarding\:

```
iptables -A FORWARD \
    -i eth1 \
    -o eth0 \
    -m conntrack \
    --ctstate NEW,ESTABLISHED,RELATED \
    -j ACCEPT

iptables -A FORWARD \
    -i eth0 \
    -o eth1 \
    -m conntrack \
    --ctstate ESTABLISHED,RELATED \
    -j ACCEPT
```



Test connectivity from the internal VM.

Inspect NAT counters\:

```
iptables -t nat -L -n -v
```



Inspect connection tracking\:

```
conntrack -L
```



### Lab D — IP sets

Create an IP set\:

```
ipset create lab_block hash:ip
```



Add an address\:

```
ipset add lab_block 192.0.2.10
```



Create a firewall rule\:

```
iptables -I INPUT \
    -m set \
    --match-set lab_block src \
    -j DROP
```



Verify\:

```
ipset list
iptables -L INPUT -n -v
```



Remove the test entry\:

```
iptables -D INPUT 1
ipset destroy lab_block
```



Ensure you remove the correct test rule rather than deleting an unrelated production rule.

### Lab E — nftables

Create a test file\:

```
table inet labfilter {
    chain input {
        type filter hook input priority 0;
        policy accept;

        ct state invalid drop
        ct state established,related accept
        iifname "lo" accept
    }
}
```



Save it as\:

```
lab.nft
```



Validate\:

```
nft -c -f lab.nft
```



Apply only inside the isolated lab\:

```
nft -f lab.nft
```



Inspect\:

```
nft list ruleset
```



The policy is deliberately permissive so the exercise does not accidentally lock you out.

---

## 16\. Troubleshooting scenarios

### Scenario 1 — SSH becomes unavailable after enabling the firewall

Possible causes\:

- INPUT policy set to DROP.
- SSH ACCEPT rule missing.
- Rule ordering incorrect.
- Incorrect source address.
- Incorrect interface.
- Existing SSH connection was not permitted as ESTABLISHED.
- Firewall configuration applied to the wrong address family.

Investigation\:

```
iptables -L INPUT -n -v --line-numbers
```



Check the actual SSH listening socket\:

```
ss -lntp
```



Check interface addresses\:

```
ip -br addr
```



Use console access or a hypervisor console for recovery rather than repeatedly changing rules remotely.

### Scenario 2 — Internal hosts cannot access the Internet

Check\:

1. IP forwarding.
2. FORWARD chain rules.
3. NAT configuration.
4. Routing table.
5. DNS configuration.
6. Connection-tracking state.

Commands\:

```
sysctl net.ipv4.ip_forward
```



```
ip route
```



```
iptables -t nat -L -n -v
```



```
iptables -L FORWARD -n -v
```



```
conntrack -S
```



Remember: MASQUERADE does not automatically enable forwarding.

### Scenario 3 — DNAT works, but the application server never responds

Possible causes\:

- Missing FORWARD acceptance.
- Internal server's default gateway is incorrect.
- Firewall blocks the return path.
- Application is listening only on localhost.
- Another NAT device creates asymmetric routing.

Check\:

```
ss -lntp
```



On the firewall\:

```
tcpdump -ni eth1 host 192.168.20.10
```



Observe whether the request reaches the internal server and whether a reply returns.

### Scenario 4 — IPv4 works but IPv6 is exposed

Possible causes\:

- Only iptables was configured.
- ip6tables has an ACCEPT policy.
- nftables contains a separate IPv6 rule set.
- A service listens on an IPv6 wildcard address.

Check\:

```
ip6tables -L -n -v
```



```
ss -lntp
```



```
nft list ruleset
```



Never assume IPv6 is disabled simply because IPv4 is protected.

### Scenario 5 — Connections fail intermittently under high load

Possible causes\:

- Conntrack table exhaustion.
- Packet loss.
- Excessive connection creation.
- Inadequate memory.
- Firewall rule-processing overhead.

Check\:

```
cat /proc/sys/net/netfilter/nf_conntrack_count
cat /proc/sys/net/netfilter/nf_conntrack_max
```



```
conntrack -S
```



Do not simply increase the maximum table size without checking available memory and workload characteristics.

### Scenario 6 — iptables rules disappear after reboot

Possible causes\:

- Rules were never persisted.
- Persistence service is disabled.
- A different firewall manager overwrites them.
- iptables-legacy and iptables-nft backends are confused.
- Container software modifies the ruleset.

Check\:

```
systemctl status netfilter-persistent
```



```
iptables -V
```



```
nft list ruleset
```



Identify which component owns the firewall configuration before changing persistence.

---

## 17\. Key facts and terminology to memorize

| Term | Essential meaning |
|--------|--------|
| Netfilter | Linux kernel packet-processing framework |
| iptables | Traditional firewall administration tool |
| nftables | Modern native Linux packet-filtering framework |
| INPUT | Packets destined for the local host |
| OUTPUT | Packets generated by local processes |
| FORWARD | Packets routed through the host |
| PREROUTING | Incoming packets before routing |
| POSTROUTING | Packets after routing |
| SNAT | Changes source address |
| DNAT | Changes destination address |
| MASQUERADE | Dynamic source NAT |
| Conntrack | Tracks network connections |
| NEW | New connection-tracking state |
| ESTABLISHED | Existing bidirectional connection |
| RELATED | Associated connection |
| INVALID | Invalid tracked packet |
| UNTRACKED | Excluded from tracking |
| ipset | Kernel-level collections for matching |
| ebtables | Ethernet bridge frame filtering |
| conntrackd | Connection-state synchronization |
| DMZ | Network segment for externally accessible services |

### Particularly important distinctions

1. INPUT and FORWARD are not interchangeable.
2. PREROUTING occurs before routing decisions.
3. POSTROUTING occurs after routing decisions.
4. DNAT commonly belongs in PREROUTING.
5. SNAT and MASQUERADE commonly belong in POSTROUTING.
6. Connection tracking makes stateful firewalling possible.
7. NAT does not replace firewall filtering.
8. IPv4 and IPv6 require appropriate policies.
9. ICMPv6 is essential for normal IPv6 operation.
10. IP sets allow efficient matching against large collections.
11. nftables is the modern native framework.
12. conntrackd synchronizes connection state between firewall systems.

---

## 18\. Exam-style questions

Try answering these before reading the explanations.

**Knowledge check** (/10 answered)

---

## 19\. Authoritative references

These references are useful both for examination preparation and for real-world implementation.

**LPI syllabus**

- [Official LPIC-3 Security 303-300 objectives, version 3.0](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com) — authoritative examination scope.
- [LPI Wiki — LPIC-303 Objectives V3.0](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com) — detailed objective descriptions and utility lists.

**Netfilter and iptables**

- [iptables manual](https://man.archlinux.org/man/iptables.8?utm_source=chatgpt.com) — tables, chains, commands and rule syntax.
- [iptables-extensions manual](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html?utm_source=chatgpt.com) — connection tracking and matching extensions.
- [ip6tables manual](https://man7.org/linux/man-pages/man8/ip6tables.8.html?utm_source=chatgpt.com) — IPv6 filtering.

**nftables and migration**

- [nftables manual](https://manpages.debian.org/bookworm/nftables/nftables.8.en.html?utm_source=chatgpt.com) — native tables, chains, hooks and NAT.
- [Debian xtables-nft documentation](https://manpages.debian.org/bookworm/iptables/iptables-nft-restore.8.en.html?utm_source=chatgpt.com) — legacy compatibility backend.
- [Red Hat nftables administration documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/getting-started-with-nftables_configuring-and-managing-networking?utm_source=chatgpt.com) — practical nftables management and ipset integration.

**Additional standards and kernel references**

- [Netfilter project documentation](https://www.netfilter.org/documentation/)\.
- [conntrack-tools and conntrackd](https://conntrack-tools.netfilter.org/)\.
- [RFC 4861 — IPv6 Neighbor Discovery](https://www.rfc-editor.org/rfc/rfc4861)\.
- [RFC 8201 — IPv6 Path MTU Discovery](https://www.rfc-editor.org/rfc/rfc8201)\.

---

## Progress

**Topic 334 — Network Security**

**334.1 — Network Hardening**

(Completed)

**334.2 — Network Intrusion Detection**

(Completed)

**334.3 — Packet Filtering**

(Completed)

---

**Next objective**

**335.1 — Penetration Testing**

(Next)

Topic 335 — Host Security

**Today's practical mastery target\:** Be able to explain a packet's complete journey through Netfilter, construct a stateful iptables policy, implement DNAT and masquerading, and diagnose the difference between a routing failure, a filtering failure and a connection-tracking failure.

The next lesson moves from defensive network controls to penetration testing, covering its methodology, legal boundaries, Nmap and the Metasploit framework.