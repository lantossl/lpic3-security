# 331.4 — DNS and Cryptography

(Next official objective) (Weight: 5) (BIND 9.7+)

DNS is one of the most important infrastructure dependencies in an enterprise environment. It is also a security-sensitive component: DNS responses influence where clients connect, which servers they trust, and which services they use.

Traditional DNS provides no cryptographic authentication of its responses. DNSSEC addresses this problem by adding digital signatures and a chain of trust to DNS data.

This lesson follows the official LPI objective 331.4, including DNSSEC signing and validation, BIND configuration, key management, CAA, DANE, TSIG, DNS over TLS, DNS over HTTPS and Multicast DNS. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/)

There is an important distinction between the examination's BIND 9.7+ scope and current operational practice:

- You must understand the traditional `dnssec-keygen`, `dnssec-signzone` and related tools.
- Modern BIND 9.16+ provides `dnssec-policy` and automated key and signing management.
- Current BIND releases have removed older `auto-dnssec` functionality, so old tutorials must not be copied blindly into modern deployments.

---

## 1. Learning objectives

By the end of this lesson, you should be able to:

1. Explain DNS zones, delegations and resource records.
2. Describe DNSSEC's security objectives and limitations.
3. Explain DNSKEY, DS, RRSIG, NSEC, NSEC3 and NSEC3PARAM records.
4. Distinguish Key Signing Keys (KSKs), Zone Signing Keys (ZSKs) and Combined Signing Keys (CSKs).
5. Generate DNSSEC keys and sign zones using the traditional BIND utilities.
6. Explain DNSSEC key rollover and signature maintenance.
7. Configure BIND as an authoritative DNSSEC server.
8. Configure BIND as a validating recursive resolver.
9. Diagnose DNSSEC failures using `dig` and `delv`.
10. Explain CAA and DANE and configure their associated DNS records.
11. Use TSIG for authenticated communication between DNS servers.
12. Explain DNS over TLS, DNS over HTTPS and Multicast DNS.

---

## 2. DNS architecture and resource records

Before examining DNSSEC, it is important to distinguish between DNS data and the cryptographic mechanisms used to authenticate it.

### 2.1 DNS hierarchy

DNS is a hierarchical, distributed naming system.

A simplified hierarchy:

```
                    Root (.)
                       |
          +------------+------------+
          |            |            |
         com          org          net
          |
       example
          |
     www.example.com
```



The DNS namespace is divided into zones.

A zone is an administrative portion of the DNS namespace served by one or more authoritative name servers.

A domain and a zone are not necessarily identical. A domain can contain delegated subdomains that are administered as separate zones.

For example:

```
example.com
    |
    +-- www.example.com
    |
    +-- mail.example.com
    |
    +-- dev.example.com
            |
            +-- Separate delegated zone
```



### 2.2 DNS resource records

DNS stores information in resource records (RRs).

The general format is:

```
NAME    TTL    CLASS    TYPE    RDATA
```



Examples:

```
example.com.      3600 IN A      192.0.2.10
www.example.com.  3600 IN CNAME  example.com.
example.com.      3600 IN MX 10  mail.example.com.
example.com.      3600 IN NS     ns1.example.com.
```



Important record types:

| Type | Purpose |
|--------|--------|
| A | IPv4 address |
| AAAA | IPv6 address |
| CNAME | Canonical name alias |
| MX | Mail exchanger |
| NS | Authoritative name server |
| SOA | Start of Authority |
| PTR | Reverse DNS mapping |
| TXT | Arbitrary text data |
| SRV | Service location |
| CAA | Certificate Authority Authorisation |
| DNSKEY | DNSSEC public key |
| DS | Delegation Signer |
| RRSIG | DNSSEC digital signature |
| NSEC | Authenticated denial of existence |
| NSEC3 | Hashed authenticated denial of existence |
| NSEC3PARAM | NSEC3 parameters |
| TLSA | DANE certificate association |

### 2.3 Authoritative and recursive servers

An authoritative name server serves DNS data for zones for which it has authority.

A recursive resolver obtains DNS answers on behalf of clients, potentially querying multiple authoritative servers.

These roles are distinct:

```
Client
  |
  v
Recursive resolver
  |
  +-- Root server
  |
  +-- TLD server
  |
  +-- Authoritative server
```



A DNSSEC-capable recursive resolver does more than retrieve records. It validates their cryptographic signatures and the chain of trust.

---

## 3. DNSSEC architecture

### 3.1 What DNSSEC protects

DNSSEC provides:

- Origin authentication of DNS data.
- Integrity protection of DNS data.
- Authenticated denial of existence.

It does **not** provide:

- Confidentiality of DNS queries.
- Confidentiality of DNS responses.
- Protection against all forms of denial-of-service attack.
- Authentication of the client issuing the query.
- Automatic encryption of DNS transport.

DNSSEC signatures authenticate DNS data. They do not encrypt it.

This distinction is essential:

| Technology | Main security property |
|--------|--------|
| DNSSEC | Authentication and integrity of DNS data |
| DoT | Encryption of DNS transport |
| DoH | Encryption of DNS transport over HTTPS |
| TSIG | Authentication and integrity protection for selected DNS messages |

DNSSEC is specified primarily in RFC 4033, RFC 4034 and RFC 4035.

### 3.2 DNSSEC chain of trust

DNSSEC establishes a cryptographic chain from a configured trust anchor, normally the root zone, to the requested domain.

For example:

```
Root trust anchor
       |
       v
Root DNSKEY
       |
       +-- DS for .com
               |
               v
          .com DNSKEY
               |
               +-- DS for example.com
                       |
                       v
                  example.com DNSKEY
                       |
                       v
                  RRSIG for A record
                       |
                       v
                  Authenticated answer
```



Each parent zone publishes a DS record for its delegated child zone.

The child publishes the corresponding DNSKEY.

A validating resolver checks that the DS record matches a digest of a DNSKEY in the child zone, then uses that key to validate the child's signatures.

If a link in this chain cannot be validated, the resolver cannot establish that the answer is authentic.

### 3.3 DNSSEC validation states

It is useful to distinguish three situations:

- **Secure:** the answer has a valid chain of trust.
- **Insecure:** the answer belongs to a zone that is not DNSSEC-secured, and there is no authenticated indication that it should be.
- **Bogus:** DNSSEC validation was expected, but validation failed.

A validating resolver generally returns `SERVFAIL` for a bogus answer.

This is why DNSSEC errors can cause an application to fail even though the authoritative DNS server is reachable.

---

## 4. DNSSEC resource records

The following records are central to the examination.

### 4.1 DNSKEY

A DNSKEY record publishes a public key used by DNSSEC.

Example:

```
example.com. IN DNSKEY 257 3 13 (
    BASE64_PUBLIC_KEY_DATA
)
```



The fields include:

- Flags.
- Protocol.
- Algorithm.
- Public key material.

The protocol field is normally `3`.

Important flag values include:

- `256`: Zone Signing Key (ZSK).
- `257`: Key Signing Key (KSK).

The public key is published in the DNS zone. The private key remains protected by the zone operator.

Inspect DNSKEY records:

```
dig DNSKEY example.com +dnssec
```



### 4.2 DS — Delegation Signer

A DS record is published in the parent zone.

It contains a digest of a child-zone DNSKEY.

Example:

```
example.com. IN DS 12345 13 2 ABCDEF...
```



The fields are:

1. Key tag.
2. DNSKEY algorithm.
3. Digest type.
4. Digest.

The DS record connects the parent's trust to the child's DNSKEY.

This is one of the most important DNSSEC concepts: a DS record is not simply another copy of the child's public key.

It is a cryptographic digest that allows the resolver to authenticate the relevant DNSKEY.

Inspect DS records:

```
dig DS example.com +dnssec
```



### 4.3 RRSIG

RRSIG records contain digital signatures over DNS resource-record sets (RRsets).

For example, an A record RRset may be accompanied by an RRSIG.

The signature includes information such as:

- Type covered.
- Algorithm.
- Number of labels.
- Original TTL.
- Signature expiration.
- Signature inception.
- Key tag.
- Signer's name.
- Signature data.

Inspect signatures:

```
dig A www.example.com +dnssec
```



An RRSIG does not sign a single record in isolation. It signs an RRset: records with the same owner name, class and type.

This matters when diagnosing DNSSEC failures. Modifying one record in a signed RRset requires the affected signature to be regenerated.

### 4.4 NSEC

NSEC provides authenticated denial of existence.

It proves that a queried name or record type does not exist by linking names in canonical DNS order.

Conceptually:

```
alpha.example.com
        |
        v
NSEC
        |
        v
gamma.example.com
```



If a query asks for `beta.example.com`, the signed NSEC interval can prove that no such name exists.

NSEC therefore allows a validating resolver to authenticate negative answers.

However, traditional NSEC can expose zone contents through zone walking.

### 4.5 NSEC3 and the Role of Cryptographic Salt

Traditional NSEC records allow "zone walking" because each record points directly to the next plaintext domain name in canonical order. 

**NSEC3 (RFC 5155)** solves this by storing one-way **cryptographic hashes** of domain names rather than the plaintext names themselves:

- **Hashed owner name:** Names are hashed (typically using SHA-1, algorithm 1).
- **The Salt parameter:** To prevent attackers from using precomputed dictionary attacks and rainbow tables across multiple domains, NSEC3 introduces a cryptographic **salt**.
- **How the salt works:** The zone signer concatenates the domain name with the salt string before hashing: `Hash = H(name || salt)`. 
- **Defeating rainbow tables:** An attacker who precomputes hashes for common hostnames (e.g. `www`, `mail`, `vpn`, `gateway`) cannot reuse those precomputed tables against a zone using a unique salt. The attacker must recalculate candidate hashes specifically for that zone's salt.
- **Empty salt (`-`):** When no salt is specified, a hyphen (`-`) is used in the NSEC3/NSEC3PARAM record. Modern operational guidance (RFC 9276) notes that high iterations or complex salts add resolver CPU burden without significantly preventing GPU-accelerated dictionary attacks on low-entropy names, so an empty salt (`-`) and 0 additional iterations are frequently used today.

An NSEC3 record contains:
1. **Hash algorithm:** Typically `1` (SHA-1).
2. **Flags:** Flag bit 0 is the Opt-Out flag (used for unsigned delegations).
3. **Iterations:** Number of additional hash iterations (for key stretching).
4. **Salt:** Hexadecimal string or `-` for none.
5. **Next hashed owner name:** Base32-encoded hash of the next name in the sorted hash ring.
6. **Type bitmap:** Resource record types that exist at the original name.

### 4.6 NSEC3PARAM

NSEC3PARAM specifies the parameters used by authoritative servers to calculate and serve NSEC3 records:

```text
example.com.   IN   NSEC3PARAM   1   0   10   A1B2C3D4
```

Fields in `NSEC3PARAM`:
- **Algorithm (1):** Hash algorithm (1 = SHA-1).
- **Flags (0):** Currently unused / reserved.
- **Iterations (10):** Extra hashing rounds performed.
- **Salt (`A1B2C3D4`):** Hexadecimal salt appended to names during hashing.

Inspect a zone's NSEC3 parameters with `dig`:

```bash
dig NSEC3PARAM example.com +dnssec
```

When signing a zone with BIND's `dnssec-signzone`, the `-3` flag configures NSEC3 with an explicit salt:

```bash
# Sign zone using NSEC3 with a random 16-hex-digit salt:
dnssec-signzone -3 A1B2C3D4E5F60718 -A -N INCREMENT -o example.com db.example.com
```



The difference is important:

- NSEC3 records provide the authenticated denial-of-existence chain.
- NSEC3PARAM publishes the parameters associated with NSEC3 use.

---

## 5. KSK, ZSK and CSK

DNSSEC deployments may use separate keys for signing DNSKEY records and ordinary zone data.

### 5.1 Zone Signing Key (ZSK)

The ZSK signs ordinary DNS RRsets, such as:

- A
- AAAA
- MX
- TXT
- NS

Its public key is published in DNSKEY.

The private key must be protected because compromise could allow an attacker to produce fraudulent signatures for zone data.

### 5.2 Key Signing Key (KSK)

The KSK signs the DNSKEY RRset.

Its public key is published in DNSKEY, and the parent zone publishes a DS record referring to it.

The KSK therefore participates in the delegation chain of trust.

Because the DS record must be updated at the parent during a KSK rollover, KSK operations require coordination with the registrar or parent-zone operator.

### 5.3 Combined Signing Key (CSK)

A CSK performs both roles:

- Signs ordinary zone data.
- Signs the DNSKEY RRset.

This simplifies key management but combines the roles that can otherwise be separated.

Modern BIND's default DNSSEC policy may use a combined key rather than a separate KSK and ZSK. Do not assume that every current DNSSEC deployment has two different keys.

### 5.4 Comparison

| Key | Signs | Parent DS reference |
|--------|--------|--------|
| ZSK | Ordinary zone RRsets | Normally no |
| KSK | DNSKEY RRset | Yes |
| CSK | DNSKEY and ordinary RRsets | Yes |

A useful examination mnemonic:

- ZSK = signs the zone's ordinary data.
- KSK = signs the keys.
- CSK = performs both.

---

## 6. Traditional BIND DNSSEC administration

The examination lists several traditional utilities:

```
dnssec-keygen
dnssec-signzone
dnssec-settime
dnssec-dsfromkey
```



These are important to understand even though modern BIND offers automated signing policies.

### 6.1 Generate a ZSK

A traditional command:

```
dnssec-keygen \
  -a ECDSAP256SHA256 \
  -b 256 \
  -n ZONE \
  example.test
```



This generates public and private key files, typically named similarly to:

```
Kexample.test.+013+12345.key
Kexample.test.+013+12345.private
```



The public `.key` file contains the DNSKEY record.

The `.private` file contains private key material and must be protected.

The algorithm and key-size options depend on the selected algorithm. Do not assume that `-b` has the same interpretation for every algorithm.

### 6.2 Generate a KSK

A KSK can be generated with:

```
dnssec-keygen \
  -a ECDSAP256SHA256 \
  -b 256 \
  -n ZONE \
  -f KSK \
  example.test
```



The `-f KSK` option marks the generated key as a key-signing key.

For modern algorithm choices, follow the current BIND and DNSSEC algorithm guidance. The example is illustrative of the command structure, not a universal algorithm recommendation.

### 6.3 Sign a zone

The traditional utility is:

```
dnssec-signzone
```



For example:

```
dnssec-signzone \
  -o example.test \
  -k Kexample.test.+013+12345 \
  db.example.test \
  Kexample.test.+013+54321
```



The resulting signed zone is usually written to a file ending in:

```
.signed
```



The exact arguments depend on the key arrangement and BIND version.

The signed zone contains DNSSEC records such as:

- DNSKEY
- RRSIG
- NSEC or NSEC3

### 6.4 Generate a DS record

Use:

```
dnssec-dsfromkey -2 Kexample.test.+013+12345.key
```



The `-2` option selects SHA-256 for the DS digest.

The generated DS record must be published in the parent zone, normally through the registrar or registry interface.

A common operational failure is signing the child zone correctly but failing to publish the matching DS record in the parent.

The child zone then appears correctly signed when queried directly, but the public chain of trust remains incomplete.

### 6.5 Manage key timing

The utility:

```
dnssec-settime
```



manages key lifecycle timing information.

Relevant concepts include:

- Publication time.
- Activation time.
- Inactivation time.
- Deletion time.
- Key lifetime.
- Rollover schedule.

For example:

```
dnssec-settime -p all Kexample.test.+013+12345
```



This displays the stored timing information for a key.

Exact supported options vary by BIND release. Consult the local manual page:

```
man dnssec-settime
```



### 6.6 Verify generated files

Inspect the key:

```
cat Kexample.test.+013+12345.key
```



Check file permissions:

```
ls -l Kexample.test.+013+12345.*
```



Private key files must not be world-readable.

For production, key storage, backups, access control and auditability are as important as the signing command itself.

---

## 7. Modern BIND DNSSEC management: dnssec-policy

The traditional tools are still important for understanding DNSSEC, manual signing and the examination.

However, current BIND provides a more automated method: **Key and Signing Policy (KASP)**.

BIND 9.16 introduced `dnssec-policy`. ISC documents it as the modern replacement for `auto-dnssec`; the latter was removed in the 9.19 development series. [ISC Knowledgebase](https://kb.isc.org/docs/dnssec-key-and-signing-policy)[BIND 9 9.20.31 documentation](https://bind9.readthedocs.io/en/stable/chapter5.html)

### 7.1 Enable automatic signing

A modern authoritative zone configuration can look like this:

```
zone "example.test" {
    type primary;
    file "db.example.test";

    dnssec-policy default;
    inline-signing yes;
};
```



The `dnssec-policy` statement defines the key and signing policy.

The `inline-signing` statement enables BIND to maintain a signed version of the zone separately.

BIND can then:

- Generate signing keys.
- Publish DNSKEY records.
- Generate RRSIG records.
- Maintain signature validity.
- Perform key rollovers according to policy.

The default policy is intended to provide suitable modern defaults, but production operators should still review the policy and understand its timing behaviour.

### 7.2 Inspect DNSSEC key status

Use:

```
rndc dnssec -status example.test
```



Depending on BIND version, the output reports information about keys and DNSSEC state.

Also inspect the key files in the configured key directory.

### 7.3 Why automatic signing still requires operational care

Automatic signing does not eliminate the need for a correct delegation chain.

For example, when a KSK or CSK rolls over, the parent DS record must be updated.

BIND cannot necessarily make that external registrar or registry change on your behalf.

ISC documents that ZSK rollovers can be automatic, whereas KSK/CSK rollover involves the DS record at the parent. [BIND 9 9.18.34 documentation](https://bind9.readthedocs.io/en/v9.18.34/chapter5.html)[BIND 9 9.18.43 documentation](https://bind9.readthedocs.io/en/v9.18.43/chapter5.html)

---

## 8. DNSSEC key rollover

Key rollover means replacing an existing signing key with a new one.

This is necessary because:

- Keys have finite operational lifetimes.
- Algorithms may become obsolete.
- A private key may be compromised.
- Cryptographic policy may change.

### 8.1 ZSK rollover

A ZSK rollover is generally simpler because the parent does not publish a DS record for the ZSK.

A simplified pre-publication rollover:

1. Generate a new ZSK.
2. Publish the new DNSKEY.
3. Wait for caches to expire.
4. Begin signing with the new key.
5. Keep the old key published while old signatures remain relevant.
6. Remove the old key when it is safe.

The waiting periods are critical. DNS caching can cause some resolvers to retain old key information.

### 8.2 KSK rollover

KSK rollover is more complex because the parent zone contains the DS record.

A simplified sequence:

1. Generate the new KSK.
2. Publish its DNSKEY in the child zone.
3. Calculate the new DS.
4. Submit the new DS to the parent.
5. Wait for parent propagation and relevant cache periods.
6. Confirm the new chain validates.
7. Remove the old DS from the parent.
8. Retire the old KSK after the necessary transition period.

A premature removal can break validation.

### 8.3 Key rollover and TTLs

TTL values affect the safety of rollover.

Suppose an old DNSKEY RRset has a TTL of 86400 seconds.

A resolver may retain that RRset for up to 24 hours.

Removing a key immediately after publishing a replacement may leave some resolvers with inconsistent cached state.

Rollover timing must account for:

- DNSKEY TTL.
- DS TTL at the parent.
- Negative caching.
- RRSIG validity periods.
- Propagation delays.
- Parent-zone update behaviour.

### 8.4 Signature expiration and re-signing

RRSIG records have inception and expiration timestamps.

A signature that expires without replacement can make the zone bogus to validating resolvers.

Manual signing therefore requires regular re-signing.

Modern BIND KASP automates signature refresh and key lifecycle management.

This is one of the main operational advantages of `dnssec-policy`.

---

## 9. Configure BIND as an authoritative DNSSEC server

The following is a modern BIND example.

Assume:

```
Zone:       example.test
Primary:    192.0.2.53
Secondary:  192.0.2.54
```



These are documentation-only addresses.

### 9.1 Zone file

Example:

```
$TTL 3600

@ IN SOA ns1.example.test. hostmaster.example.test. (
    2026121301
    3600
    900
    604800
    300
)

@       IN NS  ns1.example.test.
@       IN NS  ns2.example.test.

ns1     IN A   192.0.2.53
ns2     IN A   192.0.2.54

www     IN A   192.0.2.10
mail    IN A   192.0.2.20

@       IN MX 10 mail.example.test.
```



The SOA serial must be increased whenever the authoritative zone data is changed, according to the zone-management method in use.

### 9.2 BIND configuration

A simplified modern configuration:

```
options {
    directory "/var/cache/bind";

    recursion no;
    allow-query { any; };

    listen-on { 192.0.2.53; };
    listen-on-v6 { none; };
};

zone "example.test" {
    type primary;
    file "db.example.test";

    dnssec-policy default;
    inline-signing yes;

    allow-transfer {
        192.0.2.54;
    };
};
```



The exact file locations and zone syntax depend on distribution packaging and BIND version.

For Debian/Ubuntu, the main configuration is commonly:

```
/etc/bind/named.conf
```



and the zone configuration is often included from:

```
/etc/bind/named.conf.local
```



On RHEL-family systems, common locations include:

```
/etc/named.conf
/var/named/
```



### 9.3 Validate configuration

```
named-checkconf
```



Check the zone file:

```
named-checkzone example.test db.example.test
```



Reload:

```
rndc reconfig
```



Or reload a specific zone:

```
rndc reload example.test
```



Check logs:

```
journalctl -u named -f
```



On Debian/Ubuntu, the service may be named `bind9`:

```
journalctl -u bind9 -f
```



### 9.4 Verify DNSSEC records

Query DNSKEY:

```
dig @192.0.2.53 example.test DNSKEY +dnssec
```



Query signatures:

```
dig @192.0.2.53 example.test SOA +dnssec
```



Query NSEC:

```
dig @192.0.2.53 example.test NSEC +dnssec
```



For a signed zone, expect DNSSEC-related records in the answer and/or additional sections, depending on the query and server response.

---

## 10. Configure BIND as a validating recursive resolver

A recursive resolver can validate DNSSEC on behalf of its clients.

This is distinct from signing an authoritative zone.

### 10.1 Enable validation

A modern BIND configuration:

```
options {
    recursion yes;

    allow-recursion {
        127.0.0.1;
        192.168.12.0/24;
    };

    allow-query-cache {
        127.0.0.1;
        192.168.12.0/24;
    };

    dnssec-validation auto;
};
```



`dnssec-validation auto` enables validation using BIND's maintained root trust anchor.

ISC documents that `auto` uses the default root trust anchor, while `yes` requires an explicitly configured trust anchor. [BIND 9 9.18.41 documentation](https://bind9.readthedocs.io/en/v9.18.41/reference.html)[BIND 9 9.18.3 documentation](https://bind9.readthedocs.io/en/v9.18.3/advanced.html)

The option:

```
dnssec-validation no;
```



disables validation and should not be used on a resolver intended to provide DNSSEC validation.

### 10.2 DO and AD bits

Two DNS header flags are especially important.

#### DO — DNSSEC OK

The DO bit is carried in the EDNS OPT pseudo-record.

It indicates that the client can receive DNSSEC records.

Example:

```
dig example.com A +dnssec
```



The query requests DNSSEC-related records.

DO does not mean that the client has validated the signatures.

#### AD — Authenticated Data

The AD bit indicates that the recursive resolver considers the answer authenticated.

Example:

```
dig @127.0.0.1 example.com A
```



Inspect the flags:

```
flags: qr rd ra ad;
```



The `ad` flag indicates that the resolver reports successful DNSSEC validation.

Do not confuse DO with AD:

| Bit | Meaning |
|--------|--------|
| DO | Client requests DNSSEC records |
| AD | Resolver indicates authenticated data |

A validating resolver must be trusted by the client for the AD flag to be meaningful. A malicious or untrusted resolver could set it incorrectly.

### 10.3 Use delv for validation diagnostics

`delv` is a DNSSEC-aware diagnostic tool distributed with BIND.

Example:

```
delv example.com A
```



It attempts to validate the answer using DNSSEC.

For more detail:

```
delv -v example.com A
```



This is particularly useful when `dig` shows a DNS answer but the resolver's validation state is unclear.

### 10.4 Deliberately test a bogus domain

A validating resolver should reject DNSSEC-bogus data.

ISC maintains test domains for DNSSEC validation.

One commonly used test is:

```
dig @127.0.0.1 dnssec-failed.org A
```



A validating resolver normally returns `SERVFAIL`.

Compare with:

```
dig @127.0.0.1 dnssec-failed.org A +cd
```



The CD bit means Checking Disabled. It requests that the resolver not perform normal DNSSEC checking for this query.

This is useful for diagnosis, but should not be treated as a security fix.

---

## 11. CAA — Certificate Authority Authorisation

CAA records allow a domain owner to specify which certificate authorities are authorised to issue certificates for that domain.

CAA is defined by RFC 8659.

### 11.1 Why CAA exists

Without CAA, a certificate authority may issue a certificate for a domain if its validation requirements are satisfied.

CAA allows the domain owner to publish a policy limiting which CAs may issue certificates.

Example:

```
example.com. IN CAA 0 issue "letsencrypt.org"
```



This authorises the identified CA to issue ordinary certificates for the domain.

A policy can also restrict wildcard issuance:

```
example.com. IN CAA 0 issuewild "letsencrypt.org"
```



The `iodef` property can specify a reporting destination:

```
example.com. IN CAA 0 iodef "mailto:security@example.com"
```



### 11.2 Important CAA tags

| Tag | Purpose |
|--------|--------|
| `issue` | Authorises issuance of non-wildcard certificates |
| `issuewild` | Controls wildcard certificate issuance |
| `iodef` | Specifies a reporting destination for policy violations |

The flag field can contain the critical bit.

Example:

```
example.com. IN CAA 128 issue "ca.example.net"
```



An unknown critical property can cause a compliant CA to refuse issuance.

### 11.3 Query CAA

```
dig example.com CAA
```



CAA is not a replacement for DNSSEC.

A CAA record retrieved over unauthenticated DNS can itself be modified by an attacker.

DNSSEC can authenticate the CAA record when the zone is signed and validated.

---

## 12. DANE — DNS-Based Authentication of Named Entities

DANE allows DNS to publish certificate association information using TLSA records.

It is defined by RFC 6698 and uses DNSSEC to authenticate the TLSA record.

### 12.1 Why DANE exists

Traditional TLS certificate validation commonly depends on a public CA ecosystem.

DANE allows a domain owner to publish information associating a service with:

- A certificate.
- A public key.
- A trust anchor.
- A specific certificate usage model.

The TLSA record is authenticated through DNSSEC.

Without DNSSEC validation, DANE's security model is undermined.

### 12.2 TLSA record structure

A TLSA record has four main components:

```
_USAGE_ _SELECTOR_ _MATCHING-TYPE_ _CERTIFICATE-ASSOCIATION-DATA_
```



Example:

```
_443._tcp.www.example.com. IN TLSA 3 1 1 ABCDEF...
```



The fields are:

| Field | Example | Meaning |
|--------|--------|--------|
| Certificate usage | `3` | DANE-EE |
| Selector | `1` | SubjectPublicKeyInfo |
| Matching type | `1` | SHA-256 digest |
| Association data | `ABCDEF...` | Certificate or public-key association data |

#### Certificate usage

| Value | Meaning |
|--------|--------|
| 0 | PKIX-TA |
| 1 | PKIX-EE |
| 2 | DANE-TA |
| 3 | DANE-EE |

#### Selector

| Value | Meaning |
|--------|--------|
| 0 | Full certificate |
| 1 | SubjectPublicKeyInfo |

#### Matching type

| Value | Meaning |
|--------|--------|
| 0 | Exact match |
| 1 | SHA-256 |
| 2 | SHA-512 |

### 12.3 Generate TLSA association data

A common method for generating a SHA-256 association with the SubjectPublicKeyInfo is:

```
openssl x509 -in certificate.pem -pubkey -noout |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256
```



The output digest is used as the TLSA association data for selector 1 and matching type 1.

The exact command must match the intended TLSA selector and matching type.

### 12.4 Query TLSA

For HTTPS:

```
dig _443._tcp.www.example.com TLSA +dnssec
```



For SMTP:

```
dig _25._tcp.mail.example.com TLSA +dnssec
```



DANE is especially relevant to SMTP security because it can authenticate mail server TLS certificates using DNSSEC-protected TLSA records.

### 12.5 DANE operational considerations

Certificate changes require corresponding TLSA updates.

For example, if the TLSA record pins a specific public key and the service rotates its key without updating DNS, DANE validation can fail.

A safe deployment should:

1. Publish the new association before changing the service certificate.
2. Allow DNS caches to expire.
3. Deploy the new certificate.
4. Remove the old association only after the transition is complete.

---

## 13. TSIG — Transaction Signatures

TSIG provides authentication and integrity protection for selected DNS messages.

It is commonly used for:

- Dynamic DNS updates.
- Zone transfers.
- Authenticated control operations.
- Communication between primary and secondary servers.

TSIG is based on a shared secret and a message authentication code.

Unlike DNSSEC, TSIG does not establish a public-key chain of trust for ordinary DNS records.

### 13.1 Generate a TSIG key

BIND provides:

```
tsig-keygen
```



Example:

```
tsig-keygen -a hmac-sha256 transfer-key
```



This generates a key definition similar to:

```
key "transfer-key" {
    algorithm hmac-sha256;
    secret "BASE64_SECRET";
};
```



The secret must be protected.

Do not paste production TSIG secrets into command history, tickets or configuration-management logs.

### 13.2 Configure a primary server

Example:

```
key "transfer-key" {
    algorithm hmac-sha256;
    secret "BASE64_SECRET";
};

zone "example.test" {
    type primary;
    file "db.example.test";

    allow-transfer {
        key transfer-key;
    };
};
```



### 13.3 Configure a secondary server

```
key "transfer-key" {
    algorithm hmac-sha256;
    secret "BASE64_SECRET";
};

zone "example.test" {
    type secondary;

    primaries {
        192.0.2.53 key transfer-key;
    };

    file "secondary/db.example.test";
};
```



This allows the secondary server to authenticate zone-transfer communication using the shared key.

Exact configuration syntax may vary slightly across BIND releases.

### 13.4 TSIG and DNSSEC are different

| Property | DNSSEC | TSIG |
|--------|--------|--------|
| Main mechanism | Public-key signatures | Shared secret MAC |
| Authenticates | DNS data and chain of trust | Selected DNS messages |
| Uses parent-child delegation | Yes | No |
| Used for zone signing | Yes | No |
| Used for authenticated transfers | Not its primary role | Yes |
| Requires shared secret | No | Yes |

TSIG is not a substitute for DNSSEC.

---

## 14. DNS over TLS, DNS over HTTPS and Multicast DNS

These technologies are included as awareness topics.

### 14.1 DNS over TLS (DoT)

DNS over TLS encrypts DNS transport using TLS.

It commonly uses TCP port 853.

Its purpose is to protect DNS queries and responses against passive observation and certain forms of manipulation on the transport path.

DoT does not itself authenticate DNS data in the DNSSEC sense.

A DoT connection may be encrypted even when the DNS answer is not DNSSEC-validated.

### 14.2 DNS over HTTPS (DoH)

DNS over HTTPS transports DNS messages over HTTPS, commonly using HTTP/2 or HTTP/3.

It usually uses TCP port 443 for HTTP/2 and may use QUIC/UDP for HTTP/3.

DoH can make DNS traffic resemble ordinary HTTPS traffic, which has implications for network monitoring and policy enforcement.

Again, DoH does not replace DNSSEC.

### 14.3 Comparison

| Technology | Encryption | DNS data authentication |
|--------|--------|--------|
| Traditional DNS | No | No, unless DNSSEC validated |
| DNSSEC | No | Yes |
| DoT | Yes, transport | Not inherently |
| DoH | Yes, transport | Not inherently |
| DNSSEC + DoT | Yes | Yes |
| DNSSEC + DoH | Yes | Yes |

### 14.4 Multicast DNS (mDNS)

mDNS enables name resolution on a local link without a conventional central DNS server.

It is commonly used for `.local` names.

Typical multicast addresses:

- IPv4: `224.0.0.251`
- IPv6: `ff02::fb`

UDP port:

```
5353
```



mDNS is used by systems such as Avahi and Apple Bonjour.

It is not a replacement for enterprise DNS.

Security considerations include:

- Local network spoofing.
- Unwanted service discovery.
- Information disclosure.
- Lateral movement opportunities.
- Exposure across network segments if multicast reflection is enabled.

On enterprise networks, mDNS should be controlled according to actual service-discovery requirements.

---

## 15. Practical lab: DNSSEC using BIND

This lab creates an isolated authoritative DNSSEC zone.

Assumptions:

- Disposable Debian 12 or Ubuntu VM.
- BIND 9.16+ or another version supporting `dnssec-policy`.
- Local test domain `example.test`.
- No production DNS infrastructure involved.

For a modern deployment, use KASP. The traditional tools are covered separately in the command examples above.

### Lab A — Install BIND

Debian/Ubuntu:

```
sudo apt update
sudo apt install bind9 bind9-utils dnsutils
```



Verify:

```
named -v
```



### Lab B — Create a zone file

Create:

```
sudo mkdir -p /etc/bind/zones
```



Create `/etc/bind/zones/db.example.test`:

```
$TTL 3600

@ IN SOA ns1.example.test. hostmaster.example.test. (
    2026121301
    3600
    900
    604800
    300
)

@       IN NS ns1.example.test.
ns1     IN A  127.0.0.1
www     IN A  192.0.2.10
mail    IN A  192.0.2.20
```



### Lab C — Configure the zone

In the appropriate BIND configuration file, add:

```
zone "example.test" {
    type primary;
    file "/etc/bind/zones/db.example.test";

    dnssec-policy default;
    inline-signing yes;
};
```



For a purely local lab, ensure that the authoritative service listens on loopback or a dedicated lab interface.

### Lab D — Validate and reload

```
sudo named-checkconf
sudo named-checkzone \
  example.test \
  /etc/bind/zones/db.example.test
```



Reload:

```
sudo rndc reconfig
```



Inspect logs:

```
sudo journalctl -u bind9 -f
```



Allow time for the signing process to generate keys and signatures.

### Lab E — Inspect DNSKEY and RRSIG

Query:

```
dig @127.0.0.1 example.test DNSKEY +dnssec
```



Then:

```
dig @127.0.0.1 www.example.test A +dnssec
```



You should see DNSSEC-related records when the zone is signed and the server is configured to serve them.

### Lab F — Test authenticated denial of existence

Query a nonexistent name:

```
dig @127.0.0.1 nonexistent.example.test A +dnssec
```



Inspect the NSEC or NSEC3 proof returned by the server.

The result should contain authenticated denial-of-existence information for a signed zone.

### Lab G — Test validation with delv

```
delv @127.0.0.1 www.example.test A
```



This lab uses a local test zone. Because the test domain is not delegated through the public DNS root, it is not automatically part of the public trust chain.

You need an appropriate local trust anchor or an isolated validating resolver configuration to demonstrate end-to-end validation.

This distinction is important: seeing DNSKEY and RRSIG records is not by itself proof that a public recursive resolver trusts the zone.

### Lab H — Examine key files

Find the generated key files:

```
sudo find /var/cache/bind /etc/bind \
  -type f \( -name '*.key' -o -name '*.private' \)
```



The exact key directory depends on BIND configuration and distribution packaging.

Inspect permissions:

```
sudo ls -l /var/cache/bind/
```



Do not copy private keys into world-readable locations.

### Lab I — Test a validating resolver

For a separate local recursive resolver, use a configuration such as:

```
options {
    directory "/var/cache/bind";

    recursion yes;

    allow-recursion {
        127.0.0.1;
    };

    dnssec-validation auto;
};
```



Query a known signed public domain:

```
dig @127.0.0.1 cloudflare.com A
```



Inspect the AD flag:

```
flags: qr rd ra ad;
```



Then test a known DNSSEC-bogus domain:

```
dig @127.0.0.1 dnssec-failed.org A
```



A correctly operating validating resolver should normally return `SERVFAIL`.

**Lab limitation:** a local authoritative zone and a validating recursive resolver need an explicit trust relationship for the local zone. A signed local zone is not automatically trusted merely because it has DNSKEY and RRSIG records.

---

## 16. Troubleshooting scenarios

### Scenario 1 — A signed zone returns SERVFAIL

Symptoms:

```
status: SERVFAIL
```



Possible causes:

- Expired RRSIG.
- Incorrect DNSKEY.
- Missing DS record.
- DS record does not match the child DNSKEY.
- Incorrect system time.
- Broken delegation.
- Missing NSEC/NSEC3 proof.

Investigate:

```
dig example.com A +dnssec
delv example.com A
```



Query the DS:

```
dig DS example.com +dnssec
```



Query the DNSKEY:

```
dig DNSKEY example.com +dnssec
```



Compare the parent DS with the child's DNSKEY.

Do not disable DNSSEC validation as the first response to a failure. Determine whether the chain is genuinely broken.

### Scenario 2 — Zone is signed but parent DS is missing

The authoritative server returns DNSKEY and RRSIG records, but validating resolvers cannot establish the chain of trust.

Investigate:

```
dig DNSKEY example.com +dnssec
dig DS example.com +dnssec
```



If the child is signed but the parent does not publish the correct DS record, the delegation remains insecure or may be incorrectly configured.

The fix is to publish the correct DS through the parent-zone operator or registrar.

### Scenario 3 — KSK rollover causes validation failure

Likely causes:

- New DS not yet published.
- Old DS removed too early.
- DNSKEY TTL not expired.
- Incorrect key tag or digest.
- Parent and child data temporarily inconsistent.

Use:

```
dig DS example.com +dnssec
dig DNSKEY example.com +dnssec
```



Inspect BIND's DNSSEC key status and logs.

Do not manually delete old key files during an incomplete rollover.

### Scenario 4 — RRSIG records have expired

A validating resolver may reject the zone.

Investigate:

```
dig example.com SOA +dnssec
```



Check the RRSIG inception and expiration timestamps.

Check system time:

```
timedatectl
```



A clock error can cause signatures to appear not yet valid or already expired.

For modern BIND KASP-managed zones, inspect policy and signing status rather than manually running legacy signing commands against a zone that BIND is already managing.

### Scenario 5 — BIND refuses to load a signed zone

Check:

```
named-checkconf
named-checkzone example.com db.example.com
```



Inspect logs:

```
journalctl -u named -n 100
```



Possible causes:

- Malformed zone syntax.
- Incorrect DNSSEC record syntax.
- Missing signing keys.
- File ownership or permissions.
- Incorrect inline-signing configuration.
- Conflicting old and new DNSSEC management directives.

### Scenario 6 — Recursive resolver returns answers without AD

Possible causes:

- DNSSEC validation disabled.
- Zone is insecure.
- Resolver does not trust the required chain.
- Client query behaviour differs.
- Answer was obtained from an unvalidated path.
- DNSSEC data was not requested or available in the expected manner.

Inspect:

```
dig @127.0.0.1 example.com A
```



Then:

```
dig @127.0.0.1 example.com A +dnssec
```



Use `delv` for deeper validation diagnostics.

### Scenario 7 — Zone transfer fails after enabling TSIG

Check:

- Algorithm mismatch.
- Secret mismatch.
- Incorrect key name.
- TSIG key not loaded on both servers.
- Time synchronization.
- Incorrect `allow-transfer` or `primaries` configuration.

Inspect logs on both primary and secondary.

A TSIG authentication failure is different from a DNSSEC signature validation failure.

### Scenario 8 — DANE validation fails after certificate renewal

Likely causes:

- TLSA record still references the old certificate.
- Public key changed.
- Incorrect selector.
- Incorrect matching type.
- DNSSEC validation failure for the TLSA record.
- DNS cache still contains old TLSA data.

Before certificate renewal, publish the new TLSA association and allow the relevant TTL period to pass.

---

## 17. Key facts and terminology

| Term | Meaning |
|--------|--------|
| DNSSEC | DNS security extensions for authenticated DNS data |
| DNSKEY | Public key published in a DNS zone |
| DS | Parent-zone digest referring to a child DNSKEY |
| RRSIG | Digital signature over a DNS RRset |
| NSEC | Authenticated denial of existence |
| NSEC3 | Hashed authenticated denial of existence |
| NSEC3PARAM | NSEC3 parameter record |
| KSK | Key Signing Key |
| ZSK | Zone Signing Key |
| CSK | Combined Signing Key |
| RRset | Set of DNS records sharing name, class and type |
| Trust anchor | Starting point for DNSSEC validation |
| DO bit | Requests DNSSEC records through EDNS |
| AD bit | Indicates authenticated data |
| CAA | Restricts certificate authorities authorised to issue certificates |
| DANE | DNS-based authentication of named entities |
| TLSA | DNS record associating a service with certificate/key material |
| TSIG | Shared-secret authentication and integrity protection for DNS messages |
| KASP | Key and Signing Policy |
| `dnssec-policy` | Modern BIND DNSSEC key/signing policy configuration |
| `rndc` | Remote name daemon control utility |
| `delv` | DNSSEC-aware diagnostic and validation utility |
| DoT | DNS over TLS |
| DoH | DNS over HTTPS |
| mDNS | Multicast DNS |

### High-value examination distinctions

1. DNSSEC authenticates DNS data; it does not encrypt DNS traffic.
2. DS is published in the parent zone; DNSKEY is published in the child zone.
3. RRSIG signs RRsets, not individual records in isolation.
4. KSK signs the DNSKEY RRset; ZSK signs ordinary zone data.
5. NSEC and NSEC3 provide authenticated denial of existence.
6. A KSK/CSK rollover requires coordination with the parent DS record.
7. The DO bit requests DNSSEC records; the AD bit indicates validated data.
8. CAA constrains certificate issuance; DANE associates TLS services with certificate/key information.
9. TSIG uses a shared secret and is not a replacement for DNSSEC.
10. DoT and DoH encrypt DNS transport; neither automatically validates DNS data.
11. Modern BIND uses `dnssec-policy`; older `auto-dnssec` instructions may be obsolete.
12. A signed zone is not necessarily trusted: the complete chain of trust must validate.

---

## 18. Exam-style questions

Try to answer before reading the explanations.

### Question 1

Which DNSSEC record is normally published in a parent zone to authenticate a delegated child zone's DNSKEY?

A. RRSIG  
B. DNSKEY  
C. DS  
D. NSEC3PARAM  

??? success "Reveal Answer"
    **Answer: C**

    The DS record contains a digest of a child DNSKEY and establishes the parent-to-child cryptographic link.

### Question 2

Which record contains the digital signature over a DNS RRset?

A. DNSKEY  
B. RRSIG  
C. DS  
D. CAA  

??? success "Reveal Answer"
    **Answer: B**

    RRSIG contains the DNSSEC signature and associated validity information.

### Question 3

What is the primary purpose of a KSK?

A. Encrypt DNS queries.  
B. Sign ordinary A and MX records only.  
C. Sign the DNSKEY RRset.  
D. Authenticate zone transfers using a shared secret.  

??? success "Reveal Answer"
    **Answer: C**

    The KSK signs the DNSKEY RRset. Its public key is normally referenced by a DS record in the parent zone.

### Question 4

What does the DNSSEC DO bit indicate?

A. The DNS response is authenticated.  
B. The client requests DNSSEC records.  
C. The resolver has disabled DNSSEC.  
D. The DNS message is encrypted.  

??? success "Reveal Answer"
    **Answer: B**

    DO means DNSSEC OK. It is an EDNS flag indicating that DNSSEC records may be included in the response.

### Question 5

What is the principal purpose of NSEC3?

A. Encrypt DNS responses.  
B. Provide authenticated denial of existence using hashed owner names.  
C. Authenticate zone transfers.  
D. Publish certificate authority authorisation policies.  

??? success "Reveal Answer"
    **Answer: B**

    NSEC3 provides authenticated denial of existence while making straightforward zone walking more difficult.

### Question 6

Which BIND utility traditionally generates DNSSEC key pairs?

A. `rndc`  
B. `dnssec-keygen`  
C. `dnssec-dsfromkey`  
D. `delv`  

??? success "Reveal Answer"
    **Answer: B**

    `dnssec-keygen` generates DNSSEC keys. `dnssec-dsfromkey` derives DS records from a key.

### Question 7

Which modern BIND directive defines a DNSSEC key and signing policy?

A. `auto-dnssec`  
B. `dnssec-policy`  
C. `dnssec-validation`  
D. `allow-transfer`  

??? success "Reveal Answer"
    **Answer: B**

    `dnssec-policy` is the modern KASP mechanism for automated signing and key lifecycle management. Older `auto-dnssec` configurations are obsolete in current BIND development.

### Question 8

What is the main purpose of a CAA record?

A. To associate an SMTP service with a certificate.  
B. To restrict which certificate authorities may issue certificates for a domain.  
C. To authenticate DNS zone transfers.  
D. To publish a DNSSEC public key.  

??? success "Reveal Answer"
    **Answer: B**

    CAA allows domain owners to publish certificate issuance policy.

### Question 9

Which record is used by DANE to publish certificate association information?

A. CAA  
B. DS  
C. TLSA  
D. TSIG  

??? success "Reveal Answer"
    **Answer: C**

    TLSA records associate a service with certificate or public-key material and rely on DNSSEC for authenticated publication.

### Question 10

Which statement correctly distinguishes TSIG from DNSSEC?

A. TSIG uses public keys to sign every DNS RRset.  
B. DNSSEC uses shared secrets for zone transfers.  
C. TSIG uses shared-secret message authentication, while DNSSEC uses public-key signatures to authenticate DNS data.  
D. TSIG encrypts DNS traffic, while DNSSEC does not.  

??? success "Reveal Answer"
    **Answer: C**

    TSIG authenticates selected DNS messages using a shared secret. DNSSEC authenticates DNS data using public-key cryptography and a chain of trust.

---

> Fill-in-the-Blank Questions

### Question 11
Which BIND utility command is used to cryptographically sign a zone file with active KSK and ZSK keys?

??? success "Reveal Answer"
    **Answer:** `dnssec-signzone`

### Question 12
Which `named.conf` global option directive enables recursive DNSSEC validation using the default root trust anchor?

??? success "Reveal Answer"
    **Answer:** `dnssec-validation auto;`

### Question 13
In an `NSEC3` or `NSEC3PARAM` resource record, which single character indicates that no salt is applied to the hash calculations?

??? success "Reveal Answer"
    **Answer:** `-` (hyphen)

---

## 19. Authoritative references

1. **LPI — Official LPIC-3 Security 303-300 objectives, version 3.0:** [Official exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/)
2. **ISC — BIND 9 DNSSEC documentation:** [BIND 9.20 DNSSEC guide](https://bind9.readthedocs.io/en/stable/chapter5.html)
3. **ISC — DNSSEC Key and Signing Policy:** [KASP and modern DNSSEC management](https://kb.isc.org/docs/dnssec-key-and-signing-policy)
4. **ISC — BIND configuration reference:** [BIND configuration directives](https://bind9.readthedocs.io/en/v9.16.25/reference.html)
5. **RFC 4033:** [DNS Security Introduction and Requirements](https://www.rfc-editor.org/rfc/rfc4033)
6. **RFC 4034:** [DNSSEC Resource Records](https://www.rfc-editor.org/info/rfc4034/)
7. **RFC 4035:** [DNSSEC Protocol Modifications](https://www.rfc-editor.org/rfc/rfc4035)
8. **RFC 5155:** [NSEC3](https://www.rfc-editor.org/rfc/rfc5155)
9. **RFC 8659:** [DNS Certification Authority Authorization](https://www.rfc-editor.org/rfc/rfc8659)
10. **RFC 6698:** [DANE TLSA](https://www.rfc-editor.org/rfc/rfc6698)
11. **RFC 8945:** [TSIG](https://www.rfc-editor.org/rfc/rfc8945)
12. **RFC 7858:** [DNS over TLS](https://www.rfc-editor.org/rfc/rfc7858)
13. **RFC 8484:** [DNS over HTTPS](https://www.rfc-editor.org/rfc/rfc8484)
14. **RFC 6762:** [Multicast DNS](https://www.rfc-editor.org/rfc/rfc6762)

**Version note:** LPI's objective specifies BIND 9.7 or higher. The examples distinguish traditional DNSSEC utilities from modern BIND 9.16+ KASP functionality. Configuration details, supported algorithms, key-management behaviour and default policies vary between BIND releases. Always verify against the installed release's Administrator Reference Manual.

---

## Chapter Summary

| Status | Official Objective |
|--------|--------|
| Completed | [331.1 — X.509 Certificates and Public Key Infrastructures](331-1-x509-certificates-pki.md) |
| Completed | [331.2 — X.509 Certificates for Encryption, Signing and Authentication](331-2-certificates-for-signing-and-authentication.md) |
| Completed | [331.3 — Encrypted File Systems](331-3-encrypted-file-systems.md) |
| Completed | [331.4 — DNS and Cryptography](331-4-dns-and-cryptography.md) |
| **Next Chapter** | [332.1 — Host Hardening](../332-Host-Security/332-1-host-hardening.md) |

**Practical checkpoint:** Create a locally signed BIND zone, inspect its DNSKEY and RRSIG records, and explain how a parent DS record completes the trust chain. Then configure a recursive resolver with `dnssec-validation auto` and demonstrate the difference between a secure answer and a DNSSEC-bogus answer.