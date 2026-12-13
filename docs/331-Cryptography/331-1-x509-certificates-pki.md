# 331.1 — X.509 Certificates and Public Key Infrastructures (PKI)

**Objective weight: 5**

This is the first objective in the official LPIC-3 Security 3.0 syllabus. It covers the structure and lifecycle of X.509 certificates, public key infrastructures, OpenSSL-based certificate authority (CA) operations, certificate issuance and revocation, and basic knowledge of Let's Encrypt, ACME, certbot and CFSSL. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/)

The goal is not merely to memorise OpenSSL commands. At LPIC-3 level, you should understand how trust is established, how certificate authorities are operated securely, how certificate requests are processed, and how to diagnose failures in the resulting PKI.

---

## 1. Learning objectives

By the end of this lesson, you should be able to:

1. Differentiate symmetric encryption, asymmetric encryption, cryptographic hashing, and salts.
2. Explain the purpose and structure of an X.509 certificate.
3. Identify important certificate fields and X.509v3 extensions.
3. Explain certificate chains, trust anchors and certificate validation.
4. Describe the certificate lifecycle, including renewal and revocation.
5. Distinguish PEM, DER and common PKCS formats.
6. Generate private keys and certificate signing requests (CSRs).
7. Create and operate a small OpenSSL-based CA.
8. Issue server and client certificates.
9. Explain CRLs and OCSP.
10. Describe the roles of Let's Encrypt, ACME, certbot and CFSSL.

## 2. Fundamental Cryptographic Primitives: Symmetric, Asymmetric, Hashing and Salt

Before examining digital certificates and PKI architectures, it is essential to understand the four foundational cryptographic primitives that underpin modern security protocols:

```text
+--------------------------------------------------------------------------------+
|                        CRYPTOGRAPHIC PRIMITIVES                                |
+-----------------------+-----------------------+--------------------------------+
| Symmetric Encryption  | Asymmetric Encryption | One-Way Hashing & Salt         |
| (Shared secret key)   | (Public/Private pair) | (Integrity & Authentication)   |
| Fast bulk encryption  | Identity & Key Exch.  | Fixed digest + anti-rainbow    |
| e.g. AES, ChaCha20    | e.g. RSA, ECDSA       | e.g. SHA-256, PBKDF2 with salt |
+-----------------------+-----------------------+--------------------------------+
                                    |
                                    v
                     HYBRID ENCRYPTION (TLS / SSH / LUKS)
       Asymmetric establishes identity & exchanges symmetric key;
          Symmetric encrypts bulk data; Hashes verify integrity.
```

### 2.1 Symmetric Encryption

In **symmetric encryption**, the same secret key is used for both encrypting plaintext into ciphertext and decrypting ciphertext back into plaintext.

- **Primary strength:** Highly efficient with very low CPU overhead, often accelerated by dedicated hardware instructions (e.g. Intel AES-NI).
- **Common algorithms:** Advanced Encryption Standard (AES with 128-bit or 256-bit keys, commonly in GCM or XTS modes), ChaCha20, legacy 3DES.
- **Primary limitation (Key Distribution):** Both communicating parties must possess the shared secret before secure communication can begin. Distributing this secret key securely across untrusted networks is the fundamental challenge of symmetric cryptography.
- **Role in systems:** Bulk payload encryption (the actual HTTPS web traffic in TLS, file and disk contents in LUKS).

### 2.2 Asymmetric (Public-Key) Encryption

**Asymmetric cryptography** overcomes the key distribution dilemma by using mathematically related **key pairs**:
- **Public key:** Can be freely and openly published. Used by senders to encrypt messages or by verifiers to validate digital signatures.
- **Private key:** Kept strictly secret by its owner. Used to decrypt messages encrypted with the corresponding public key or to generate digital signatures.

- **Common algorithms:** RSA (typically 2048-bit to 4096-bit), Elliptic Curve Cryptography (ECC, using curves such as NIST P-256 for ECDSA or Curve25519 for Ed25519).
- **Primary strength:** Solves key exchange and provides cryptographic non-repudiation and identity verification.
- **Primary limitation:** Computationally intensive, several orders of magnitude slower than symmetric encryption, and mathematically unsuitable for encrypting large amounts of data directly.

### 2.3 Hybrid Cryptosystems

In production (including TLS, SSH, and disk encryption), systems combine symmetric and asymmetric cryptography in a **hybrid cryptosystem**:
1. **Asymmetric cryptography** is used during the handshake to authenticate the parties (using certificates) and securely negotiate a shared secret (e.g. via Ephemeral Diffie-Hellman / ECDHE).
2. Once established, both parties derive symmetric **session keys**.
3. **Symmetric cryptography** (such as AES-GCM or ChaCha20-Poly1305) encrypts the bulk application data stream.

### 2.4 Cryptographic Hashing

A **cryptographic hash function** is an algorithm that takes an arbitrary-sized block of data and calculates a fixed-size bit string (the **hash digest** or checksum).

A secure cryptographic hash function must satisfy three essential properties:
1. **Preimage resistance (One-way):** Given a hash output $h$, it is computationally infeasible to find any message $m$ such that $	ext{hash}(m) = h$.
2. **Second preimage resistance (Weak collision resistance):** Given an input message $m_1$, it is computationally infeasible to find a different message $m_2$ such that $	ext{hash}(m_1) = 	ext{hash}(m_2)$.
3. **Collision resistance (Strong collision resistance):** It is computationally infeasible to find *any* two arbitrary, distinct messages $m_1 \neq m_2$ that produce the identical hash digest.

**Algorithm status:**
- **Secure:** SHA-2 family (`SHA-256`, `SHA-384`, `SHA-512`), SHA-3, BLAKE2.
- **Broken / Obsolete:** `MD5` (severely broken, vulnerable to collision attacks since 2004) and `SHA-1` (practical collision demonstrated in 2017; prohibited in modern TLS certificates).

**Role in digital signatures:** Rather than running slow asymmetric mathematical operations over an entire file or certificate, the system computes a fast SHA-256 hash digest of the content and signs only that fixed-length digest with the private key.

### 2.5 Salt and Key Derivation Functions (KDF)

A **salt** is cryptographically random data (typically 16 to 32 bytes) added to an input (such as a user passphrase or domain name) before the input is hashed or processed by a Key Derivation Function (KDF).

```text
[ User Passphrase ]  +  [ Random Salt ]  ---> [ KDF / Hash Function ]  ---> [ Derived Key / Hash ]
  ("CorrectHorse")       (0x7f4a8b1c...)         (PBKDF2 / Argon2id)          (Stored in Keyslot)
```

**Why is salt essential?**
1. **Defeats Rainbow Tables:** Without a salt, attackers precompute tables of millions of common passphrases and their hashes ("rainbow tables"), allowing instant lookup of compromised passwords. When a random salt is used, the attacker must recompute hashes specifically for that unique salt value, rendering precomputed tables useless.
2. **Prevents Identical Hashes:** If two users choose the same password, unique salts ensure their stored password hashes or derived encryption keys will be completely different.
3. **Key Stretching:** KDFs like PBKDF2 and Argon2id iterate thousands or millions of times over the salted input, intentionally slowing down brute-force attacks.

**Where salts appear in the LPIC-3 Security syllabus:**
- **LUKS Storage Encryption (Objective 331.3):** Each LUKS keyslot stores its own unique random `Salt`. PBKDF2 (LUKS1) or Argon2id (LUKS2) uses this salt and iteration counter to derive the master volume key from the user passphrase.
- **DNSSEC NSEC3 (Objective 331.4):** NSEC3 hashes zone owner names with a cryptographic `salt` parameter to prevent zone enumeration attacks via rainbow tables.
- **Linux User Passwords (`/etc/shadow` - Objectives 332 & 333):** Passwords hashed via `crypt()` (such as `$6$` for SHA-512 or `$y$` for yescrypt) store a random per-user salt directly in the shadow string.

---

## 3. X.509 certificates: what they establish

An X.509 certificate binds a **subject identity** to a **public key**, with that binding digitally signed by an issuer.

For example, a TLS server certificate may assert:

- The subject is authorised to represent `www.example.test`.
- The public key belongs to that subject.
- The certificate is valid within a specified time interval.
- The certificate was issued by a particular CA.
- The certificate may be used for particular purposes, such as TLS server authentication.

The certificate does **not** contain the corresponding private key. The private key must remain under the control of the entity that uses it.

A certificate is not simply an encrypted identity document. It is a signed data structure whose contents can be checked using the issuer's public key.

### 2.1 The trust model

A typical PKI has three conceptual layers:

1. **Root CA** — a trust anchor whose public key is trusted independently of the certificate chain.
2. **Intermediate CA** — a subordinate CA authorised by another CA to issue certificates.
3. **End-entity certificate** — a certificate used by a server, client, user or other entity.

A common chain looks like this:

```text
              Root CA
                 |
          Intermediate CA
                 |
        www.example.test
```

The server normally presents its own certificate and the required intermediate certificates. The client already has, or obtains through its operating system or application, a trust anchor.

The client validates the chain upwards until it reaches a trusted root. A root certificate is often self-signed, but **self-signed does not mean trusted**. Trust comes from the client's trust configuration, not from the fact that a certificate signed itself.

### 2.2 What certificate validation involves

A successful chain validation generally requires checking:

- The certificate signatures along the chain.
- The validity period (`notBefore` and `notAfter`).
- The issuer/subject relationships.
- Basic Constraints and CA permissions.
- Key Usage and Extended Key Usage, where applicable.
- The requested identity, such as a DNS name in Subject Alternative Name.
- Name constraints and certificate policies, where relevant.
- Revocation status, according to the client's configured policy and available mechanisms.

A valid signature alone does not make a certificate acceptable. For example, a correctly signed certificate may still be rejected because it has expired, is not valid for server authentication, or does not contain the hostname the client requested.

---

## 4. Anatomy of an X.509 certificate

The certificate format is defined by X.509 and profiled for Internet use by RFC 5280.

The important fields include:

| Field | Meaning |
|---|---|
| Version | X.509 certificate version; modern certificates normally use v3 |
| Serial Number | Unique identifier assigned by the issuing CA |
| Signature Algorithm | Algorithm identifier used by the issuer to sign the certificate |
| Issuer | Name of the CA that issued the certificate |
| Validity | `notBefore` and `notAfter` timestamps |
| Subject | Identity represented by the certificate |
| Subject Public Key Info | Public key and its algorithm |
| Issuer Unique ID | Optional legacy field |
| Subject Unique ID | Optional legacy field |
| Extensions | Additional constraints, identities and intended uses |
| Signature | Issuer's digital signature over the TBSCertificate structure |

The signature is calculated over the certificate's `TBSCertificate` portion. This is important: the signature protects the certificate's contents from undetected modification.

### 3.1 Subject and issuer

A distinguished name (DN) may contain attributes such as:

```text
C=HU
ST=Pest
L=Budapest
O=Example Ltd
OU=IT Operations
CN=www.example.test
```

The `CN` (Common Name) historically carried the server hostname. Modern TLS hostname verification relies on the **Subject Alternative Name (SAN)** extension instead. Do not assume that putting a hostname only in the CN is sufficient.

### 3.2 Important X.509v3 extensions

These extensions are particularly important for both practical PKI administration and the exam.

**Basic Constraints**

Identifies whether a certificate represents a CA:

```text
basicConstraints = critical,CA:TRUE
```

For an end-entity certificate:

```text
basicConstraints = CA:FALSE
```

A CA certificate may also include a `pathlen` constraint limiting the number of subordinate CA certificates below it.

**Key Usage**

Restricts the cryptographic operations for which the key may be used. Examples include:

- `digitalSignature`
- `keyEncipherment`
- `keyAgreement`
- `keyCertSign`
- `cRLSign`

A CA certificate normally needs `keyCertSign` and, when it signs CRLs, `cRLSign`.

**Extended Key Usage (EKU)**

Specifies higher-level purposes, including:

- `serverAuth`
- `clientAuth`
- `codeSigning`
- `emailProtection`

A certificate intended for TLS client authentication is not automatically suitable for TLS server authentication.

**Subject Alternative Name (SAN)**

Carries identities such as DNS names and IP addresses:

```text
subjectAltName = DNS:www.example.test,DNS:example.test
```

For an IP address:

```text
subjectAltName = IP:192.0.2.10
```

**Subject Key Identifier (SKI)**

Identifies the public key in the certificate. It is commonly used to help identify the key associated with a certificate.

**Authority Key Identifier (AKI)**

Identifies the key associated with the issuer. It helps clients and PKI software construct certificate chains, particularly where a CA has multiple certificates.

**CRL Distribution Points**

May identify locations from which a CRL can be retrieved.

**Authority Information Access (AIA)**

May provide information such as the issuer certificate location and OCSP responder URL.

### 3.3 Critical extensions

An extension marked `critical` must be understood and processed by a certificate validator. If the validator encounters a critical extension it does not understand, it must reject the certificate.

This prevents a client from silently ignoring a constraint that could affect the certificate's security meaning.

---

## 5. Certificate formats: PEM, DER and PKCS

These formats are frequently confused.

### PEM

PEM is a textual encoding of binary data using Base64 and boundary markers.

Example:

```text
-----BEGIN CERTIFICATE-----
MIID...
-----END CERTIFICATE-----
```

Common PEM labels include:

```text
-----BEGIN CERTIFICATE-----
-----BEGIN PRIVATE KEY-----
-----BEGIN RSA PRIVATE KEY-----
-----BEGIN CERTIFICATE REQUEST-----
-----BEGIN X509 CRL-----
```

PEM is commonly used for certificates, private keys, CSRs and CRLs.

### DER

DER is a binary encoding of ASN.1 data. A certificate stored as DER does not have PEM boundary markers.

To convert a PEM certificate to DER:

```bash
openssl x509 -in certificate.pem -outform DER -out certificate.der
```

To convert DER to PEM:

```bash
openssl x509 -inform DER -in certificate.der -out certificate.pem
```

### PKCS formats

PKCS refers to a family of Public-Key Cryptography Standards.

Some relevant formats:

| Format | Purpose |
|---|---|
| PKCS #1 | RSA key representation |
| PKCS #7 | Cryptographic message syntax; often used for certificate chains |
| PKCS #8 | Private-key information syntax; supports multiple key algorithms |
| PKCS #10 | Certificate Signing Request format |
| PKCS #12 | Container for certificates and private keys, often protected by a password |

A `.p12` or `.pfx` file is commonly a PKCS#12 container. It may contain a private key, the corresponding certificate and intermediate certificates.

**Security point:** a PKCS#12 file containing a private key is sensitive. Password protection does not make it safe to distribute indiscriminately.

---

## 6. Public and private key management

A public-key cryptosystem uses a mathematically related key pair:

- The **private key** must remain secret.
- The **public key** may be distributed openly.

For a certificate-based TLS connection, the server proves possession of the private key corresponding to the public key in its certificate. The exact mechanism depends on the TLS version and cipher suite.

### 5.1 Key algorithms

Common key algorithms include:

| Algorithm | Characteristics |
|---|---|
| RSA | Widely supported; larger keys and signatures |
| ECDSA | Elliptic-curve signatures; generally smaller keys |
| Ed25519 | Modern signature algorithm; not universally supported in every certificate ecosystem or application |

For a new general-purpose CA, RSA or ECDSA are common choices. The algorithm choice must account for the clients and applications that need to validate the certificates.

Do not confuse an algorithm's key size with its security level. For example, RSA-3072 and an elliptic-curve key do not use comparable bit lengths, even though they may offer broadly comparable security levels.

### 5.2 Generate a private key

Generate an RSA private key:

```bash
openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:3072 \
  -out server.key
```

Generate an EC private key using the P-256 curve:

```bash
openssl genpkey \
  -algorithm EC \
  -pkeyopt ec_paramgen_curve:P-256 \
  -out server-ec.key
```

Inspect a private key:

```bash
openssl pkey -in server.key -text -noout
```

Check its public key:

```bash
openssl pkey -in server.key -pubout
```

Protect private keys with restrictive filesystem permissions:

```bash
chmod 600 server.key
```

The command above changes the mode, but does not establish a complete key-protection policy. Ownership, directory permissions, backups, access controls, host security and key rotation matter as well.

For CA private keys, consider stronger isolation than ordinary application-server key storage. Depending on the environment, this may involve an offline root CA, a hardware security module (HSM), or a dedicated signing service.

---

## 7. Certificate Signing Requests (CSRs)

A CSR is a request for a CA to issue a certificate.

It typically contains:

- The requested subject name.
- The applicant's public key.
- Optional attributes and requested extensions.
- A signature made using the corresponding private key.

The CSR signature proves that the applicant possesses the private key corresponding to the submitted public key. It does **not** prove that the applicant is entitled to the requested identity.

That distinction is central to CA security: identity validation and authorisation are responsibilities of the CA's issuance process.

### 6.1 Generate a CSR

Assuming you have already generated `server.key`:

```bash
openssl req -new \
  -key server.key \
  -out server.csr \
  -subj "/C=HU/O=Example Ltd/CN=www.example.test"
```

For a modern TLS server certificate, request SANs as well. One approach is to use an OpenSSL configuration file.

Example `server-req.cnf`:

```ini
[ req ]
prompt = no
distinguished_name = subject
req_extensions = req_ext

[ subject ]
C = HU
O = Example Ltd
CN = www.example.test

[ req_ext ]
subjectAltName = @alt_names

[ alt_names ]
DNS.1 = www.example.test
DNS.2 = example.test
```

Generate the CSR:

```bash
openssl req -new \
  -key server.key \
  -out server.csr \
  -config server-req.cnf
```

Inspect it:

```bash
openssl req -in server.csr -text -noout
```

Verify its self-signature:

```bash
openssl req -in server.csr -verify -noout
```

A CA must not blindly copy every requested extension into the issued certificate. The CA should apply its own issuance policy, verify the requested identity and enforce permitted key usages and names.

---

## 8. Operating a small OpenSSL CA

OpenSSL can operate a basic CA using its `ca` command and a CA configuration file. This is useful for understanding PKI mechanics and is explicitly relevant to the objective.

It is not, by itself, a complete enterprise certificate-management platform.

### 7.1 CA directory structure

Create an isolated lab CA:

```bash
mkdir -p ~/pki-lab/ca/{certs,crl,newcerts,private}
cd ~/pki-lab/ca

chmod 700 private
touch index.txt
echo 1000 > serial
echo 1000 > crlnumber
```

The files have these purposes:

| File or directory | Purpose |
|---|---|
| `certs/` | Issued certificates |
| `crl/` | Certificate revocation lists |
| `newcerts/` | Issued certificates stored by serial number |
| `private/` | CA private key |
| `index.txt` | CA database of issued certificates |
| `serial` | Next certificate serial number |
| `crlnumber` | Next CRL number |

The CA database and serial-number files are operationally important. Losing or inconsistently restoring them can compromise CA operation or cause duplicate serial numbers.

### 7.2 Generate a root CA key

For a lab-only CA:

```bash
openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:4096 \
  -out private/ca.key

chmod 600 private/ca.key
```

The root CA private key is the most sensitive asset in this PKI.

For a production hierarchy, an offline root CA is a common design. It signs intermediate CA certificates, while the intermediate CA performs routine issuance. This reduces the root key's exposure.

### 7.3 Create the root CA certificate

Create a self-signed root certificate:

```bash
openssl req -x509 -new \
  -key private/ca.key \
  -sha256 \
  -days 3650 \
  -out certs/ca.crt \
  -subj "/C=HU/O=Example Lab/CN=Example Lab Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
```

This is a self-signed root certificate. It is not automatically trusted by systems merely because it exists.

To trust it in a test environment, explicitly add it to the relevant trust store or pass it as a trusted CA file to the application performing validation.

### 7.4 OpenSSL CA configuration

The `openssl ca` command uses a configuration file to define the CA database, key, certificate, policy and certificate extensions.

A minimal illustrative configuration:

```ini
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = /home/labuser/pki-lab/ca
database          = $dir/index.txt
new_certs_dir     = $dir/newcerts
certificate       = $dir/certs/ca.crt
private_key       = $dir/private/ca.key
serial            = $dir/serial
crlnumber         = $dir/crlnumber

default_md        = sha256
default_days      = 365
default_crl_days  = 30

policy            = policy_loose
x509_extensions   = server_cert

[ policy_loose ]
countryName             = optional
stateOrProvinceName     = optional
localityName            = optional
organizationName        = optional
organizationalUnitName  = optional
commonName              = supplied
emailAddress            = optional

[ server_cert ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
```

Replace `/home/labuser` with the actual absolute path of your lab user's home directory.

This is a teaching configuration, not a complete production CA policy. In particular, a real CA needs controlled identity verification, issuance authorisation, audit logging, backup and recovery procedures, and protection of the signing key.

### 7.5 Sign a server CSR

Assuming `server.csr` is in the current directory:

```bash
openssl ca \
  -config openssl.cnf \
  -in server.csr \
  -out certs/server.crt \
  -extensions server_cert \
  -batch
```

Inspect the issued certificate:

```bash
openssl x509 -in certs/server.crt -text -noout
```

Verify the chain:

```bash
openssl verify \
  -CAfile certs/ca.crt \
  certs/server.crt
```

**Important SAN detail:** the example CA configuration above does not yet copy SAN from the CSR. A real configuration must explicitly define the SAN policy and extension handling. For a controlled lab, you can add a CA-side extension section such as:

```ini
[ server_cert ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
subjectAltName = DNS:www.example.test,DNS:example.test
```

This hard-codes the SAN names for the lab. For a real CA, names should be selected and authorised by the CA, not trusted merely because the requester included them.

---

## 9. Certificate lifecycle and CA operations

A certificate is not a permanent credential. It has a lifecycle:

1. Key generation.
2. CSR creation.
3. Identity validation and issuance approval.
4. Certificate signing and publication.
5. Installation and use.
6. Monitoring and renewal.
7. Revocation when necessary.
8. Expiration and replacement.

### 8.1 Serial numbers

A CA assigns a serial number to each issued certificate. The issuer name and serial number together identify a certificate in the PKI context.

Serial numbers should be unique for certificates issued by the same CA. They should not be reused.

### 8.2 Renewal

Renewal usually involves issuing a new certificate before the old one expires.

The organisation must decide whether to reuse the existing private key or generate a new key pair. Key rotation is generally preferable when practical, especially after suspected compromise or when the key has been used for a long time.

### 8.3 Revocation

A certificate may need to be revoked before its expiry date if:

- The private key is compromised.
- The subject identity is no longer valid.
- The certificate was issued incorrectly.
- The CA key or issuing process has been compromised.
- The certificate is no longer authorised for use.

Revocation is not the same as deleting a certificate file. A relying party needs a mechanism to learn that the certificate is no longer valid.

### 8.4 Certificate Revocation Lists (CRLs)

A CRL is a CA-signed list of revoked certificates.

It includes information such as:

- Issuer.
- CRL issue time.
- Next update time.
- Revoked certificate serial numbers.
- Revocation dates.
- Optional reason codes.

Generate a CRL with OpenSSL:

```bash
openssl ca \
  -config openssl.cnf \
  -gencrl \
  -out crl/ca.crl
```

Inspect it:

```bash
openssl crl -in crl/ca.crl -text -noout
```

A CRL can be verified against the CA certificate:

```bash
openssl crl \
  -in crl/ca.crl \
  -CAfile certs/ca.crt \
  -verify
```

Revoke a certificate (optionally specifying a revocation reason code):

```bash
openssl ca \
  -config openssl.cnf \
  -revoke certs/server.crt \
  -crl_reason keyCompromise
```

Standard RFC 5280 revocation reason codes supported by OpenSSL include:

| Reason Code | Typical Use Case |
|---|---|
| `unspecified` | Default reason when none is given |
| `keyCompromise` | Private key is known or suspected to be compromised |
| `CACompromise` | Issuing CA private key compromised |
| `affiliationChanged` | Subject is no longer affiliated with the organisation |
| `superseded` | Replaced by a new certificate prior to expiry |
| `cessationOfOperation` | Service or host retired |
| `certificateHold` | Temporary revocation (suspension); can be released later |
| `removeFromCRL` | Used in delta CRLs |

Regenerate the CRL after revocation:

```bash
openssl ca -config openssl.cnf -gencrl -out crl/ca.crl
```

!!! warning "Operational Limitation: Active Revocation Checking"
    Clients do not automatically check CRLs or OCSP by default in many command-line tools and libraries. Revocation checking must often be explicitly requested (such as `-crl_check` in OpenSSL) or enabled in application configurations.

### 8.5 OCSP

Online Certificate Status Protocol (OCSP) allows a client to query a responder about the status of a certificate.

The responder can report:

- `good`
- `revoked`
- `unknown`

OCSP is not a universal guarantee that a client checks revocation. Clients may soft-fail, hard-fail, use cached responses, or not perform OCSP checks at all.

The exam objective explicitly lists CRL and OCSP, so understand the distinction:

| CRL | OCSP |
|---|---|
| CA publishes a signed list | Client queries a responder |
| May contain many revoked certificates | Normally asks about an individual certificate |
| Client downloads and checks list | Client receives a status response |
| Can become large | Depends on responder availability and client behaviour |

---

## 10. Certificate Transparency

Certificate Transparency (CT) is a system for making the issuance of publicly trusted TLS certificates observable.

Publicly trusted CAs submit certificate information to publicly auditable, append-only logs. These logs make it easier for domain owners and others to detect certificates issued unexpectedly for a domain.

Important concepts:

- **CT log:** an append-only log that accepts and records certificate information.
- **Signed Certificate Timestamp (SCT):** cryptographic evidence that a certificate or precertificate has been submitted to a CT log.
- **Monitoring:** domain owners can monitor CT logs for certificates issued for their domains.

CT is not a CA and does not issue certificates. Nor does an SCT, by itself, prove that a certificate is trustworthy or correctly issued. Normal certificate validation is still required.

CT is especially relevant to publicly trusted Web PKI. A private internal CA does not automatically participate in the public CT ecosystem.

## 11. Let's Encrypt, ACME and certbot

### 10.1 Let's Encrypt

Let's Encrypt is a publicly trusted certificate authority that provides automated certificate issuance.

Its main operational benefit is automation: certificates can be issued and renewed without manual intervention for every renewal cycle.

Let's Encrypt certificates are publicly trusted by browsers and operating systems that trust its issuing hierarchy.

### 10.2 ACME

The Automatic Certificate Management Environment (ACME) protocol automates certificate lifecycle operations between an ACME client and a CA.

The protocol is standardised in RFC 8555.

A simplified ACME workflow:

1. The client creates an account with the CA.
2. The client requests authorisation for an identifier, such as a DNS name.
3. The CA provides a challenge.
4. The client proves control of the identifier.
5. The CA validates the challenge.
6. The client submits a certificate order and CSR.
7. The CA issues the certificate.
8. The client retrieves and installs it.
9. The client renews it before expiration.

### 10.3 ACME challenge types

**HTTP-01**

The client makes a token available through a specific HTTP path under the requested domain. The CA retrieves it over HTTP.

Typical requirements:

- The domain must resolve to the validating server.
- The CA must be able to reach the server over TCP port 80.
- The challenge response must be served at the expected path.

**DNS-01**

The client creates a TXT record under `_acme-challenge` for the domain.

Advantages:

- Can validate names without exposing an HTTP service.
- Supports wildcard certificate issuance.
- Can be automated through DNS provider APIs.

Disadvantages:

- Requires DNS control.
- API credentials must be protected carefully.
- DNS propagation and caching can delay validation.

**TLS-ALPN-01**

The client proves control using a specially constructed TLS response over port 443. It is useful in certain reverse-proxy and web-server deployments, but has more specific implementation requirements.

### 10.4 certbot

Certbot is an ACME client commonly used with Let's Encrypt.

Examples:

Obtain a certificate using standalone HTTP validation:

```bash
sudo certbot certonly --standalone \
  -d www.example.test
```

Obtain a certificate using the webroot method:

```bash
sudo certbot certonly --webroot \
  -w /var/www/html \
  -d www.example.test
```

List certificates managed by certbot:

```bash
sudo certbot certificates
```

Test renewal:

```bash
sudo certbot renew --dry-run
```

Typical certificate locations:

```text
/etc/letsencrypt/live/
/etc/letsencrypt/archive/
/etc/letsencrypt/renewal/
```

The `live` directory generally contains symbolic links to the current certificate and key files in `archive`.

A successful renewal is not the whole job. The web server or application must also load the new certificate. Depending on the installation, this may require a deploy hook or service reload.

For example:

```bash
sudo certbot renew \
  --deploy-hook "systemctl reload nginx"
```

Do not assume that every certbot installation uses the same scheduler. Depending on the distribution and installation method, renewal may be triggered by a systemd timer or cron. Check the actual host:

```bash
systemctl list-timers | grep -i certbot
```

### 10.5 CFSSL

CFSSL is a PKI toolkit originally developed by Cloudflare. It provides command-line tools and an API for certificate operations.

Its capabilities include:

- Key generation.
- CSR generation.
- Certificate signing.
- CA management.
- Certificate inspection.
- JSON-based signing profiles.
- An HTTP signing API.

A typical CFSSL workflow uses JSON configuration to define CA signing policies and profiles. A profile can constrain properties such as certificate expiry and key usages.

For the exam, understand what CFSSL is used for and how it fits into a CA workflow. You are not expected to treat it as interchangeable with every OpenSSL command.

---

## 12. Practical lab: create, issue, inspect and revoke a certificate

This lab combines the key operations from the objective. It is designed for an isolated Linux VM, not a production server.

### Safety assumptions

- Use a disposable VM or a dedicated lab directory.
- Do not use real organisational private keys.
- Do not install the lab root CA into your everyday workstation's global trust store.
- Do not expose the lab CA or its private key to the network.
- The commands below assume OpenSSL is installed.
- The CA configuration's `dir` value must match your actual lab directory.

### Lab A: generate a CA and server certificate

Create the lab structure and CA key as described in sections 7.1–7.3.

Create the CA configuration file, making sure the `dir` path is correct.

Create a server key and CSR:

```bash
openssl genpkey \
  -algorithm RSA \
  -pkeyopt rsa_keygen_bits:2048 \
  -out server.key

openssl req -new \
  -key server.key \
  -out server.csr \
  -subj "/C=HU/O=Example Lab/CN=www.example.test"
```

For this lab, configure the CA's `server_cert` extension section to include:

```ini
subjectAltName = DNS:www.example.test
```

Sign the CSR:

```bash
openssl ca \
  -config openssl.cnf \
  -in server.csr \
  -out certs/server.crt \
  -extensions server_cert \
  -batch
```

Inspect the certificate:

```bash
openssl x509 \
  -in certs/server.crt \
  -noout \
  -subject \
  -issuer \
  -serial \
  -dates \
  -ext subjectAltName \
  -ext basicConstraints \
  -ext keyUsage \
  -ext extendedKeyUsage
```

Verify the certificate chain and hostname:

```bash
openssl verify \
  -CAfile certs/ca.crt \
  -purpose sslserver \
  -verify_hostname www.example.test \
  certs/server.crt
```

Expected result:

```text
certs/server.crt: OK
```

This verifies the certificate against the supplied CA file and checks the intended server purpose and hostname. It does not test a real TLS handshake or an application server's certificate configuration.

### Lab B: inspect the CSR

```bash
openssl req -in server.csr -noout -text
```

Check the CSR signature:

```bash
openssl req -in server.csr -verify -noout
```

Compare the public keys in the private key and CSR:

```bash
openssl pkey -in server.key -pubout -outform DER |
  openssl dgst -sha256

openssl req -in server.csr -pubkey -noout |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256
```

The hashes should match.

### Lab C: revoke and verify the revocation record

Revoke the issued certificate specifying `keyCompromise`:

```bash
openssl ca \
  -config openssl.cnf \
  -revoke certs/server.crt \
  -crl_reason keyCompromise
```

Generate a new CRL:

```bash
openssl ca \
  -config openssl.cnf \
  -gencrl \
  -out crl/ca.crl
```

Inspect the CRL:

```bash
openssl crl -in crl/ca.crl -text -noout
```

Try verification with CRL checking enabled:

```bash
openssl verify \
  -CAfile certs/ca.crt \
  -CRLfile crl/ca.crl \
  -crl_check \
  certs/server.crt
```

Expected result: verification fails because the certificate has been revoked.

This is an important distinction: ordinary chain verification does not necessarily check revocation. In this example, `-crl_check` explicitly requests it.

### Lab D: certificate expiry monitoring

Check whether a certificate expires within the next 30 days:

```bash
openssl x509 \
  -in certs/server.crt \
  -checkend $((30 * 24 * 60 * 60)) \
  -noout
```

Exit status:

- `0`: the certificate does not expire within the specified interval.
- Non-zero: the certificate expires within the interval, or the check failed.

This can be integrated into monitoring scripts.

---

## 13. Troubleshooting scenarios

### Scenario 1: `unable to get local issuer certificate`

Possible causes:

- The intermediate certificate is missing.
- The wrong CA certificate was supplied.
- The chain file is incomplete.
- The issuer certificate is not available in the trust store.

Useful commands:

```bash
openssl x509 -in server.crt -noout -issuer
openssl x509 -in intermediate.crt -noout -subject
openssl verify -CAfile root-ca.crt \
  -untrusted intermediate.crt server.crt
```

The issuer DN of the server certificate should correspond to the subject DN of the issuing intermediate certificate.

### Scenario 2: `certificate has expired`

Inspect the validity period:

```bash
openssl x509 -in server.crt -noout -dates
```

Also check the system clock:

```bash
timedatectl status
```

A certificate can appear expired if the host clock is significantly ahead. Conversely, an incorrect clock can make an expired certificate appear valid.

### Scenario 3: hostname mismatch

Inspect SAN:

```bash
openssl x509 -in server.crt \
  -noout -ext subjectAltName
```

Test hostname verification:

```bash
openssl verify \
  -CAfile ca.crt \
  -verify_hostname www.example.test \
  server.crt
```

A certificate issued for `example.test` is not automatically valid for `www.example.test`. The required DNS names must be covered by SAN entries.

### Scenario 4: `CA certificate and CA private key do not match`

Compare their public keys:

```bash
openssl pkey -in ca.key -pubout -outform DER |
  openssl dgst -sha256

openssl x509 -in ca.crt -pubkey -noout |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256
```

If the hashes differ, the certificate does not correspond to the private key.

### Scenario 5: OpenSSL rejects the certificate for an unsuitable purpose

Inspect extensions:

```bash
openssl x509 -in server.crt -noout -text
```

Check:

- `basicConstraints`
- `keyUsage`
- `extendedKeyUsage`

A certificate with `CA:TRUE` is not an ordinary server certificate. A certificate restricted to `clientAuth` may not be acceptable for server authentication.

### Scenario 6: ACME HTTP-01 validation fails

Investigate:

- DNS resolution and whether it points to the correct host.
- Firewall and NAT rules for TCP port 80.
- Whether another service occupies port 80.
- Reverse-proxy routing for `/.well-known/acme-challenge/`.
- Whether the challenge response is publicly reachable.

For DNS-01, investigate the TXT record, DNS propagation, stale records and API permissions.

---

## 14. Key facts and terminology to remember

| Term | Exam-relevant meaning |
|---|---|
| Symmetric encryption | Single shared secret used for encryption and decryption (e.g. AES, ChaCha20); fast bulk cipher |
| Asymmetric encryption | Key pair (public/private) used for key exchange, identity verification, and signatures (e.g. RSA, ECC) |
| Hybrid encryption | Combining asymmetric key exchange/auth with symmetric bulk data encryption (TLS, SSH, LUKS) |
| Cryptographic hash | Deterministic, one-way fixed-size digest of input data; provides integrity and signature verification |
| Salt | Cryptographically random data added to inputs before hashing/KDF to thwart rainbow tables and precomputed dictionary attacks |
| KDF | Key Derivation Function (PBKDF2, Argon2id); stretches and salts passwords to derive strong keys |
| X.509 | Standard certificate format |
| PKI | Infrastructure and policies for managing public-key certificates |
| CA | Certificate Authority; signs and manages certificates |
| RA | Registration Authority; performs identity validation and authorisation |
| CSR | Certificate Signing Request, normally PKCS#10 |
| DN | Distinguished Name |
| SAN | Subject Alternative Name; carries identities such as DNS names and IP addresses |
| EKU | Extended Key Usage; restricts certificate purposes |
| CRL | Certificate Revocation List |
| OCSP | Online Certificate Status Protocol |
| PEM | Base64-encoded representation with textual boundaries |
| DER | Binary ASN.1 encoding |
| PKCS#12 | Container format commonly used for certificates and private keys |
| Trust anchor | Certificate or public key explicitly trusted by a relying party |
| Intermediate CA | CA authorised by another CA to issue certificates |
| SCT | Signed Certificate Timestamp associated with Certificate Transparency |
| ACME | Protocol for automated certificate management |

### Particularly important distinctions

1. A CSR proves possession of a private key, **not ownership of a requested domain name**.
2. A self-signed certificate is not automatically trusted.
3. A certificate's signature being valid does not mean the certificate is valid for every purpose.
4. SAN is the modern mechanism for specifying DNS names and IP addresses.
5. A CA's private key must be protected more carefully than an ordinary server private key.
6. A certificate can be revoked while it is still within its validity period.
7. CRL and OCSP are revocation mechanisms, but clients do not necessarily use them automatically.
8. A certificate chain normally contains the leaf certificate and intermediate certificates; the root trust anchor is normally obtained from the client's trust store.
9. OpenSSL's `ca` command is useful for learning and small controlled environments, but its own documentation warns about its limitations as a production CA application.
10. ACME automates certificate issuance and renewal; it does not eliminate the need to protect private keys and validate the resulting deployment.

---

## 15. Exam-style questions

Try answering these before reading the explanations.

### Question 1

Which statement best describes the purpose of an X.509 certificate?

A. It encrypts the private key of the certificate subject.  
B. It binds an identity to a public key and carries an issuer's signature.  
C. It stores the complete certificate chain and all private keys.  
D. It proves that the subject's computer is free of malware.  

??? success "Reveal Answer"
    **Answer: B**

    An X.509 certificate binds a subject identity to a public key. The issuer signs the certificate contents. The certificate does not contain the corresponding private key.

### Question 2

Which extension identifies whether a certificate may act as a CA?

A. Subject Alternative Name  
B. Extended Key Usage  
C. Basic Constraints  
D. Authority Information Access  

??? success "Reveal Answer"
    **Answer: C**

    Basic Constraints contains the CA flag and may contain a path-length constraint. A CA certificate normally has `CA:TRUE`.

### Question 3

A server certificate contains `CN=www.example.test`, but no SAN extension. What is the correct modern operational approach?

A. Rely on the CN because it always takes precedence.  
B. Add the required DNS identity to SAN.  
C. Add the DNS name to Key Usage.  
D. Add the root CA name to SAN.  

??? success "Reveal Answer"
    **Answer: B**

    Modern TLS server identity verification relies on SAN. Do not rely on the legacy CN-only approach.

### Question 4

What does successful CSR signature verification establish?

A. The requester owns the requested domain.  
B. The requester is authorised by the organisation.  
C. The CSR was signed using the private key corresponding to its public key.  
D. The CA has already issued a valid certificate.  

??? success "Reveal Answer"
    **Answer: C**

    CSR verification establishes possession of the corresponding private key. Identity verification remains a separate CA responsibility.

### Question 5

Which PKCS standard is associated with a certificate signing request?

A. PKCS#1  
B. PKCS#7  
C. PKCS#10  
D. PKCS#12  

??? success "Reveal Answer"
    **Answer: C**

    PKCS#10 defines the Certificate Signing Request format.

### Question 6

Which statement about a self-signed root certificate is correct?

A. It is trusted by every Linux distribution automatically.  
B. It is trusted because its issuer and subject are identical.  
C. It becomes a trust anchor when explicitly trusted by the relying party.  
D. It cannot issue intermediate certificates.  

??? success "Reveal Answer"
    **Answer: C**

    Self-signing does not establish trust. Trust is established through the client's trust configuration or another explicit trust mechanism.

### Question 7

Which OpenSSL command generates a CRL using a configured CA?

A. `openssl req -gencrl`  
B. `openssl ca -gencrl`  
C. `openssl x509 -revoke`  
D. `openssl verify -gencrl`  

??? success "Reveal Answer"
    **Answer: B**

    `openssl ca -gencrl` generates a certificate revocation list using the CA configuration and database.

### Question 8

What is the principal difference between CRL and OCSP?

A. CRL is for RSA certificates; OCSP is for EC certificates.  
B. CRL publishes a signed list of revoked certificates; OCSP provides an online certificate status response.  
C. CRL is used only by browsers; OCSP is used only by servers.  
D. CRL validates hostnames; OCSP validates IP addresses.  

??? success "Reveal Answer"
    **Answer: B**

    CRLs distribute revocation information in list form. OCSP provides a response about a certificate's status.

### Question 9

Which ACME challenge is normally required for wildcard certificate issuance?

A. HTTP-01  
B. DNS-01  
C. TLS-ALPN-01  
D. OCSP-01  

??? success "Reveal Answer"
    **Answer: B**

    DNS-01 uses a DNS TXT record to prove control of the domain. It supports wildcard certificate issuance.

### Question 10

Which statement about Certificate Transparency is correct?

A. CT replaces certificate chain validation.  
B. CT logs issue certificates on behalf of CAs.  
C. CT makes publicly trusted certificate issuance more observable through auditable logs.  
D. CT automatically revokes certificates that domain owners do not recognise.  

??? success "Reveal Answer"
    **Answer: C**

    CT provides public observability of certificate issuance. It does not replace normal certificate validation or automatically revoke certificates.

---

### Fill-in-the-Blank Questions

### Question 11
Which OpenSSL subcommand is used to manage an active CA database and revoke issued certificates?

??? success "Reveal Answer"
    **Answer:** `ca` (or `openssl ca`)

### Question 12
Which OpenSSL option passed to `openssl ca -revoke <cert>` specifies the RFC 5280 reason for revoking a compromised certificate?

??? success "Reveal Answer"
    **Answer:** `-crl_reason`

### Question 13
Which X.509v3 extension must contain `CA:TRUE` for a certificate to sign other subordinate certificates?

??? success "Reveal Answer"
    **Answer:** `basicConstraints`

---

## 16. Authoritative references

These are useful references for deeper study and command-level verification:

- **LPI — Official 303-300 objectives, version 3.0:** [LPIC-3 Security Exam Objectives](https://www.lpi.org/our-certifications/exam-303-objectives/)
- **LPI — LPIC-3 Security overview:** [LPIC-3 Security Certification](https://www.lpi.org/our-certifications/lpic-3-303-overview/)
- **OpenSSL — `openssl req`:** [OpenSSL CSR documentation](https://docs.openssl.org/master/man1/openssl-req/)
- **OpenSSL — `openssl ca`:** [OpenSSL CA documentation](https://docs.openssl.org/master/man1/openssl-ca/)
- **OpenSSL — Certificate verification:** [OpenSSL Verification Options](https://docs.openssl.org/master/man1/openssl-verification-options/)
- **RFC 5280:** Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
- **RFC 6960:** X.509 Internet Public Key Infrastructure Online Certificate Status Protocol.
- **RFC 8555:** Automatic Certificate Management Environment (ACME).

The RFCs can be found through the [RFC Editor](https://www.rfc-editor.org/).

---

## Chapter Summary & Next Steps

| Status | Official Objective |
|---|---|
| **Completed** | 331.1 — X.509 Certificates and Public Key Infrastructures |
| **Next Chapter** | [331.2 — X.509 Certificates for Encryption, Signing and Authentication](331-2-certificates-for-signing-and-authentication.md) |

**Suggested practical review before proceeding:** Complete the lab exercises through certificate revocation, then verify with `openssl verify -CAfile ca.crt -CRLfile ca.crl -crl_check certs/server.crt` to confirm that revocation status is properly enforced.

*Scope note: This is original study material aligned with LPI's published objectives, not official LPI courseware.*
