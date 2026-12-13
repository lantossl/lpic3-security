# 331.2 — X.509 Certificates for Encryption, Signing and Authentication

**Objective weight: 4**

This is the second objective in Topic 331, Cryptography. It builds directly on the previous PKI chapter (331.1), but moves from issuing certificates to deploying them in real TLS services.

The official LPI objective requires you to understand SSL/TLS versions and ciphers, configure Apache HTTPD with `mod_ssl`, implement SNI and HSTS, serve certificate chains, authenticate users with client certificates, configure OCSP stapling, and use OpenSSL for client and server testing. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/)

The emphasis of this chapter is on the boundary between cryptographic identity and application-level authorisation. A TLS handshake can prove possession of a private key, but it does not automatically mean that the authenticated identity is authorised to access a particular application resource.

---

## 1. Learning objectives

By the end of this lesson, you should be able to:

1. Explain the differences between SSL and TLS and identify obsolete protocol versions.
2. Explain TLS authentication, key exchange, encryption and integrity protection.
3. Distinguish TLS 1.2 and TLS 1.3 cipher suite naming and configuration.
4. Configure Apache HTTP Server 2.4 with `mod_ssl`.
5. Deploy a certificate chain correctly.
6. Configure multiple HTTPS virtual hosts using SNI.
7. Implement HSTS and understand its operational consequences.
8. Configure mutual TLS (mTLS) with client certificates.
9. Understand how Apache exposes certificate information to applications.
10. Configure and troubleshoot OCSP stapling.
11. Use `openssl s_client` and `openssl s_server` for TLS diagnosis and testing.

## 2. SSL and TLS architecture

### 2.1 SSL versus TLS

SSL (Secure Sockets Layer) was the predecessor to TLS (Transport Layer Security).

| Protocol | Status | Operational interpretation |
|--------|--------|--------|
| SSL 2.0 | Obsolete | Must not be enabled |
| SSL 3.0 | Obsolete | Vulnerable; must not be enabled |
| TLS 1.0 | Deprecated | Do not enable for modern deployments |
| TLS 1.1 | Deprecated | Do not enable for modern deployments |
| TLS 1.2 | Current, widely supported | Acceptable with secure configuration |
| TLS 1.3 | Modern standard | Preferred where client compatibility permits |

TLS 1.0 and 1.1 were formally deprecated by RFC 8996. TLS 1.2 is specified by RFC 5246, while TLS 1.3 is specified by RFC 8446.

The term `SSL` nevertheless remains embedded in many names:

- `mod_ssl`
- `SSLEngine`
- `SSLProtocol`
- `openssl s_client`
- SSL certificates (informal terminology)

These names do not mean that SSL 2.0 or SSL 3.0 should be used.

### 2.2 What TLS provides

TLS operates as a **hybrid cryptosystem**, combining asymmetric cryptography, symmetric encryption, and cryptographic hashing:

- **Confidentiality via Symmetric Encryption:** Once the handshake is complete, bulk application data is encrypted using high-performance symmetric ciphers (e.g. AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305).
- **Integrity via Cryptographic Hashing & AEAD:** Cryptographic hash functions (such as SHA-256 and SHA-384) verify message integrity and drive the TLS key derivation schedule. Modern TLS suites use Authenticated Encryption with Associated Data (AEAD) to guarantee both confidentiality and integrity simultaneously.
- **Authentication via Asymmetric Cryptography:** The server proves its identity using an asymmetric key pair and an X.509 certificate. Senders verify the server's public-key signature against trusted CA roots.
- **Optional Client Authentication (Mutual TLS / mTLS):** A client can also present its own X.509 certificate, proving possession of an asymmetric private key to authenticate to the server.

Server authentication is the usual HTTPS model. Mutual TLS adds certificate-based client authentication.

TLS does not inherently establish that an authenticated user has permission to perform an operation. That remains an application or authorisation-system responsibility.

### 2.3 The TLS handshake

A simplified TLS 1.2 handshake looks like this:

```
Client                                      Server
  |                                           |
  | -------- ClientHello -------------------> |
  |                                           |
  | <------- ServerHello -------------------- |
  | <------- Certificate -------------------- |
  | <------- ServerKeyExchange (if needed) -- |
  | <------- ServerHelloDone ---------------- |
  |                                           |
  | -------- ClientKeyExchange -------------> |
  | -------- ChangeCipherSpec --------------> |
  | -------- Finished ----------------------> |
  |                                           |
  | <------- ChangeCipherSpec ---------------- |
  | <------- Finished ----------------------- |
  |                                           |
  | ===== Encrypted application traffic ===== |
```



This is deliberately simplified. The precise handshake depends on the selected cipher suite, authentication mode, extensions and whether session resumption is used.

A TLS 1.3 handshake is different:

```
Client                                      Server
  |                                           |
  | -------- ClientHello -------------------> |
  |                                           |
  | <------- ServerHello -------------------- |
  | <------- EncryptedExtensions ------------ |
  | <------- Certificate -------------------- |
  | <------- CertificateVerify -------------- |
  | <------- Finished ----------------------- |
  |                                           |
  | -------- Finished ----------------------> |
  |                                           |
  | ===== Encrypted application traffic ===== |
```



The TLS 1.3 handshake encrypts more of the handshake messages after the ServerHello. Its normal handshake is also more streamlined.

**Important:** TLS 1.3 does not use the same cipher-suite structure as TLS 1.2.

---

## 3. Cipher suites and cryptographic parameters

A cipher suite defines cryptographic algorithms used by a TLS connection.

### 3.1 TLS 1.2 cipher suite example

Consider:

```
ECDHE-RSA-AES128-GCM-SHA256
```



Its components are:

| Component | Meaning |
|--------|--------|
| ECDHE | Ephemeral elliptic-curve Diffie–Hellman key exchange |
| RSA | Server authentication using an RSA certificate/key |
| AES128 | AES with a 128-bit key |
| GCM | Galois/Counter Mode, providing authenticated encryption |
| SHA256 | Hash used in the TLS 1.2 suite's PRF context |

ECDHE provides forward secrecy when ephemeral key material is securely generated and discarded.

Forward secrecy means that compromise of the server's long-term private key at a later date does not, by itself, allow an attacker to decrypt previously recorded sessions that used ephemeral key exchange.

### 3.2 TLS 1.3 cipher suites

TLS 1.3 cipher suite names are different.

For example:

```
TLS_AES_128_GCM_SHA256
```



This identifies:

- AES-128-GCM as the authenticated encryption algorithm.
- SHA-256 as the hash algorithm used by the TLS 1.3 key schedule.

It does not specify RSA versus ECDSA authentication or the key exchange algorithm. Those are negotiated separately.

Other important TLS 1.3 suites include:

```
TLS_AES_256_GCM_SHA384
TLS_CHACHA20_POLY1305_SHA256
```



### 3.3 Apache protocol configuration

The main directive is:

```
SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1
```



For a modern deployment where TLS 1.2 and TLS 1.3 are supported:

```
SSLProtocol -all +TLSv1.2 +TLSv1.3
```



This explicitly enables only the two selected versions.

Actual support depends on the Apache build and linked OpenSSL library. Check both:

```
apachectl -v
openssl version -a
```



On some distributions, Apache is linked to a distribution-maintained OpenSSL build with backported security patches. Do not infer the effective security level solely from the upstream version string.

### 3.4 Cipher configuration

For TLS 1.2 and earlier, Apache uses:

```
SSLCipherSuite
```



For TLS 1.3, Apache provides a separate directive:

```
SSLCipherSuite TLSv1.3 ...
```



An illustrative TLS 1.2 configuration:

```
SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20
SSLHonorCipherOrder off
```



For TLS 1.3, a possible configuration is:

```
SSLCipherSuite TLSv1.3 TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
```



These are examples, not universal recommendations for every client population. The exact accepted cipher names and available algorithms depend on the linked OpenSSL version and build configuration.

LPI explicitly excludes cipher-specific knowledge from this objective. You should understand what cipher suites do and how Apache configures them, but you do not need to memorise individual cipher names.

**Legacy distinction:** TLS 1.2 cipher-suite configuration is still relevant. Older SSL-era configuration examples that enable weak ciphers or SSLv3 should be recognised as obsolete, not copied into modern systems.

---

## 4. Apache HTTP Server and mod_ssl

### 4.1 Verify module availability

On Debian and Ubuntu:

```
apache2ctl -M | grep ssl
```



Enable the module if necessary:

```
sudo a2enmod ssl
```



On RHEL-compatible distributions:

```
httpd -M | grep ssl
```



The package is commonly called `mod_ssl` on RHEL-derived systems.

Check the configuration:

```
sudo apachectl configtest
```



or:

```
sudo apache2ctl configtest
```



The service name is usually:

- Debian/Ubuntu: `apache2`
- RHEL/Rocky/AlmaLinux: `httpd`

### 4.2 Configuration locations

| Distribution family | Typical locations |
|--------|--------|
| Debian/Ubuntu | `/etc/apache2/apache2.conf` |
| Debian/Ubuntu | `/etc/apache2/sites-available/` |
| Debian/Ubuntu | `/etc/apache2/sites-enabled/` |
| Debian/Ubuntu | `/etc/apache2/mods-enabled/ssl.conf` |
| RHEL family | `/etc/httpd/conf/httpd.conf` |
| RHEL family | `/etc/httpd/conf.d/` |
| RHEL family | `/etc/httpd/conf.modules.d/` |

The exact arrangement is distribution-specific. Always inspect the active configuration rather than assuming that a file is included.

Useful commands:

```
apachectl -S
apachectl -M
apachectl -t -D DUMP_VHOSTS
apachectl -t -D DUMP_RUN_CFG
```



These help identify loaded modules, virtual hosts and configuration problems.

### 4.3 Basic HTTPS virtual host

Assume:

- DNS name: `www.example.test`
- Certificate: `/etc/ssl/certs/www.example.test.crt`
- Private key: `/etc/ssl/private/www.example.test.key`
- Intermediate certificate chain: `/etc/ssl/certs/example-intermediates.pem`

A basic configuration:

```
Listen 443

<VirtualHost *:443>
    ServerName www.example.test
    ServerAlias example.test

    DocumentRoot /var/www/example

    SSLEngine on

    SSLCertificateFile \
        /etc/ssl/certs/www.example.test.crt

    SSLCertificateKeyFile \
        /etc/ssl/private/www.example.test.key

    SSLCertificateChainFile \
        /etc/ssl/certs/example-intermediates.pem

    SSLProtocol -all +TLSv1.2 +TLSv1.3

    ErrorLog ${APACHE_LOG_DIR}/example-ssl-error.log
    CustomLog ${APACHE_LOG_DIR}/example-ssl-access.log combined
</VirtualHost>
```



The `SSLCertificateChainFile` directive is part of older Apache configuration practice. With Apache 2.4.8 and later, intermediate certificates can be included in the file specified by `SSLCertificateFile`, so the separate chain directive is generally unnecessary.

A contemporary configuration commonly uses:

```
SSLCertificateFile /etc/ssl/certs/fullchain.pem
SSLCertificateKeyFile /etc/ssl/private/privkey.pem
```



The `fullchain.pem` file should contain the leaf certificate followed by the necessary intermediate certificates.

Do not normally append the root CA certificate to the chain served by the web server. Clients are expected to obtain the trust anchor independently.

### 4.4 File permissions

Private keys must be readable by the Apache process, but not generally readable by ordinary users.

For example:

```
sudo chown root:root /etc/ssl/private/www.example.test.key
sudo chmod 600 /etc/ssl/private/www.example.test.key
```



Whether Apache can read the key after privilege dropping depends on its startup model and distribution configuration. The master process commonly reads key material before workers drop privileges, but test the actual service.

On SELinux-enabled systems, filesystem labels also matter:

```
ls -Z /etc/ssl/private/
```



A correct Unix mode does not compensate for an incorrect SELinux label.

---

## 5. SNI — Server Name Indication

### 5.1 Why SNI exists

Historically, a TLS server needed to select its certificate before receiving the HTTP request.

But the HTTP `Host` header is transmitted only after the TLS handshake has completed.

If several HTTPS websites share the same IP address and port, the server needs another mechanism to determine which certificate to present.

SNI solves this problem.

The client sends the requested hostname in the TLS ClientHello using the Server Name Indication extension.

The server can then select the appropriate virtual host and certificate.

```
Client
  |
  | ClientHello
  | SNI = api.example.test
  |
  v
Apache :443
  |
  +-- www.example.test
  |
  +-- api.example.test  <--- selected
  |
  +-- admin.example.test
```



SNI is defined in RFC 6066.

### 5.2 Multiple HTTPS virtual hosts

Example:

```
<VirtualHost *:443>
    ServerName www.example.test

    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/www.crt
    SSLCertificateKeyFile /etc/ssl/private/www.key

    DocumentRoot /var/www/www
</VirtualHost>

<VirtualHost *:443>
    ServerName api.example.test

    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/api.crt
    SSLCertificateKeyFile /etc/ssl/private/api.key

    DocumentRoot /var/www/api
</VirtualHost>
```



Apache selects the appropriate TLS virtual host based on SNI when the client supports it.

An important limitation: a client that does not send SNI cannot reliably select a name-based certificate. The default TLS virtual host handles such connections.

### 5.3 Test SNI

Use:

```
openssl s_client \
  -connect 127.0.0.1:443 \
  -servername api.example.test \
  -showcerts
```



Without SNI:

```
openssl s_client \
  -connect 127.0.0.1:443 \
  -showcerts
```



Compare the certificates presented by the server.

You can also use:

```
curl -v --resolve api.example.test:443:127.0.0.1 \
  https://api.example.test/
```



`--resolve` directs the hostname to the specified address while preserving the hostname used for TLS verification and HTTP routing.

**Troubleshooting point:** an incorrect certificate does not necessarily mean the certificate files are wrong. It may mean Apache selected the wrong default virtual host or the client did not send the expected SNI value.

---

## 6. HSTS — HTTP Strict Transport Security

### 6.1 Purpose

HSTS instructs a browser to use HTTPS for future connections to a domain.

The response header is:

```
Strict-Transport-Security: max-age=31536000
```



This requests that the browser remember the HTTPS-only policy for one year.

A common configuration is:

```
Header always set Strict-Transport-Security "max-age=31536000"
```



For subdomains:

```
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
```



For preload eligibility:

```
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
```



The `preload` token alone does not submit the domain to browser preload lists. Separate submission and eligibility requirements apply.

### 6.2 Operational consequences

HSTS protects against certain downgrade and SSL-stripping attacks by telling browsers not to use plain HTTP for the domain.

However, enabling it has consequences:

- The domain must have working HTTPS.
- The certificate must be valid.
- All affected subdomains must support HTTPS if `includeSubDomains` is used.
- An excessively long `max-age` makes mistakes harder to reverse.
- Browser behaviour differs from the behaviour of non-browser clients.

A staged deployment is safer:

1. Deploy HTTPS correctly.
2. Test all relevant subdomains.
3. Start with a short HSTS lifetime.
4. Increase the lifetime after validation.
5. Consider `includeSubDomains` only when every affected subdomain is ready.

### 6.3 Enable Apache headers

The `Header` directive is provided by `mod_headers`.

On Debian/Ubuntu:

```
sudo a2enmod headers
```



Check:

```
apachectl -M | grep headers
```



Inspect the response:

```
curl -sSI https://www.example.test |
  grep -i strict-transport-security
```



HSTS is meaningful when sent over HTTPS. Browsers ignore HSTS headers received over insecure HTTP.

---

## 7. Mutual TLS — client certificate authentication

### 7.1 Server authentication versus client authentication

Normal HTTPS:

```
Client  --->  Server certificate validation
```



Mutual TLS:

```
Client  <--- Server certificate validation
Client  ---> Client certificate validation
```



With mTLS, the server requests a client certificate during the TLS handshake.

The client proves possession of the associated private key. The server validates the certificate chain against its configured client CA trust.

This is useful for:

- Administrative interfaces.
- Service-to-service authentication.
- Internal APIs.
- High-assurance environments.
- Machine identities.

A client certificate is not a password. It is a cryptographic credential, and its private key must be protected accordingly.

### 7.2 Apache directives

The key directives are:

```
SSLCACertificateFile
SSLVerifyClient
SSLVerifyDepth
```



A basic configuration:

```
<VirtualHost *:443>
    ServerName secure.example.test

    SSLEngine on

    SSLCertificateFile /etc/ssl/certs/server-fullchain.pem
    SSLCertificateKeyFile /etc/ssl/private/server.key

    SSLCACertificateFile /etc/ssl/certs/client-ca.pem

    SSLVerifyClient require
    SSLVerifyDepth 2

    DocumentRoot /var/www/secure
</VirtualHost>
```



`SSLCACertificateFile` identifies the CA certificates Apache uses to verify client certificates. It should contain the appropriate client-authentication trust chain, not merely an arbitrary collection of trusted certificates.

### 7.3 SSLVerifyClient modes

| Value | Meaning |
|--------|--------|
| `none` | Do not request a client certificate |
| `optional` | Request a certificate, but do not require one |
| `require` | Require a valid client certificate |
| `optional_no_ca` | Accept a presented certificate without requiring successful CA verification |

`optional_no_ca` is not a safe substitute for normal certificate authentication. It must not be used as if it established a trusted identity.

For a protected endpoint, `require` is generally the appropriate choice when every client must present a certificate.

Apache's documentation describes these modes and their contexts. [Apache HTTP Server Version 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)

### 7.4 Certificate identity and authorisation

After certificate validation, Apache can expose certificate information to the application.

Examples include:

```
SSL_CLIENT_VERIFY
SSL_CLIENT_S_DN
SSL_CLIENT_S_DN_CN
SSL_CLIENT_I_DN
SSL_CLIENT_M_SERIAL
```



A typical verified client might produce:

```
SSL_CLIENT_VERIFY=SUCCESS
SSL_CLIENT_S_DN_CN=service-account-01
```



The application can use these values to map the certificate identity to an internal account or role.

Apache also provides:

```
SSLUserName SSL_CLIENT_S_DN_CN
```



This selects a certificate field as the username exposed through the relevant Apache authentication integration.

**Security warning:** do not assume that a Common Name is globally unique or sufficient for authorisation. A production system should define a clear identity mapping, such as a controlled SAN URI or another application-specific identifier, and enforce authorisation independently.

A certificate issued by a trusted CA may still represent a client that is not authorised to access a particular API.

### 7.5 Client certificate revocation

For certificate-based client authentication, revocation checking is particularly important.

Apache supports CRL-related directives, including:

```
SSLCARevocationFile /etc/ssl/certs/client-ca.crl
SSLCARevocationCheck chain
```



The exact accepted values and behaviour depend on the Apache/OpenSSL combination. Check the installed version's `mod_ssl` documentation before deploying a specific revocation policy.

A CRL must be updated after certificate revocation. Merely configuring the CRL file does not automatically guarantee that Apache is reading a current CRL.

---

## 8. OCSP stapling

### 8.1 The problem

Without stapling, a client may query the certificate issuer's OCSP responder to determine whether the server certificate has been revoked.

This can create additional network requests and introduce privacy and availability concerns.

OCSP stapling changes the process:

1. Apache retrieves an OCSP response for its certificate.
2. Apache caches the response.
3. During the TLS handshake, Apache sends the response to the client when requested.
4. The client validates the response.

The server effectively supplies a signed status response obtained from the CA's OCSP responder.

### 8.2 Apache configuration

A typical global configuration:

```
SSLStaplingCache "shmcb:/var/run/apache2/ssl_stapling(32768)"
SSLUseStapling On
```



On RHEL-derived systems, a suitable cache path may instead be:

```
SSLStaplingCache "shmcb:/run/httpd/ssl_stapling(32768)"
```



The directory must exist and be accessible to Apache.

The following directive is also relevant:

```
SSLStaplingResponderTimeout 5
```



It controls the timeout for OCSP responder communication.

Apache documents that a configured `SSLStaplingCache` is a prerequisite for `SSLUseStapling`. [Apache HTTP Server Version 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)[Apache HTTP Server Version 2.4](https://httpd.apache.org/docs/current/ssl/ssl_howto.html)

### 8.3 Verify stapling

Use:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -status
```



Look for:

```
OCSP response:
======================================
OCSP Response Status: successful
Cert Status: good
```



Other possible statuses include `revoked` and `unknown`.

The server may not provide a response if:

- The certificate has no OCSP responder URL.
- The OCSP responder is unavailable.
- The cache is not configured.
- The server cannot reach the responder.
- The client did not request stapling.
- The response is stale or cannot be validated.

A missing stapled response does not necessarily mean that the server certificate is invalid. It means the client did not receive a stapled status response in that handshake.

### 8.4 Important limitation

Apache's `mod_ssl` implementation documents that the standard stapling response generally covers one certificate in the chain, not necessarily every intermediate certificate. This is worth remembering when investigating chains containing multiple intermediates. [Apache HTTP Server Version 2.4](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)

---

## 9. OpenSSL client and server testing

These commands are essential for diagnosing TLS problems independently of a browser.

### 9.1 `openssl s_client`

Connect to a TLS service:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test
```



Show the server's certificate chain:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -showcerts
```



Display certificate verification results:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -verify_return_error \
  -verify_hostname www.example.test
```



Test TLS 1.2:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -tls1_2
```



Test TLS 1.3:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -tls1_3
```



Test OCSP stapling:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -status
```



Test a service requiring client authentication:

```
openssl s_client \
  -connect secure.example.test:443 \
  -servername secure.example.test \
  -cert client.crt \
  -key client.key \
  -CAfile server-ca.pem
```



Here, `-CAfile` is used by the client to validate the server. It is not the CA file Apache uses to validate the client certificate.

### 9.2 `openssl s_server`

OpenSSL can also act as a simple TLS server, useful for isolated testing.

Start a local TLS server:

```
openssl s_server \
  -accept 8443 \
  -cert server.crt \
  -key server.key \
  -www
```



Connect to it:

```
openssl s_client \
  -connect 127.0.0.1:8443 \
  -servername www.example.test
```



Test a server requiring client certificates:

```
openssl s_server \
  -accept 8443 \
  -cert server.crt \
  -key server.key \
  -CAfile client-ca.pem \
  -Verify 1
```



`-Verify` requests and requires a client certificate. Be aware that OpenSSL command-line option semantics are case-sensitive: `-verify` and `-Verify` are not interchangeable.

For TLS protocol testing:

```
openssl s_server \
  -accept 8443 \
  -cert server.crt \
  -key server.key \
  -tls1_2
```



The available options depend on the installed OpenSSL version.

### 9.3 Compare with curl

For practical HTTP testing:

```
curl -v https://www.example.test/
```



Specify a CA file:

```
curl --cacert ca.crt https://www.example.test/
```



Use a client certificate:

```
curl \
  --cert client.crt \
  --key client.key \
  --cacert server-ca.crt \
  https://secure.example.test/
```



For local SNI testing:

```
curl --resolve www.example.test:443:127.0.0.1 \
  https://www.example.test/
```



Avoid `curl -k` in normal verification tests. It disables certificate verification and can hide exactly the errors you are trying to diagnose.

---

## 10. Practical lab: Apache HTTPS, SNI and mTLS

This lab assumes an isolated Debian 12/Ubuntu VM or a disposable RHEL-compatible VM. The example uses locally generated certificates from the previous lesson.

Do not use production keys or expose the lab CA to the public Internet.

### Lab A — Configure HTTPS

Install Apache and SSL support.

Debian/Ubuntu:

```
sudo apt update
sudo apt install apache2 openssl
sudo a2enmod ssl headers
```



RHEL family:

```
sudo dnf install httpd mod_ssl openssl
```



Create a test web directory:

```
sudo mkdir -p /var/www/example
echo "TLS test site" | sudo tee /var/www/example/index.html
```



Configure a TLS virtual host using the certificate and key created in Lesson 1.

Test the configuration:

```
sudo apachectl configtest
```



Reload:

```
sudo systemctl reload apache2
```



or:

```
sudo systemctl reload httpd
```



Verify the service:

```
curl -v --resolve www.example.test:443:127.0.0.1 \
  https://www.example.test/
```



If the test CA is not in the local trust store, use:

```
curl --cacert /path/to/ca.crt \
  --resolve www.example.test:443:127.0.0.1 \
  https://www.example.test/
```



### Lab B — Configure SNI

Create a second certificate for:

```
api.example.test
```



Configure a second HTTPS virtual host with its own certificate.

Check the virtual hosts:

```
sudo apachectl -S
```



Test both names:

```
openssl s_client \
  -connect 127.0.0.1:443 \
  -servername www.example.test </dev/null

openssl s_client \
  -connect 127.0.0.1:443 \
  -servername api.example.test </dev/null
```



Confirm that the two connections receive the intended certificates.

### Lab C — Configure HSTS

Enable the headers module if it is not already enabled.

Inside the HTTPS virtual host:

```
Header always set Strict-Transport-Security "max-age=300"
```



Reload Apache and inspect:

```
curl -sSI \
  --resolve www.example.test:443:127.0.0.1 \
  https://www.example.test/ |
  grep -i strict-transport-security
```



Use a short lifetime in the lab. Do not immediately configure a long lifetime or `includeSubDomains` for a domain you do not control.

### Lab D — Configure client certificate authentication

Use the client CA from Lesson 1 to issue a client certificate.

For the client certificate, the intended extensions should include:

```
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
```



Configure Apache:

```
<VirtualHost *:443>
    ServerName secure.example.test

    SSLEngine on

    SSLCertificateFile /etc/ssl/certs/server-fullchain.pem
    SSLCertificateKeyFile /etc/ssl/private/server.key

    SSLCACertificateFile /etc/ssl/certs/client-ca.crt

    SSLVerifyClient require
    SSLVerifyDepth 2

    DocumentRoot /var/www/secure
</VirtualHost>
```



Reload Apache.

Test without a client certificate:

```
curl -v \
  --cacert server-ca.crt \
  https://secure.example.test/
```



The request should fail because a client certificate is required.

Now test with the client certificate:

```
curl -v \
  --cacert server-ca.crt \
  --cert client.crt \
  --key client.key \
  https://secure.example.test/
```



The request should succeed if the certificate chain, purpose and server configuration are correct.

### Lab E — Enable OCSP stapling

For this lab, a local CA certificate may not contain an OCSP responder URL. Consequently, you may not be able to demonstrate a successful real OCSP response without deploying an OCSP responder.

You can still configure and validate the Apache directives:

```
SSLStaplingCache "shmcb:/var/run/apache2/ssl_stapling(32768)"
SSLUseStapling On
```



Then inspect the Apache error log and test with:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -status
```



A missing response in this local lab is not proof of an Apache defect. The certificate and responder infrastructure must support stapling.

---

## 11. Troubleshooting scenarios

### Scenario 1 — Apache starts, but clients receive the wrong certificate

**Symptoms:** The hostname is correct, but the client receives the default virtual host's certificate.

Investigate:

```
apachectl -S
```



Then:

```
openssl s_client \
  -connect server-ip:443 \
  -servername expected.example.test \
  -showcerts
```



Likely causes:

- Incorrect `ServerName`.
- Missing or incorrect SNI.
- Virtual host configuration not loaded.
- Default virtual host selected.
- Certificate configured in the wrong virtual host.

### Scenario 2 — `unable to get local issuer certificate`

**Symptoms:** The server presents its leaf certificate, but the client cannot build the chain.

Inspect:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -showcerts
```



Likely causes:

- Missing intermediate certificate.
- Wrong certificate chain file.
- Intermediate certificate is not the issuer of the leaf certificate.
- Client does not have the root CA trusted.

Remember that the server normally sends intermediate certificates, not the root trust anchor.

### Scenario 3 — TLS handshake fails with `no shared cipher`

**Symptoms:** The client and server cannot negotiate an acceptable cipher suite.

Investigate:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -tls1_2
```



Also inspect:

```
openssl ciphers -v
```



Likely causes:

- Cipher configuration excludes all suites supported by the client.
- Apache and OpenSSL have different supported algorithms.
- A TLS security level rejects the key size or signature algorithm.
- Protocol version restrictions are incompatible.

Do not solve the problem by re-enabling SSLv3 or weak cipher suites.

### Scenario 4 — Client certificate is rejected

Check the certificate:

```
openssl x509 -in client.crt -text -noout
```



Verify:

- Client certificate chain.
- Validity period.
- `clientAuth` EKU.
- `digitalSignature` Key Usage.
- Apache's `SSLCACertificateFile`.
- Revocation configuration.
- `SSLVerifyDepth`.

Inspect Apache logs:

```
journalctl -u apache2 -n 100
```



or:

```
journalctl -u httpd -n 100
```



### Scenario 5 — HSTS header is missing

Check:

```
apachectl -M | grep headers
```



Then:

```
curl -sSI https://www.example.test/
```



Possible causes:

- `mod_headers` not enabled.
- Header configured in a different virtual host.
- Header directive not inherited as expected.
- Response generated by a reverse proxy rather than Apache.
- Testing an HTTP endpoint instead of HTTPS.

### Scenario 6 — OCSP stapling fails

Inspect the server's error log and test:

```
openssl s_client \
  -connect www.example.test:443 \
  -servername www.example.test \
  -status
```



Check:

- `SSLStaplingCache` exists and is usable.
- The certificate has an OCSP responder URL.
- DNS and network access to the responder work.
- The responder returns a valid signed response.
- The response has not expired.
- The Apache process can access the cache.

A common mistake is enabling `SSLUseStapling On` but forgetting to configure `SSLStaplingCache`.

### Scenario 7 — HTTPS works, but the application treats every client as the same user

This is usually not a TLS failure.

Check the application integration:

- Is the certificate subject or SAN exposed to the application?
- Is Apache configured to map the correct certificate attribute?
- Does the application trust the forwarded identity header?
- Can an untrusted client submit a forged identity header directly?
- Does the reverse proxy remove or overwrite client-supplied identity headers?

If Apache terminates TLS before forwarding to an application server, ensure that the application accepts identity assertions only from the trusted proxy.

---

## 12. Key facts and terminology

| Term | Meaning |
|--------|--------|
| SSL | Obsolete predecessor to TLS |
| TLS | Protocol providing secure transport |
| Cipher suite | Negotiated set of cryptographic algorithms |
| Forward secrecy | Protection of past sessions against later long-term key compromise |
| ECDHE | Ephemeral elliptic-curve Diffie–Hellman key exchange |
| SNI | TLS extension indicating the requested server hostname |
| HSTS | Browser policy requiring HTTPS for a domain |
| mTLS | Mutual TLS; server and client authenticate using certificates |
| OCSP stapling | Server sends a cached OCSP response during TLS handshake |
| `mod_ssl` | Apache module implementing TLS functionality |
| `SSLCertificateFile` | Server certificate, with intermediate chain where appropriate |
| `SSLCertificateKeyFile` | Server private key |
| `SSLCACertificateFile` | CA certificates used to verify client certificates |
| `SSLVerifyClient` | Controls client certificate request and verification |
| `SSLProtocol` | Controls permitted TLS protocol versions |
| `SSLCipherSuite` | Controls permitted cipher suites |
| `SSLUseStapling` | Enables OCSP stapling |
| `SSLStaplingCache` | Configures OCSP response cache |

### High-value exam distinctions

1. **SNI is a TLS feature, not an HTTP feature.** It is sent before the HTTP request.
2. **HSTS is an HTTP response header.** It affects future browser connections, not the TLS handshake itself.
3. **mTLS requires client certificate verification.** Merely requesting an optional certificate does not guarantee client authentication.
4. **`SSLCACertificateFile` is used to validate client certificates.** It is not the server certificate file.
5. **TLS 1.3 cipher suite names do not encode the authentication or key exchange algorithms in the same way as TLS 1.2.**
6. **A certificate chain must include necessary intermediate certificates.** The root is normally trusted independently.
7. **OCSP stapling requires a cache configuration.**
8. **A valid client certificate is not equivalent to application authorisation.**
9. **`openssl s_client` is a diagnostic client, while `openssl s_server` is a diagnostic server.**
10. **SSL remains in Apache directive names, but SSLv2 and SSLv3 must not be enabled.**

---

## 13. Exam-style questions

Try to answer these before reading the explanations.

### Question 1

What is the main purpose of SNI?

A. To encrypt the HTTP Host header.  
B. To allow a client to indicate the intended hostname during the TLS handshake.  
C. To validate the server's certificate chain.  
D. To provide client certificate authentication.  

??? success "Reveal Answer"
    **Answer: B**

    SNI allows the server to select the appropriate TLS virtual host and certificate before the HTTP request is sent.

### Question 2

Which Apache directive requires clients to present a valid certificate?

A. `SSLVerifyClient optional`  
B. `SSLVerifyClient none`  
C. `SSLVerifyClient require`  
D. `SSLVerifyClient optional_no_ca`  

??? success "Reveal Answer"
    **Answer: C**

    `require` makes client certificate verification mandatory. `optional` permits clients without a certificate, while `none` disables client certificate authentication.

### Question 3

Which Apache directive identifies the CA certificates used to validate client certificates?

A. `SSLCertificateFile`  
B. `SSLCACertificateFile`  
C. `SSLCertificateKeyFile`  
D. `SSLStaplingCache`  

??? success "Reveal Answer"
    **Answer: B**

    `SSLCACertificateFile` provides the CA trust material for client certificate verification.

### Question 4

Which statement about HSTS is correct?

A. It is negotiated during the TLS handshake.  
B. It is an HTTP response header that instructs browsers to use HTTPS.  
C. It replaces the need for a valid server certificate.  
D. It automatically enables OCSP stapling.  

??? success "Reveal Answer"
    **Answer: B**

    HSTS is delivered as an HTTP response header over HTTPS. It influences subsequent browser connections.

### Question 5

What is the main security benefit of ephemeral Diffie–Hellman key exchange?

A. It eliminates the need for server certificates.  
B. It provides forward secrecy.  
C. It encrypts the certificate itself.  
D. It automatically enables client authentication.  

??? success "Reveal Answer"
    **Answer: B**

    Ephemeral key exchange helps protect previously established sessions if the server's long-term private key is compromised later.

### Question 6

Which directive is required in addition to `SSLUseStapling On` to configure the OCSP stapling cache?

A. `SSLSessionCacheTimeout`  
B. `SSLStaplingCache`  
C. `SSLCertificateChainFile`  
D. `SSLVerifyDepth`  

??? success "Reveal Answer"
    **Answer: B**

    Apache requires a configured OCSP stapling cache for stapling to operate.

### Question 7

Which OpenSSL command is most appropriate for testing the certificate presented by a TLS server?

A. `openssl ca`  
B. `openssl req`  
C. `openssl s_client`  
D. `openssl genpkey`  

??? success "Reveal Answer"
    **Answer: C**

    `openssl s_client` establishes a TLS client connection and exposes handshake, certificate and verification details.

### Question 8

What is the purpose of the `-servername` option in `openssl s_client`?

A. It sets the destination IP address.  
B. It sends the SNI hostname.  
C. It selects the client certificate.  
D. It disables hostname verification.  

??? success "Reveal Answer"
    **Answer: B**

    It sends the hostname in the TLS ClientHello's SNI extension.

### Question 9

Which statement about TLS 1.3 cipher suites is correct?

A. They encode RSA versus ECDSA authentication in the suite name.  
B. They specify only the certificate authority.  
C. They specify the AEAD algorithm and hash, while authentication and key exchange are negotiated separately.  
D. They are identical in structure to TLS 1.2 cipher suites.  

??? success "Reveal Answer"
    **Answer: C**

    TLS 1.3 separates cipher suite selection from key exchange and authentication negotiation.

### Question 10

Apache requires client certificates and validates them successfully. Does this automatically mean the client is authorised to administer the application?

A. Yes, because certificate validation implies administrator privileges.  
B. Yes, if the certificate contains a Common Name.  
C. No, the application must still perform authorisation.  
D. No, client certificates cannot be used for application identity.  

??? success "Reveal Answer"
    **Answer: C**

    Certificate verification establishes a cryptographic identity and trust relationship. Application permissions must be determined separately.

---

### Fill-in-the-Blank Questions

### Question 11
Which Apache directive is used to specify the file containing the CA certificates against which client certificates will be verified?

??? success "Reveal Answer"
    **Answer:** `SSLCACertificateFile`

### Question 12
Which Apache directive and argument must be configured to mandate that clients provide a valid certificate to access a directory?

??? success "Reveal Answer"
    **Answer:** `SSLVerifyClient require`

### Question 13
When using `openssl s_client` to test a virtual host on a server hosting multiple certificates, which command-line switch must be used to pass the Server Name Indication (SNI)?

??? success "Reveal Answer"
    **Answer:** `-servername`

---

## 14. Authoritative references

1. **LPI — Official LPIC-3 Security 303-300 v3.0 objectives:** [Exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/)
2. **Apache HTTP Server 2.4 — mod_ssl reference:** [mod_ssl directives and configuration](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)
3. **Apache — SSL/TLS configuration guidance:** [SSL/TLS Strong Encryption How-To](https://httpd.apache.org/docs/current/ssl/ssl_howto.html)
4. **RFC 8446:** [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446)
5. **RFC 5246:** [TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246)
6. **RFC 8996:** [Deprecating TLS 1.0 and TLS 1.1](https://www.rfc-editor.org/rfc/rfc8996)
7. **RFC 6066:** [TLS Extensions, including SNI](https://www.rfc-editor.org/rfc/rfc6066)
8. **RFC 6797:** [HTTP Strict Transport Security (HSTS)](https://www.rfc-editor.org/rfc/rfc6797)
9. **OpenSSL documentation:** [s_client](https://docs.openssl.org/master/man1/openssl-s_client/) and [s_server](https://docs.openssl.org/master/man1/openssl-s_server/)

**Version note:** Apache configuration examples above target Apache HTTP Server 2.4+. Some directives and their behaviour depend on the exact Apache and OpenSSL versions. Debian/Ubuntu and RHEL-family systems also differ in module loading, file locations, service names and SELinux integration.

---

## Chapter Summary & Next Steps

| Status | Official Objective |
|--------|--------|
| Completed | [331.1 — X.509 Certificates and Public Key Infrastructures](331-1-x509-certificates-pki.md) |
| **Completed** | **331.2 — X.509 Certificates for Encryption, Signing and Authentication** |
| **Next Chapter** | [331.3 — Encrypted File Systems](331-3-encrypted-file-systems.md) |

**Practical checkpoint:** Configure a local Apache HTTPS virtual host, add a second SNI virtual host, and require a client certificate on a protected endpoint. Verify all three behaviours using `openssl s_client -servername ...` and client certificates rather than relying solely on browser tests.
