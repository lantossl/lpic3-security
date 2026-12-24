# 332.1 — Host Hardening

(Official LPI objective) (Weight: 5) (Exam 303-300 · Version 3.0)

We now move from Topic 331, Cryptography, to **Topic 332, Host Security**.

I checked the current official LPI version 3.0 objectives before preparing this lesson. Objective 332.1 is explicitly titled *Host Hardening*. Its scope includes BIOS and GRUB 2 security, unused services, Linux capabilities, ASLR, DEP, Exec-Shield, USBGuard, SSH certificates, chroot, systemd sandboxing, Meltdown/Spectre mitigations, polkit, and the security implications of virtualization and containerization. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/)[LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0)

This is a broad objective. The important theme is reducing the privileges and resources available to a compromised process, while protecting the boot chain and limiting physical attack opportunities.

The lesson uses Debian 12/Ubuntu 22.04+ and systemd as practical reference environments, with distribution differences noted where relevant.

---

## 1. Learning objectives

After completing this lesson, you should be able to:

1. Harden BIOS/UEFI firmware and GRUB 2.
2. Identify and disable unnecessary software, services and listening sockets.
3. Explain Linux capability sets and their relationship to traditional root privileges.
4. Inspect and modify process capabilities using `getcap`, `setcap` and `capsh`.
5. Configure ASLR and explain its relationship to DEP/NX and Exec-Shield.
6. Implement USB device authorization policies with USBGuard.
7. Create an SSH certificate authority and issue user and host certificates.
8. Configure OpenSSH to trust SSH user and host CAs.
9. Explain the limitations and safe use of `chroot`.
10. Apply systemd service restrictions using capabilities, syscall filters, filesystem protections and namespaces.
11. Explain the performance and security implications of Meltdown and Spectre mitigations.
12. Understand polkit's role in local privilege authorization.
13. Compare the security boundaries provided by virtual machines and containers.

---

## 2. Firmware and bootloader security

### 2.1 Why boot security matters

An attacker who gains control before the operating system starts may be able to:

- Modify the kernel or initramfs.
- Alter boot parameters.
- Disable security mechanisms.
- Replace the root filesystem.
- Capture credentials.
- Install persistent boot-level malware.

Operating-system security controls cannot reliably compensate for a compromised boot chain.

A hardened Linux host therefore needs multiple layers:

```
Physical security
       |
       v
BIOS / UEFI firmware
       |
       v
Secure Boot
       |
       v
Bootloader (GRUB 2)
       |
       v
Signed kernel and initramfs policy
       |
       v
Linux kernel
       |
       v
Init system and services
       |
       v
Applications
```



The layers are related but distinct. A GRUB password, for example, protects GRUB's interactive editing and boot-selection interface. It does not independently establish a cryptographically verified boot chain.

### 2.2 BIOS and UEFI hardening

Important firmware settings include:

- Firmware administrator password.
- Secure Boot.
- Disabling external boot where unnecessary.
- Restricting boot-device selection.
- Disabling unused interfaces and management functions.
- Keeping firmware updated.
- Protecting the physical machine against unauthorized access.

### Secure Boot

UEFI Secure Boot verifies the signatures of EFI executables against trusted certificates and revocation databases maintained by the firmware.

The common databases are:

| Database | Purpose |
|--------|--------|
| PK | Platform Key; establishes platform ownership |
| KEK | Key Exchange Keys; authorises updates to signature databases |
| db | Allowed signatures and hashes |
| dbx | Revoked signatures and hashes |

A typical Linux boot chain may involve:

```
UEFI firmware
   |
   v
shim (Microsoft-signed or distribution-signed)
   |
   v
GRUB
   |
   v
Linux kernel
```



The exact chain depends on the distribution, firmware configuration and bootloader packaging.

Secure Boot is not equivalent to full disk encryption. Nor does it guarantee that every component of the boot process is protected against every form of tampering.

### Check Secure Boot state

On systems with `mokutil`:

```
mokutil --sb-state
```



Check firmware boot mode:

```
test -d /sys/firmware/efi && echo UEFI || echo Legacy-BIOS
```



Inspect boot entries:

```
efibootmgr -v
```



A machine booted in legacy BIOS mode will not expose the normal UEFI runtime interface.

### 2.3 GRUB 2 security

GRUB 2 supports password protection for menu entries and administrative functions.

The relevant configuration usually includes:

```
/etc/grub.d/
/etc/default/grub
/boot/grub/grub.cfg
```



On some UEFI distributions, the generated configuration is under an EFI system partition directory or another distribution-specific path.

Do not edit the generated `grub.cfg` directly. Modify the source configuration and regenerate it using the distribution's tooling.

### Generate a GRUB password hash

Use:

```
grub-mkpasswd-pbkdf2
```



The utility prompts for a password and produces a PBKDF2 hash.

Example output format:

```
grub.pbkdf2.sha512.10000.SALT.HASH
```



The generated value is illustrative; use the actual value from the command.

Add a superuser and password hash to an appropriate GRUB configuration source, commonly a custom script under `/etc/grub.d/`.

For example, a custom file:

```
sudoedit /etc/grub.d/40_custom
```



Add:

```
set superusers="grubadmin"
password_pbkdf2 grubadmin grub.pbkdf2.sha512.10000.SALT.HASH
```



The actual hash must replace the example.

Then regenerate the configuration.

Debian/Ubuntu:

```
sudo update-grub
```



RHEL-family systems commonly use `grub2-mkconfig`, with the output path depending on BIOS versus UEFI installation.

### Protect menu entries

GRUB supports access restrictions using:

```
--users
--unrestricted
```



For example, a menu entry restricted to the GRUB superuser can be configured through GRUB's menu-generation mechanism.

The important distinction:

- `superusers` defines privileged GRUB users.
- `password_pbkdf2` defines a password hash.
- `--users` restricts access to an entry.
- `--unrestricted` allows access without authentication.

A GRUB password helps prevent unauthorized interactive boot changes. It does not prevent an attacker with unrestricted physical access from removing the disk or using another boot medium.

### GRUB and encrypted disks

A system using LUKS should consider:

- Whether the bootloader itself is protected.
- Whether `/boot` is encrypted.
- Whether Secure Boot verifies the boot components.
- Whether the initramfs is protected against offline modification.
- Whether the machine can boot from external media.

A GRUB password is not a substitute for LUKS.

For systems using TPM2-bound LUKS unlocking, the trust chain and PCR policy are especially important. Changes to boot components may alter PCR measurements and prevent automatic unlocking.

**Operational warning:** Always maintain a recovery method before changing GRUB authentication or Secure Boot configuration. A mistaken configuration can make a remote or unattended system unbootable.

---

## 3. Disable unused software and services

### 3.1 Attack surface reduction

Every unnecessary service adds potential attack surface.

A listening daemon may expose:

- Network protocols.
- Authentication interfaces.
- Parsing code.
- Administrative functions.
- Vulnerable dependencies.

The correct approach is not to disable everything indiscriminately, but to establish which components are required and restrict their exposure.

Inspect running services:

```
systemctl --type=service --state=running
```



Inspect enabled services:

```
systemctl list-unit-files --type=service
```



Inspect listening sockets:

```
ss -lntup
```



Inspect socket-activated services:

```
systemctl list-sockets
```



A service may be activated on demand through a socket even when its service process is not continuously running.

### 3.2 Disable unnecessary services

For example:

```
sudo systemctl disable --now avahi-daemon.service
```



This stops the service and removes its normal boot-time enablement.

If it must not be started through dependencies or manual requests:

```
sudo systemctl mask avahi-daemon.service
```



Understand the distinction:

| Command | Effect |
|--------|--------|
| `stop` | Stops the currently running service |
| `disable` | Removes normal enablement links |
| `mask` | Prevents activation through systemd by linking the unit to `/dev/null` |
| `unmask` | Removes the mask |

A disabled service may still be started manually or by another unit. A masked service is more strongly blocked.

### 3.3 Remove unnecessary packages

Debian/Ubuntu:

```
apt list --installed
```



Inspect dependencies before removing a package:

```
apt-cache rdepends package-name
```



RHEL-family:

```
rpm -qa
dnf repoquery --whatrequires package-name
```



Avoid removing libraries or utilities simply because they are not currently running. A package may be a required dependency of another application.

### 3.4 Network exposure

Check local listening sockets:

```
ss -lntup
```



Pay particular attention to binding addresses:

```
127.0.0.1:PORT
0.0.0.0:PORT
[::1]:PORT
[::]:PORT
```



A service bound to `127.0.0.1` is normally accessible only through loopback, while a service bound to `0.0.0.0` listens on all IPv4 interfaces.

This is not a complete security boundary: firewall rules, network namespaces and service-level access controls also matter.

---

## 4. Linux capabilities

This is one of the most important parts of objective 332.1.

### 4.1 Why capabilities exist

Traditional Unix privileges largely revolve around the distinction between root and unprivileged users.

Linux capabilities divide many traditionally root-only operations into smaller privilege units.

For example:

- `CAP_NET_BIND_SERVICE`: bind to privileged Internet ports.
- `CAP_NET_ADMIN`: perform network administration.
- `CAP_SYS_ADMIN`: a broad collection of administrative operations.
- `CAP_DAC_OVERRIDE`: bypass ordinary discretionary access checks.
- `CAP_CHOWN`: change file ownership.
- `CAP_SYS_PTRACE`: trace arbitrary processes subject to capability checks.

This allows an application to receive a specific privilege without running with unrestricted root privileges.

Capabilities are documented in `capabilities(7)`.

### 4.2 Capability sets

Linux processes have several capability sets.

| Set | Meaning |
|--------|--------|
| Permitted (P) | Capabilities the process may make effective |
| Effective (E) | Capabilities currently used for permission checks |
| Inheritable (I) | Capabilities available for inheritance through execution |
| Bounding (B) | Upper limit on capabilities that can be acquired |
| Ambient (A) | Capabilities preserved across execution of suitable programs |

The distinction between permitted and effective is important.

A process can possess a capability in its permitted set without currently having it in its effective set.

The bounding set restricts which capabilities can be gained during execution, but does not retroactively erase capabilities already present in all other sets.

### 4.3 Inspect process capabilities

Inspect the current shell:

```
grep '^Cap' /proc/self/status
```



The values are hexadecimal bitmaps.

Decode them with:

```
capsh --decode=0000000000000000
```



Replace the example bitmap with the actual value.

Alternatively:

```
capsh --print
```



This displays capability state for the invoking process.

Inspect capabilities attached to files:

```
getcap -r /usr/bin 2>/dev/null
```



The command searches for files with extended capability attributes.

### 4.4 File capabilities

A program may receive a capability through an extended filesystem attribute.

For example:

```
sudo setcap cap_net_bind_service=+ep /path/to/program
```



This grants the executable:

- `CAP_NET_BIND_SERVICE`
- In the effective and permitted file capability sets.

Inspect:

```
getcap /path/to/program
```



Remove:

```
sudo setcap -r /path/to/program
```



This is useful for applications that need to bind to ports below 1024 without running as root.

However, file capabilities must be used carefully.

A capability granted to an executable can be inherited by processes created through its execution, subject to Linux capability transformation rules.

Also consider:

- Whether the filesystem supports extended attributes.
- Whether `nosuid` or other execution restrictions affect privilege transitions.
- Whether the executable is writable by untrusted users.
- Whether the application can be replaced or modified.
- Whether the program really needs the capability.

### 4.5 Drop capabilities

Suppose an application requires no special Linux capabilities.

A process can be started with an empty capability set using an appropriate launcher or service configuration.

For systemd, the relevant directive is:

```
CapabilityBoundingSet=
```



An empty assignment clears the bounding set for the service.

Example:

```
[Service]
User=appuser
Group=appuser
CapabilityBoundingSet=
NoNewPrivileges=yes
```



`NoNewPrivileges=yes` prevents the service and its descendants from gaining additional privileges through mechanisms such as setuid/setgid executables or file capabilities.

It does not remove privileges the process already has.

### Important limitation

Dropping capabilities is not equivalent to running an application in a fully isolated environment.

A process can still access any resources permitted by:

- Its UID and GID.
- File permissions.
- ACLs.
- SELinux or AppArmor.
- Namespaces.
- System-call access.
- Other kernel security controls.

---

## 5. ASLR, DEP and Exec-Shield

### 5.1 Address Space Layout Randomization

ASLR randomizes memory locations used by a process.

It can randomize:

- Stack location.
- Heap location.
- Memory mappings.
- Shared libraries.
- Executable image location, when the executable is built as PIE.

The purpose is to make exploitation less reliable by preventing attackers from assuming predictable memory addresses.

Inspect current configuration:

```
sysctl kernel.randomize_va_space
```



Common values:

| Value | Meaning |
|--------|--------|
| 0 | Disable ASLR |
| 1 | Randomize mmap base, stack, VDSO and shared-library mappings |
| 2 | Additionally randomize the heap |

On most current Linux systems, `2` is the normal hardened setting.

Configure persistently:

```
sudo sysctl -w kernel.randomize_va_space=2
```



Create a configuration file:

```
/etc/sysctl.d/99-security.conf
```



With:

```
kernel.randomize_va_space = 2
```



Apply:

```
sudo sysctl --system
```



### 5.2 Position Independent Executables

ASLR is most effective when executable code can be loaded at randomized addresses.

Position Independent Executables (PIE) are compiled so that they can be loaded at different addresses.

Inspect an executable:

```
readelf -h /usr/bin/ssh
```



The ELF type can provide an indication of whether it is a position-independent executable.

A typical dynamically linked PIE executable appears as:

```
Type: DYN
```



However, `ET_DYN` is also used for shared libraries, so inspect the complete ELF context rather than relying solely on this field.

### 5.3 DEP and NX

Data Execution Prevention (DEP) is the general concept of preventing execution from memory regions intended for data.

On modern x86 systems, this is commonly implemented through the NX (No-eXecute) bit, also known as XD (Execute Disable) in Intel terminology.

The page-table entry marks a memory page as non-executable.

This helps prevent execution of injected data from locations such as the stack or heap.

Check CPU support:

```
grep -m1 -o 'nx' /proc/cpuinfo
```



Inspect process memory mappings:

```
cat /proc/$$/maps
```



The permissions column includes:

```
rwxp
```



The `x` flag indicates executable permission.

DEP/NX does not prevent all code execution attacks. For example, return-oriented programming can reuse existing executable code.

### 5.4 Exec-Shield

Exec-Shield was an early Linux security technology associated particularly with Red Hat's historical hardening work.

It introduced techniques intended to reduce the effectiveness of code-injection attacks.

Its functionality overlaps with or was superseded by later kernel and compiler mechanisms, including:

- NX.
- ASLR.
- PIE.
- Stack protection.
- W\^X memory policies.

**Examination distinction:** LPI explicitly lists Exec-Shield, so understand its historical purpose. Do not expect to find an active `exec-shield` sysctl on a modern Debian or Ubuntu kernel.

### 5.5 Combined protection

| Mechanism | Main protection |
|--------|--------|
| ASLR | Randomizes memory locations |
| DEP/NX | Prevents execution from non-executable pages |
| PIE | Allows executable code to be relocated |
| Stack canaries | Detects certain stack-buffer corruption |
| RELRO | Protects selected relocation data |
| Exec-Shield | Historical executable-memory hardening technology |

These mechanisms complement each other. None independently eliminates memory-corruption vulnerabilities.

---

## 6. USBGuard

### 6.1 Threat model

Malicious USB devices can impersonate legitimate device classes.

Examples include:

- A keyboard that injects commands.
- A storage device that contains malicious files.
- A composite device exposing both storage and keyboard interfaces.
- A device pretending to be a network adapter.

USBGuard implements USB device authorization policies using Linux kernel USB authorization support. [USBGuard](https://usbguard.github.io/)[USBGuard](https://usbguard.github.io/documentation/rule-language)

### 6.2 Installation

Debian/Ubuntu:

```
sudo apt install usbguard
```



RHEL-family distributions may provide the package through their configured repositories.

Check service status:

```
systemctl status usbguard
```



Inspect devices:

```
sudo usbguard list-devices
```



### 6.3 Configuration files

The principal files are:

```
/etc/usbguard/usbguard-daemon.conf
/etc/usbguard/rules.conf
```



The daemon configuration controls how devices are treated.

Important settings include:

```
ImplicitPolicyTarget=block
PresentDevicePolicy=apply-policy
InsertedDevicePolicy=apply-policy
```



With this configuration:

- Unmatched devices are blocked.
- Devices already present when the daemon starts are evaluated against policy.
- Newly inserted devices are evaluated against policy.

These settings are documented in the USBGuard configuration reference. [USBGuard](https://usbguard.github.io/documentation/configuration)[GitHub](https://github.com/USBGuard/usbguard/blob/main/doc/man/usbguard-daemon.conf.5.adoc)

### 6.4 Generate an initial policy

Before enabling USBGuard on a physical machine, generate a policy that preserves access to required devices.

```
sudo usbguard generate-policy
```



Save it:

```
sudo usbguard generate-policy \
  | sudo tee /etc/usbguard/rules.conf
```



Inspect the file before starting enforcement.

The generated policy allows devices currently attached to the system. It should not be accepted blindly: review each device and remove anything that should not be trusted.

The USBGuard documentation specifically warns that initial policy generation is important to avoid locking out keyboards and mice. [GitHub](https://github.com/USBGuard/usbguard)[USBGuard](https://usbguard.github.io/documentation/rule-language)

### 6.5 Example rules

Allow a particular vendor/product pair:

```
allow id 1234:5678
```



Block a particular device:

```
block id abcd:ef01
```



Allow all devices matching a specific policy attribute only when that attribute is sufficiently trustworthy.

Device identity may include:

- Vendor ID.
- Product ID.
- Serial number.
- Device name.
- Interface information.
- Port path.
- Hash.

A vendor/product pair alone is not strong cryptographic authentication. A malicious device can spoof identifiers.

### 6.6 Dynamic management

List devices:

```
sudo usbguard list-devices
```



Generate rules for connected devices:

```
sudo usbguard generate-policy
```



Inspect command options:

```
usbguard --help
```



The exact CLI subcommands differ by USBGuard version.

### 6.7 USBGuard security limitations

USBGuard controls USB authorization; it is not a general endpoint detection system.

It cannot guarantee that an allowed device is benign.

It also cannot replace:

- Kernel updates.
- Endpoint monitoring.
- Application restrictions.
- Data-loss prevention.
- Physical port controls.

For remote servers, ensure that a USBGuard policy cannot disable the only available local or remote recovery mechanism.

---

## 7. OpenSSH Certificate Authority

This is an important practical security capability.

### 7.1 Why use SSH certificates?

Traditional SSH host authentication often relies on clients maintaining individual host keys in `known_hosts`.

For a large environment, this becomes difficult to manage.

Similarly, user public keys may need to be distributed to many servers.

OpenSSH certificates provide a scalable alternative.

An SSH CA signs ordinary SSH public keys, producing certificates containing identity and validity information.

The certificate is still based on an SSH public key; it is not an X.509 certificate.

OpenSSH certificates can be used for:

- User authentication.
- Host authentication.

### 7.2 Create a user CA

Generate a CA key:

```
ssh-keygen -t ed25519 \
  -f ssh_user_ca \
  -C "SSH User CA"
```



This produces:

```
ssh_user_ca
ssh_user_ca.pub
```



The private key must be protected. It should normally reside on a restricted signing system, not be copied to every server.

### 7.3 Create a user key

For a test user:

```
ssh-keygen -t ed25519 \
  -f alice \
  -C "alice@example"
```



Sign the user's public key:

```
ssh-keygen -s ssh_user_ca \
  -I alice@example \
  -n alice \
  -V +52w \
  alice.pub
```



Important options:

| Option | Meaning |
|--------|--------|
| `-s` | Signing CA private key |
| `-I` | Certificate identity |
| `-n` | Principals |
| `-V` | Validity period |

The resulting certificate is normally:

```
alice-cert.pub
```



Inspect it:

```
ssh-keygen -L -f alice-cert.pub
```



The certificate includes its serial, key ID, principals, validity interval and signing CA information.

### 7.4 Configure servers to trust the user CA

Copy the public CA key to the server:

```
/etc/ssh/ssh_user_ca.pub
```



Configure:

```
TrustedUserCAKeys /etc/ssh/ssh_user_ca.pub
```



Then validate:

```
sudo sshd -t
```



Reload or restart the SSH daemon according to the distribution's service management.

Debian/Ubuntu commonly use:

```
sudo systemctl reload ssh
```



RHEL-family systems commonly use:

```
sudo systemctl reload sshd
```



The server now trusts certificates signed by this CA, subject to other SSH authorization policy.

### 7.5 Principals and authorization

A certificate can include multiple principals.

The server can restrict which principals are accepted for a given account through an authorized principals file:

```
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
```



For example:

```
/etc/ssh/auth_principals/alice
```



Containing:

```
alice
```



This allows the administrator to control which certificate principals can authenticate as a particular local account.

Without careful principal restrictions, a trusted CA may be able to issue certificates for a broader set of identities than intended.

### 7.6 Host certificates

Create a separate host CA:

```
ssh-keygen -t ed25519 \
  -f ssh_host_ca \
  -C "SSH Host CA"
```



Generate a host key on a server:

```
ssh-keygen -t ed25519 \
  -f /etc/ssh/ssh_host_ed25519_key
```



Sign the host public key:

```
ssh-keygen -s ssh_host_ca \
  -I server01 \
  -h \
  -n server01.example.internal \
  -V +52w \
  /etc/ssh/ssh_host_ed25519_key.pub
```



The `-h` option indicates that this is a host certificate.

Configure the SSH server:

```
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
```



Clients must trust the host CA.

In their SSH configuration:

```
Host *.example.internal
    UserKnownHostsFile /etc/ssh/known_hosts
```



The host CA can be trusted through an `@cert-authority` entry:

```
@cert-authority *.example.internal ssh-ed25519 AAAA...host-ca-public-key...
```



This is placed in a suitable `known_hosts` file.

The client can now validate host certificates issued by the trusted CA for matching hostnames.

### 7.7 Separate user and host CAs

A production design should normally separate user and host signing authorities.

Reasons include:

- Different administrative responsibilities.
- Different key exposure risks.
- Different certificate lifetimes.
- Different revocation and replacement procedures.
- Reduced impact if one CA is compromised.

A CA private-key compromise can undermine trust in all certificates issued by that CA.

OpenSSH certificate revocation can be managed using Key Revocation Lists (KRLs).

Relevant configuration:

```
RevokedKeys /etc/ssh/revoked_keys
```



Generate a KRL with:

```
ssh-keygen -k -f revoked_keys revoked_public_key.pub
```



Inspect:

```
ssh-keygen -Q -f revoked_keys alice-cert.pub
```



Use separate, protected CA keys and maintain a controlled signing process.

---

## 8. chroot environments

### 8.1 What chroot does

The `chroot()` system call changes the root directory used for pathname resolution by a process and its descendants.

Example:

```
sudo chroot /srv/jail /bin/bash
```



Within that process, `/srv/jail` appears as `/`.

The process cannot resolve ordinary absolute filesystem paths outside the new root through its normal pathname resolution.

### 8.2 Prepare a basic chroot

A basic environment requires:

- Shell executable.
- Shared libraries.
- Dynamic linker.
- Required device nodes or restricted device access.
- Configuration files.
- Application-specific files.

Find dependencies:

```
ldd /bin/bash
```



Copy the shell and dependencies into a test directory, preserving paths.

A manually constructed chroot is easy to misconfigure.

### 8.3 Limitations

A chroot is not a complete security boundary.

It does not inherently:

- Create a new PID namespace.
- Create a new network namespace.
- Restrict system calls.
- Restrict capabilities.
- Isolate users.
- Prevent all access to host resources.

A privileged process may be able to escape a poorly configured chroot.

Processes may also retain open file descriptors pointing outside the new root.

A chroot should therefore be considered a filesystem-root restriction, not a modern container or virtual machine.

### 8.4 Modern alternatives

For stronger isolation, consider:

- systemd sandboxing.
- Linux namespaces.
- seccomp.
- AppArmor or SELinux.
- Containers.
- Virtual machines.

The appropriate boundary depends on the threat model.

---

## 9. systemd service hardening

This is arguably the most operationally valuable part of the objective.

systemd provides multiple mechanisms to reduce the resources and privileges available to a service.

These include:

- Capability restrictions.
- System-call filtering.
- Filesystem restrictions.
- Device restrictions.
- Namespace isolation.
- Network isolation.
- Temporary directory isolation.
- Privilege escalation restrictions.

The authoritative reference is `systemd.exec(5)`. [freedesktop.org](https://freedesktop.org/software/systemd/man/latest/systemd.exec.html)[GitHub](https://github.com/systemd/systemd/blob/main/man/systemd.exec.xml)

### 9.1 Inspect a service's security exposure

Use:

```
systemd-analyze security ssh.service
```



This produces a security exposure assessment based on available systemd sandboxing features.

It is a heuristic, not a proof of security.

A lower exposure score does not necessarily mean a service is safe, and applying every possible restriction can break legitimate functionality.

### 9.2 Capability restrictions

Example:

```
[Service]
User=appuser
Group=appuser

CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
```



This removes the service's capability bounding set and ambient capabilities, while preventing privilege escalation through certain execution mechanisms.

If a service requires a particular capability, explicitly grant only that capability.

For example:

```
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```



This can permit a non-root service to bind to a privileged port, subject to the rest of the system configuration.

### 9.3 System-call filtering

Linux seccomp restricts which system calls a process can invoke.

systemd exposes this functionality through:

```
SystemCallFilter=
```



Example:

```
[Service]
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
```



The `@system-service` group is a systemd-maintained syscall group intended for common service processes.

The exact group contents depend on the installed systemd version.

You can deny specific calls:

```
SystemCallFilter=~@mount
```



The `~` prefix means the listed group is denied.

The `SystemCallErrorNumber=` directive specifies the error returned for blocked calls.

### Important limitation

System-call filtering is not a replacement for capability restrictions or MAC.

A syscall filter can reduce the available kernel interface, but it does not determine whether an otherwise permitted syscall should access a particular file or network resource.

### 9.4 Filesystem protection

Useful directives:

```
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/myapp
ReadOnlyPaths=/etc/myapp
InaccessiblePaths=/root
```



Meanings:

| Directive | Purpose |
|--------|--------|
| `ProtectSystem=strict` | Makes most of the filesystem read-only inside the service mount namespace |
| `ProtectHome=yes` | Restricts access to user home directories |
| `ReadWritePaths=` | Explicit writable paths |
| `ReadOnlyPaths=` | Explicit read-only paths |
| `InaccessiblePaths=` | Makes selected paths inaccessible |

A service that needs to write to a state directory must have that directory explicitly made writable.

For example:

```
StateDirectory=myapp
```



systemd can create and manage a state directory for the service.

### 9.5 Device access

Use:

```
PrivateDevices=yes
```



This creates a private, minimal `/dev` for the service rather than exposing the host's normal device set.

It is useful for services that do not require access to host hardware.

Do not enable it for services that legitimately require access to particular devices without testing.

### 9.6 Private temporary directories

```
PrivateTmp=yes
```



This gives the service private `/tmp` and `/var/tmp` directories.

Other services cannot normally access the same temporary files through their own private temporary directories.

This helps reduce cross-service interference and information disclosure.

### 9.7 Network isolation

```
PrivateNetwork=yes
```



This places the service in a private network namespace.

It does not simply disable networking in the same way as a firewall rule.

The service receives an isolated network environment, normally with loopback only unless additional interfaces are configured.

This is useful for services that must not communicate over the host network.

### 9.8 Combined service example

Suppose a local data-processing service:

- Runs as a dedicated account.
- Writes only to `/var/lib/report-worker`.
- Needs no network access.
- Needs no special capabilities.
- Does not require host devices.

A systemd override might be:

```
[Service]
User=report-worker
Group=report-worker

NoNewPrivileges=yes

CapabilityBoundingSet=
AmbientCapabilities=

ProtectSystem=strict
ProtectHome=yes

PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes

ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes

RestrictSUIDSGID=yes
LockPersonality=yes

SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

StateDirectory=report-worker
```



Before applying this to production, verify the service's actual dependencies.

For example:

- Does it need DNS?
- Does it write logs through a Unix socket?
- Does it require `/dev/random`?
- Does it access system certificates?
- Does it use kernel features excluded by the syscall filter?
- Does it need access to a particular device?

A hardened unit that cannot perform its required function is not a successful deployment.

### 9.9 Apply an override

Use:

```
sudo systemctl edit report-worker.service
```



After saving:

```
sudo systemctl daemon-reload
sudo systemctl restart report-worker.service
```



Inspect:

```
systemctl status report-worker.service
journalctl -u report-worker.service -b
```



Check effective configuration:

```
systemctl cat report-worker.service
```



Inspect the security score:

```
systemd-analyze security report-worker.service
```



### Important limitation: Unix sockets

`ProtectSystem=`, `ReadOnlyPaths=` and related filesystem restrictions do not prevent a process from communicating with Unix domain sockets located within those directories.

For example, making `/run` read-only does not automatically prevent access to an existing socket under `/run`.

Filesystem namespace restrictions are not a complete IPC security boundary. [freedesktop.org](https://freedesktop.org/software/systemd/man/latest/systemd.exec.html)[freedesktop.org](https://www.freedesktop.org/software/systemd/man/256/systemd.exec.html)

---

## 10. Meltdown and Spectre mitigations

### 10.1 Background

Meltdown and Spectre are classes of vulnerabilities involving speculative execution and microarchitectural side channels.

They demonstrated that CPU speculative execution could expose information across security boundaries.

The security implications include:

- User process to kernel information disclosure.
- Guest VM to host information disclosure.
- Potential cross-process information disclosure.
- Potential cross-VM information disclosure, depending on CPU architecture and vulnerability.

### 10.2 Meltdown

Meltdown (CVE-2017-5754) exploited speculative execution behaviour to access information that should have been protected by privilege boundaries on affected processors.

A major mitigation was Kernel Page Table Isolation (KPTI).

KPTI separates user-space and kernel-space page-table mappings more strictly.

The trade-off can include increased overhead during system calls and context switches.

### 10.3 Spectre

Spectre exploits speculative execution and branch prediction behaviour.

There are multiple variants, and mitigation is more complex than a single kernel setting.

Examples include:

- Retpolines.
- IBRS.
- IBPB.
- STIBP.
- Speculation barriers.
- Microcode updates.
- Application-specific mitigation.

The Linux kernel documentation describes the mitigation mechanisms and their hardware dependencies. [The Linux Kernel documentation](https://kernel.org/doc/html/v6.18/admin-guide/hw-vuln/spectre.html)[GitHub](https://github.com/torvalds/linux/blob/master/Documentation/admin-guide/hw-vuln/spectre.rst)

### 10.4 Check current mitigation status

On many Linux systems:

```
cat /sys/devices/system/cpu/vulnerabilities/*
```



Example output may include:

```
Not affected
Mitigation: ...
Vulnerable
```



The output is kernel- and CPU-dependent.

Inspect kernel messages:

```
dmesg | grep -Ei 'spectre|meltdown|mitigation'
```



### 10.5 Kernel command-line controls

Some mitigations can be controlled through kernel boot parameters.

For example, Linux supports controls related to specific Spectre mitigations.

However, there is no single universal parameter that safely enables or disables all Meltdown/Spectre protections.

The exact available options depend on:

- Kernel version.
- CPU architecture.
- CPU model.
- Microcode.
- Kernel build configuration.

**Operational recommendation:** Do not disable mitigations on production systems simply to improve benchmark performance. Measure the actual impact and understand the risk first.

---

## 11. polkit

polkit is an authorization framework used by system services to determine whether an unprivileged process may perform a privileged operation.

It is commonly involved in desktop and system-management operations.

For example:

- Mounting filesystems.
- Managing network connections.
- Changing system settings.
- Managing power operations.
- Performing administrative actions through D-Bus services.

polkit separates the privileged operation from the authorization decision.

### 11.1 Architecture

A simplified flow:

```
Unprivileged application
        |
        v
Privileged system service
        |
        v
polkit authorization check
        |
        v
Authorization decision
        |
        v
Operation permitted or denied
```



polkit is not a replacement for Unix permissions, Linux capabilities, SELinux or AppArmor.

It provides an authorization decision framework for actions exposed by services.

### 11.2 Inspect polkit

Check the service:

```
systemctl status polkit
```



Inspect policy files:

```
/usr/share/polkit-1/actions/
/etc/polkit-1/rules.d/
```



The action definitions and local rules have different roles.

- Action files describe available authorization actions and defaults.
- Rules files define additional authorization logic.

Do not grant broad administrative privileges through a rule merely to make an application function.

A poorly written rule can allow privilege escalation.

---

## 12. Virtualization and containerization

### 12.1 Virtual machines

A virtual machine typically provides a stronger isolation boundary than a normal process or container because it runs a separate guest kernel.

The architecture:

```
Physical hardware
       |
       v
Hypervisor
       |
       +------------------+
       |                  |
       v                  v
    Guest VM 1         Guest VM 2
       |                  |
    Guest OS            Guest OS
       |                  |
    Processes            Processes
```



A hypervisor isolates guest memory and virtual devices, subject to its own correctness and configuration.

Security advantages include:

- Separate guest kernels.
- Stronger isolation of operating-system environments.
- Independent kernel updates.
- Snapshot and rollback capabilities.
- Different security policies per guest.

Risks include:

- Hypervisor vulnerabilities.
- Virtual-device vulnerabilities.
- Misconfigured shared folders.
- Host/guest integration features.
- Management-plane compromise.
- Side-channel vulnerabilities.

### 12.2 Containers

Containers share the host kernel.

They generally rely on:

- Namespaces.
- Cgroups.
- Capabilities.
- Seccomp.
- SELinux or AppArmor.
- Filesystem isolation.

Example:

```
Host kernel
   |
   +-------------------+
   |                   |
Container A         Container B
   |                   |
Process tree        Process tree
Namespaces          Namespaces
Cgroups             Cgroups
```



Containers provide process and resource isolation, but a kernel vulnerability can potentially affect multiple containers and the host.

### 12.3 Comparison

| Feature | Virtual machine | Container |
|--------|--------|--------|
| Kernel | Separate guest kernel | Shared host kernel |
| Isolation boundary | Hypervisor and guest kernel | Host kernel namespaces and controls |
| Startup overhead | Usually higher | Usually lower |
| Resource overhead | Usually higher | Usually lower |
| Kernel diversity | Possible | Normally shares host kernel |
| Main compromise risk | Hypervisor/guest escape | Container escape/host kernel compromise |

A container is not automatically secure because it runs in a container runtime.

A privileged container, for example, can have extensive access to host resources.

### 12.4 Harden container workloads

Important controls include:

- Run as a non-root UID.
- Drop unnecessary capabilities.
- Use read-only root filesystems.
- Restrict system calls with seccomp.
- Apply SELinux or AppArmor.
- Restrict host mounts.
- Avoid privileged mode.
- Restrict network access.
- Set CPU and memory limits.
- Avoid exposing the container runtime socket.

For example, with Docker:

```
docker run \
  --rm \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  --pids-limit=100 \
  --memory=256m \
  alpine:latest
```



This is an illustrative baseline, not a complete production policy.

---

## 13. Practical lab

The following exercises use a disposable Debian 12 or Ubuntu VM.

Do not experiment with GRUB authentication, USBGuard enforcement or kernel mitigation changes on a remote production host.

### Lab A — Inspect the current security posture

Collect:

```
uname -a
systemd --version
mokutil --sb-state
sysctl kernel.randomize_va_space
ss -lntup
systemctl --type=service --state=running
systemd-analyze security
```



Also inspect:

```
cat /sys/devices/system/cpu/vulnerabilities/*
```



Record the results.

### Lab B — Capabilities

Inspect a program:

```
getcap -r /usr/bin 2>/dev/null
```



Create a small test program that binds to TCP port 80, then compare:

1. Running it as root.
2. Running it as an unprivileged user without capabilities.
3. Running it as an unprivileged user with `CAP_NET_BIND_SERVICE`.

Apply the capability only to the test binary:

```
sudo setcap cap_net_bind_service=+ep ./test-server
```



Inspect:

```
getcap ./test-server
```



Remove:

```
sudo setcap -r ./test-server
```



### Lab C — systemd sandboxing

Create a test service that writes to `/var/lib/hardening-lab`.

Create a dedicated user:

```
sudo useradd --system --no-create-home hardening-lab
```



Create a service:

```
[Unit]
Description=Host Hardening Test Service

[Service]
Type=oneshot
User=hardening-lab
Group=hardening-lab

ExecStart=/usr/bin/touch /var/lib/hardening-lab/test

StateDirectory=hardening-lab

NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
```



Place it in:

```
/etc/systemd/system/hardening-lab.service
```



Then:

```
sudo systemctl daemon-reload
sudo systemctl start hardening-lab.service
```



Inspect:

```
systemctl status hardening-lab.service
ls -l /var/lib/hardening-lab/
```



Now try to modify `/etc/hosts` from the service.

The service should not be able to modify it because the filesystem is protected.

### Lab D — SSH certificates

On a disposable client/server pair:

1. Generate a user CA.
2. Generate a user key.
3. Sign the user key.
4. Configure `TrustedUserCAKeys`.
5. Configure an allowed principal.
6. Connect using the certificate.
7. Inspect the certificate using `ssh-keygen -L`.
8. Generate a KRL and test certificate revocation.

Do not use the same CA key for user and host certificates in a production architecture.

### Lab E — USBGuard

On a physical test machine with local console access:

```
sudo usbguard generate-policy
```



Review the generated policy and test with a nonessential USB device.

Do not apply a default-deny policy before ensuring that the keyboard, mouse and recovery devices remain usable.

---

## 14. Troubleshooting scenarios

### Scenario 1 — A systemd service fails after hardening

Symptoms:

```
Permission denied
Operation not permitted
```



Likely causes:

- Missing Linux capability.
- `ProtectSystem=strict`.
- `PrivateDevices=yes`.
- `PrivateNetwork=yes`.
- `SystemCallFilter=` denying a required syscall.
- Incorrect service UID/GID.

Diagnosis:

```
journalctl -u service-name -b
systemctl cat service-name
systemd-analyze security service-name
```



Temporarily relax one restriction at a time in a test environment to identify the failing control.

Do not remove all restrictions permanently to solve one permission problem.

### Scenario 2 — A service cannot bind to port 443

If the service runs as a non-root user, it may lack `CAP_NET_BIND_SERVICE`.

Check:

```
getcap /path/to/program
```



Check systemd:

```
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```



Also consider the distribution's `net.ipv4.ip_unprivileged_port_start` setting, which can change the privileged-port boundary.

### Scenario 3 — USB keyboard stops working

Likely cause:

- USBGuard policy blocks the keyboard.
- Initial policy did not include the keyboard.
- The device identity changed.
- A USB hub or controller is handled unexpectedly.

Diagnosis:

```
sudo usbguard list-devices
sudo journalctl -u usbguard -b
```



Use local console recovery and correct the policy.

### Scenario 4 — SSH certificate authentication fails

Check:

```
ssh-keygen -L -f alice-cert.pub
```



Verify:

- Certificate validity period.
- Principal.
- CA public key.
- `TrustedUserCAKeys`.
- `AuthorizedPrincipalsFile`.
- Account name.
- SSH daemon configuration.
- Clock synchronization.

Validate the server configuration:

```
sudo sshd -t
```



### Scenario 5 — SSH host certificate is rejected

Check:

- `HostCertificate` is configured.
- The client trusts the correct host CA.
- The requested hostname matches a certificate principal.
- The certificate is valid.
- The host private key corresponds to the certificate's public key.
- The host CA is not revoked.

### Scenario 6 — ASLR appears disabled

Check:

```
sysctl kernel.randomize_va_space
```



If the value is zero, inspect:

```
/etc/sysctl.conf
/etc/sysctl.d/
```



Also check whether a process explicitly disables ASLR through personality settings.

The system-wide sysctl alone does not prove that every process uses ASLR.

### Scenario 7 — Secure Boot reports disabled

Possible causes:

- System booted in legacy BIOS mode.
- Firmware Secure Boot disabled.
- Firmware keys missing or in setup mode.
- Boot chain uses components not trusted by firmware.

Check:

```
mokutil --sb-state
efibootmgr -v
```



Do not confuse Secure Boot state with kernel lockdown state.

### Scenario 8 — A container has unexpected host access

Check:

- Whether it is privileged.
- Whether host paths are mounted.
- Whether the Docker or containerd socket is exposed.
- Which capabilities are retained.
- Whether host PID or network namespaces are shared.
- Whether seccomp and MAC policies are active.

A container with access to `/var/run/docker.sock` may effectively control the host's Docker daemon.

---

## 15. Key facts and terminology

| Term | Remember |
|--------|--------|
| Secure Boot | UEFI verifies boot executable signatures |
| GRUB superuser | Controls access to protected GRUB functionality |
| PBKDF2 | Password-based key derivation used for GRUB password hashes |
| Linux capabilities | Divide root privileges into separate permission units |
| Permitted set | Capabilities a process may make effective |
| Effective set | Capabilities currently used for permission checks |
| Bounding set | Limits capabilities that can be acquired |
| Ambient set | Capabilities preserved across suitable executable transitions |
| `NoNewPrivileges` | Prevents privilege gains through execution mechanisms |
| ASLR | Randomizes memory layout |
| DEP/NX | Prevents execution from non-executable memory |
| PIE | Allows executable code to be relocated |
| Exec-Shield | Historical Linux executable-memory hardening technology |
| USBGuard | USB device authorization framework |
| SSH CA | Signs SSH user or host certificates |
| KRL | Key Revocation List |
| `TrustedUserCAKeys` | Configures trusted user certificate authorities |
| `HostCertificate` | Configures the server's SSH host certificate |
| chroot | Changes a process's filesystem root |
| seccomp | Restricts available system calls |
| `ProtectSystem` | Restricts filesystem write access for a systemd unit |
| `PrivateTmp` | Gives a service private temporary directories |
| `PrivateDevices` | Provides a restricted `/dev` |
| `PrivateNetwork` | Provides a private network namespace |
| KPTI | Kernel Page Table Isolation |
| polkit | Authorization framework for privileged operations |
| Namespace | Isolates selected kernel resources |
| Cgroup | Controls and accounts for resource usage |

---

## 16. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

Which GRUB utility generates a PBKDF2 password hash?

A. `grub-mkconfig`

B. `grub-mkpasswd-pbkdf2`

C. `grub-install`

D. `grub-probe`

??? success "Reveal Answer"
    **Answer: B**

    `grub-mkpasswd-pbkdf2` generates the password hash used in GRUB password configuration.

### Question 2

Which Linux capability allows a process to bind to privileged Internet ports?

A. `CAP_SYS_ADMIN`

B. `CAP_NET_ADMIN`

C. `CAP_NET_BIND_SERVICE`

D. `CAP_DAC_OVERRIDE`

??? success "Reveal Answer"
    **Answer: C**

    `CAP_NET_BIND_SERVICE` allows binding to Internet-domain ports below the configured unprivileged-port threshold.

### Question 3

What does `NoNewPrivileges=yes` accomplish in a systemd service?

A. Removes all existing process privileges.

B. Prevents the process and descendants from gaining additional privileges through execution mechanisms.

C. Prevents all network connections.

D. Makes the filesystem read-only.

??? success "Reveal Answer"
    **Answer: B**

    It prevents privilege escalation through mechanisms such as setuid/setgid executables and file capabilities. It does not remove privileges already held.

### Question 4

Which `kernel.randomize_va_space` value enables the broadest standard ASLR setting?

A. 0

B. 1

C. 2

D. 3

??? success "Reveal Answer"
    **Answer: C**

    Value 2 enables full standard address-space randomization, including heap randomization.

### Question 5

Which USBGuard configuration option defines the default action for devices that do not match any rule?

A. `RuleFile`

B. `ImplicitPolicyTarget`

C. `PresentControllerPolicy`

D. `RestoreControllerDeviceState`

??? success "Reveal Answer"
    **Answer: B**

    `ImplicitPolicyTarget` determines whether unmatched devices are allowed, blocked or rejected.

### Question 6

Which OpenSSH configuration directive tells a server which CA keys are trusted to issue user certificates?

A. `HostCertificate`

B. `AuthorizedKeysFile`

C. `TrustedUserCAKeys`

D. `RevokedKeys`

??? success "Reveal Answer"
    **Answer: C**

    `TrustedUserCAKeys` specifies the trusted user certificate authority public keys.

### Question 7

Which statement about chroot is correct?

A. It creates a separate kernel.

B. It automatically creates a new network namespace.

C. It changes the filesystem root used for pathname resolution.

D. It prevents all possible privilege escalation.

??? success "Reveal Answer"
    **Answer: C**

    `chroot()` changes the process's root directory for pathname resolution. It does not provide complete process or kernel isolation.

### Question 8

Which systemd directive creates a private temporary directory environment?

A. `PrivateTmp=yes`

B. `ProtectSystem=yes`

C. `PrivateNetwork=yes`

D. `NoNewPrivileges=yes`

??? success "Reveal Answer"
    **Answer: A**

    `PrivateTmp=yes` provides private `/tmp` and `/var/tmp` directories for the service.

### Question 9

Which mechanism is primarily associated with mitigating Meltdown?

A. USBGuard

B. KPTI

C. SSH CA

D. Exec-Shield

??? success "Reveal Answer"
    **Answer: B**

    Kernel Page Table Isolation separates user-space and kernel-space mappings more strictly on affected systems.

### Question 10

Which statement best describes the difference between containers and virtual machines?

A. Containers always run separate kernels.

B. Virtual machines always share the host kernel.

C. Containers normally share the host kernel, while virtual machines run a separate guest kernel.

D. Containers provide stronger isolation in every situation.

??? success "Reveal Answer"
    **Answer: C**

    Containers use host-kernel isolation mechanisms, while virtual machines run a separate guest kernel under a hypervisor. Neither technology is automatically secure without correct configuration.

---

---

### Fill-in-the-Blank Questions

### Question 11
Which command-line utility is used to view and set capabilities on Linux executable files?

??? success "Reveal Answer"
    **Answer:** `setcap` (or `getcap`)

### Question 12
Which systemd unit directive prevents a service and any of its children from ever gaining new privileges (such as via SUID/SGID binaries)?

??? success "Reveal Answer"
    **Answer:** `NoNewPrivileges=yes` (or `NoNewPrivileges=true`)

### Question 13
Which daemon provides rule-based authorization to protect Linux hosts against rogue USB devices (such as BadUSB attacks)?

??? success "Reveal Answer"
    **Answer:** `usbguard` (or `usbguard-daemon`)

---

## 17. Authoritative references

The following are useful for deeper study and command-level verification.

1. **LPI — Official 303-300 objectives, version 3.0:** [LPIC-3 Security exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/)
2. **Linux capabilities:** [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html)
3. **systemd execution and sandboxing:** [systemd.exec](https://freedesktop.org/software/systemd/man/latest/systemd.exec.html)
4. **systemd security analysis:** [systemd-analyze](https://www.freedesktop.org/software/systemd/man/latest/systemd-analyze.html)
5. **USBGuard configuration:** [USBGuard configuration](https://usbguard.github.io/documentation/configuration)
6. **USBGuard rule language:** [USBGuard rule language](https://usbguard.github.io/documentation/rule-language)
7. **OpenSSH certificate documentation:** [ssh-keygen manual](https://man.openbsd.org/ssh-keygen)
8. **OpenSSH server configuration:** [sshd_config manual](https://man.openbsd.org/sshd_config)
9. **Linux kernel Spectre documentation:** [Spectre vulnerability and mitigation documentation](https://kernel.org/doc/html/v6.18/admin-guide/hw-vuln/spectre.html)
10. **Linux kernel sysctl documentation:** [Kernel sysctl documentation](https://docs.kernel.org/admin-guide/sysctl/kernel.html)
11. **GRUB manual:** [GNU GRUB manual](https://www.gnu.org/software/grub/manual/grub/grub.html)
12. **polkit documentation:** [polkit documentation](https://polkit.pages.freedesktop.org/polkit/)

---

## Chapter Summary

| Status | Official Objective |
|--------|--------|
| Completed | [331.1 — X.509 Certificates and Public Key Infrastructures](../331-Cryptography/331-1-x509-certificates-pki.md) |
| Completed | [331.2 — X.509 Certificates for Encryption, Signing and Authentication](../331-Cryptography/331-2-certificates-for-signing-and-authentication.md) |
| Completed | [331.3 — Encrypted File Systems](../331-Cryptography/331-3-encrypted-file-systems.md) |
| Completed | [331.4 — DNS and Cryptography](../331-Cryptography/331-4-dns-and-cryptography.md) |
| **Completed** | **332.1 — Host Hardening** |

**Practical checkpoint:** Harden a test systemd service using `CapabilityBoundingSet`, `NoNewPrivileges`, `ProtectSystem`, `PrivateTmp` and `SystemCallFilter`. Then create an SSH user CA, issue an OpenSSH user certificate with `ssh-keygen -s ...`, and configure `sshd` to trust it using `TrustedUserCAKeys`.
