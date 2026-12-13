# 331.3 — Encrypted File Systems

**Objective weight: 3**

This chapter covers encrypted block devices and filesystems, with particular attention to the technologies explicitly named in the LPI syllabus:

- dm-crypt with LUKS1
- eCryptfs, including encrypted home directories and PAM integration
- Plain dm-crypt
- LUKS2
- Clevis, TPM 2.0 and Network Bound Disk Encryption (NBDE) using Tang

An important distinction for this objective: **the exam explicitly requires practical knowledge of LUKS1 and eCryptfs, but only awareness or conceptual understanding of several newer technologies.** We will cover both the examinable legacy mechanisms and their modern operational alternatives.

The official LPI 303-300 v3.0 objective lists `cryptsetup`, `cryptmount`, `/etc/crypttab`, `ecryptfsd`, `ecryptfs-*`, `mount.ecryptfs`, `umount.ecryptfs` and `pam_ecryptfs`. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/)

---

## 1. Learning objectives

By the end of this lesson, you should be able to:

1. Explain the difference between block-device encryption and filesystem-level encryption.
2. Describe the Linux device-mapper and dm-crypt architecture.
3. Create and manage a LUKS1 encrypted block device using `cryptsetup`.
4. Explain LUKS headers, keyslots, passphrases and volume keys.
5. Open, close, inspect and recover LUKS encrypted devices.
6. Configure persistent encrypted-device mappings using `/etc/crypttab`.
7. Configure user-space encrypted targets and non-root mounting using `cryptmount` and `/etc/cryptmount/cmtab`.
8. Explain plain dm-crypt and distinguish it from LUKS.
9. Explain eCryptfs architecture and encrypted home-directory operation.
10. Understand eCryptfs PAM integration and its login/logout implications.
11. Explain the major differences between LUKS1 and LUKS2.
12. Describe Clevis pins, TPM2 and Tang-based NBDE.
13. Troubleshoot common encrypted-storage failures without destroying data.

---

## 2. Block-device encryption versus filesystem encryption

Linux supports encryption at several storage layers.

The two most important approaches for this objective are:

- **Block-device encryption:** encrypts data below the filesystem layer.
- **Filesystem-level encryption:** encrypts individual files or directory contents as part of filesystem operations.

### 2.1 Block-device encryption

A typical LUKS/dm-crypt storage stack looks like this:

**Application and user data**

**Filesystem (ext4, XFS, etc.)**

**dm-crypt device-mapper target**

**Physical block device or partition**

The filesystem operates on a virtual block device exposed by device-mapper. dm-crypt transparently encrypts and decrypts blocks as they pass between the filesystem and the underlying device.

For example:

```
/dev/sdb1
    |
    +-- LUKS metadata
    |
    +-- encrypted data
             |
             v
       /dev/mapper/secure-data
             |
             v
          ext4
             |
             v
          /data
```



The application does not need to know that the storage is encrypted.

### 2.2 Filesystem-level encryption

eCryptfs operates at the filesystem level.

It is a stacked cryptographic filesystem: it sits above an underlying filesystem and presents a decrypted view to applications while storing encrypted file contents underneath.

Conceptually:

```
Application
    |
    v
eCryptfs mount
    |
    +-- plaintext filenames and file contents
    |
    v
Underlying filesystem
    |
    +-- encrypted file contents
    +-- encrypted filename representation
```



The distinction matters:

| Property | dm-crypt/LUKS | eCryptfs |
|--------|--------|--------|
| Encryption layer | Block device | Filesystem |
| Encryption unit | Blocks/sectors | Files |
| Filesystem | Runs inside encrypted mapping | Underlying filesystem stores encrypted representation |
| Mounting | Open encrypted device, then mount filesystem | Mount encrypted directory/filesystem |
| Metadata visibility | Filesystem metadata encrypted at block layer | Some underlying filesystem metadata remains visible |
| Typical scope | Partition, volume, disk | Home directory or selected directories |

### 2.3 What encryption does not protect

Neither approach automatically protects data while it is accessible to an authorised running system.

For example, after a LUKS volume has been unlocked and mounted:

- Processes with sufficient permissions can read the plaintext files.
- Root-level compromise may expose mounted data.
- Data may appear in swap or crash dumps if these are not appropriately protected.
- Applications may write plaintext copies to temporary directories.
- Backups may be unencrypted.

A storage-encryption design must consider the complete data lifecycle, not only the disk.

---

## 3. Linux device-mapper and dm-crypt

### 3.1 Device-mapper

Device-mapper is a Linux kernel framework that provides virtual block devices.

It supports multiple targets, including:

- Linear mappings.
- Striped mappings.
- Mirroring.
- Thin provisioning.
- Cryptographic mappings.

dm-crypt is the device-mapper target responsible for transparent block-device encryption.

The kernel exposes a mapped device, usually under:

```
/dev/mapper/
```



The device-mapper subsystem can be inspected with:

```
dmsetup ls
dmsetup info
dmsetup table
```



For encrypted devices, use:

```
cryptsetup status secure-data
```



The `cryptsetup` command provides a higher-level interface to dm-crypt and LUKS.

### 3.2 Encryption algorithms and modes

The actual encryption transformation is selected when the encrypted mapping is created.

Historically, dm-crypt configurations used combinations such as:

- AES-CBC
- AES-XTS
- ESSIV
- LRW

These names describe different block-encryption modes and constructions.

Modern LUKS deployments commonly use AES-XTS.

XTS is designed for storage encryption and operates on data units (typically sectors). It is not an authenticated-encryption mode.

Consequently, ordinary dm-crypt/LUKS encryption does not automatically provide cryptographic authentication of every stored sector. An attacker with physical access may be able to manipulate ciphertext in ways that do not produce a simple integrity failure.

This is an important architectural limitation: **confidentiality and integrity are different security properties.**

Do not confuse XTS with GCM, which is an authenticated-encryption mode generally used in other contexts.

---

## 4. LUKS architecture

LUKS stands for Linux Unified Key Setup.

It provides a standard on-disk format for managing encrypted block devices using dm-crypt.

The principal components are:

1. LUKS metadata/header.
2. One or more keyslots.
3. A volume key.
4. Encrypted data area.

### 4.1 Passphrase versus symmetric volume key

This distinction is fundamental to storage encryption architecture:

1. **Symmetric master volume key:** The actual data encryption and decryption across disk sectors is performed by dm-crypt using a high-speed **symmetric block cipher** (by default, `aes-xts-plain64` with a 256-bit or 512-bit key).
2. **Passphrase and KDF protection:** The user does not enter the volume key directly. Instead, the user provides a human-readable passphrase.
3. **The role of the salt:** The user's passphrase is never hashed on its own. Each keyslot stores a unique, cryptographically random **salt**. The passphrase and salt are processed through a Key Derivation Function (KDF)—such as **PBKDF2** in LUKS1 or **Argon2id** in LUKS2—iterated thousands or millions of times.
4. **Why the salt is indispensable:**
   - **Prevents rainbow table attacks:** An attacker cannot precompute hashes for common dictionary words; any attack must be calculated specifically against the unique salt stored in that keyslot.
   - **Isolates identical passphrases:** If two keyslots happen to share the identical passphrase, their distinct salts ensure the resulting encrypted keyslot material is completely different.

Conceptually:

```text
[ User Passphrase ]  +  [ Keyslot Random Salt ]
         |
         v
[ Key Derivation Function (PBKDF2 / Argon2id) ]
         |
         v
[ Unlocks Keyslot ]  ---> Recovers [ Symmetric Volume Key (AES-XTS) ]
                                            |
                                            v
                                  dm-crypt sector I/O
```

This design permits multiple passphrases or key material entries to unlock the same volume key without ever re-encrypting the underlying data blocks. Changing or rotating a passphrase merely updates one keyslot, leaving the bulk data intact.

### 4.2 Keyslots and Salt Inspection

A keyslot stores key material protected by an unlocking credential.

A LUKS device can contain multiple keyslots (LUKS1 supports up to 8 keyslots; LUKS2 supports up to 32).

When inspecting an encrypted device with `cryptsetup luksDump`, each active keyslot displays its cryptographic parameters, including the iteration count and unique **Salt**:

```text
Key Slot 0: ENABLED
	Iterations:         1420508
	Salt:               5b a8 d3 41 8f 2e c0 b1 99 2f 14 56 e8 1a 7d 3c 
	                    02 f4 a9 11 88 4e 67 92 d1 bb 34 80 ce 12 91 0f 
	Key material offset: 8
	AF stripes:         4000
```

Notice the `Salt` field: every keyslot generates its own 32-byte random salt upon creation.
- Rotate credentials without re-encrypting the complete data area.

However, losing all valid unlocking credentials means losing access to the encrypted data, unless an independent recovery mechanism exists.

### 4.3 LUKS1 and LUKS2

The official objective specifically requires practical knowledge of LUKS1 and awareness of LUKS2.

| Feature | LUKS1 | LUKS2 |
|--------|--------|--------|
| Metadata structure | Fixed-format header | JSON-based metadata |
| Keyslot management | Limited compared with LUKS2 | More flexible |
| Metadata redundancy | Limited | Redundant metadata areas |
| PBKDF support | PBKDF2 | PBKDF2 and Argon2 variants |
| Token support | Not native in the same manner as LUKS2 | Supports token metadata |
| Clevis integration | Uses additional metadata mechanisms in common implementations | Can store Clevis state in LUKS2 token metadata |
| Current use | Legacy compatibility and examination | Modern default in many distributions |

LUKS2 is the default format in many current `cryptsetup` deployments. The exact default depends on the installed version and distribution configuration.

The Debian `cryptsetup` documentation explicitly describes `--type luks1` and `--type luks2`, with LUKS2 as the default in current versions. [Debian Manpages](https://manpages.debian.org/unstable/cryptsetup-bin/cryptsetup-luksFormat.8.en.html)

---

## 5. Practical LUKS1 administration with cryptsetup

This is the most important command-line part of today's lesson.

### 5.1 Identify the target device

Before any destructive operation:

```
lsblk -o NAME,PATH,SIZE,TYPE,FSTYPE,UUID,MOUNTPOINTS
```



Inspect a specific device:

```
blkid
```



Check whether it is mounted or in use:

```
findmnt
```



**Never assume that `/dev/sdb` is the correct disk.** Device names can change across boots and hardware configurations.

### 5.2 Create a LUKS1 volume

For the exam, explicitly specify LUKS1:

```
sudo cryptsetup luksFormat --type luks1 /dev/sdb1
```



You will be prompted to confirm the operation and enter an initial passphrase.

(Destructive operation)

`luksFormat` writes LUKS metadata and prepares the device for encryption. It destroys existing filesystem structures and should never be run against a production device without a verified backup and an explicit maintenance procedure.

The command does not encrypt an existing filesystem in place as a normal non-destructive conversion.

### 5.3 Inspect the LUKS header

```
sudo cryptsetup luksDump /dev/sdb1
```



For LUKS1, inspect:

- Version.
- Cipher name.
- Cipher mode.
- Hash specification.
- Payload offset.
- Key size.
- Keyslot status.

A LUKS1 header contains metadata describing the encrypted volume and the keyslot structures.

### 5.4 Open the encrypted device

```
sudo cryptsetup open /dev/sdb1 secure-data
```



The device becomes available as:

```
/dev/mapper/secure-data
```



The mapping can be inspected:

```
sudo cryptsetup status secure-data
```



### 5.5 Create a filesystem

After opening the mapping:

```
sudo mkfs.ext4 /dev/mapper/secure-data
```



Mount it:

```
sudo mkdir -p /data/secure
sudo mount /dev/mapper/secure-data /data/secure
```



Now applications can access the filesystem normally.

### 5.6 Close the encrypted mapping

First unmount the filesystem:

```
sudo umount /data/secure
```



Then close the device:

```
sudo cryptsetup close secure-data
```



The mapped device disappears:

```
/dev/mapper/secure-data
```



The underlying device remains encrypted.

If a process still has files open, unmounting may fail with `target is busy`. Identify the users rather than forcefully closing the mapping:

```
sudo fuser -vm /data/secure
```



### 5.7 Add and remove keyslots

Add another passphrase:

```
sudo cryptsetup luksAddKey /dev/sdb1
```



The command normally asks for an existing valid credential before accepting the new one.

Remove a particular keyslot:

```
sudo cryptsetup luksKillSlot /dev/sdb1 1
```



The slot number is illustrative. Determine the actual keyslot layout with:

```
sudo cryptsetup luksDump /dev/sdb1
```



Removing the wrong keyslot can remove the only working recovery credential.

### 5.8 Change a passphrase

A common operation is:

```
sudo cryptsetup luksChangeKey /dev/sdb1
```



This changes the passphrase associated with a keyslot.

The precise interaction depends on the installed cryptsetup version and options.

For more complex key-management procedures, adding a new key and verifying that it works before removing the old one is often safer than immediately replacing the only credential.

### 5.9 Back up the LUKS header

A LUKS header backup is important for recovery from accidental header damage:

```
sudo cryptsetup luksHeaderBackup \
  /dev/sdb1 \
  --header-backup-file luks-header-backup.img
```



The backup contains sensitive key-management metadata. Treat it as highly confidential.

Protect it with:

- Restricted access.
- Encrypted storage.
- Separate backup location.
- Appropriate retention controls.

A header backup is not a data backup. It cannot restore overwritten or physically damaged data blocks.

It also creates a security consideration: an old header backup may contain keyslot metadata from before a passphrase was removed. If an old credential is still present in that backup, an attacker with the backup and corresponding old credential may be able to recover the volume key.

---

## 6. Plain dm-crypt

Plain dm-crypt provides block-device encryption without the LUKS metadata format.

Example:

```
sudo cryptsetup open \
  --type plain \
  --cipher aes-xts-plain64 \
  --key-size 512 \
  /dev/sdb1 plain-data
```



The resulting mapping is:

```
/dev/mapper/plain-data
```



The command creates a mapping but does not write a LUKS header.

The encryption parameters and key must be supplied consistently whenever the device is opened.

### 6.1 Plain dm-crypt versus LUKS

| Property | Plain dm-crypt | LUKS |
|--------|--------|--------|
| Standard metadata format | No | Yes |
| Stored keyslot metadata | No | Yes |
| Multiple passphrases | Not natively managed through LUKS keyslots | Yes |
| Key management | Administrator-managed | Built into LUKS |
| Header backup | Not applicable in the same way | Supported |
| Recovery convenience | More difficult | Better structured |
| Typical operational choice | Specialised cases | General-purpose encrypted storage |

Plain dm-crypt has less metadata overhead but places more responsibility on the administrator.

You must retain all required parameters and key material securely. A small mistake in cipher mode, IV handling, key size or other parameters can make the data inaccessible.

For normal Linux storage encryption, LUKS is generally the more manageable solution.

---

## 7. Persistent encrypted mappings: /etc/crypttab

`/etc/crypttab` defines encrypted block-device mappings that should be configured during system startup.

It is similar in purpose to `/etc/fstab`, but applies to encrypted devices.

A typical entry has four fields:

```
name    source-device    key-file    options
```



For example:

```
secure-data UUID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx none luks
```



The fields are:

| Field | Meaning |
|--------|--------|
| `name` | Name of the mapped device under `/dev/mapper/` |
| `source-device` | Underlying encrypted device |
| `key-file` | Key file or `none` for interactive prompting |
| `options` | Encryption and systemd-related options |

### 7.1 Use UUID instead of device name

Device paths such as `/dev/sdb1` may change after hardware or boot-order changes.

Find the LUKS UUID:

```
sudo cryptsetup luksUUID /dev/sdb1
```



Alternatively:

```
sudo blkid /dev/sdb1
```



Use the UUID in `/etc/crypttab`.

### 7.2 Example with interactive passphrase

```
secure-data UUID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx none luks
```



This instructs the system to create a mapping called:

```
/dev/mapper/secure-data
```



The key is requested interactively, subject to the boot environment and systemd configuration.

### 7.3 Example with a key file

```
secure-data UUID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx /root/secure-data.key luks
```



A key file can enable unattended unlocking, but it introduces another sensitive credential.

If the key file is stored on the same unencrypted disk as the encrypted volume, the encryption may offer little protection against someone who steals the entire machine.

A key file should be protected and ideally stored on a separate secure device or supplied through a trusted key-management mechanism.

### 7.4 Common options

| Option | Purpose |
|--------|--------|
| `luks` | Indicates a LUKS device |
| `discard` | Allows discard/TRIM requests to pass through |
| `nofail` | Does not make boot depend strictly on successful activation |
| `noauto` | Prevents automatic activation in the usual boot flow |
| `key-slot=` | Selects a particular LUKS keyslot |
| `x-systemd.device-timeout=` | Controls systemd device waiting behaviour |

`discard` has a security trade-off: passing discard information may reveal information about which storage areas are unused. This can leak patterns about storage usage.

### 7.5 /etc/fstab integration

Once the mapping exists, mount it using `/etc/fstab`:

```
/dev/mapper/secure-data /data/secure ext4 defaults 0 2
```



The startup dependency between crypttab and fstab is normally handled by systemd-generated units.

Inspect them:

```
systemctl list-units 'systemd-cryptsetup*'
```



For a particular mapping:

```
systemctl status systemd-cryptsetup@secure\x2ddata.service
```



The precise generated unit name and escaping depend on the mapping name.

### 7.6 Troubleshooting crypttab

Inspect the file:

```
cat /etc/crypttab
```



Inspect the LUKS UUID:

```
cryptsetup luksUUID /dev/sdb1
```



Check the systemd journal:

```
journalctl -b | grep -i crypt
```



Check the mapping:

```
cryptsetup status secure-data
```



If the mapping is unavailable, investigate:

- Wrong UUID.
- Incorrect key file permissions.
- Missing key file.
- Wrong passphrase.
- Unsupported crypttab options.
- Device not available at the time systemd attempts activation.
- Missing initramfs integration for root-device encryption.

---

## 8. Managing Encrypted Targets with cryptmount

While `cryptsetup` and `/etc/crypttab` typically require administrative privileges to map devices and mount filesystems, `cryptmount` is an examinable utility designed to allow ordinary (non-root) users to manage encrypted filesystems on demand.

### 8.1 Purpose and Key Benefits

`cryptmount` provides:
- **Non-root user mounting:** When configured with the `user` flag, unprivileged users can mount and unmount specific encrypted targets without `sudo`.
- **Integrated operation:** It coordinates setting up the cryptographic mapping (via device-mapper / `dm-crypt` or `LUKS`) and mounting the underlying filesystem in a single user command.
- **Support for raw partitions and loopback files:** Targets can be physical disk partitions or encrypted container files mounted via loop devices.

### 8.2 Configuration: `/etc/cryptmount/cmtab`

All targets managed by `cryptmount` are defined in the central configuration file `/etc/cryptmount/cmtab`.

Example `/etc/cryptmount/cmtab` entry for a LUKS-backed user partition:

```ini
secure_user {
    dev=/dev/sdb1
    dir=/home/alice/secure
    fstype=ext4
    mountoptions=defaults,noexec
    keyformat=luks
    flags=user,netdev
}
```

Key configuration options in `/etc/cryptmount/cmtab`:

| Option | Meaning |
|---|---|
| `dev` | Underlying raw device, partition, or loopback image file |
| `dir` | Target directory where decrypted storage is mounted |
| `fstype` | Filesystem type contained inside the encrypted container (`ext4`, `xfs`, etc.) |
| `mountoptions` | Standard options passed to the `mount` command |
| `keyformat` | Key management scheme (`luks`, `openssl`, or raw passphrase) |
| `flags` | Special attributes; the `user` flag permits non-root users to mount the target |

### 8.3 cryptmount Command Usage

Common command-line invocations:

Mount an encrypted target:
```bash
cryptmount --mount secure_user
# Or using the short flag:
cryptmount -m secure_user
```

Unmount an encrypted target and release its device-mapper mapping:
```bash
cryptmount --unmount secure_user
# Or using the short flag:
cryptmount -u secure_user
```

Check the status of a target:
```bash
cryptmount --status secure_user
# Or using the short flag:
cryptmount -S secure_user
```

!!! tip "Exam Tip: `/etc/crypttab` vs. `/etc/cryptmount/cmtab`"
    - `/etc/crypttab` is system-wide, processed during system boot (or by `systemd-cryptsetup-generator`), and is designed for system services, swap, and automated volume mappings.
    - `/etc/cryptmount/cmtab` is specifically for the `cryptmount` utility to allow fine-grained, non-root user mounting on demand.

## 9. eCryptfs architecture

eCryptfs is a stacked cryptographic filesystem.

It encrypts files and filenames individually, rather than encrypting the complete underlying block device.

The syllabus explicitly includes eCryptfs, including home-directory encryption and PAM integration.

### 8.1 How eCryptfs works

An eCryptfs mount presents a plaintext view to applications.

For example:

```
/home/user/
```



may be the decrypted view of encrypted data stored elsewhere.

The underlying filesystem contains encrypted file contents and encrypted representations of filenames.

When an application reads a file:

1. The application opens the plaintext path.
2. The VFS layer directs access through eCryptfs.
3. eCryptfs obtains the necessary cryptographic key material.
4. The file data is decrypted.
5. The application receives plaintext.

Writes follow the reverse path.

### 8.2 Advantages and limitations

Advantages:

- Can encrypt selected directories rather than an entire disk.
- Individual files can be encrypted independently.
- Can integrate with login authentication.
- Allows encrypted data to coexist with unencrypted filesystems.

Limitations:

- Underlying filesystem metadata is not necessarily hidden.
- File access patterns may be visible.
- Filenames and encrypted file contents have overhead.
- Key management is more complex than it first appears.
- The technology is less commonly deployed in modern Linux distributions.

eCryptfs is therefore important for the examination and for understanding older Linux systems, but it is not generally the first choice for a new enterprise storage-encryption deployment.

---

## 10. eCryptfs tools and commands

The official objective includes the following utilities:

```
ecryptfsd
ecryptfs-*
mount.ecryptfs
umount.ecryptfs
pam_ecryptfs
```



Some commands may not be installed by default.

On Ubuntu-based systems, the relevant package has historically been:

```
sudo apt install ecryptfs-utils
```



Package availability and support vary by distribution release. Verify availability before planning a production deployment.

The eCryptfs documentation provides the associated manual pages. [Documentation](https://www.ecryptfs.org/documentation)

### 9.1 Set up a private encrypted directory

A commonly used command is:

```
ecryptfs-setup-private
```



It configures an encrypted private directory, generally under the user's home directory.

The exact interaction and options depend on the package version.

The setup process typically creates:

- An encrypted backing directory.
- A decrypted mount point.
- A wrapped passphrase file.
- Configuration information for subsequent mounts.

The wrapped passphrase is protected using a user passphrase or login-related key material.

### 9.2 Mount a private directory

```
ecryptfs-mount-private
```



Unmount it:

```
ecryptfs-umount-private
```



Inspect the mount:

```
mount | grep ecryptfs
```



Or:

```
findmnt -t ecryptfs
```



### 9.3 Recover an encrypted directory

A common recovery utility is:

```
ecryptfs-recover-private
```



It attempts to locate and mount recoverable encrypted private directories.

This is useful when a user account has been damaged or when encrypted data needs to be recovered from a disk image.

### 9.4 Key management

Some relevant utilities include:

```
ecryptfs-add-passphrase
ecryptfs-unwrap-passphrase
ecryptfs-wrap-passphrase
ecryptfs-rewrap-passphrase
ecryptfs-insert-wrapped-passphrase-into-keyring
```



These commands manage passphrase material and the kernel keyring.

A critical distinction:

- A wrapped passphrase is protected key material.
- An unwrapped passphrase is sensitive plaintext credential material.
- The kernel keyring is a mechanism for making key material available to the appropriate process or user context.

Never expose an unwrapped passphrase in shell history, process listings, logs or diagnostic output.

---

## 11. PAM integration with eCryptfs

PAM integration is one of the most important conceptual parts of this objective.

The aim is to connect user authentication with encrypted home-directory mounting.

### 10.1 Why PAM is involved

Consider a user who logs in.

The login process authenticates the user's credentials through PAM.

The eCryptfs PAM module can use the authentication session to make the necessary encryption key material available and mount the encrypted home directory.

Conceptually:

```
User login
    |
    v
PAM authentication
    |
    v
pam_ecryptfs
    |
    v
Retrieve/unlock wrapped passphrase
    |
    v
Mount encrypted home directory
    |
    v
User session starts
```



During logout, the relevant session handling may unmount the encrypted directory, subject to the exact PAM stack and whether other processes still hold it open.

### 10.2 pam_ecryptfs

The PAM module is:

```
pam_ecryptfs.so
```



Typical PAM configuration files on Debian/Ubuntu include:

```
/etc/pam.d/common-auth
/etc/pam.d/common-session
/etc/pam.d/login
/etc/pam.d/sshd
```



The exact configuration depends on the distribution and the login mechanism.

The module is typically integrated into the authentication and session stages.

### 10.3 Important security implications

PAM configuration errors can lock users out or cause encrypted home directories not to mount.

For that reason:

- Keep a working root or recovery console.
- Back up PAM configuration before modifying it.
- Test with a separate non-administrative account.
- Do not modify the only working authentication path remotely.
- Verify both local login and SSH behaviour if both are required.

A user changing their login password also raises a key-management issue: the wrapped encryption passphrase may need to be updated.

The `ecryptfs-rewrap-passphrase` utility is relevant to this process.

### 10.4 eCryptfs and SSH

Do not assume that a normal SSH login automatically mounts an encrypted home directory.

The SSH PAM stack must include the appropriate module and session configuration.

Additionally, a login mechanism that does not provide the expected PAM authentication credentials may not be able to unlock the encrypted home directory automatically.

This is particularly relevant to public-key-only authentication and automated service accounts.

---

## 12. LUKS2 and modern storage encryption

Although LUKS1 is the practical focus for the exam, modern Linux installations commonly use LUKS2.

### 11.1 Create a LUKS2 device

```
sudo cryptsetup luksFormat --type luks2 /dev/sdb1
```



Inspect it:

```
sudo cryptsetup luksDump /dev/sdb1
```



Open it:

```
sudo cryptsetup open /dev/sdb1 secure-data
```



The basic administration workflow remains familiar:

```
luksFormat
   |
   v
luksOpen / open
   |
   v
mkfs
   |
   v
mount
   |
   v
use
   |
   v
umount
   |
   v
luksClose / close
```



### 11.2 Argon2 key derivation

LUKS2 supports Argon2-based key derivation, including Argon2i and Argon2id.

Argon2 is designed to make password guessing more expensive by requiring significant computational and memory resources.

This makes offline brute-force attacks more difficult when a storage device is stolen.

The appropriate parameters depend on the system's available memory and CPU resources.

Be careful when configuring expensive KDF parameters on systems with limited memory or constrained boot environments.

### 11.3 LUKS2 tokens

LUKS2 includes token metadata support.

Tokens allow external mechanisms to associate unlocking information or policies with a LUKS device.

This is particularly relevant to Clevis integration.

Inspect token metadata:

```
sudo cryptsetup luksDump /dev/sdb1
```



The token section is useful when troubleshooting automated unlocking.

---

## 13. Clevis, TPM 2.0 and Network Bound Disk Encryption

This is a conceptual part of the objective, but it is increasingly important in real Linux operations.

### 12.1 The problem with unattended encryption

Traditional full-disk encryption often requires a human to enter a passphrase during boot.

This is secure against many physical theft scenarios, but creates operational difficulties for:

- Remote servers.
- Headless systems.
- Cloud instances.
- Automatically restarted infrastructure.
- Large fleets of machines.

Clevis and Tang provide mechanisms for automated unlocking under defined conditions.

### 12.2 Clevis

Clevis is a pluggable framework for automated decryption.

It supports different mechanisms, called **pins**.

A pin describes how the client obtains the material required to decrypt something.

Relevant pins include:

- `tpm2`
- `tang`
- `sss`

For this examination objective, concentrate on TPM2 and Tang.

### 12.3 TPM 2.0 pin

A Trusted Platform Module is a hardware security component capable of protecting cryptographic material.

Clevis can bind unlocking to a TPM 2.0 device.

The TPM can protect a secret so that it is released only when specified platform conditions are satisfied.

This can include Platform Configuration Register (PCR) measurements.

PCRs represent measurements of system state, such as boot components.

A TPM policy can therefore restrict automatic unlocking to a particular measured boot state.

However, PCR policy selection must be carefully designed.

For example, a bootloader or firmware update can change measurements and cause automatic unlocking to fail.

A recovery passphrase should remain available.

### 12.4 Tang and NBDE

Tang is a network service used for Network Bound Disk Encryption.

The idea is to bind automatic unlocking to the availability of a trusted network service.

A simplified architecture:

**Encrypted Linux client**

LUKS + Clevis Tang pin

**Trusted network**

Client can reach Tang service

**Tang server**

Provides public-key-based unbinding service

Tang has an important architectural property:

**Tang does not store or receive the client's volume encryption key.**

It is stateless and does not require client authentication or TLS in its normal protocol design. Its security relies on the cryptographic protocol and the client's prior trust in the Tang server's advertised signing keys.

This is not equivalent to sending the LUKS passphrase to a remote server.

The Tang server's public advertisement must be trusted during provisioning. If the client accepts an attacker-controlled advertisement, the security binding can be compromised.

### 12.5 Clevis pins

A Clevis pin is a plugin implementing a particular unlocking mechanism.

Examples:

| Pin | Purpose |
|--------|--------|
| `tpm2` | Bind decryption to a TPM 2.0 device and optionally PCR policy |
| `tang` | Bind decryption to availability of a trusted Tang service |
| `sss` | Combine multiple pins using Shamir's Secret Sharing |

The SSS pin allows more complex policies, such as requiring a combination of TPM and network availability.

### 12.6 LUKS1 versus LUKS2 integration

Clevis supports both LUKS1 and LUKS2, but the metadata storage differs.

- LUKS1 commonly uses the additional `luksmeta` mechanism.
- LUKS2 stores Clevis-related state in its token metadata.

Red Hat's documentation explicitly distinguishes these approaches. [Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/epub/security_hardening/audit-system-architecture_auditing-the-system)[Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/pdf/security_hardening/managing-sudo-access)

This is a useful examination distinction.

### 12.7 Example Clevis commands

For a LUKS device, a typical Tang binding command is:

```
sudo clevis luks bind \
  -d /dev/sdb1 \
  tang \
  '{"url":"http://tang.example.test"}'
```



A TPM2 binding is conceptually similar:

```
sudo clevis luks bind \
  -d /dev/sdb1 \
  tpm2 \
  '{}'
```



Exact package names, options and integration with initramfs differ by distribution.

For example, RHEL-family systems commonly use packages such as:

```
clevis
clevis-luks
clevis-dracut
```



On Debian/Ubuntu, package availability and integration should be checked for the specific release.

The important point for the exam is to understand what the pins do and how they relate to LUKS, not to memorise every distribution-specific installation command.

### 12.8 Operational risks

Automated unlocking improves availability but changes the threat model.

Consider:

- What happens if the TPM is replaced?
- What happens after a firmware or bootloader update?
- What happens if the Tang server is unavailable?
- Can an attacker connect the stolen machine to the trusted network?
- Is the network boundary itself trustworthy?
- Is there an offline recovery credential?
- Can an attacker manipulate the machine into an accepted PCR state?

NBDE is not a replacement for sound physical security, network segmentation or recovery planning.

---

## 14. Practical lab: LUKS1 using a loopback device

This lab creates an encrypted virtual block device backed by a regular file. It avoids modifying a physical disk.

(Safe laboratory method)

Assumptions:

- A disposable Linux VM.
- Root or sudo privileges.
- `cryptsetup` installed.
- A filesystem with sufficient free space.
- No production data involved.

### Lab A — Create a backing file

```
mkdir -p ~/luks-lab
cd ~/luks-lab

truncate -s 256M luks1.img
```



Attach it as a loop device:

```
sudo losetup --find --show luks1.img
```



Record the returned device, for example:

```
/dev/loop0
```



### Lab B — Initialise LUKS1

```
sudo cryptsetup luksFormat \
  --type luks1 \
  /dev/loop0
```



Inspect the header:

```
sudo cryptsetup luksDump /dev/loop0
```



### Lab C — Open the device

```
sudo cryptsetup open /dev/loop0 lab-secure
```



Check:

```
sudo cryptsetup status lab-secure
```



### Lab D — Create a filesystem

```
sudo mkfs.ext4 /dev/mapper/lab-secure
```



Mount it:

```
sudo mkdir -p /mnt/luks-lab
sudo mount /dev/mapper/lab-secure /mnt/luks-lab
```



Create a test file:

```
echo "LPIC-3 Security encrypted storage lab" |
  sudo tee /mnt/luks-lab/test.txt
```



Verify:

```
sudo cat /mnt/luks-lab/test.txt
```



### Lab E — Close and reopen

```
sudo umount /mnt/luks-lab
sudo cryptsetup close lab-secure
```



Reopen:

```
sudo cryptsetup open /dev/loop0 lab-secure
sudo mount /dev/mapper/lab-secure /mnt/luks-lab
```



Check the file:

```
cat /mnt/luks-lab/test.txt
```



The data remains available because the underlying image is encrypted but the LUKS volume can be unlocked.

### Lab F — Verify that the underlying data is encrypted

Unmount and close again:

```
sudo umount /mnt/luks-lab
sudo cryptsetup close lab-secure
```



Inspect the image:

```
sudo strings luks1.img | head
```



You should not find your plaintext test sentence in the encrypted data area.

This is only a demonstration, not a rigorous cryptographic test. The LUKS header contains recognisable metadata, and the filesystem data is encrypted separately.

### Lab G — Header backup and recovery

Back up the header:

```
sudo cryptsetup luksHeaderBackup \
  /dev/loop0 \
  --header-backup-file luks1-header.img
```



Inspect the backup:

```
ls -lh luks1-header.img
```



Store the backup securely.

Do not experiment with restoring the header on the only copy of your test image. A separate duplicate image should be used for recovery exercises.

### Lab H — Clean up

Unmount if necessary:

```
sudo umount /mnt/luks-lab
```



Close the mapping:

```
sudo cryptsetup close lab-secure
```



Detach the loop device:

```
sudo losetup -d /dev/loop0
```



Remove the test image only after confirming that the mapping is closed and the loop device detached:

```
rm luks1.img luks1-header.img
```



---

## 15. Troubleshooting scenarios

### Scenario 1 — `No key available with this passphrase`

Possible causes:

- Wrong passphrase.
- Wrong LUKS device.
- Incorrect keyslot.
- Damaged LUKS header.
- Keyboard-layout differences during passphrase entry.

Investigate:

```
sudo cryptsetup luksDump /dev/sdb1
sudo cryptsetup luksUUID /dev/sdb1
```



Do not repeatedly modify the header while diagnosing the issue.

### Scenario 2 — LUKS device opens, but filesystem mounting fails

Symptoms:

```
wrong fs type, bad option, bad superblock
```



Possible causes:

- No filesystem was created inside the mapped device.
- The wrong device was formatted.
- Filesystem metadata is damaged.
- The mapping points to a different encrypted volume.

Check:

```
lsblk -f
blkid /dev/mapper/secure-data
file -s /dev/mapper/secure-data
```



Do not immediately run `mkfs` to fix a mounting problem. That would overwrite existing filesystem metadata.

### Scenario 3 — `/etc/crypttab` mapping does not appear at boot

Investigate:

```
systemctl status systemd-cryptsetup@secure\x2ddata.service
journalctl -b | grep -i crypt
```



Check:

- UUID correctness.
- Device availability.
- Passphrase/key file.
- Invalid options.
- Initramfs configuration.
- Systemd dependency behaviour.

After modifying initramfs-related encryption configuration, regenerate the initramfs using the distribution's supported tools.

Debian/Ubuntu commonly use:

```
sudo update-initramfs -u
```



RHEL-family systems generally use `dracut`.

### Scenario 4 — eCryptfs directory is mounted but files are unreadable

Possible causes:

- Incorrect key material.
- Wrong mount options.
- Incorrect wrapped passphrase.
- Missing kernel keyring entry.
- Incorrect ownership or permissions.
- Underlying encrypted files have been damaged.

Useful commands:

```
mount | grep ecryptfs
keyctl show
ecryptfs-recover-private
```



Check the eCryptfs logs and kernel messages:

```
journalctl -k
```



### Scenario 5 — PAM login succeeds but encrypted home directory is not mounted

Investigate:

- Whether `pam_ecryptfs.so` is installed.
- Whether the relevant PAM stack contains the module.
- Whether the login method uses PAM as expected.
- Whether the wrapped passphrase is available.
- Whether the module is in the appropriate authentication/session phase.

Do not experiment on the only administrator account.

### Scenario 6 — Clevis TPM2 unlock fails after a firmware update

A firmware or boot-chain change may alter PCR measurements.

Investigate:

- Current PCR values.
- The TPM policy used when binding.
- Whether the relevant boot components changed.
- Whether the initramfs includes the necessary Clevis integration.

Use the recovery passphrase to regain access.

Do not remove the recovery credential simply because automatic TPM unlocking works today.

### Scenario 7 — NBDE unlock fails because Tang is unavailable

Possible causes:

- DNS failure.
- Routing or firewall problem.
- Tang service down.
- Incorrect advertisement trust.
- Incorrect network environment during early boot.
- Initramfs missing the required network and Clevis components.

Remember that an NBDE client may be unable to unlock automatically when it is outside the trusted network. This is a design property, not necessarily a cryptographic failure.

---

## 16. Key facts and terminology to remember

| Term | Meaning |
|--------|--------|
| dm-crypt | Linux kernel device-mapper encryption target |
| Device-mapper | Kernel framework for virtual block devices |
| LUKS | Standard Linux disk-encryption format |
| LUKS1 | Earlier LUKS format explicitly required for practical knowledge in this objective |
| LUKS2 | Newer format with JSON metadata, tokens and more flexible key management |
| Volume key | Symmetric key (e.g. AES-XTS) used for the actual sector/block data encryption |
| Keyslot | Protected structure containing the volume key encrypted with a passphrase-derived key |
| Salt | Cryptographically random bytes stored in each keyslot to thwart rainbow tables and precomputed dictionary attacks |
| PBKDF2 | Password-Based Key Derivation Function 2 (used with salt and iterations in LUKS1) |
| Argon2 | Memory-hard password-based key derivation family (default in LUKS2) |
| XTS | XEX Tweakable Block Cipher with Ciphertext Stealing; standard symmetric storage encryption mode |
| Plain dm-crypt | dm-crypt mapping without LUKS metadata |
| `/etc/crypttab` | Persistent encrypted-device mapping configuration |
| `cryptmount` | Utility allowing non-root users to mount encrypted filesystems defined in `/etc/cryptmount/cmtab` |
| eCryptfs | Stacked filesystem encryption |
| `pam_ecryptfs` | PAM module integrating eCryptfs with login sessions |
| TPM 2.0 | Hardware security module supporting protected key operations |
| PCR | Platform Configuration Register |
| Clevis | Automated decryption framework |
| Pin | Clevis plugin implementing an unlocking mechanism |
| Tang | Network service used for network-bound decryption |
| NBDE | Network Bound Disk Encryption |
| LUKSMeta | Metadata mechanism used for some LUKS1/Clevis integrations |

### Five important exam distinctions

1. **LUKS is a metadata and key-management format; dm-crypt is the kernel encryption mechanism.**
2. **LUKS1 is explicitly required for practical knowledge. LUKS2 is listed for awareness.**
3. **Plain dm-crypt does not provide LUKS-style metadata and keyslot management.**
4. **eCryptfs encrypts files at filesystem level, whereas LUKS/dm-crypt encrypts at block level.**
5. **Clevis and Tang do not mean that the encryption key is simply stored on a remote server.**

---

## 17. Exam-style questions

### Question 1

Which component performs the actual transparent block-device encryption in a typical LUKS deployment?

A. PAM  
B. dm-crypt  
C. eCryptfs  
D. systemd-cryptsetup  

??? success "Reveal Answer"
    **Answer: B**

    dm-crypt is the kernel device-mapper target performing block encryption and decryption. LUKS provides the on-disk format and key-management metadata.

### Question 2

What is the primary purpose of a LUKS keyslot?

A. To store the filesystem's superblock.  
B. To store the user's plaintext files.  
C. To protect access to the volume key using an unlocking credential.  
D. To identify the physical disk model.  

??? success "Reveal Answer"
    **Answer: C**

    A keyslot allows an unlocking credential to recover the volume key. Multiple keyslots permit multiple independent credentials.

### Question 3

Which command explicitly creates a LUKS1 volume?

A. `cryptsetup luksFormat --type luks1 /dev/sdb1`  
B. `cryptsetup luksOpen --type luks1 /dev/sdb1`  
C. `cryptsetup open --type ecryptfs /dev/sdb1`  
D. `cryptsetup mkfs --type luks1 /dev/sdb1`  

??? success "Reveal Answer"
    **Answer: A**

    `luksFormat` initialises a LUKS volume. The explicit `--type luks1` option ensures that the older format is created.

### Question 4

Which statement correctly describes the relationship between LUKS and dm-crypt?

A. LUKS replaces dm-crypt in the Linux kernel.  
B. dm-crypt stores the LUKS header.  
C. LUKS provides disk-format and key-management metadata, while dm-crypt performs block encryption.  
D. They are two names for the same filesystem.  

??? success "Reveal Answer"
    **Answer: C**

    LUKS and dm-crypt are complementary layers.

### Question 5

What is the principal characteristic of plain dm-crypt compared with LUKS?

A. It cannot use AES.  
B. It does not provide LUKS-style metadata and keyslot management.  
C. It operates only on files rather than blocks.  
D. It requires eCryptfs.  

??? success "Reveal Answer"
    **Answer: B**

    Plain dm-crypt requires the administrator to manage the encryption parameters and key material separately.

### Question 6

Which file configures persistent encrypted block-device mappings on a typical systemd-based Linux installation?

A. `/etc/fstab`  
B. `/etc/crypttab`  
C. `/etc/cryptsetup.conf`  
D. `/etc/pam.d/common-auth`  

??? success "Reveal Answer"
    **Answer: B**

    `/etc/crypttab` defines encrypted mappings. `/etc/fstab` normally defines filesystems mounted after the mappings become available.

### Question 7

Which statement best describes eCryptfs?

A. It encrypts the entire physical disk using dm-crypt.  
B. It is a stacked filesystem that encrypts file contents and filename representations.  
C. It is a TPM firmware implementation.  
D. It is a replacement for device-mapper.  

??? success "Reveal Answer"
    **Answer: B**

    eCryptfs operates at filesystem level, providing a decrypted view through its mount.

### Question 8

What is the role of `pam_ecryptfs`?

A. It creates LUKS2 tokens.  
B. It provides integration between PAM authentication/session processing and eCryptfs key handling or mounting.  
C. It encrypts network traffic.  
D. It manages Tang server advertisements.  

??? success "Reveal Answer"
    **Answer: B**

    It allows eCryptfs home-directory functionality to integrate with user login and session processing.

### Question 9

Which statement about Clevis and Tang is correct?

A. Tang stores all client LUKS volume keys.  
B. Clevis is a pluggable decryption framework, and Tang can provide network-bound unlocking.  
C. Tang is a kernel filesystem driver.  
D. Clevis replaces dm-crypt.  

??? success "Reveal Answer"
    **Answer: B**

    Clevis implements automated decryption mechanisms. Tang provides a network service that participates in the cryptographic unlocking process without storing client volume keys.

### Question 10

Why can TPM2-based unlocking fail after a firmware or bootloader update?

A. TPM2 cannot process encrypted storage.  
B. The LUKS filesystem is automatically reformatted.  
C. The PCR measurements may no longer match the policy used when the secret was sealed.  
D. TPM2 requires an OCSP response.  

??? success "Reveal Answer"
    **Answer: C**

    TPM-based policies can depend on measured boot state. Changes to firmware, bootloader or other measured components may change PCR values and prevent automatic unsealing.

---

### Fill-in-the-Blank Questions

### Question 11
Which configuration file is used by `cryptmount` to define encrypted filesystem targets and user permissions?

??? success "Reveal Answer"
    **Answer:** `/etc/cryptmount/cmtab`

### Question 12
Which `cryptsetup` action displays the LUKS header, cipher specifications, UUID, and active keyslots of an encrypted device?

??? success "Reveal Answer"
    **Answer:** `luksDump` (or `cryptsetup luksDump`)

### Question 13
Which system configuration file is read at boot to configure dm-crypt mappings before entries in `/etc/fstab` are mounted?

??? success "Reveal Answer"
    **Answer:** `/etc/crypttab`

---

## 18. Authoritative references

- **LPI — Official LPIC-3 Security 303-300 objectives, version 3.0:** [Official exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/)
- **cryptsetup — upstream project and documentation:** [cryptsetup source and documentation](https://gitlab.com/cryptsetup/cryptsetup)
- **Debian man page — `cryptsetup luksFormat`:** [LUKS format command](https://manpages.debian.org/unstable/cryptsetup-bin/cryptsetup-luksFormat.8.en.html)
- **eCryptfs documentation:** [eCryptfs manual pages](https://www.ecryptfs.org/documentation)
- **Red Hat — NBDE and Clevis/Tang architecture:** [Security hardening and NBDE](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/pdf/security_hardening/managing-sudo-access)
- **Red Hat — Clevis TPM2 and PCR policies:** [TPM2 policy-based unlocking](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/pdf/security_hardening/red_hat_enterprise_linux-9-security_hardening-en-us.pdf#page=155)
- **Linux kernel — device mapper documentation:** [Device-mapper documentation](https://docs.kernel.org/admin-guide/device-mapper/)

**Distribution note:** Debian 12, Ubuntu 22.04/24.04 and RHEL-family releases may differ in cryptsetup defaults, eCryptfs package availability, initramfs tooling, Clevis integration and systemd-generated units. Always inspect the installed versions and local manual pages. In particular, do not assume that eCryptfs is supported or readily installable on every current distribution.

---

## Chapter Summary & Next Steps

| Status | Official Objective |
|--------|--------|
| Completed | [331.1 — X.509 Certificates and Public Key Infrastructures](331-1-x509-certificates-pki.md) |
| Completed | [331.2 — X.509 Certificates for Encryption, Signing and Authentication](331-2-certificates-for-signing-and-authentication.md) |
| **Completed** | **331.3 — Encrypted File Systems** |
| **Next Chapter** | [331.4 — DNS and Cryptography](331-4-dns-and-cryptography.md) |

**Practical checkpoint:** Create a LUKS loopback volume, open it, create a filesystem, mount it, close it and reopen it. Configure `/etc/crypttab` and `/etc/cryptmount/cmtab`, and explain why losing the LUKS header or all keyslots renders the volume permanently unrecoverable.
