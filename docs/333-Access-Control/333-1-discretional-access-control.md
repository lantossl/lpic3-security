# 333.1 — Discretionary Access Control (DAC)

(Official LPI objective) (Weight: 3) (Exam 303-300 · Version 3.0)

**Topic 333: Access Control**

This lesson covers the first objective in Topic 333, following 332.3 Resource Control. The official LPI objective requires understanding and managing file ownership and permissions, including SetUID and SetGID, implementing access control lists (ACLs), and managing extended attributes and their attribute classes. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)[LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com)

Discretionary Access Control is fundamental to Linux security. It determines access using ownership and permissions assigned to filesystem objects, with the owner or another appropriately privileged administrator able to change those permissions.

The important distinction for this objective is between traditional Unix permissions, POSIX ACLs and filesystem extended attributes. They solve different problems and must not be confused.

---

## 1\. Learning objectives

By the end of this lesson, you should be able to\:

1. Explain the DAC security model and the Linux file permission evaluation process.
2. Manage ownership and permissions using `chown`, `chgrp` and `chmod`\.
3. Explain SetUID, SetGID and the sticky bit.
4. Understand how directory permissions differ from regular file permissions.
5. Explain the purpose and evaluation rules of POSIX access control lists.
6. Create, inspect, modify and remove ACL entries using `getfacl` and `setfacl`\.
7. Understand access ACLs, default ACLs and ACL masks.
8. Explain ACL inheritance and the interaction between ACLs and the process umask.
9. Inspect and manipulate extended attributes using `getfattr` and `setfattr`\.
10. Recognize the four principal Linux extended-attribute namespaces.
11. Understand the relationship between extended attributes, filesystem support and security mechanisms.

---

## 2\. Discretionary Access Control

### 2.1 The DAC model

Discretionary Access Control determines whether a subject can access an object based on ownership and permissions associated with that object.

In Linux\:

- **Subject\:** A process acting with particular user and group credentials.
- **Object\:** A file, directory or another filesystem object.
- **Access\:** An operation such as reading, writing, executing or searching.
- **Policy\:** Ownership and permission information associated with the object.

For a regular file, traditional Unix DAC permissions distinguish three classes\:

1. Owner.
2. Group.
3. Others.

Example\:

```
ls -l /etc/ssh/sshd_config
```



Output\:

```
-rw-r----- 1 root ssh  3250 Dec 17 08:00 /etc/ssh/sshd_config
```



Interpretation\:

| Field | Meaning |
|--------|--------|
| `-` | Regular file |
| `rw-` | Owner can read and write |
| `r--` | Group can read |
| `---` | Others have no permissions |
| `root` | File owner |
| `ssh` | File group |

The owner and group are numeric IDs internally\:

```
stat /etc/ssh/sshd_config
```



For a more precise view\:

```
stat -c '%n uid=%u gid=%g mode=%a' /etc/ssh/sshd_config
```



This distinction matters when troubleshooting directory services, containers and filesystems with mismatched UID/GID mappings.

### 2.2 Permission evaluation

A simplified DAC evaluation process is\:

1. Determine the process's filesystem credentials.
2. Check whether the process owner UID matches the object's owner UID.
3. If not, check whether an applicable group identity matches the object's group.
4. Otherwise, evaluate the `other` permissions.
5. If an ACL exists, evaluate the extended ACL rules according to their defined precedence and mask.

Linux process credentials include real and effective IDs, supplementary groups and filesystem IDs.

For ordinary filesystem permission checks, filesystem credentials are especially relevant.

Inspect process credentials\:

```
grep -E '^(Uid|Gid|Groups):' /proc/PID/status
```



Example\:

```
Uid:    1000    1000    1000    1000
Gid:    1000    1000    1000    1000
Groups: 10 27 1000
```



The four UID values represent real, effective, saved-set and filesystem UIDs. The same arrangement exists for GIDs.

A common troubleshooting mistake is checking only the user's primary group and overlooking supplementary group membership.

---

## 3\. Traditional Unix permissions

### 3.1 Reading and writing permissions

For regular files\:

| Permission | Meaning |
|--------|--------|
| `r` | Read file contents |
| `w` | Modify file contents |
| `x` | Execute file |

For directories\:

| Permission | Meaning |
|--------|--------|
| `r` | List directory entries |
| `w` | Create, remove and rename entries, subject to other restrictions |
| `x` | Search/traverse the directory |

The directory execute permission is particularly important.

A process generally needs execute permission on every directory in the path to access an object through that path.

For example, even if a file is world-readable\:

```
-r--r--r-- root root /srv/private/data.txt
```



a user cannot access it through `/srv/private` if they lack search permission on that directory.

Inspect every component\:

```
namei -l /srv/private/data.txt
```



This is one of the most useful commands when debugging unexpected `EACCES` errors.

### 3.2 Changing permissions

Symbolic notation\:

```
chmod u=rw,g=r,o= file.txt
```



Numeric notation\:

```
chmod 640 file.txt
```



Recursive modification\:

```
chmod -R u=rwX,g=rX,o= /srv/application
```



The capital `X` is useful for recursive directory trees: it adds execute permission to directories and to files that already have an execute bit set.

Be cautious with recursive `chmod`\. It can destroy carefully designed permission differences across a tree.

### 3.3 Changing ownership

Change owner\:

```
chown alice file.txt
```



Change owner and group\:

```
chown alice:developers file.txt
```



Change group only\:

```
chgrp developers file.txt
```



Recursive ownership\:

```
chown -R alice:developers /srv/application
```



Changing ownership is normally restricted to privileged users. An ordinary user cannot freely transfer ownership of files to arbitrary users.

---

## 4\. SetUID, SetGID and sticky bit

These special permission bits modify normal execution or directory-entry behaviour.

### 4.1 SetUID

SetUID on an executable regular file causes the process to run with the file owner's effective UID, subject to kernel and filesystem restrictions.

Example\:

```
ls -l /usr/bin/passwd
```



Possible output\:

```
-rwsr-xr-x 1 root root 68248 Dec 17 08:00 /usr/bin/passwd
```



The `s` in the owner's execute position indicates SetUID.

When an ordinary user executes this program, it can perform operations requiring elevated privileges, such as updating protected password database files, within the program's intended functionality.

Inspect SetUID files\:

```
find / -xdev -type f -perm -4000 -ls 2>/dev/null
```



SetUID is a significant privilege-escalation risk if an executable contains exploitable vulnerabilities.

**Security considerations\:**

- Avoid unnecessary SetUID binaries.
- Keep them patched.
- Restrict write access to the executable and its directories.
- Audit unexpected SetUID files.
- Consider whether Linux capabilities can replace the full SetUID privilege model.

A filesystem mounted with `nosuid` suppresses the effect of SetUID and SetGID bits for execution through that mount.

### 4.2 SetGID on executable files

SetGID on an executable regular file causes the process to run with the file's group identity as its effective GID, subject to filesystem and kernel restrictions.

Example\:

```
-rwxr-sr-x 1 root mail  12345 /usr/local/bin/mail-tool
```



The `s` in the group execute position indicates SetGID.

### 4.3 SetGID on directories

SetGID on a directory has a different and very important effect.

Newly created files and subdirectories generally inherit the directory's group ownership rather than the creating process's effective primary group.

Example\:

```
sudo mkdir -p /srv/shared
sudo chown root:developers /srv/shared
sudo chmod 2770 /srv/shared
```



Now files created inside the directory normally inherit the `developers` group.

Inspect\:

```
ls -ld /srv/shared
```



Expected\:

```
drwxrws--- root developers /srv/shared
```



SetGID directories are useful for collaborative project directories.

For more predictable collaboration, combine them with a default ACL or appropriate group permissions.

### 4.4 Sticky bit

The sticky bit on a directory restricts deletion and renaming of entries.

In a sticky directory, an ordinary user generally cannot remove or rename another user's files, even if the directory is writable.

The classic example is\:

```
ls -ld /tmp
```



Expected\:

```
drwxrwxrwt root root /tmp
```



The `t` represents the sticky bit.

This permits shared writable temporary storage without allowing users to delete one another's files arbitrarily.

Set it with\:

```
chmod +t /srv/shared-temp
```



Remove it with\:

```
chmod -t /srv/shared-temp
```



### 4.5 Numeric representation

The special bits occupy an additional leading octal digit\:

| Bit | Octal value |
|--------|--------|
| SetUID | 4 |
| SetGID | 2 |
| Sticky | 1 |

Examples\:

```
chmod 4755 program
chmod 2750 shared-directory
chmod 1777 shared-temp
```



The symbolic forms are\:

- `s` in owner execute position: SetUID.
- `s` in group execute position: SetGID.
- `t` in others execute position: sticky bit.

If the corresponding execute bit is not set, lowercase `s` or `t` becomes uppercase `S` or `T`\.

---

## 5\. Access Control Lists (ACLs)

Traditional Unix permissions provide only one owner, one group and one others class.

This is insufficient for many real environments.

Suppose a directory must be accessible by\:

- Its owner.
- The `developers` group.
- One specific monitoring account.
- One external backup account.

Changing the group ownership or opening access to everyone may not be acceptable.

POSIX ACLs provide additional access entries.

### 5.1 ACL types

There are two main types of POSIX ACLs.

**Access ACL**

Defines access permissions on a specific filesystem object.

**Default ACL**

Defines the ACL inherited by newly created objects inside a directory.

A default ACL can only be attached to a directory.

### 5.2 Inspecting ACLs

Use\:

```
getfacl file.txt
```



Example\:

```
# file: file.txt
# owner: alice
# group: developers
user::rw-
user:bob:r--
group::r--
mask::r--
other::---
```



Interpretation\:

| ACL entry | Meaning |
|--------|--------|
| `user::rw-` | Owner permissions |
| `user:bob:r--` | Named user Bob |
| `group::r--` | Owning group |
| `mask::r--` | Maximum permissions for ACL group class entries |
| `other::---` | Other users |

The ACL mask is one of the most important exam concepts.

---

## 6\. The ACL mask

### 6.1 What does the mask do?

The ACL mask defines the maximum effective permissions for\:

- Named users.
- The owning group.
- Named groups.

It does not limit the file owner entry or the `other` entry.

Consider\:

```
user::rw-
user:bob:rwx
group::r-x
mask::r--
other::---
```



Although Bob's ACL entry says `rwx`, the effective permission is only `r--`\.

The mask restricts the entry.

The effective permission is the intersection of the entry's permissions and the mask.

For Bob\:

```
rwx & r-- = r--
```



`getfacl` displays this explicitly\:

```
user:bob:rwx                  #effective:r--
```



### 6.2 Why the mask exists

Traditional Unix group permissions correspond to the group class.

Extended ACLs introduce multiple named users and groups. The mask provides a single group-class ceiling, preserving compatibility with the traditional permission model.

This means that changing the group permission bits using `chmod` can also change the ACL mask.

For example\:

```
chmod g-w file.txt
```



may reduce the effective permissions of named users and groups even though their individual ACL entries remain unchanged.

This is a common source of unexpected access failures.

### 6.3 Setting an ACL mask

Using `setfacl`\:

```
setfacl -m m::r-- file.txt
```



Recalculate the mask automatically\:

```
setfacl -m u:bob:rwx file.txt
```



By default, `setfacl` recalculates the mask unless the operation explicitly preserves it with the relevant option.

To prevent automatic mask recalculation\:

```
setfacl -n -m u:bob:rwx file.txt
```



After modifying ACLs, always inspect the result\:

```
getfacl file.txt
```



---

## 7\. Managing ACLs with setfacl

### 7.1 Grant a named user access

Give Bob read access\:

```
setfacl -m u:bob:r-- file.txt
```



Give Bob read/write access\:

```
setfacl -m u:bob:rw- file.txt
```



Inspect\:

```
getfacl file.txt
```



### 7.2 Grant a named group access

```
setfacl -m g:auditors:r-- file.txt
```



### 7.3 Remove an ACL entry

Remove Bob's ACL entry\:

```
setfacl -x u:bob file.txt
```



Remove a group entry\:

```
setfacl -x g:auditors file.txt
```



Remove all extended ACL entries\:

```
setfacl -b file.txt
```



This removes the extended ACL entries, leaving the base ACL entries corresponding to traditional permissions.

### 7.4 Recursive ACL changes

Apply an ACL to an existing directory tree\:

```
setfacl -R -m u:monitor:r-X /srv/application
```



Be cautious with recursive ACL changes. They affect existing objects and may not be appropriate for every file type or security boundary.

Inspect the result\:

```
getfacl -R /srv/application
```



---

## 8\. Default ACLs and inheritance

Default ACLs are particularly useful for shared project directories.

Suppose all files created in `/srv/project` should grant read access to a monitoring account.

Create a default ACL\:

```
setfacl -m d:u:monitor:r-X /srv/project
```



Inspect\:

```
getfacl /srv/project
```



Example\:

```
# file: srv/project
# owner: root
# group: developers
user::rwx
group::r-x
other::---
default:user::rwx
default:user:monitor:r-x
default:group::r-x
default:mask::r-x
default:other::---
```



When a new object is created, the default ACL is inherited and then constrained by the mode requested by the creating application.

This is a critical distinction: default ACLs do not blindly override the permissions requested by the application.

For example, a program creating a file with mode `0600` will not normally produce a world-readable file simply because the directory has a permissive default ACL.

### 8.1 Default ACL versus umask

Without a default ACL, the process's umask removes permissions from the mode requested by the application.

With a default ACL on the parent directory, the inherited ACL is adjusted according to the requested mode.

The process umask does not simply subtract permissions from an inherited default ACL in the traditional way.

This difference can explain why two applications creating files in the same directory produce different effective permissions.

Always test with the actual application behaviour.

### 8.2 Collaborative directory example

Create a project directory\:

```
sudo mkdir -p /srv/project
sudo chown root:developers /srv/project
sudo chmod 2770 /srv/project
```



Add a default ACL\:

```
sudo setfacl -m \
  d:u::rwx,d:u:monitor:r-x,d:g::rwx,d:m::rwx,d:o::--- \
  /srv/project
```



The directory now combines\:

- SetGID group inheritance.
- Group-based collaboration.
- A default ACL for the monitoring user.
- No access for others.

Test using actual user accounts\:

```
sudo -u alice touch /srv/project/test.txt
getfacl /srv/project/test.txt
```



The result will depend on the mode requested by `touch` and the default ACL.

---

## 9\. ACLs and filesystem support

POSIX ACLs are filesystem-dependent.

Common Linux filesystems with ACL support include\:

- ext4.
- XFS.
- Btrfs.
- Many NFS implementations, with protocol and server-side considerations.

Check the mount\:

```
findmnt -no FSTYPE,OPTIONS /srv
```



Check ACL support using an actual test operation rather than assuming it from the filesystem name alone.

On modern Linux systems, ACL support is generally integrated into the VFS and filesystem implementation.

Historically, ext filesystems could be mounted with an `acl` option. On modern kernels and distributions, ACL support is normally enabled by default, and the explicit mount option may be redundant or unsupported as a meaningful switch.

Do not blindly add `acl` to `/etc/fstab` without checking the target filesystem and distribution.

Useful references\:

```
man 5 acl
man 1 getfacl
man 1 setfacl
```



---

## 10\. Extended attributes (xattrs)

POSIX ACLs are not the same as extended attributes.

Extended attributes allow additional name/value metadata to be associated with filesystem objects.

They are useful for storing metadata that does not fit into the traditional inode fields.

The Linux extended-attribute interface includes\:

```
setxattr()
getxattr()
listxattr()
removexattr()
```



The corresponding command-line tools are\:

```
setfattr
getfattr
```



Kernel documentation: [xattr(7) — Extended attributes](https://man7.org/linux/man-pages/man7/xattr.7.html)\.

### 10.1 Attribute classes

Linux defines four principal extended-attribute namespaces.

| Namespace | Typical purpose | Access considerations |
|--------|--------|--------|
| `user` | Application/user metadata | Usually accessible by file owner with appropriate permissions |
| `trusted` | Privileged system metadata | Requires appropriate privilege |
| `security` | Security mechanisms such as SELinux labels | Managed by security subsystems |
| `system` | Filesystem/kernel-related metadata | Used by system facilities such as POSIX ACL storage |

These namespaces are important.

They prevent unrelated applications from accidentally overwriting one another's attributes and allow the kernel to apply namespace-specific access controls.

### 10.2 User attributes

Set an application-specific attribute\:

```
setfattr -n user.owner-note -v "backup-required" file.txt
```



Read it\:

```
getfattr -n user.owner-note file.txt
```



List attributes\:

```
getfattr -d file.txt
```



Remove it\:

```
setfattr -x user.owner-note file.txt
```



The `user.` namespace is commonly used by applications and users to attach arbitrary metadata.

### 10.3 Trusted attributes

The `trusted.` namespace is intended for privileged system use.

For example\:

```
sudo setfattr -n trusted.example -v "internal" file.txt
```



Read it\:

```
sudo getfattr -n trusted.example file.txt
```



An unprivileged user will normally be denied access to this namespace.

### 10.4 Security attributes

The `security.` namespace is used by security-related kernel facilities.

An important example is SELinux.

On SELinux systems, file security contexts are commonly represented through an extended attribute such as\:

```
security.selinux
```



Inspect it\:

```
getfattr -n security.selinux /etc/passwd
```



Depending on permissions and system configuration, you may need elevated privileges.

Do not manually modify SELinux labels with `setfattr` as an ordinary administration technique.

Use\:

```
restorecon
chcon
semanage fcontext
```



as appropriate.

The security subsystem owns the interpretation and management of these attributes.

### 10.5 System attributes

The `system.` namespace is used by kernel and filesystem facilities.

POSIX ACL implementations commonly store ACL data through system extended attributes, with names such as\:

```
system.posix_acl_access
system.posix_acl_default
```



The exact representation is filesystem- and implementation-dependent.

You should manage ACLs with `getfacl` and `setfacl`, not by editing their raw xattr representation.

---

## 11\. Extended attributes and security implications

Extended attributes can carry important security metadata.

Examples include\:

- SELinux labels.
- POSIX ACL information.
- File capabilities.
- Application-specific integrity metadata.

File capabilities are especially relevant to security administration.

Inspect capabilities\:

```
getcap -r /usr/bin 2>/dev/null
```



Example\:

```
/usr/bin/ping cap_net_raw=ep
```



Capabilities are stored using security-related extended attributes on supported filesystems.

This is not a reason to manipulate capability xattrs directly. Use\:

```
setcap
getcap
```



Similarly, SELinux labels should be managed through SELinux tooling.

### 11.1 Backup and migration implications

A conventional archive or copy operation may fail to preserve ACLs and xattrs unless explicitly configured.

For GNU tar\:

```
tar --acls --xattrs -cpf backup.tar /srv/project
```



Restore\:

```
tar --acls --xattrs -xpf backup.tar
```



For rsync\:

```
rsync -aAX source/ destination/
```



Here\:

- `-a`\: archive mode.
- `-A`\: preserve ACLs.
- `-X`\: preserve extended attributes.

Ownership preservation may require root privileges or appropriate mappings.

A backup that restores file contents but loses ACLs, SELinux labels or capabilities may introduce serious security defects.

Always validate the restored metadata.

---

## 12\. Practical lab

Use a disposable Debian or Ubuntu VM. The lab should be performed on a filesystem that supports POSIX ACLs and extended attributes.

Check installed utilities\:

```
command -v getfacl setfacl getfattr setfattr
```



On Debian/Ubuntu, the relevant packages are normally\:

```
sudo apt install acl attr
```



### Lab A — Traditional permissions

Create a test directory\:

```
mkdir -p ~/lpic-dac-lab
cd ~/lpic-dac-lab
```



Create a file\:

```
touch report.txt
chmod 640 report.txt
```



Inspect\:

```
stat -c '%A %a %U:%G' report.txt
```



Change ownership if you have a second test user\:

```
sudo chown testuser:testgroup report.txt
```



Observe the result.

### Lab B — SetGID and sticky bit

Create a collaborative directory\:

```
sudo mkdir -p /srv/lpic-team
sudo chown root:developers /srv/lpic-team
sudo chmod 2770 /srv/lpic-team
```



Create a file as a member of the group\:

```
sudo -u alice touch /srv/lpic-team/alice.txt
```



Inspect\:

```
ls -l /srv/lpic-team/
```



Confirm that the file inherits the `developers` group.

Now create a sticky directory\:

```
sudo mkdir -p /srv/lpic-temp
sudo chmod 1777 /srv/lpic-temp
```



Create files using two different test users.

Verify that one user cannot delete the other user's file.

### Lab C — Named user ACL

Create a file\:

```
touch ~/lpic-dac-lab/confidential.txt
chmod 600 ~/lpic-dac-lab/confidential.txt
```



Grant another test user read access\:

```
setfacl -m u:bob:r-- ~/lpic-dac-lab/confidential.txt
```



Inspect\:

```
getfacl ~/lpic-dac-lab/confidential.txt
```



Test\:

```
sudo -u bob cat ~/lpic-dac-lab/confidential.txt
```



Then remove the entry\:

```
setfacl -x u:bob ~/lpic-dac-lab/confidential.txt
```



Verify that Bob no longer has the named-user ACL entry.

### Lab D — ACL mask

Create a file\:

```
touch acl-mask.txt
chmod 640 acl-mask.txt
```



Set Bob's ACL\:

```
setfacl -m u:bob:rwx acl-mask.txt
```



Inspect\:

```
getfacl acl-mask.txt
```



Now restrict the mask\:

```
setfacl -m m::r-- acl-mask.txt
```



Inspect again.

Notice that Bob's ACL entry may still say `rwx`, but its effective permissions are restricted to `r--`\.

Finally\:

```
chmod g-w acl-mask.txt
getfacl acl-mask.txt
```



Observe the relationship between group mode bits and the ACL mask.

### Lab E — Default ACL inheritance

Create\:

```
mkdir project
```



Set a default ACL\:

```
setfacl -m d:u:bob:r-X project
```



Create a file\:

```
touch project/new-file
```



Create a subdirectory\:

```
mkdir project/new-directory
```



Inspect\:

```
getfacl project
getfacl project/new-file
getfacl project/new-directory
```



Observe which default entries are inherited and how the resulting permissions are constrained.

### Lab F — Extended attributes

Create a file\:

```
touch metadata.txt
```



Set an attribute\:

```
setfattr -n user.classification -v "internal" metadata.txt
```



Inspect\:

```
getfattr -d metadata.txt
```



Read the exact attribute\:

```
getfattr -n user.classification metadata.txt
```



Remove it\:

```
setfattr -x user.classification metadata.txt
```



Confirm\:

```
getfattr -d metadata.txt
```



### Lab G — Metadata-preserving backup

Create a file with an ACL and an xattr\:

```
touch backup-test.txt
setfacl -m u:bob:r-- backup-test.txt
setfattr -n user.backup-test -v yes backup-test.txt
```



Create an archive\:

```
tar --acls --xattrs -cpf metadata.tar backup-test.txt
```



Extract it into another directory\:

```
mkdir restore-test
tar --acls --xattrs -xpf metadata.tar -C restore-test
```



Verify\:

```
getfacl restore-test/backup-test.txt
getfattr -d restore-test/backup-test.txt
```



The objective is to confirm that metadata survives backup and restore, not merely that the file contents are present.

---

## 13\. Troubleshooting scenarios

### Scenario 1 — A user cannot read a file despite `chmod 644`

Inspect\:

```
getfacl file.txt
namei -l /path/to/file.txt
```



Possible causes\:

- An ancestor directory lacks search permission.
- A named ACL entry or ACL mask changes effective permissions.
- The file is on a network filesystem with different server-side permission semantics.
- A mandatory access control system denies access.

Remember that DAC is not the only access-control mechanism in Linux.

SELinux or AppArmor may deny access even when Unix permissions permit it.

### Scenario 2 — An ACL entry grants `rwx`, but the user can only read

Inspect\:

```
getfacl file.txt
```



Look for\:

```
user:bob:rwx                  #effective:r--
mask::r--
```



The ACL mask limits the effective permissions.

Correct it if appropriate\:

```
setfacl -m m::rwx file.txt
```



Do not blindly widen the mask: inspect every named user and group entry first.

### Scenario 3 — `chmod` unexpectedly removes effective ACL permissions

Suppose\:

```
chmod g-w file.txt
```



Afterward, a named user loses write access.

This can happen because the group-class mode bits correspond to the ACL mask when an extended ACL is present.

Inspect\:

```
getfacl file.txt
```



Restore the intended mask and review the ACL\:

```
setfacl -m m::rw- file.txt
```



### Scenario 4 — A newly created file does not inherit the expected permissions

Inspect the parent directory\:

```
getfacl /srv/project
```



Check whether a default ACL exists.

Then inspect the file\:

```
getfacl /srv/project/new-file
```



Possible causes\:

- No default ACL was set.
- The application created the file with a restrictive mode.
- The application subsequently changed permissions.
- The filesystem or remote server does not support the expected ACL behaviour.

Test with the actual application, not only `touch`\.

### Scenario 5 — A file loses ACLs after copying

The copy tool may not preserve ACL metadata.

For rsync\:

```
rsync -aAX source/ destination/
```



For tar\:

```
tar --acls --xattrs -cpf backup.tar source/
```



Verify the restored object with\:

```
getfacl
getfattr -d
```



Also check ownership, SELinux labels and capabilities.

### Scenario 6 — `setfattr` returns Operation not supported

Possible causes\:

- Filesystem does not support the requested attribute.
- The attribute namespace is not supported.
- The mount configuration restricts access.
- The underlying network filesystem does not support the requested operation.

Inspect\:

```
findmnt -T file.txt
```



Check filesystem documentation and the actual mount implementation.

### Scenario 7 — A user cannot delete a file in a writable directory

Inspect\:

```
ls -ld /path/to/directory
```



Look for a sticky bit\:

```
drwxrwxrwt
```



The sticky bit prevents arbitrary deletion or renaming of other users' entries.

This is expected behaviour in shared temporary directories.

### Scenario 8 — A SetUID program does not run with elevated privileges

Inspect\:

```
ls -l program
findmnt -T program
```



Possible causes\:

- SetUID bit is missing.
- Filesystem is mounted with `nosuid`\.
- The executable is a script; Linux does not generally honour SetUID on scripts.
- The process is affected by `no_new_privs`\.
- The executable resides on a filesystem or execution path with additional restrictions.

Inspect process state and mount configuration rather than assuming `chmod u+s` alone guarantees elevated execution.

---

## 14\. Key facts and terminology

| Term | Exam-relevant meaning |
|--------|--------|
| DAC | Access based on object ownership and permissions |
| UID | User identity |
| GID | Group identity |
| Supplementary groups | Additional group memberships used in permission checks |
| SetUID | Executable uses file owner's effective UID |
| SetGID | Executable uses file's group identity; on directories, new entries inherit directory group |
| Sticky bit | Restricts deletion/renaming of other users' entries in a shared directory |
| POSIX ACL | Extended access-control entries beyond owner/group/other |
| Access ACL | Permissions attached to an individual object |
| Default ACL | ACL inherited by new objects in a directory |
| ACL mask | Maximum effective permission for group-class ACL entries |
| `getfacl` | Displays ACL entries |
| `setfacl` | Modifies ACL entries |
| xattr | Extended attribute name/value metadata |
| `user.` | User/application attributes |
| `trusted.` | Privileged system attributes |
| `security.` | Security-related attributes |
| `system.` | Kernel/filesystem-related attributes |
| `getfattr` | Displays extended attributes |
| `setfattr` | Modifies extended attributes |
| `namei -l` | Displays permissions along a path |
| `nosuid` | Suppresses SetUID/SetGID effects on a mount |
| `rsync -A` | Preserves ACLs |
| `rsync -X` | Preserves extended attributes |

---

## 15. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

A file has this ACL\:

```
user::rw-
user:alice:rwx
group::r--
mask::r--
other::---
```



What are Alice's effective permissions?

A. `rwx`

B. `rw-`

C. `r--`

D. `---`

??? success "Reveal Answer"
    **Answer: C — r--**

    The ACL mask limits Alice's named-user entry. The effective permissions are the intersection of `rwx` and `r--`\.

### Question 2

Which special permission causes new files in a directory to inherit the directory's group?

A. SetUID

B. SetGID

C. Sticky bit

D. Immutable attribute

??? success "Reveal Answer"
    **Answer: B — SetGID**

    SetGID on a directory causes new entries to inherit the directory's group ownership, subject to filesystem semantics.

### Question 3

Which command removes all extended ACL entries from a file?

A. `setfacl -x file`

B. `setfacl -b file`

C. `getfacl -b file`

D. `chmod -A file`

??? success "Reveal Answer"
    **Answer: B — setfacl -b**

    The `-b` option removes extended ACL entries, retaining the base owner, group and other entries.

### Question 4

Which ACL type controls the permissions inherited by newly created objects inside a directory?

A. Access ACL

B. Default ACL

C. Effective ACL

D. System ACL

??? success "Reveal Answer"
    **Answer: B — Default ACL**

    A default ACL is associated with a directory and influences ACLs on newly created child objects.

### Question 5

Which namespace is commonly used for SELinux security labels?

A. `user.`

B. `trusted.`

C. `security.`

D. `system.`

??? success "Reveal Answer"
    **Answer: C — security.**

    SELinux file labels are commonly represented using the `security.selinux` extended attribute.

### Question 6

What is the main purpose of the sticky bit on `/tmp`?

A. Prevent users from reading other users' files.

B. Prevent ordinary users from deleting or renaming other users' entries.

C. Force all new files to inherit root ownership.

D. Prevent file execution.

??? success "Reveal Answer"
    **Answer: B**

    The sticky bit restricts deletion and renaming in shared writable directories.

### Question 7

Which command grants user `alice` read-only ACL access to `report.txt`?

A. `chmod alice:r report.txt`

B. `setfacl -m u:alice:r-- report.txt`

C. `chown alice:r report.txt`

D. `getfacl -m alice:r report.txt`

??? success "Reveal Answer"
    **Answer: B**

    `setfacl -m` modifies an ACL entry. The `u:` prefix identifies a user ACL entry.

### Question 8

An administrator uses\:

```
chmod g-w report.txt
```



A named user subsequently loses effective write access. What is the most likely explanation?

A. The user's UID changed.

B. The ACL mask was reduced.

C. The file became immutable.

D. The SetGID bit was removed.

??? success "Reveal Answer"
    **Answer: B**

    The group permission bits correspond to the ACL mask when an extended ACL exists. Changing group permissions with `chmod` can therefore change the effective permissions of named users and groups.

### Question 9

Which command is appropriate for inspecting the permissions of every directory component in a path?

A. `namei -l`

B. `lsattr -l`

C. `setfacl -l`

D. `getfattr -l`

??? success "Reveal Answer"
    **Answer: A — namei -l**

    `namei -l` helps identify missing search permissions on ancestor directories.

### Question 10

Which rsync options preserve ACLs and extended attributes?

A. `-aR`

B. `-AX`

C. `-aAX`

D. `-rH`

??? success "Reveal Answer"
    **Answer: C — -aAX**

    `-A` preserves ACLs and `-X` preserves extended attributes. `-a` provides archive-mode behaviour, including recursive copying and preservation of common metadata.

    ---

## 16\. Authoritative references

1. **LPI — LPIC-3 Security 303-300, version 3.0\:** [Official exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)\. Use this as the authoritative exam scope.
2. **Linux man-pages — ACL overview\:** [acl(5)](https://man7.org/linux/man-pages/man5/acl.5.html)\.
3. **Linux man-pages — getfacl\:** [getfacl(1)](https://man7.org/linux/man-pages/man1/getfacl.1.html)\.
4. **Linux man-pages — setfacl\:** [setfacl(1)](https://man7.org/linux/man-pages/man1/setfacl.1.html)\.
5. **Linux man-pages — Extended attributes\:** [xattr(7)](https://man7.org/linux/man-pages/man7/xattr.7.html)\.
6. **Linux man-pages — getfattr\:** [getfattr(1)](https://man7.org/linux/man-pages/man1/getfattr.1.html)\.
7. **Linux man-pages — setfattr\:** [setfattr(1)](https://man7.org/linux/man-pages/man1/setfattr.1.html)\.
8. **Linux man-pages — chmod\:** [chmod(1)](https://man7.org/linux/man-pages/man1/chmod.1.html)\.

---

## Progress

**Topic 331 — Cryptography**

331.1 — X.509 Certificates and Public Key Infrastructures

331.2 — X.509 Certificates for Encryption, Signing and Authentication

331.3 — Encrypted File Systems

331.4 — DNS and Cryptography

---

**Topic 332 — Host Security**

332.1 — Host Hardening

332.2 — Host Intrusion Detection

332.3 — Resource Control

---

**Topic 333 — Access Control**

(Completed) **333.1 — Discretionary Access Control**

(Next) **333.2 — Mandatory Access Control**

**Practical checkpoint\:** create a shared directory using SetGID and a default ACL, grant a named user access, restrict that access using the ACL mask, and verify the resulting effective permissions. Then back up the directory with ACLs and xattrs enabled and verify that the metadata survives restoration.

The central distinction to remember is that DAC decides access using ownership and permissions, ACLs extend the traditional permission model, and extended attributes provide metadata namespaces used by applications and security subsystems. None of these should be mistaken for mandatory access control, which is the subject of the next lesson.
