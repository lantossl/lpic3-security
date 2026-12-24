# 332.2 — Host Intrusion Detection

(Official LPI objective) (Weight: 5) (Exam 303-300 · Version 3.0)

**Host Intrusion Detection** is the second objective in Topic 332, Host Security. The official LPI syllabus requires familiarity with the Linux Audit system, rootkit detection utilities, Linux Malware Detect, package-integrity verification, AIDE, cron-based automation and OpenSCAP. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)[LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com)

This lesson focuses on a practical distinction\:

- **Event auditing** records security-relevant activity as it happens.
- **File integrity monitoring** detects changes to files and system attributes.
- **Rootkit and malware scanners** look for known indicators and suspicious patterns.
- **Package verification** compares installed files with package-manager metadata.
- **Security compliance assessment** checks system configuration against a defined policy.

None of these methods alone proves that a host is uncompromised. A reliable detection strategy combines independent evidence sources and protects the integrity of the evidence itself.

The examples use Debian 12/Ubuntu 22.04+ and RHEL-family systems where relevant.

---

## 1\. Learning objectives

After completing this lesson, you should be able to\:

1. Explain the architecture of Linux kernel auditing and `auditd`\.
2. Inspect audit status, configure rules and troubleshoot audit event collection.
3. Search and summarize audit events using `ausearch` and `aureport`\.
4. Monitor security-sensitive files and system calls.
5. Explain the purpose and limitations of `pam_tty_audit.so`\.
6. Use `chkrootkit` and `rkhunter` to investigate possible rootkits.
7. Update and configure `rkhunter`\.
8. Use Linux Malware Detect (`maldet`\) to scan files and review findings.
9. Verify installed package files using RPM and DPKG-related tools.
10. Configure AIDE, initialize its database, manage rules and investigate changes.
11. Automate security scans with cron.
12. Explain the purpose of OpenSCAP and its relationship to security baselines and compliance.

---

## 2\. Linux Audit architecture

### 2.1 What does Linux Audit do?

The Linux Audit subsystem records events relevant to security monitoring and accountability.

Examples include\:

- Authentication and login events.
- Changes to users and groups.
- Access to sensitive files.
- Changes to security configuration.
- Execution of selected commands.
- System calls made by monitored processes.
- SELinux or AppArmor-related security events, depending on the system and audit integration.

The Linux Audit system is not simply a log-file parser. It includes a kernel subsystem that evaluates audit rules and generates events.

A simplified architecture\:

```
              User processes
                    |
                    v
              System calls
                    |
                    v
          Linux kernel audit subsystem
                    |
             Loaded audit rules
                    |
                    v
              Netlink events
                    |
                    v
                  auditd
                    |
           +--------+--------+
           |                 |
           v                 v
      audit.log         Dispatcher/plugins
           |
           +--------------------+
           |                    |
           v                    v
        ausearch             aureport
```



The kernel performs event generation and rule evaluation. `auditd` receives and stores the records.

The main userspace components are\:

| Utility | Function |
|--------|--------|
| `auditd` | Receives and stores audit events |
| `auditctl` | Inspects and manages kernel audit configuration and rules |
| `ausearch` | Searches audit records |
| `aureport` | Generates summaries and reports |
| `augenrules` | Combines rule files into a loadable ruleset |
| `auditd.conf` | Configures the audit daemon |

The upstream audit-userspace project documents the relationship between these components. [Linux manual page](https://www.man7.org/linux/man-pages/man8/auditd.8.html?utm_source=chatgpt.com)[GitHub](https://github.com/linux-audit/audit-userspace/blob/master/README.md?utm_source=chatgpt.com)

### 2.2 Installation

Debian/Ubuntu\:

```
sudo apt update
sudo apt install auditd audispd-plugins
```



RHEL-family\:

```
sudo dnf install audit
```



Depending on the distribution and repository configuration, dispatcher plugins may be packaged separately.

Enable the service\:

```
sudo systemctl enable --now auditd
```



Inspect\:

```
sudo systemctl status auditd
```



Check the audit subsystem\:

```
sudo auditctl -s
```



Example output\:

```
enabled 1
failure 1
pid 1234
rate_limit 0
backlog_limit 8192
lost 0
backlog 0
```



Important fields\:

- `enabled`\: audit subsystem state.
- `failure`\: behaviour when the audit subsystem encounters certain failures.
- `pid`\: audit daemon PID.
- `backlog_limit`\: maximum number of pending audit records.
- `backlog`\: current queued records.
- `lost`\: number of records lost.

The `lost` counter is particularly important. If it increases, the audit pipeline is not retaining all generated events.

A zero `lost` value is reassuring, but does not prove that the correct events were configured for collection.

---

## 3\. Audit subsystem states and rule management

### 3.1 Audit states

The `enabled` field has three important values\:

| Value | Meaning |
|--------|--------|
| 0 | Auditing disabled |
| 1 | Auditing enabled |
| 2 | Auditing enabled and immutable |

Inspect\:

```
sudo auditctl -s
```



Enable auditing\:

```
sudo auditctl -e 1
```



Disable auditing\:

```
sudo auditctl -e 0
```



Make the rules immutable\:

```
sudo auditctl -e 2
```



With state `2`, the audit configuration cannot be changed or disabled until reboot.

This is useful for protecting an established audit policy against tampering by processes with sufficient privilege to otherwise modify the rules.

**Operational warning\:** Do not set immutable mode before verifying that all required rules have loaded correctly. An incorrect policy may require a reboot to correct.

### 3.2 Persistent rules

On many Debian/Ubuntu and RHEL-family installations, persistent rules are stored in\:

```
/etc/audit/rules.d/
```



The compiled ruleset is commonly\:

```
/etc/audit/audit.rules
```



Files in `rules.d` are generally processed in lexical order.

Example\:

```
/etc/audit/rules.d/
├── 10-base-config.rules
├── 30-system-auth.rules
├── 50-system-access.rules
└── 99-finalize.rules
```



A typical finalization rule is\:

```
-e 2
```



Do not place it in an early file. The policy must be completely assembled before immutability is enabled.

Load rules on systems using `augenrules`\:

```
sudo augenrules --check
sudo augenrules --load
```



Inspect the active rules\:

```
sudo auditctl -l
```



**Version note\:** The Linux Audit userspace project distinguishes older audit 3.x deployments using `augenrules` from newer audit 4.x deployments that may use `audit-rules.service`\. Follow the installed distribution's service and package layout rather than assuming every system uses the same loader. [GitHub](https://github.com/linux-audit/audit-userspace/blob/master/README.md?utm_source=chatgpt.com)[GitHub](https://github.com/linux-audit/audit-userspace?utm_source=chatgpt.com)

### 3.3 Runtime versus persistent rules

You can add a rule at runtime\:

```
sudo auditctl -a always,exit \
  -F arch=b64 \
  -S adjtimex \
  -k time-change
```



This rule is not automatically persistent.

To preserve it across reboots, add the corresponding rule to a file in `/etc/audit/rules.d/` and reload the ruleset.

The distinction is important\:

- `auditctl`\: immediate kernel audit configuration.
- `rules.d`\: persistent policy source.
- `audit.rules`\: compiled or directly loaded rules file.

---

## 4\. Writing useful audit rules

### 4.1 Monitor access to sensitive files

Suppose you want to detect writes and attribute changes to `/etc/passwd`\.

A watch-style rule\:

```
sudo auditctl -w /etc/passwd \
  -p wa \
  -k identity-files
```



Options\:

| Option | Meaning |
|--------|--------|
| `-w` | Watch a file or directory |
| `-p` | Select permissions |
| `r` | Read |
| `w` | Write |
| `x` | Execute |
| `a` | Attribute changes |
| `-k` | Attach a searchable key |

A persistent rule might be\:

```
-w /etc/passwd -p wa -k identity-files
```



Similar monitoring can be configured for\:

```
/etc/shadow
/etc/group
/etc/gshadow
/etc/sudoers
/etc/ssh/sshd_config
```



Avoid blindly monitoring every file for reads. This can produce a large volume of events and make useful evidence harder to identify.

### Important modern note

The traditional `-w` watch syntax is deprecated in current audit documentation in favour of syscall-based rules using `-a always,exit` and filters such as `-F path=` or `-F dir=`\.

It remains important to recognize the `-w` form because it appears in existing configurations and is part of the exam's command vocabulary.

For example, a syscall-oriented rule can be written as\:

```
-a always,exit -F arch=b64 \
  -F path=/etc/passwd \
  -F perm=wa \
  -k identity-files
```



Use the syntax supported by the installed audit version and check the rule with `auditctl` before deploying it.

### 4.2 Monitor execution of administrative tools

You might want to monitor use of `sudo` or account-management utilities.

For example\:

```
-a always,exit -F arch=b64 \
  -S execve \
  -F exe=/usr/bin/sudo \
  -k privileged-execution
```



The exact path can differ between distributions.

Find it with\:

```
command -v sudo
```



A more general rule can monitor selected system calls and filter by executable path or other attributes.

Be aware that syscall auditing can generate substantial event volume. A broad `execve` rule without appropriate filtering may be expensive and noisy.

### 4.3 Architecture-specific rules

On x86-64 systems, a syscall rule may need both 64-bit and 32-bit variants if 32-bit applications are supported.

For example\:

```
-a always,exit -F arch=b64 \
  -S execve \
  -k process-execution

-a always,exit -F arch=b32 \
  -S execve \
  -k process-execution
```



The architecture filter is important because syscall numbers can differ between architectures.

If a rule uses a syscall name without an appropriate architecture filter, interpretation can be incorrect on systems supporting multiple syscall ABIs.

### 4.4 Monitoring system time changes

Time changes can undermine the interpretation of logs and forensic timelines.

Example\:

```
-a always,exit -F arch=b64 \
  -S adjtimex,settimeofday,clock_settime \
  -k time-change
```



Depending on architecture and audit version, syscall names and availability can differ. Validate the rule on the target kernel.

### 4.5 Searching audit records

Search by key\:

```
sudo ausearch -k identity-files
```



Search by file\:

```
sudo ausearch -f /etc/passwd
```



Search today's events\:

```
sudo ausearch -ts today
```



Search failed authentication events\:

```
sudo ausearch -m USER_AUTH --success no -ts today
```



Interpret numeric IDs\:

```
sudo ausearch -k identity-files -i
```



The `-i` option interprets numeric values into more readable names where possible.

### 4.6 Understanding audit event records

An audit event often consists of multiple records sharing the same event identifier.

Common record types include\:

| Record type | Meaning |
|--------|--------|
| `SYSCALL` | System-call details |
| `PATH` | Filesystem object information |
| `CWD` | Current working directory |
| `EXECVE` | Execution arguments |
| `PROCTITLE` | Process command-line information |
| `USER_AUTH` | User authentication event |
| `USER_LOGIN` | Login event |
| `USER_ACCT` | Account validation |
| `AVC` | Mandatory access-control decision |
| `EOE` | End of event |

A single action may therefore appear as multiple lines in `/var/log/audit/audit.log`\.

Do not treat every line as an independent security event.

Use\:

```
sudo ausearch -a EVENT_ID -i
```



to display all records associated with one event.

---

## 5\. Reporting with aureport

`aureport` summarizes audit records.

Examples\:

All events\:

```
sudo aureport
```



Login activity\:

```
sudo aureport -l
```



Failed authentication\:

```
sudo aureport -au --failed
```



File access\:

```
sudo aureport -f
```



Executable activity\:

```
sudo aureport -x --summary
```



User activity\:

```
sudo aureport -u --summary
```



A summary can reveal unusual patterns that would be difficult to spot by reading individual records.

For example\:

- A new executable suddenly appearing frequently.
- An unexpected account performing privileged operations.
- A large increase in failed authentication.
- An unusual number of file modifications.

The Ubuntu audit documentation provides practical examples of `ausearch` and `aureport` filtering. [Ubuntu Server documentation](https://ubuntu.com/server/docs/how-to/security/auditd/?utm_source=chatgpt.com)[Ubuntu OS documentation](https://ubuntu.com/os/docs/latest/how-to/system-management/system-services/auditd/?utm_source=chatgpt.com)

---

## 6\. Audit daemon configuration and reliability

The principal configuration file is\:

```
/etc/audit/auditd.conf
```



Important parameters include\:

```
log_file = /var/log/audit/audit.log
log_format = ENRICHED
flush = incremental_async
freq = 50
max_log_file = 50
num_logs = 10
max_log_file_action = ROTATE
space_left = 100
space_left_action = SYSLOG
admin_space_left = 50
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
```



These are illustrative values, not a universal production policy.

The settings control\:

- Log location.
- Log format.
- Flush behaviour.
- Rotation.
- Available disk space thresholds.
- Actions when storage becomes constrained or unavailable.

Check the installed manual\:

```
man auditd.conf
```



### 6.1 Audit loss and backlog

A high-volume audit policy can overwhelm the kernel-to-userspace event pipeline.

Inspect\:

```
sudo auditctl -s
```



Look for\:

```
lost
backlog
backlog_limit
```



If the backlog is consistently near its limit\:

- Audit rules may be too broad.
- The storage subsystem may be slow.
- `auditd` may not be processing events quickly enough.
- Plugins may be blocking or falling behind.
- The host may be experiencing an event storm.

The kernel audit backlog is not a substitute for durable storage.

For high-assurance systems, consider remote forwarding or a dedicated log collection architecture. An attacker who gains root privileges may be able to tamper with local logs unless additional protections exist.

---

## 7\. PAM terminal auditing

The LPI objectives specifically mention\:

```
pam_tty_audit.so
```



This PAM module can record terminal input for selected users.

It is configured through PAM service configuration, for example\:

```
/etc/pam.d/login
/etc/pam.d/sshd
```



A possible configuration line is\:

```
session required pam_tty_audit.so disable=* enable=admin
```



The module records terminal input for the selected user, subject to the module's configuration and the environment in which the session operates.

Inspect the manual\:

```
man pam_tty_audit
```



### Security implications

Terminal auditing can provide valuable evidence about administrative activity, but it can also capture sensitive data.

Potentially recorded material includes\:

- Commands.
- Passwords typed into interactive programs.
- Application input.
- Other confidential information entered through a terminal.

Therefore\:

- Restrict access to audit logs.
- Define a clear retention policy.
- Avoid enabling terminal input auditing indiscriminately.
- Understand the legal and privacy requirements of your environment.

`pam_tty_audit` is not a replacement for shell command auditing, process accounting or application-level audit logs.

---

## 8\. Rootkit detection: chkrootkit

### 8.1 What is a rootkit?

A rootkit is a collection of mechanisms intended to maintain privileged access while concealing the compromise.

Possible techniques include\:

- Hiding processes.
- Concealing network connections.
- Replacing system binaries.
- Manipulating kernel structures.
- Intercepting system calls.
- Altering system utilities.
- Hiding files or directories.

Rootkits may operate in user space or kernel space.

A rootkit scanner looks for known suspicious patterns and indicators. It cannot reliably prove that a system is clean.

### 8.2 Install chkrootkit

Debian/Ubuntu\:

```
sudo apt install chkrootkit
```



Run\:

```
sudo chkrootkit
```



Some distributions offer options to limit or customize checks. Inspect\:

```
chkrootkit -h
man chkrootkit
```



The utility performs a collection of tests for known rootkits and suspicious system conditions.

### 8.3 Interpreting findings

A warning from `chkrootkit` is not automatically evidence of compromise.

False positives can result from\:

- Distribution-specific binaries.
- Kernel changes.
- Legitimate administrative tools.
- Unusual filesystem layouts.
- Differences between expected and actual command output.

When a warning appears\:

1. Record the exact test and output.
2. Identify the affected binary, process or file.
3. Compare it with a trusted package source.
4. Check package verification results.
5. Inspect audit logs and system activity.
6. If compromise is plausible, isolate the system and collect forensic evidence.

Do not simply delete suspicious files based on one scanner result.

---

## 9\. Rootkit detection: rkhunter

### 9.1 Purpose

`rkhunter` \(Rootkit Hunter) performs checks for\:

- Known rootkits.
- Suspicious files and directories.
- Modified system commands.
- Unusual startup configuration.
- Unexpected network interfaces and listening services.
- Known suspicious properties of the system environment.

It is more configurable than a simple one-command scanner.

### 9.2 Installation

Debian/Ubuntu\:

```
sudo apt install rkhunter
```



RHEL-family systems may require an additional repository or manual installation depending on distribution and version.

Check the installed version\:

```
rkhunter --version
```



Configuration\:

```
/etc/rkhunter.conf
```



### 9.3 Update data

Update the tool's data files\:

```
sudo rkhunter --update
```



Update its file properties database\:

```
sudo rkhunter --propupd
```



These operations have different purposes.

- `--update` updates the tool's data files, including its knowledge of known threats.
- `--propupd` updates the stored properties of monitored system files.

**Critical security point\:** Do not run `--propupd` simply because rkhunter reports changes.

If an attacker has modified a system binary, updating the baseline could make the compromised binary appear legitimate in future checks.

Only update the baseline after verifying that all relevant changes are authorized.

### 9.4 Scan the system

Run\:

```
sudo rkhunter --check
```



For less interactive execution\:

```
sudo rkhunter --check --sk
```



Review the log\:

```
/var/log/rkhunter.log
```



Inspect configuration\:

```
sudoedit /etc/rkhunter.conf
```



Common configuration concerns include\:

- Whether package-manager integration is enabled.
- Whether warnings are suppressed.
- Which directories are scanned.
- Which properties are checked.
- Whether a local baseline has been updated.

Avoid suppressing warnings without documenting why they are expected.

### 9.5 Rootkit scanner limitations

Both `chkrootkit` and `rkhunter` run on the system they are examining.

A sufficiently privileged attacker may have modified\:

- The scanner itself.
- The binaries it invokes.
- The libraries it uses.
- The kernel interfaces from which it obtains information.
- The local log files.

Therefore, a clean result from a compromised host is not conclusive.

For high-confidence investigation, use trusted external boot media, offline filesystem analysis, package verification against trusted repositories, or a forensic environment.

---

## 10\. Linux Malware Detect (LMD / maldet)

### 10.1 What it is

Linux Malware Detect is commonly referred to as LMD or `maldet`\.

It is designed to detect malware in files on Linux systems, particularly in hosting environments where many user-uploaded files may be present.

It can detect suspicious content using signatures and other scanning techniques.

Typical use cases include\:

- Web hosting systems.
- User upload directories.
- Shared hosting environments.
- PHP application deployments.
- Malware placed in writable web directories.

It complements rootkit detection tools rather than replacing them.

### 10.2 Installation and configuration

Package availability varies by distribution. In some environments it is installed from the project's distribution rather than the standard OS repository.

After installation, inspect\:

```
/usr/local/maldetect/conf.maldet
```



The exact location depends on the installation method.

Useful configuration areas include\:

- Quarantine behaviour.
- Alerting.
- Signature updates.
- Scan options.
- Monitoring of user directories.

Because this software may not be installed through the OS package manager, verify the provenance and integrity of the installation source.

### 10.3 Update signatures

Common command\:

```
sudo maldet -u
```



Check version\:

```
sudo maldet -V
```



Scan a directory\:

```
sudo maldet -a /var/www
```



The exact supported options should be confirmed with\:

```
maldet --help
```



List recent reports\:

```
sudo maldet --report list
```



Display a specific report\:

```
sudo maldet --report REPORT_ID
```



The report ID must come from the actual scan output.

### 10.4 Quarantine and remediation

Malware detection and remediation are different operations.

A scanner may\:

- Detect a suspicious file.
- Move it to quarantine.
- Attempt cleaning.
- Generate an alert.

Automatic cleaning can damage legitimate application files, particularly when signatures produce false positives.

For production systems, prefer a workflow such as\:

```
Detection
   |
   v
Record evidence
   |
   v
Validate finding
   |
   v
Quarantine under controlled policy
   |
   v
Investigate and restore from trusted source
```



Do not automatically delete files merely because they match a malware signature.

---

## 11\. Package integrity verification

Package managers maintain metadata about installed files. This provides a useful source of integrity information.

However, package verification is only as trustworthy as the package database, package signatures and local tools used to perform the check.

### 11.1 RPM verification

RPM-based systems\:

```
rpm -Va
```



This verifies installed packages against their stored package metadata.

To verify a particular package\:

```
rpm -V openssh-server
```



The output contains a sequence of verification indicators.

Common characters include\:

| Character | Meaning |
|--------|--------|
| `S` | File size differs |
| `M` | Mode or file type differs |
| `5` | Digest differs |
| `D` | Device major/minor number differs |
| `L` | Symlink target differs |
| `U` | User ownership differs |
| `G` | Group ownership differs |
| `T` | Modification time differs |
| `P` | Capabilities differ |

A configuration file may legitimately differ from the vendor's original version.

The presence of a difference is not automatically evidence of compromise.

For a specific file\:

```
rpm -qf /usr/bin/ssh
```



This identifies the owning package.

Verify its files\:

```
rpm -V "$(rpm -qf /usr/bin/ssh)"
```



Verify the package's signature when working with an available package file\:

```
rpm --checksig package.rpm
```



Package verification and package signature verification are related but distinct\:

- `rpm -V`\: compares installed files with package metadata.
- `rpm --checksig`\: checks the package file's signature and digest information.

### 11.2 DPKG verification

Debian/Ubuntu use DPKG.

A basic package inventory\:

```
dpkg -l
```



Inspect package details\:

```
dpkg -s openssh-server
```



DPKG itself provides a verification command\:

```
dpkg --verify
```



Or for one package\:

```
dpkg --verify openssh-server
```



The output depends on the verification information available in the package database.

A practical complementary utility is `debsums`\:

```
sudo apt install debsums
```



Verify installed package files\:

```
sudo debsums -s
```



Verify a particular package\:

```
sudo debsums openssh-server
```



Check package configuration files\:

```
sudo debsums -ca
```



`debsums` compares files against MD5 checksums where those checksums are available.

This is useful, but MD5 is not suitable as a modern cryptographic integrity mechanism against an attacker able to manipulate the reference data.

For high-assurance verification, retrieve trusted package metadata and packages from authenticated repositories, verify signatures and compare against known-good package contents.

### 11.3 Important limitations

Package verification may not detect\:

- Files created outside the package manager.
- Malicious changes to unowned files.
- Changes to the package database itself.
- Changes to the verification utility.
- Compromised package metadata.
- Runtime malware that does not alter installed files.

Package integrity verification should be combined with AIDE, audit records and trusted package sources.

---

## 12\. AIDE — Advanced Intrusion Detection Environment

AIDE is one of the most important tools in this objective.

### 12.1 How AIDE works

AIDE creates a baseline database describing selected filesystem objects.

It can record attributes such as\:

- File type.
- Permissions.
- Ownership.
- Size.
- Modification time.
- Inode information.
- Cryptographic checksums.
- Extended attributes, depending on configuration and build.

During a later scan, AIDE compares the current filesystem state with the stored baseline.

Conceptually\:

```
          Trusted initial system
                  |
                  v
            AIDE --init
                  |
                  v
          Baseline database
                  |
                  v
            Later scan
                  |
                  v
          Current filesystem
                  |
                  v
              Compare
                  |
        +---------+---------+
        |                   |
        v                   v
     No change          Differences
                            |
                            v
                      Investigation
```



AIDE detects changes; it does not prevent them.

The Debian Administrator's Handbook describes the baseline database and the importance of protecting it against replacement by a privileged attacker. [Debian](https://www.debian.org/doc/manuals/debian-handbook/sect.supervision.en.html?utm_source=chatgpt.com)[Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/security_hardening/checking-integrity-with-aide?utm_source=chatgpt.com)

### 12.2 Installation

Debian/Ubuntu\:

```
sudo apt install aide
```



RHEL-family\:

```
sudo dnf install aide
```



Check version\:

```
aide --version
```



### 12.3 Configuration files

Common paths include\:

```
/etc/aide/aide.conf
/etc/aide/aide.conf.d/
/var/lib/aide/
/var/log/aide/
```



RHEL-family systems commonly use\:

```
/etc/aide.conf
```



The precise layout depends on the distribution's package.

On Debian/Ubuntu, configuration fragments may be assembled into an autogenerated configuration file.

Check\:

```
man aide.conf
```



### 12.4 Rule management

AIDE uses rules to determine which paths are monitored and which attributes are checked.

A simplified example\:

```
NORMAL = p+i+n+u+g+s+m+c+sha512
```



This defines a group of attributes to examine.

Common attributes include\:

| Attribute | Meaning |
|--------|--------|
| `p` | Permissions |
| `i` | Inode |
| `n` | Number of links |
| `u` | User ID |
| `g` | Group ID |
| `s` | Size |
| `m` | Modification time |
| `c` | Change time |
| `sha512` | SHA-512 checksum |

A rule can then apply to a path\:

```
/etc NORMAL
/usr/bin NORMAL
/usr/sbin NORMAL
```



AIDE configuration supports more advanced selection and exclusion rules. Use the installed `aide.conf(5)` manual as the authority for exact syntax and available attributes.

### 12.5 Initializing the baseline

Create the initial database\:

```
sudo aide --init
```



The output often identifies a new database such as\:

```
/var/lib/aide/aide.db.new
```



or a compressed equivalent\:

```
/var/lib/aide/aide.db.new.gz
```



The filename varies by distribution and configuration.

After verifying the initial state, promote the generated database to the active baseline.

For example\:

```
sudo cp /var/lib/aide/aide.db.new.gz \
  /var/lib/aide/aide.db.gz
```



Use the actual filenames produced on your system.

On Debian-family systems, the package may provide an `aideinit` helper and a different database naming convention. Do not assume the generated filename is identical across distributions.

### 12.6 Check the system

Run\:

```
sudo aide --check
```



AIDE reports differences between the current filesystem and the baseline.

A difference can be\:

- Added file.
- Removed file.
- Changed file.
- Changed permissions.
- Changed ownership.
- Changed checksum.
- Changed timestamp.

Investigate the cause before updating the database.

### 12.7 Updating the baseline

After an authorized software update or configuration change, the baseline may need to be updated.

AIDE commonly supports\:

```
sudo aide --update
```



This creates a new database based on the current filesystem.

The new database must be promoted according to the distribution's procedure.

The critical operational sequence is\:

1. Identify the reported differences.
2. Verify that each change is legitimate.
3. Generate the updated database.
4. Protect the new database.
5. Replace the old baseline only after approval.

**Never automatically accept all AIDE changes.** An attacker who modifies files and the baseline together can defeat local integrity monitoring.

### 12.8 Protect the baseline

AIDE's trust depends on its reference database.

If an attacker gains root access, they may be able to modify\:

- The monitored files.
- AIDE itself.
- AIDE configuration.
- The baseline database.
- The scheduled scan job.
- The reports.

A stronger design stores the baseline or a trusted copy outside the monitored host.

Examples\:

- Read-only storage.
- A remote integrity-monitoring server.
- Signed baseline copies.
- Offline backup.
- Restricted central storage.

For an enterprise deployment, consider central collection of AIDE results and configuration management to detect unauthorized changes to the monitoring system itself.

---

## 13\. Automating scans with cron

The LPI objective explicitly includes automation using cron.

A common approach is to run periodic scans and send the output to a protected log or monitoring system.

### 13.1 Root cron jobs

Edit root's crontab\:

```
sudo crontab -e
```



Example\:

```
15 2 * * * /usr/bin/aide --check
```



This runs AIDE daily at the specified time.

A root crontab has a different environment from an interactive shell. Use absolute paths and ensure output is captured.

For example\:

```
15 2 * * * /usr/bin/aide --check >> /var/log/aide/cron.log 2>&1
```



Ensure the log directory exists and has appropriate permissions.

### 13.2 Rootkit scanner automation

Example\:

```
30 3 * * 0 /usr/bin/rkhunter --check --sk
```



This schedules a weekly scan.

Before relying on it, confirm the installed executable path\:

```
command -v rkhunter
```



### 13.3 Malware scan automation

Example\:

```
45 3 * * * /usr/local/maldetect/maldet -a /var/www
```



The actual command path and options depend on the LMD installation.

### 13.4 Avoid overlapping scans

AIDE, rootkit scanning and malware scanning can consume significant I/O and CPU resources.

On a busy production host\:

- Schedule scans outside peak activity.
- Avoid launching multiple full filesystem scans simultaneously.
- Limit monitored paths where appropriate.
- Monitor disk latency and scan duration.
- Ensure logs do not grow without bounds.

### 13.5 Check cron execution

Inspect\:

```
systemctl status cron
```



On RHEL-family systems\:

```
systemctl status crond
```



Review logs\:

```
journalctl -u cron
```



or\:

```
journalctl -u crond
```



Depending on distribution, cron activity may also appear in syslog.

A scheduled task is not proven to work simply because it exists in a crontab. Confirm that it ran and that its output was delivered.

---

## 14\. OpenSCAP awareness

### 14.1 What is OpenSCAP?

OpenSCAP is an implementation of the Security Content Automation Protocol (SCAP).

It provides tools and libraries for security compliance assessment and automated configuration checking.

It can evaluate a system against security profiles such as\:

- CIS-related baselines.
- DISA STIG.
- PCI DSS-related profiles.
- Distribution-specific hardening profiles.

The exact profiles available depend on the installed SCAP content.

OpenSCAP is not a rootkit scanner and is not a replacement for auditd or AIDE.

### 14.2 SCAP components

SCAP combines standardized formats and identifiers.

Important components include\:

| Component | Purpose |
|--------|--------|
| XCCDF | Security checklists and configuration benchmarks |
| OVAL | Machine-readable definitions of system state and checks |
| CPE | Platform identification |
| CVE | Common Vulnerabilities and Exposures |
| CVSS | Vulnerability severity scoring |
| CCE | Common Configuration Enumeration |
| CVRF | Vulnerability response information format |

The important exam-level idea is that SCAP standardizes the representation of security configuration and assessment content.

### 14.3 Install OpenSCAP

Debian/Ubuntu package availability depends on release and repository configuration.

RHEL-family\:

```
sudo dnf install openscap-scanner scap-security-guide
```



The package names and content coverage vary.

Check\:

```
oscap --version
```



List available content\:

```
find /usr/share/xml/scap/ssg/content -type f
```



A common content file is\:

```
ssg-rhel9-ds.xml
```



### 14.4 Evaluate a system

List available profiles\:

```
oscap info ssg-rhel9-ds.xml
```



Run an evaluation\:

```
sudo oscap xccdf eval \
  --profile PROFILE_ID \
  --results results.xml \
  --report report.html \
  ssg-rhel9-ds.xml
```



Replace `PROFILE_ID` with an actual profile listed by `oscap info`\.

The result can be used to identify configuration weaknesses and compliance failures.

### 14.5 Remediation

Some SCAP content can generate remediation scripts.

For example, an XCCDF remediation script may be generated for a selected profile.

Do not apply generated remediation automatically to production systems.

A compliance profile can change\:

- Authentication policy.
- SSH configuration.
- Kernel parameters.
- Service availability.
- Filesystem permissions.
- Cryptographic policy.

Review the generated remediation and test it in a representative environment first.

---

## 15\. Practical lab

Use a disposable Debian 12 or Ubuntu VM. For the package-verification exercises, an additional RHEL-family VM is useful.

### Lab A — Configure auditd

Install\:

```
sudo apt install auditd audispd-plugins
```



Check\:

```
sudo auditctl -s
sudo auditctl -l
```



Create a persistent rule file\:

```
/etc/audit/rules.d/50-lpic-lab.rules
```



Add\:

```
-w /etc/passwd -p wa -k lpic-identity
-w /etc/group -p wa -k lpic-identity
```



For this lab, the traditional watch syntax is useful for demonstrating the rule model. For a production policy, check whether your audit version recommends the newer syscall-based syntax.

Load\:

```
sudo augenrules --load
```



Check\:

```
sudo auditctl -l
```



Generate an event safely\:

```
sudo touch /etc/passwd
```



This changes the modification time of the file, so do not do this on a production system. On a disposable VM, it provides a simple test event.

Search\:

```
sudo ausearch -k lpic-identity -i
```



Restore the file's metadata only if you have a verified way to do so; the better approach is to use a dedicated lab file under a monitored test directory.

### Lab B — Monitor a test directory

Create\:

```
sudo mkdir -p /srv/audit-lab
```



Add a rule\:

```
-w /srv/audit-lab -p wa -k audit-lab
```



Reload rules.

Generate events\:

```
sudo touch /srv/audit-lab/testfile
sudo chmod 600 /srv/audit-lab/testfile
```



Search\:

```
sudo ausearch -k audit-lab -i
```



Generate a summary\:

```
sudo aureport -f -i
```



### Lab C — Package verification

Debian/Ubuntu\:

```
sudo apt install debsums
sudo debsums -s
```



Choose one package and verify it\:

```
sudo debsums openssh-server
```



RHEL-family\:

```
sudo rpm -Va
```



Investigate the output. Separate expected configuration changes from unexpected changes to executables and libraries.

### Lab D — AIDE

Install\:

```
sudo apt install aide
```



Review\:

```
/etc/aide/aide.conf
```



Initialize\:

```
sudo aide --init
```



Promote the generated baseline using the filename produced by your system.

Run\:

```
sudo aide --check
```



Create a test file in a monitored directory\:

```
sudo touch /usr/local/bin/aide-test-file
```



Run another check.

Observe the reported addition.

Do not update the baseline yet. First investigate the difference.

### Lab E — Rootkit scanner

Install\:

```
sudo apt install chkrootkit rkhunter
```



Run\:

```
sudo chkrootkit
sudo rkhunter --check
```



Review the findings and logs.

Identify at least one warning or informational result and determine whether it is\:

- An expected system property.
- A false positive.
- A legitimate configuration difference.
- A finding requiring further investigation.

Do not suppress the warning merely to make the scan appear clean.

### Lab F — Cron automation

Create a root cron job that runs a test script and writes output to a log.

Example\:

```
sudoedit /usr/local/sbin/lpic-audit-test.sh
```



Content\:

```
#!/bin/sh
set -eu

date
/usr/bin/aureport --summary
```



Set permissions\:

```
sudo chmod 750 /usr/local/sbin/lpic-audit-test.sh
sudo chown root:root /usr/local/sbin/lpic-audit-test.sh
```



Schedule it\:

```
*/15 * * * * /usr/local/sbin/lpic-audit-test.sh >> /var/log/lpic-audit-test.log 2>&1
```



Confirm execution from the log and cron service journal.

---

## 16\. Troubleshooting scenarios

### Scenario 1 — auditd is running but no expected events appear

Possible causes\:

- The rule was never loaded.
- The rule matches the wrong architecture.
- The monitored path is incorrect.
- The syscall filter is wrong.
- The event is excluded by an earlier rule.
- The audit subsystem is disabled.

Check\:

```
sudo auditctl -s
sudo auditctl -l
```



Search broadly\:

```
sudo ausearch -ts recent
```



Then inspect the rule syntax and event type.

### Scenario 2 — Audit records are being lost

Check\:

```
sudo auditctl -s
```



If `lost` is increasing\:

- Inspect the backlog.
- Review audit rule volume.
- Check disk performance.
- Check auditd CPU usage.
- Inspect plugin behaviour.
- Review backlog and failure configuration.

Do not simply increase the backlog indefinitely. Identify why the consumer is falling behind.

### Scenario 3 — auditd cannot start

Inspect\:

```
journalctl -u auditd -b
```



Potential causes\:

- Invalid auditd configuration.
- Invalid rule syntax.
- Incorrect file permissions.
- Audit subsystem already controlled by another service.
- Kernel audit support unavailable or disabled.

Validate the rules\:

```
sudo auditctl -R /etc/audit/audit.rules
```



Use the appropriate rule-loading mechanism for the installed distribution.

### Scenario 4 — AIDE reports many changes after an update

Likely cause\:

\- Legitimate package updates changed executable files, libraries or configuration.

Correct procedure\:

1. Check the package update history.
2. Verify package signatures.
3. Verify installed files.
4. Review the exact AIDE differences.
5. Update the baseline only after authorization.

Do not blindly promote the new database.

### Scenario 5 — rkhunter reports a modified binary

Possible explanations\:

- Legitimate package update.
- Locally patched binary.
- Changed file metadata.
- Actual malicious modification.

Check\:

```
rpm -V package-name
```



or\:

```
sudo debsums package-name
```



Also compare the binary against a trusted package source.

Do not run `rkhunter --propupd` until the change has been explained.

### Scenario 6 — chkrootkit reports a suspicious process

Possible causes\:

- A known rootkit indicator.
- A legitimate process with unusual characteristics.
- A false positive.

Inspect\:

```
ps auxf
ss -lntup
ls -l /proc/PID/exe
```



Do not trust the running host's output as definitive if compromise is suspected.

### Scenario 7 — maldet reports malware in a web directory

Investigate\:

- The file path.
- Detection signature.
- File modification time.
- Web-server access logs.
- Upload history.
- Related PHP or application processes.

Quarantine only according to a controlled procedure.

Preserve a copy of the suspicious file for forensic analysis if appropriate.

### Scenario 8 — A cron scan appears not to run

Check\:

```
systemctl status cron
```



or\:

```
systemctl status crond
```



Inspect\:

```
journalctl -u cron
```



Verify\:

- Crontab syntax.
- Executable permissions.
- Absolute paths.
- Environment variables.
- Output redirection.
- Log directory permissions.
- Whether the scan overlaps with another resource-intensive job.

### Scenario 9 — AIDE database appears to have been replaced

Treat this as a potentially serious integrity incident.

Compare the local database with an externally stored trusted copy.

Review\:

- Database modification time.
- File ownership and permissions.
- Audit events involving the database.
- Configuration changes.
- Changes to the AIDE binary.
- Changes to the scheduled scan job.

Do not accept the local database as trusted merely because AIDE can read it.

---

## 17\. Key facts and terminology

| Term | Remember |
|--------|--------|
| `auditd` | Userspace daemon that receives and stores Linux audit records |
| `auditctl` | Manages kernel audit configuration and rules |
| `ausearch` | Searches audit records |
| `aureport` | Summarizes audit activity |
| `augenrules` | Compiles rules from `rules.d` |
| `audit.rules` | Loaded audit rules file |
| `auditd.conf` | Audit daemon configuration |
| `auditctl -s` | Displays audit subsystem status |
| `auditctl -e 2` | Enables immutable audit configuration |
| `lost` | Number of audit records lost |
| `backlog` | Pending audit event queue |
| `pam_tty_audit.so` | Records terminal input for configured users |
| `chkrootkit` | Checks for known rootkit indicators |
| `rkhunter` | Performs rootkit and system integrity checks |
| `rkhunter --update` | Updates tool data |
| `rkhunter --propupd` | Updates file property baseline |
| `maldet` | Linux Malware Detect |
| `rpm -V` | Verifies installed RPM package files |
| `rpm --checksig` | Checks package file signature/digest information |
| `dpkg --verify` | Performs DPKG package verification |
| `debsums` | Checks Debian package files against available checksums |
| AIDE | Baseline-based filesystem integrity monitoring |
| `aide --init` | Creates a new AIDE baseline |
| `aide --check` | Compares current files with the baseline |
| `aide --update` | Generates an updated baseline |
| XCCDF | SCAP security checklist format |
| OVAL | Machine-readable security assessment definitions |
| OpenSCAP | SCAP implementation and assessment toolkit |
| False positive | Legitimate activity reported as suspicious |
| Baseline | Known-good reference state |
| Immutable audit mode | Prevents runtime changes to the audit configuration until reboot |

---

## 18. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

Which utility is responsible for searching Linux Audit records?

A. `aureport`

B. `ausearch`

C. `auditd`

D. `auditctl`

??? success "Reveal Answer"
    **Answer: B — ausearch**

    `ausearch` searches the audit logs. `aureport` generates summaries, while `auditctl` manages audit configuration and rules.

### Question 2

What is the effect of this command?

```
auditctl -e 2
```



A. Disables auditing.

B. Clears all audit rules.

C. Enables immutable audit configuration.

D. Rotates the audit log.

??? success "Reveal Answer"
    **Answer: C — Immutable audit mode**

    The audit subsystem remains enabled and its configuration cannot be changed until reboot.

### Question 3

Which command updates the file property database used by rkhunter?

A. `rkhunter --update`

B. `rkhunter --propupd`

C. `rkhunter --check`

D. `rkhunter --clean`

??? success "Reveal Answer"
    **Answer: B — rkhunter --propupd**

    `--propupd` updates the stored properties of monitored files. It should only be used after changes have been verified as legitimate.

### Question 4

Which utility is specifically designed to detect changes against a previously established filesystem baseline?

A. `chkrootkit`

B. `auditctl`

C. AIDE

D. `pam_tty_audit.so`

??? success "Reveal Answer"
    **Answer: C — AIDE**

    AIDE compares current filesystem attributes with a stored baseline database.

### Question 5

Which RPM command verifies installed package files?

A. `rpm -Va`

B. `rpm -qa`

C. `rpm --checksig`

D. `rpm --rebuilddb`

??? success "Reveal Answer"
    **Answer: A — rpm -Va**

    `rpm -Va` verifies installed package files. `rpm --checksig` checks the signature and digest information of an RPM package file.

### Question 6

What is the primary purpose of `pam_tty_audit.so`?

A. Monitor filesystem modifications.

B. Record terminal input for configured users.

C. Verify package checksums.

D. Detect kernel rootkits.

??? success "Reveal Answer"
    **Answer: B — Terminal input auditing**

    It can record terminal input through PAM. This creates privacy and sensitive-data handling concerns.

### Question 7

Which statement about AIDE is correct?

A. It prevents unauthorized filesystem changes.

B. It automatically identifies the attacker responsible for a modification.

C. It compares current filesystem attributes with a stored baseline.

D. It provides kernel-level real-time malware prevention.

??? success "Reveal Answer"
    **Answer: C**

    AIDE is an integrity-monitoring tool. It detects differences but does not prevent them or identify an attacker automatically.

### Question 8

Which statement best describes OpenSCAP?

A. A rootkit removal tool.

B. An implementation of SCAP for security assessment and compliance automation.

C. A replacement for the Linux Audit kernel subsystem.

D. A file-integrity database.

??? success "Reveal Answer"
    **Answer: B**

    OpenSCAP supports machine-readable security assessment and compliance workflows using SCAP content such as XCCDF and OVAL.

### Question 9

What is the most serious limitation of storing an AIDE baseline only on the host being monitored?

A. AIDE cannot detect file additions.

B. The database cannot contain cryptographic checksums.

C. A sufficiently privileged attacker may replace both monitored files and the baseline.

D. AIDE only works with RPM.

??? success "Reveal Answer"
    **Answer: C**

    An attacker with root access may tamper with AIDE, its configuration and its database. Protecting a reference copy outside the monitored host strengthens the trust model.

### Question 10

Which command is commonly used on Debian systems to compare installed package files with available package checksums?

A. `debsums`

B. `rpm -Va`

C. `aureport`

D. `oscap`

??? success "Reveal Answer"
    **Answer: A — debsums**

    `debsums` checks Debian package files against available MD5 checksum information. It is useful for detecting changes but does not provide a complete trusted-chain verification by itself.

    ---

## 19\. Authoritative references

1. **LPI — Official LPIC-3 Security objectives, version 3.0\:** [303-300 exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)
2. **Linux Audit userspace project\:** [linux-audit/audit-userspace](https://github.com/linux-audit/audit-userspace?utm_source=chatgpt.com)
3. **Ubuntu — Audit system events with auditd\:** [Ubuntu auditd documentation](https://ubuntu.com/os/docs/latest/how-to/system-management/system-services/auditd/?utm_source=chatgpt.com)
4. **Linux Audit daemon manual\:** [auditd(8)](https://www.man7.org/linux/man-pages/man8/auditd.8.html?utm_source=chatgpt.com)
5. **Debian Administrator's Handbook — AIDE and intrusion detection\:** [Supervision: Prevention, Detection, Deterrence](https://www.debian.org/doc/manuals/debian-handbook/sect.supervision.en.html?utm_source=chatgpt.com)
6. **Red Hat Enterprise Linux 10 — AIDE\:** [Checking integrity with AIDE](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/security_hardening/checking-integrity-with-aide?utm_source=chatgpt.com)
7. **OpenSCAP Security Guide\:** [OpenSCAP security configuration guide](https://static.open-scap.org/ssg-guides/ssg-rhel8-guide-pci-dss.html?utm_source=chatgpt.com)
8. **Debian `debsums` package\:** [debsums manual pages](https://manpages.debian.org/debsums)
9. **Linux Audit documentation\:** [Linux Audit userspace source and documentation](https://github.com/linux-audit/audit-userspace)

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

(Completed) **332.2 — Host Intrusion Detection**

(Next) **332.3 — Resource Control**

**Practical checkpoint\:** configure a persistent audit rule for a test directory, generate and search events, initialize an AIDE baseline, modify a monitored file and investigate the difference. Then verify one package with RPM or DPKG tooling. The key skill is not merely running scanners, but establishing trustworthy baselines and distinguishing authorized changes from potential compromise.
