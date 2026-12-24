# 333.2 — Mandatory Access Control (MAC)

(Official LPI objective) (Weight: 5) (Exam 303-300 · Version 3.0)

**Topic 333: Access Control**

This lesson covers **333.2 Mandatory Access Control**, the second objective in Topic 333.

The LPI objective specifically requires\:

- Understanding Type Enforcement, Role-Based Access Control, Mandatory Access Control and Discretionary Access Control.
- Configuring, managing and using SELinux.
- Awareness of AppArmor and Smack.

SELinux is the main focus. AppArmor and Smack require conceptual knowledge of their features and differences, rather than detailed configuration. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)[LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com)

A small syllabus correction is also important for exam accuracy: the earlier progress marker incorrectly listed additional 331.x objectives. The official version 3.0 syllabus has **331.1** as its Cryptography objective; I will use the actual LPI objective list as the authority for all subsequent numbering.

---

## 1\. Learning objectives

By the end of this lesson, you should be able to\:

1. Explain why MAC is necessary in addition to traditional DAC.
2. Distinguish DAC, MAC, RBAC and Type Enforcement.
3. Explain SELinux security contexts and their four fields.
4. Understand SELinux policy architecture and enforcement.
5. Identify SELinux operating modes and change them safely.
6. Inspect SELinux process and file labels.
7. Diagnose SELinux access denials using audit logs.
8. Correct file-context problems using persistent policy mappings.
9. Manage SELinux Booleans.
10. Understand SELinux users, roles and transitions.
11. Use the principal SELinux administration and diagnostic commands.
12. Explain the fundamental differences between SELinux, AppArmor and Smack.

---

## 2\. Why Mandatory Access Control?

### 2.1 The limitations of DAC

In the previous lesson, we examined Discretionary Access Control.

DAC determines access using information such as\:

- UID and GID.
- File ownership.
- Traditional permission bits.
- POSIX ACL entries.

Consider a web server running as the `www-data` user.

Suppose it has permission to read\:

```
/var/www/html/index.html
```



The administrator also accidentally gives that account permission to read\:

```
/home/alice/.ssh/id_rsa
```



From the perspective of traditional DAC, the web server process can read both files.

This creates a problem: the operating system does not inherently know that a web server should have access to website content but should not have access to users' SSH private keys.

A compromised web server could exploit every permission granted to its process identity.

MAC addresses this limitation by adding a security policy that is independent of ordinary file ownership and permissions.

For example, the policy can specify\:

- Web server processes may read web content.
- Web server processes may write only to designated writable directories.
- Web server processes may not read users' home directories.
- A database process may communicate with a database service but not execute arbitrary programs.

The policy is enforced by the operating system rather than being left to the discretion of individual file owners.

SELinux provides this additional security layer. [Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_selinux/getting-started-with-selinux?utm_source=chatgpt.com)[Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/selinux_users_and_administrators_guide/chap-security-enhanced_linux-introduction?utm_source=chatgpt.com)


### 2.2 DAC and MAC work together

An important point for the exam\:

**SELinux does not replace DAC.**

Both systems participate in access control.

A simplified Linux access decision is\:

1. DAC checks traditional permissions and ACLs.
2. If DAC permits the operation, the relevant Linux Security Module (LSM) security hooks are evaluated.
3. SELinux policy determines whether the operation is permitted by its mandatory policy.

If DAC denies access, SELinux does not override that denial.

If DAC permits access but SELinux denies it, the operation still fails.

This is why changing `chmod` permissions cannot resolve every Linux permission problem.

It is also why a DAC denial does not necessarily produce an SELinux AVC denial in the audit log.

---

## 3\. Access-control models

Four concepts are particularly important.

### 3.1 Discretionary Access Control (DAC)

DAC grants access based on object ownership and permissions.

The owner of a file can generally modify its permissions, subject to administrative restrictions.

Example\:

```
chmod 640 /srv/application/config.ini
```



The owner controls the discretionary permissions.

### 3.2 Mandatory Access Control (MAC)

MAC enforces a centrally defined security policy.

Individual users and processes cannot simply override the policy by changing file permissions.

For example, a process confined to a web-server domain cannot read an SSH private key merely because its Unix UID has been granted access through DAC.

The administrator defines policy, and the kernel enforces it.

### 3.3 Role-Based Access Control (RBAC)

RBAC controls which roles users or security identities may assume and which permissions are associated with those roles.

In SELinux, roles form part of the authorization relationship between SELinux users and process domains.

For example, an administrator role may be authorized to enter administrative domains, while an ordinary user role is not.

RBAC is particularly useful for restricting which kinds of administrative tasks a user may perform.

### 3.4 Type Enforcement (TE)

Type Enforcement is the central access-control mechanism in the commonly used SELinux targeted policy.

It associates\:

- Processes with domains.
- Files and other objects with types.

Policy rules determine which domains may access which types and which operations are allowed.

For example\:

```
httpd_t
httpd_sys_content_t
```



Here\:

- `httpd_t` is the domain in which the Apache process runs.
- `httpd_sys_content_t` is the type commonly assigned to web-server content.

A policy rule may allow processes in `httpd_t` to read objects labelled `httpd_sys_content_t`\.

It does not automatically allow them to modify that content.

This separation of process and object types is fundamental to understanding SELinux. [Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/epub/selinux_users_and_administrators_guide/part_i-selinux?utm_source=chatgpt.com)[Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/htmlsingle/selinux_users_and_administrators_guide/sect-managing_confined_services-postfix-configuration_examples?utm_source=chatgpt.com)


---

## 4\. SELinux architecture

SELinux is implemented through Linux kernel security mechanisms and user-space policy management tools.

A simplified architecture looks like this\:

**Application process**

For example, Apache running in httpd\_t

**Linux system call / access request**

Open file, write data, connect socket, signal process

**Linux Security Module (LSM) hooks**

SELinux security decision is evaluated

**SELinux policy and Access Vector Cache (AVC)**

Domain, object type, class and requested permission

**Allow**

**Deny**

The kernel enforces decisions based on the loaded policy. User-space tools inspect, modify and load policy configuration.

Important components include\:

| Component | Purpose |
|--------|--------|
| SELinux kernel subsystem | Enforces mandatory access decisions |
| SELinux policy | Defines allowed interactions |
| `libselinux` | User-space SELinux interface library |
| `libsemanage` | Policy management interface |
| `policycoreutils` | Administration and maintenance tools |
| `auditd` | Records relevant security audit events |
| AVC | Access Vector Cache for security decisions |
| Reference policy | Common basis for distribution SELinux policies |

The Access Vector Cache avoids repeatedly evaluating the complete policy for identical access decisions.

---

## 5\. SELinux security contexts

Every relevant process and filesystem object has a security context.

Inspect a file\:

```
ls -Z /var/www/html/index.html
```



Example\:

```
system_u:object_r:httpd_sys_content_t:s0
```



A typical SELinux context has four fields\:

```
SELinux_user:role:type:level
```



Example\:

```
system_u:object_r:httpd_sys_content_t:s0
```



| Field | Example | Meaning |
|--------|--------|--------|
| SELinux user | `system_u` | SELinux user identity |
| Role | `object_r` | SELinux role |
| Type | `httpd_sys_content_t` | Object type |
| Level | `s0` | MLS/MCS security level |

### 5.1 SELinux user

SELinux users are separate from ordinary Linux users.

A Linux account is mapped to an SELinux user identity.

Inspect mappings\:

```
semanage login -l
```



A typical system may map Linux users to identities such as\:

```
__default__    unconfined_u
root           unconfined_u
```



The exact mappings depend on the distribution and installed policy.

SELinux users determine which roles and security levels are available to the identity.

### 5.2 Role

The role determines which domains a SELinux user may enter.

For example\:

```
system_r
```



is commonly associated with system processes.

```
object_r
```



is commonly used for filesystem objects.

Roles are particularly relevant to RBAC and controlled administrative transitions.

### 5.3 Type

The type is usually the most important field in a typical targeted SELinux policy.

A process runs in a domain, and filesystem objects have types.

Examples\:

| Type | Purpose |
|--------|--------|
| `httpd_t` | Apache process domain |
| `sshd_t` | SSH daemon domain |
| `httpd_sys_content_t` | Web-server content |
| `httpd_sys_rw_content_t` | Web-server writable content |
| `var_log_t` | Log-file type |
| `etc_t` | Configuration-file type |
| `tmp_t` | Temporary-file type |

A process in domain `httpd_t` may be permitted to read `httpd_sys_content_t`, but not to read arbitrary objects labelled `user_home_t`\.

The exact permissions depend on the installed policy.

### 5.4 Security level

The fourth field is used by MLS or MCS policy mechanisms.

Examples\:

```
s0
s0:c0,c1
s0-s0:c0.c1023
```



MLS means Multi-Level Security.

MCS means Multi-Category Security.

MLS/MCS levels can distinguish information according to sensitivity and category.

They are especially relevant to environments requiring compartmentalization or separation of workloads. [Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/epub/selinux_users_and_administrators_guide/part_i-selinux?utm_source=chatgpt.com)[Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_selinux/getting-started-with-selinux?utm_source=chatgpt.com)


---

## 6\. SELinux operating modes

SELinux has three familiar operating modes.

| Mode | Enforcement |
|--------|--------|
| Enforcing | Policy is enforced; denied operations are blocked |
| Permissive | Policy decisions are logged, but denials do not block operations |
| Disabled | SELinux is not enforcing policy |

Check the current mode\:

```
getenforce
```



Detailed status\:

```
sestatus
```



Check whether SELinux is enabled\:

```
selinuxenabled
echo $?
```



Exit status `0` indicates SELinux is enabled.

### 6.1 Enforcing mode

```
sudo setenforce 1
```



The kernel enforces the loaded SELinux policy.

Unauthorized operations are denied.

### 6.2 Permissive mode

```
sudo setenforce 0
```



The system continues to evaluate policy but does not enforce denials.

This is useful for controlled troubleshooting and policy development.

It is not a recommended permanent security configuration.

### 6.3 Persistent mode configuration

On many RHEL-family systems\:

```
/etc/selinux/config
```



contains\:

```
SELINUX=enforcing
SELINUXTYPE=targeted
```



The `SELINUX` value determines the configured operating mode.

The `SELINUXTYPE` value identifies the policy type.

Changing the file does not necessarily change the running kernel mode immediately.

A reboot may be necessary for certain mode transitions.

**Important\:** SELinux cannot generally be switched from disabled to fully enabled merely by editing the configuration file and running `setenforce`\. A filesystem relabel and reboot are normally required when re-enabling SELinux after it has been disabled.

For production systems, avoid disabling SELinux as a troubleshooting shortcut.

---

## 7\. SELinux policy types

The policy type determines the security policy loaded by SELinux.

Common policy configurations include\:

- Targeted.
- MLS.
- Minimum, where supported by the distribution.

### 7.1 Targeted policy

The targeted policy confines selected services and processes.

Many ordinary user processes may run in unconfined domains, depending on distribution policy and user mappings.

This is the most common configuration on RHEL-family systems.

The fact that a process is unconfined does not mean that SELinux is disabled.

### 7.2 MLS policy

Multi-Level Security supports security classifications and ordered levels.

For example, information may be labelled with different sensitivity levels.

The policy can prevent subjects at a lower level from accessing objects at a higher level, according to the configured MLS rules.

MLS is more complex than ordinary targeted policy and is not generally required for typical server installations.

---

## 8\. SELinux file contexts

A common source of SELinux problems is an incorrect file label.

Consider a web application whose files are stored in\:

```
/srv/web/application
```



The files may have correct Unix ownership and permissions, but SELinux may label them as\:

```
default_t
```



The web server domain `httpd_t` may not be allowed to read that type.

Inspect\:

```
ls -Zd /srv/web/application
ls -Z /srv/web/application
```



A suitable content type might be\:

```
httpd_sys_content_t
```



### 8.1 Temporary context change with chcon

A quick way to change the label is\:

```
sudo chcon -R -t httpd_sys_content_t /srv/web/application
```



This modifies the current label.

However, this is generally not the correct long-term solution.

A later relabel operation or `restorecon` can restore the default label associated with the path.

### 8.2 Persistent mapping with semanage fcontext

Create a persistent file-context rule\:

```
sudo semanage fcontext -a \
  -t httpd_sys_content_t \
  '/srv/web/application(/.*)?'
```



Apply the expected labels\:

```
sudo restorecon -Rv /srv/web/application
```



Inspect the result\:

```
ls -Zd /srv/web/application
```



The distinction is essential\:

| Command | Effect |
|--------|--------|
| `chcon` | Changes the current label |
| `semanage fcontext` | Defines persistent path-to-context mapping |
| `restorecon` | Applies expected labels from policy and local mappings |
| `setfiles` | Applies file contexts using a file-context specification |
| `fixfiles` | Provides filesystem relabeling and context-maintenance operations |

A persistent mapping is the preferred solution for a non-standard application path. [Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/htmlsingle/selinux_users_and_administrators_guide/sect-managing_confined_services-identity_management-configuration_examples?utm_source=chatgpt.com)[Red Hat Documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/pdf/selinux_users_and_administrators_guide/Red_Hat_Enterprise_Linux-7-SELinux_Users_and_Administrators_Guide-en-US.pdf?utm_source=chatgpt.com#page=41)


### 8.3 Restore default labels

If a file has been manually relabelled\:

```
sudo restorecon -v /path/to/file
```



For a directory tree\:

```
sudo restorecon -Rv /srv/web/application
```



Preview changes\:

```
sudo restorecon -nRv /srv/web/application
```



The `-n` option prevents modification and is useful for checking what would change.

---

## 9\. SELinux Booleans

SELinux Booleans allow administrators to enable or disable selected policy features without writing a new policy module.

They are conditional policy controls.

For example, a web server might need permission to connect to a database over the network.

Instead of writing custom policy, the installed policy may provide a Boolean controlling this behaviour.

List Booleans\:

```
getsebool -a
```



Inspect a particular Boolean\:

```
getsebool httpd_can_network_connect
```



Change a Boolean temporarily\:

```
sudo setsebool httpd_can_network_connect on
```



Make the change persistent\:

```
sudo setsebool -P httpd_can_network_connect on
```



The `-P` option stores the setting persistently in the policy configuration.

List detailed descriptions\:

```
semanage boolean -l
```



On systems where it is installed, `togglesebool` can switch a Boolean's current state.

Example\:

```
sudo togglesebool httpd_can_network_connect
```



Do not assume that a particular Boolean exists on every distribution or policy version.

Always inspect the available policy.

### 9.1 Security implications

A Boolean can make a service more functional while also broadening its permissions.

For example, enabling network connectivity for a web server may be necessary for an application architecture, but it increases the set of actions available to a compromised web-server process.

Before enabling a Boolean\:

1. Identify the denied operation.
2. Check whether a Boolean addresses the specific requirement.
3. Read the Boolean description.
4. Consider the scope of the additional permission.
5. Enable only what is required.
6. Test the service.
7. Document the configuration change.

---

## 10\. SELinux roles and transitions

SELinux uses roles to restrict which process domains a user can enter.

A typical user session may have a context such as\:

```
unconfined_u:unconfined_r:unconfined_t:s0
```



An administrative session may use a different role and domain.

Inspect the current shell\:

```
id -Z
```



Inspect a process\:

```
ps -eZ
```



A role transition can be performed through appropriate policy-defined mechanisms.

Relevant tools include\:

```
newrole
runcon
setcon
```



### 10.1 newrole

`newrole` is used to enter another SELinux role or security context where the policy permits it.

Example\:

```
newrole -r sysadm_r
```



The exact availability and permitted role transitions depend on policy and configuration.

### 10.2 runcon

`runcon` starts a program in a specified security context.

Example syntax\:

```
runcon -t some_domain_t command
```



This is useful for controlled testing, but the transition must be permitted by policy.

### 10.3 setcon

`setcon` changes the current process security context, subject to SELinux policy and privilege requirements.

It is a lower-level operation and is not the routine mechanism for changing ordinary login identities.

**Exam distinction\:** `newrole`, `runcon` and `setcon` are not interchangeable. Understand their purpose, but do not assume arbitrary context changes are allowed.

---

## 11\. Diagnosing SELinux denials

This is one of the most important operational skills in SELinux administration.

A service fails, its Unix permissions appear correct, and the administrator suspects SELinux.

The correct approach is to inspect evidence.

### 11.1 Audit logs

SELinux denials are commonly recorded as AVC events.

Inspect the audit log\:

```
sudo ausearch -m AVC,USER_AVC -ts recent
```



Search for a specific executable\:

```
sudo ausearch -m AVC -c httpd -ts recent
```



On systems using systemd journal\:

```
sudo journalctl -t setroubleshoot
```



The exact logging arrangement depends on whether `auditd`, `setroubleshoot` and related packages are installed.

### 11.2 Understanding an AVC denial

An example denial might resemble\:

```
avc: denied { write } for pid=1234
comm="httpd"
name="application.log"
scontext=system_u:system_r:httpd_t:s0
tcontext=system_u:object_r:var_log_t:s0
tclass=file
```



Interpretation\:

| Field | Meaning |
|--------|--------|
| `denied { write }` | Operation denied |
| `comm="httpd"` | Process command name |
| `scontext` | Source process context |
| `tcontext` | Target object context |
| `tclass=file` | Object class |

In this example, a process in `httpd_t` attempted to write to a file labelled `var_log_t`\.

The correct solution may be to place the application log in an appropriate location and label it with the correct writable type.

It is not automatically appropriate to grant `httpd_t` broad write access to all `var_log_t` objects.

### 11.3 audit2why

Use\:

```
sudo ausearch -m AVC -ts recent | audit2why
```



This helps explain why an operation was denied.

It can identify issues such as\:

- Missing policy permissions.
- Incorrect file labels.
- Disabled policy Booleans.
- Policy constraints.

### 11.4 audit2allow

The utility\:

```
audit2allow
```



can generate policy rules from audit denials.

For example\:

```
sudo ausearch -m AVC -ts recent | audit2allow
```



It can also generate a policy module\:

```
sudo ausearch -m AVC -ts recent | \
  audit2allow -M local-httpd
```



Install the generated module\:

```
sudo semodule -i local-httpd.pp
```



**Critical security warning\:** Do not blindly generate and install a policy module from every denial.

The denial may be caused by\:

- Incorrect labels.
- A compromised process attempting an unauthorized operation.
- A service configured to use an unexpected directory.
- A missing Boolean.
- A genuine policy requirement.

Generated rules can grant excessive access.

Always understand the operation and its security implications before installing a custom module.

---

## 12\. SELinux administration commands

The following commands are explicitly relevant to the LPI objective.

| Command | Purpose |
|--------|--------|
| `getenforce` | Displays current enforcement mode |
| `setenforce` | Changes between enforcing and permissive at runtime |
| `selinuxenabled` | Tests whether SELinux is enabled |
| `getsebool` | Displays Boolean states |
| `setsebool` | Changes Boolean states |
| `togglesebool` | Toggles a Boolean |
| `fixfiles` | Filesystem relabeling and context maintenance |
| `restorecon` | Restores expected file contexts |
| `setfiles` | Applies file contexts from a specification |
| `newrole` | Enters another permitted role |
| `setcon` | Changes process security context |
| `runcon` | Runs a command under a specified context |
| `chcon` | Changes current file context |
| `semanage` | Manages persistent policy configuration |
| `sestatus` | Displays SELinux status |
| `seinfo` | Queries policy information |
| `apol` | Policy analysis and inspection tool |
| `seaudit` | Audit-log analysis tool |
| `audit2why` | Explains SELinux denials |
| `audit2allow` | Generates policy rules from denials |

Some utilities may require additional packages. For example, `seinfo` and `apol` are not necessarily installed in a minimal SELinux system.

On RHEL-family distributions, packages such as `policycoreutils`, `policycoreutils-python-utils`, `setools-console`, `setroubleshoot-server` and `selinux-policy-devel` may provide relevant functionality.

On Debian-based systems, package names and the installed policy tooling differ.

---

## 13\. AppArmor

AppArmor is another Linux Mandatory Access Control system.

Unlike SELinux, which primarily uses labels and type-based policy decisions, AppArmor uses path-based profiles.

A profile defines what a particular program may access.

For example, a profile can specify\:

- Which files a program may read.
- Which directories it may write.
- Which capabilities it may use.
- Which network operations it may perform.

AppArmor is commonly associated with Ubuntu and SUSE distributions, although availability and default use vary.

### 13.1 AppArmor profiles

Typical profile locations include\:

```
/etc/apparmor.d/
```



Inspect status\:

```
sudo aa-status
```



Profiles can operate in\:

- Enforce mode.
- Complain mode.

Enforce mode blocks prohibited operations.

Complain mode records policy violations without enforcing the restrictions.

The conceptual distinction from SELinux is important\:

| SELinux | AppArmor |
|--------|--------|
| Label-based | Path-based |
| Type Enforcement is central | Per-program profiles |
| Contexts include user, role, type, level | Rules refer to paths and capabilities |
| Common on RHEL-family systems | Common on Ubuntu and SUSE |

AppArmor is within the LPI objective as an awareness topic. You should understand its architecture and major features, but the detailed configuration requirements are not equivalent to the SELinux requirements.

---

## 14\. Smack

Smack stands for Simplified Mandatory Access Control Kernel.

It is another Linux security module implementing MAC.

Smack uses labels to control access between subjects and objects.

Unlike SELinux, it is designed around a simpler label-based access model.

Important concepts include\:

- Subject labels.
- Object labels.
- Access rules.
- Label-based isolation.

Smack can be useful in embedded and specialized systems.

Its policy model is generally simpler than SELinux's combination of Type Enforcement, RBAC and optional MLS/MCS.

For the exam, understand that Smack is a separate MAC implementation and that its security model is not interchangeable with SELinux policy.

---

## 15\. SELinux versus AppArmor versus Smack

| Characteristic | SELinux | AppArmor | Smack |
|--------|--------|--------|--------|
| MAC implementation | Yes | Yes | Yes |
| Primary policy approach | Label/type based | Path based | Label based |
| Type Enforcement | Yes | No equivalent SELinux TE model | No |
| RBAC integration | Yes | Different profile-based model | Not the same SELinux RBAC model |
| Process confinement | Domains | Profiles | Labels |
| File access control | Security contexts | Path rules | Object labels |
| Typical deployment | RHEL-family | Ubuntu/SUSE | Specialized/embedded |

The most important exam point is that **SELinux is the main detailed implementation topic**, while AppArmor and Smack are awareness topics.

---

## 16\. Practical laboratory

Use a disposable RHEL-compatible VM with SELinux enabled and an installed targeted policy.

Do not attempt to convert a production system from disabled SELinux to enforcing mode as part of this exercise.

For a Debian/Ubuntu lab, SELinux can be installed and configured, but the package and policy setup differs. The following exercises assume a RHEL-family system such as Rocky Linux, AlmaLinux or RHEL.

### Lab A — Inspect SELinux status

Run\:

```
getenforce
sestatus
selinuxenabled
echo $?
```



Inspect the configuration\:

```
cat /etc/selinux/config
```



Check installed policy packages\:

```
rpm -qa | grep -E 'selinux|policycoreutils'
```



Record\:

- Current mode.
- Policy type.
- Whether SELinux is enabled.
- Whether the system is using targeted policy.

### Lab B — Inspect process and file contexts

Inspect the Apache process\:

```
ps -eZ | grep httpd
```



Inspect website content\:

```
ls -Zd /var/www/html
ls -Z /var/www/html
```



Identify\:

- Process domain.
- File type.
- SELinux role.
- SELinux user.

### Lab C — Change enforcement mode

Switch to permissive\:

```
sudo setenforce 0
getenforce
```



Switch back\:

```
sudo setenforce 1
getenforce
```



Do not leave the lab machine in permissive mode unless you have a specific reason.

### Lab D — Correct an incorrect file label

Create a test directory\:

```
sudo mkdir -p /srv/lpic-web
sudo cp /var/www/html/index.html /srv/lpic-web/
```



Inspect its label\:

```
ls -Zd /srv/lpic-web
ls -Z /srv/lpic-web
```



Create a persistent mapping\:

```
sudo semanage fcontext -a \
  -t httpd_sys_content_t \
  '/srv/lpic-web(/.*)?'
```



Apply it\:

```
sudo restorecon -Rv /srv/lpic-web
```



Verify\:

```
ls -Zd /srv/lpic-web
ls -Z /srv/lpic-web/*
```



This demonstrates the difference between a temporary label change and a persistent file-context mapping.

### Lab E — Inspect SELinux Booleans

List all Booleans\:

```
getsebool -a
```



Inspect web-server network connectivity\:

```
getsebool httpd_can_network_connect
```



Inspect its description and persistent/default state\:

```
semanage boolean -l | grep httpd_can_network_connect
```



If the Boolean exists, change it temporarily and restore the original state after the exercise.

```
sudo setsebool httpd_can_network_connect on
```



Then\:

```
sudo setsebool httpd_can_network_connect off
```



Only do this if the original state was `off`\.

### Lab F — Analyze an AVC denial

Generate a controlled denial in a disposable environment by attempting an operation that the current policy explicitly prohibits.

Inspect\:

```
sudo ausearch -m AVC -ts recent
```



Explain\:

- Source context.
- Target context.
- Object class.
- Requested permission.
- Whether the denial is caused by an incorrect label or missing permission.

Use\:

```
sudo ausearch -m AVC -ts recent | audit2why
```



Do not automatically install the output of `audit2allow`\.

The purpose of this exercise is to understand the denial and identify the correct policy-level fix.

---

## 17\. Troubleshooting scenarios

### Scenario 1 — Apache cannot read website files

Symptoms\:

- Apache is running.
- Unix permissions appear correct.
- HTTP requests return permission-related errors.

Inspect\:

```
ls -Z /var/www/html
ps -eZ | grep httpd
```



Check the audit log\:

```
sudo ausearch -m AVC -ts recent
```



A likely problem is an incorrect file type.

If website files have been copied into a non-standard location, define a persistent file-context mapping using `semanage fcontext` and apply it with `restorecon`\.

### Scenario 2 — SELinux denial after moving a service directory

Symptoms\:

- Service worked before the move.
- DAC permissions are unchanged.
- Service fails after files were relocated.

Cause\:

SELinux file labels may not correspond to the new path.

Solution\:

```
ls -Z /new/location
semanage fcontext -l
```



Create a persistent mapping if necessary\:

```
semanage fcontext -a -t appropriate_type '/new/location(/.*)?'
restorecon -Rv /new/location
```



The appropriate type depends on the service and the operation it needs to perform.

### Scenario 3 — A label change disappears after relabeling

Cause\:

The administrator used `chcon` instead of defining a persistent file-context mapping.

Correct approach\:

```
semanage fcontext -a -t desired_type '/path(/.*)?'
restorecon -Rv /path
```



`restorecon` applies the configured expected label, while `semanage fcontext` defines the persistent mapping.

### Scenario 4 — Service still fails after enabling a Boolean

Possible causes\:

- The wrong Boolean was enabled.
- The denial involves a different object or permission.
- The file label is incorrect.
- DAC permissions deny access.
- Another policy constraint is involved.

Inspect the actual AVC event instead of enabling unrelated Booleans.

### Scenario 5 — No AVC denial appears

Possible explanations\:

- DAC denied the operation first.
- The relevant event is not being audited.
- Audit logging is not configured or available.
- The problem is unrelated to SELinux.
- The denial is being recorded through another logging mechanism.

Check\:

```
ausearch -m AVC -ts recent
journalctl -b
sestatus
```



Do not assume that every `Permission denied` error is an SELinux denial.

### Scenario 6 — The system boots with SELinux disabled

Inspect\:

```
cat /proc/cmdline
cat /etc/selinux/config
```



A kernel boot parameter such as\:

```
selinux=0
```



can disable SELinux at boot.

Re-enabling SELinux may require removing the disabling parameter, correcting the configuration, preparing for a full filesystem relabel and rebooting.

Do not simply switch to enforcing mode on a system whose filesystems have not been appropriately labelled.

---

## 18\. Key facts to remember

1. SELinux implements Mandatory Access Control.
2. DAC and SELinux are complementary; SELinux does not override DAC denials.
3. SELinux contexts contain user, role, type and level.
4. Type Enforcement is central to the targeted policy.
5. Process types are often called domains.
6. File types determine which domains can access objects.
7. SELinux policy is deny-by-default for interactions not explicitly allowed by policy.
8. Enforcing mode blocks unauthorized operations.
9. Permissive mode logs policy violations without blocking them.
10. `chcon` changes a current label but does not define a persistent mapping.
11. `semanage fcontext` defines persistent file-context mappings.
12. `restorecon` applies the expected context.
13. SELinux Booleans enable or disable selected policy features.
14. `audit2why` helps explain denials.
15. `audit2allow` can generate policy rules, but generated rules must be reviewed.
16. AppArmor uses path-based profiles.
17. Smack uses a simplified label-based MAC model.
18. SELinux is the main detailed MAC implementation required by this LPI objective.

---

## 19. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

Which SELinux mechanism is primarily responsible for controlling access between process domains and object types?

A. DAC

B. Type Enforcement

C. POSIX ACL

D. Linux capabilities

??? success "Reveal Answer"
    **Answer: B — Type Enforcement**

    Type Enforcement defines which process domains can perform specified operations on object types.

### Question 2

What are the four fields of a typical SELinux context?

A. UID, GID, mode, ACL

B. User, role, type, level

C. Domain, capability, inode, mount

D. User, group, owner, permission

??? success "Reveal Answer"
    **Answer: B**

    A typical context follows the syntax\:

    ```
    user:role:type:level
    ```



### Question 3

A file has Unix permissions allowing Apache to read it, but Apache still receives `Permission denied`\. What is a plausible explanation?

A. The file has no inode.

B. SELinux policy denies the access.

C. Apache cannot use supplementary groups.

D. SELinux overrides all DAC permissions.

??? success "Reveal Answer"
    **Answer: B**

    SELinux may deny access even when DAC allows it. SELinux does not override DAC denials.

### Question 4

Which command makes a file-context mapping persistent?

A. `chcon`

B. `restorecon`

C. `semanage fcontext`

D. `setenforce`

??? success "Reveal Answer"
    **Answer: C**

    `semanage fcontext` defines persistent file-context mappings. `restorecon` applies them.

### Question 5

What is the difference between SELinux Enforcing and Permissive mode?

A. Permissive disables all SELinux policy evaluation.

B. Enforcing blocks denied operations; Permissive logs them without blocking.

C. Enforcing only checks DAC.

D. Permissive disables the audit subsystem.

??? success "Reveal Answer"
    **Answer: B**

    Permissive mode is useful for diagnostics and policy development, but is not equivalent to disabling SELinux.

### Question 6

Which SELinux command displays the security context of a process?

A. `id -Z`

B. `chmod -Z`

C. `getfacl -Z`

D. `stat -Z`

??? success "Reveal Answer"
    **Answer: A**

    `id -Z` displays the current process security context. `ps -eZ` is useful for inspecting many processes.

### Question 7

Which statement about AppArmor is correct?

A. It is based on SELinux Type Enforcement.

B. It uses path-based profiles to confine applications.

C. It replaces the Linux DAC permission system.

D. It is a filesystem.

??? success "Reveal Answer"
    **Answer: B**

    AppArmor uses profiles that specify allowed access to paths and other resources.

### Question 8

What is the primary purpose of an SELinux Boolean?

A. To change the Linux UID of a process.

B. To toggle selected conditional policy behaviour.

C. To disable DAC.

D. To change file ownership recursively.

??? success "Reveal Answer"
    **Answer: B**

    Booleans provide a controlled way to enable or disable selected policy features without creating an entirely new policy module.

### Question 9

An administrator uses `chcon` to change a file label. After a relabel operation, the old label returns. Why?

A. SELinux does not support persistent labels.

B. `chcon` did not create a persistent file-context mapping.

C. The file has no owner.

D. The sticky bit overrides SELinux.

??? success "Reveal Answer"
    **Answer: B**

    Use `semanage fcontext` to create a persistent mapping, then `restorecon` to apply it.

### Question 10

Which command is intended to help explain SELinux AVC denials?

A. `audit2why`

B. `setfacl`

C. `restorecon`

D. `semanage login`

??? success "Reveal Answer"
    **Answer: A — audit2why**

    `audit2why` analyses AVC denials and helps explain why an operation was blocked. `audit2allow` has a different purpose: generating policy rules.

    ---

## 20\. Authoritative references

1. **LPI — LPIC-3 Security 303-300, version 3.0\:** [Official exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)\. This is the definitive source for exam scope and objective weighting.
2. **Red Hat Enterprise Linux 10 — Using SELinux\:** [SELinux architecture and administration](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/using_selinux/getting-started-with-selinux?utm_source=chatgpt.com)\. Useful for current operational concepts.
3. **Red Hat — SELinux User's and Administrator's Guide\:** [SELinux users, roles, types and levels](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/epub/selinux_users_and_administrators_guide/part_i-selinux?utm_source=chatgpt.com)\.
4. **Red Hat — SELinux policy and custom policy\:** [SELinux policy concepts](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/epub/using_selinux/creating-and-enforcing-an-selinux-policy-for-a-custom-application_writing-a-custom-selinux-policy?utm_source=chatgpt.com)\.
5. **Linux man-pages\:** [selinux(8)](https://man7.org/linux/man-pages/man8/selinux.8.html)\.
6. **SELinux project\:** [SELinux Project repositories](https://github.com/SELinuxProject)\.
7. **AppArmor documentation\:** [AppArmor project](https://apparmor.net/)\.
8. **Linux kernel documentation\:** [Linux Security Module framework](https://docs.kernel.org/admin-guide/LSM/index.html)\.

---

## Progress

**Topic 333 — Access Control**

333.1 — Discretionary Access Control

(Completed) **333.2 — Mandatory Access Control**

---

**Next topic: 334 — Network Security**

(Next) **334.1 — Network Hardening**

**Practical checkpoint\:** On a disposable SELinux-enabled VM, identify the process domain of a web server, inspect the label of its content directory, create a persistent file-context mapping for a non-standard document root, and verify it using `restorecon`\. Then find one AVC denial and explain its source context, target context, object class and requested permission.

The essential operational lesson is this: when a service encounters a permission problem, do not immediately weaken DAC or disable SELinux. Identify the subject, object, requested operation and applicable policy first. That is the foundation of reliable MAC administration.
