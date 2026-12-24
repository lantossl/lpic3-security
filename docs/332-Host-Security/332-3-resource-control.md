# 332.3 — Resource Control

(Official LPI objective) (Weight: 3) (Exam 303-300 · Version 3.0)

This is the third and final objective in Topic 332, Host Security. The official LPI syllabus requires knowledge of resource limits, Linux control groups, process-to-cgroup association, systemd slices, scopes and services, systemd resource controls, and awareness of `cgmanager` and `libcgroup` utilities. [Linux Professional Institute (LPI)](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)[LPI Wiki](https://wiki.lpi.org/wiki/LPIC-303_Objectives_V3.0?utm_source=chatgpt.com)

Resource control is an important part of host security and availability. A process that consumes all available memory, creates excessive numbers of tasks, or monopolizes CPU or storage I/O can make an otherwise correctly configured server unavailable.

The objective is not simply to limit resource consumption. It is to understand the different mechanisms, their scope, and how they interact.

This lesson uses modern cgroup v2 and systemd as the main operational model, while explaining the older mechanisms that remain relevant to the exam.

---

## 1\. Learning objectives

After completing this lesson, you should be able to\:

1. Explain the purpose and limitations of process resource limits (`ulimit`\).
2. Configure persistent limits using `/etc/security/limits.conf`\.
3. Explain the role of PAM's `pam_limits.so`\.
4. Distinguish soft and hard limits.
5. Explain the architecture of cgroups and the differences between cgroup v1 and v2.
6. Identify cgroup controllers and their resource-accounting and limiting functions.
7. Inspect process-to-cgroup membership.
8. Explain the relationship between cgroups and systemd.
9. Distinguish systemd slices, scopes and services.
10. Configure systemd resource limits for CPU, memory, processes and I/O.
11. Inspect resource-control settings and troubleshoot unexpected limits.
12. Recognize the historical role of `cgmanager` and `libcgroup`\.

---

## 2\. Why resource control matters to security

Consider a Linux server running several services\:

- SSH access.
- A blockchain validator.
- A PostgreSQL database.
- A monitoring agent.
- A web application.

Without resource isolation, a faulty or malicious process could\:

- Allocate memory until the system invokes the OOM killer.
- Create thousands of processes or threads.
- Consume all available file descriptors.
- Exhaust the system's process table.
- Consume all CPU time.
- Generate enough disk I/O to make other services unresponsive.
- Fill a filesystem with logs or temporary files.

Resource exhaustion is a common availability threat. It can result from deliberate denial-of-service activity, software defects, runaway jobs, or poorly configured services.

A useful security design applies multiple layers\:

| Mechanism | Scope | Typical purpose |
|--------|--------|--------|
| `ulimit` | Shell and inherited process limits | Restrict individual process attributes |
| PAM limits | User login sessions | Apply user-specific limits |
| cgroups | Process groups | Control aggregate resource consumption |
| systemd resource controls | Services, scopes and slices | Apply persistent resource policies |
| Filesystem quotas | Users, groups, projects | Limit storage consumption |

These mechanisms are complementary, not interchangeable.

For example, limiting the number of open file descriptors for one process does not limit the total memory consumption of every process belonging to the same service.

---

## 3\. Process resource limits: ulimit and RLIMIT

### 3.1 The kernel's resource-limit model

Linux implements per-process resource limits through the `getrlimit(2)` and `setrlimit(2)` interfaces.

The shell's `ulimit` built-in provides a convenient interface to these limits.

Each resource has two values\:

- **Soft limit\:** The current limit enforced for the process.
- **Hard limit\:** The maximum value to which an unprivileged process may raise its soft limit.

An unprivileged process can generally lower its hard limit but cannot raise it again.

A process with the appropriate privilege, normally `CAP_SYS_RESOURCE`, may be able to raise hard limits subject to kernel restrictions.

Limits are inherited across `fork()` and preserved across `execve()`\.

This inheritance is important: a limit established in a shell may affect every child process launched from it.

### 3.2 Inspect limits

Display all current shell limits\:

```
ulimit -a
```



Example\:

```
core file size          (blocks, -c) unlimited
data seg size           (kbytes, -d) unlimited
file size               (blocks, -f) unlimited
max locked memory       (kbytes, -l) 8192
open files                      (-n) 1024
pipe size            (512 bytes, -p) 8
stack size              (kbytes, -s) 8192
cpu time               (seconds, -t) unlimited
max user processes              (-u) 4096
virtual memory          (kbytes, -v) unlimited
```



The actual values depend on the distribution, PAM configuration, systemd settings and the environment in which the shell was started.

Display a particular limit\:

```
ulimit -n
```



Display the hard limit\:

```
ulimit -Hn
```



Display the soft limit\:

```
ulimit -Sn
```



### 3.3 Common resource limits

| Resource | `ulimit` option | Meaning |
|--------|--------|--------|
| Core file size | `-c` | Maximum core dump size |
| Data segment | `-d` | Maximum data segment size |
| File size | `-f` | Maximum file size a process may create |
| Open files | `-n` | Maximum open file descriptors |
| Stack size | `-s` | Maximum stack size |
| CPU time | `-t` | CPU time limit |
| User processes | `-u` | Maximum number of processes/threads for the relevant user accounting |
| Virtual memory | `-v` | Maximum virtual memory |
| Locked memory | `-l` | Maximum memory that may be locked into RAM |
| Pending signals | `-i` | Maximum number of pending signals |
| POSIX message queues | `-q` | Maximum bytes in POSIX message queues |

Not every shell exposes every resource in the same way. Consult\:

```
help ulimit
man 2 getrlimit
man 2 setrlimit
```



### 3.4 Set limits in a shell

Set the soft open-file limit\:

```
ulimit -Sn 4096
```



Set the hard open-file limit\:

```
ulimit -Hn 8192
```



Set both together, if permitted\:

```
ulimit -n 4096
```



Set a maximum CPU time\:

```
ulimit -t 60
```



Set a maximum file size\:

```
ulimit -f 102400
```



The file-size value is expressed in 512-byte blocks by the shell interface on typical Bash implementations. Always check the relevant shell documentation.

A limit of 102400 blocks therefore corresponds to approximately 50 MiB.

**Important distinction\:** `ulimit -t` is a CPU-time limit, not a wall-clock timeout. A process sleeping for an hour may consume very little CPU time.

### 3.5 Resource limits in `/proc`

The kernel exposes a process's limits through\:

```
cat /proc/PID/limits
```



For the current shell\:

```
cat /proc/$$/limits
```



Example\:

```
Limit                     Soft Limit   Hard Limit   Units
Max open files             4096         8192         files
Max processes              4096         4096         processes
Max stack size             8388608      unlimited    bytes
Max core file size         0            unlimited    bytes
```



This is useful for troubleshooting because it shows the limits actually applied to a running process, not merely the values you intended to configure.

---

## 4\. Persistent per-user limits with PAM

Shell-level `ulimit` settings are temporary. To apply limits to future login sessions, Linux commonly uses PAM.

### 4.1 Configuration file

The main configuration file is\:

```
/etc/security/limits.conf
```



Additional configuration fragments are commonly stored in\:

```
/etc/security/limits.d/
```



The format is\:

```
<domain> <type> <item> <value>
```



Where\:

- `domain`\: user, group or wildcard.
- `type`\: `soft`, `hard` or `-` for both.
- `item`\: resource being controlled.
- `value`\: limit value.

### 4.2 Examples

Limit a user to 4096 open files\:

```
operator soft nofile 4096
operator hard nofile 8192
```



Limit the maximum number of processes for a group\:

```
@developers soft nproc 2048
@developers hard nproc 4096
```



Prevent users from creating core files\:

```
* hard core 0
```



Set both soft and hard limits\:

```
serviceuser - nofile 8192
```



The `-` type means both soft and hard limits are set to the specified value.

### 4.3 PAM integration

The limits are applied by\:

```
pam_limits.so
```



A typical PAM session configuration includes\:

```
session required pam_limits.so
```



For example, depending on the distribution\:

```
/etc/pam.d/common-session
/etc/pam.d/sshd
/etc/pam.d/login
```



On RHEL-family systems, the relevant PAM configuration may be assembled through files in\:

```
/etc/pam.d/
```



Inspect the actual PAM service stack rather than assuming every distribution uses the same file.

The module is documented in\:

```
man pam_limits
man limits.conf
```



### 4.4 Important distinction: login sessions versus system services

`pam_limits.so` applies limits when a PAM session is opened.

It is not a universal mechanism for limiting every process on the host.

A systemd-managed service generally receives its limits from systemd unit configuration, not from the interactive user's login shell.

Some services may use PAM, but this depends on their service architecture.

For system services, use systemd resource controls or another appropriate cgroup manager.

### 4.5 Troubleshooting PAM limits

Suppose a user reports\:

```
-bash: fork: retry: Resource temporarily unavailable
```



Possible causes include\:

- A process limit was reached.
- The user or group has a low `nproc` limit.
- A cgroup `pids.max` limit was reached.
- The host has exhausted another resource.

Check\:

```
ulimit -u
```



Check the process limits\:

```
cat /proc/$$/limits
```



Inspect the PAM configuration\:

```
grep -R pam_limits.so /etc/pam.d/
```



Check the user's cgroup\:

```
cat /proc/$$/cgroup
```



If the issue is caused by cgroup limits, changing `limits.conf` may have no effect.

---

## 5\. Control groups: cgroups

### 5.1 What are cgroups?

Control groups are a Linux kernel mechanism for organizing processes into hierarchical groups and controlling or accounting for their resource consumption.

Unlike `ulimit`, which generally applies limits to individual processes, cgroups can apply limits to an entire group of processes.

For example, a database service may create hundreds of processes or threads. A cgroup can control their aggregate memory consumption and CPU usage.

Cgroups support\:

- Resource accounting.
- Resource limits.
- Resource prioritization.
- Process grouping.
- Hierarchical resource distribution.

The kernel's authoritative documentation is the cgroup documentation, especially the cgroup v2 interface. [Linux kernel — Control Group v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)\.

### 5.2 Cgroup v1 and v2

There are two major cgroup architectures.

**cgroup v1 — Legacy architecture**

- Multiple hierarchies may exist.
- Different controllers may be mounted separately.
- Controller membership can differ between hierarchies.
- More complex to manage consistently.

---

**cgroup v2 — Unified hierarchy**

- One unified hierarchy.
- Controllers are exposed through a consistent interface.
- Resource control is hierarchical.
- Better integration with modern systemd.

The exam requires understanding cgroups generally. Modern operational work should normally use cgroup v2 where supported.

Check the active configuration\:

```
stat -fc %T /sys/fs/cgroup
```



If the output is\:

```
cgroup2fs
```



the unified cgroup v2 hierarchy is mounted there.

Inspect\:

```
mount | grep cgroup
```



A v1 system may show several cgroup mounts, such as\:

```
/sys/fs/cgroup/cpu
/sys/fs/cgroup/memory
/sys/fs/cgroup/pids
```



A v2 system normally has\:

```
/sys/fs/cgroup
```



### 5.3 `/proc/cgroups`

The file\:

```
/proc/cgroups
```



contains information about available controllers and their hierarchy association.

Example\:

```
cat /proc/cgroups
```



Typical columns\:

```
#subsys_name hierarchy num_cgroups enabled
cpuset         0         1           1
cpu            0         1           1
cpuacct        0         1           1
memory         0         1           1
pids           0         1           1
```



Interpretation differs between cgroup versions. In particular, a zero hierarchy ID is not by itself evidence that a controller is unavailable on a cgroup v2 system.

For v2, inspect the controllers directly\:

```
cat /sys/fs/cgroup/cgroup.controllers
```



Example\:

```
cpuset cpu io memory hugetlb pids rdma misc
```



The available list depends on the kernel and configuration.

### 5.4 Cgroup hierarchy

A simplified cgroup v2 tree\:

```
/sys/fs/cgroup/
|
+-- system.slice/
|   |
|   +-- ssh.service/
|   |
|   +-- postgresql.service/
|   |
|   +-- nginx.service/
|
+-- user.slice/
|   |
|   +-- user-1000.slice/
|       |
|       +-- session-3.scope/
|
+-- machine.slice/
```



A cgroup can contain processes and child cgroups.

Resource limits are hierarchical: a child cannot use resources that its parent has made unavailable.

This is a critical design property.

For example, a service may have a `MemoryMax` of 2 GiB, but if its parent slice has only 1 GiB available, the service cannot actually use 2 GiB.

### 5.5 Controllers

Cgroup controllers provide specific resource-accounting and limiting functions.

| Controller | Function |
|--------|--------|
| `cpu` | CPU scheduling and bandwidth control |
| `memory` | Memory accounting and limits |
| `io` | Block I/O control and accounting |
| `pids` | Process/task count limits |
| `cpuset` | CPU and memory-node placement |
| `hugetlb` | Huge page usage control |
| `rdma` | RDMA resource control |
| `misc` | Miscellaneous resource control on supporting kernels |

Not every controller is available on every kernel or enabled in every hierarchy.

---

## 6\. Important cgroup v2 interfaces

The files under `/sys/fs/cgroup` expose the cgroup control interface.

The kernel documentation describes the exact semantics and available files. [Cgroup v2 interface documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)\.

### 6.1 CPU controller

Important files\:

```
cpu.weight
cpu.max
cpu.stat
cpu.pressure
```



`cpu.weight` controls relative CPU allocation between sibling cgroups.

The normal range is\:

```
1–10000
```



The default weight is generally 100.

A higher weight means a greater relative share of available CPU time when there is contention. It is not a fixed CPU reservation.

`cpu.max` controls CPU bandwidth.

Example\:

```
50000 100000
```



This means the cgroup can consume 50,000 microseconds of CPU time during each 100,000-microsecond period.

That is equivalent to 50% of one CPU's capacity.

The value\:

```
max 100000
```



means no quota is configured for the period.

### 6.2 Memory controller

Important files\:

```
memory.current
memory.high
memory.max
memory.events
memory.stat
memory.peak
```



`memory.current` shows current memory consumption.

`memory.max` imposes a hard limit.

`memory.high` is a throttling and reclaim threshold. When usage exceeds it, the kernel applies reclaim pressure rather than treating it as the hard maximum.

Example\:

```
memory.high = 1073741824
memory.max  = 2147483648
```



This corresponds to\:

- 1 GiB high threshold.
- 2 GiB hard limit.

A process group approaching `memory.max` may experience reclaim pressure and ultimately OOM handling.

The memory controller also accounts for more than just process anonymous memory; depending on the accounting model, it includes relevant kernel and file-cache memory.

### 6.3 PIDs controller

Important files\:

```
pids.current
pids.max
pids.events
```



`pids.current` shows the number of tasks accounted to the cgroup.

`pids.max` controls the maximum number of tasks that may be created in that cgroup and its descendants.

Example\:

```
pids.max = 256
```



A process attempting to create another task when the limit is reached may receive\:

```
EAGAIN
```



This is useful against fork bombs and runaway thread creation.

Remember that Linux tasks include threads, not just traditional process leaders.

### 6.4 I/O controller

Important files include\:

```
io.weight
io.max
io.stat
io.pressure
```



`io.weight` controls relative I/O priority among competing cgroups.

`io.max` can apply throughput and IOPS limits to a particular block device.

Example\:

```
8:0 rbps=10485760 wbps=5242880
```



This configures\:

- Read bandwidth: 10 MiB/s.
- Write bandwidth: 5 MiB/s.

The device major and minor numbers identify the block device.

Check them with\:

```
lsblk
ls -l /dev/sda
```



I/O control is not a universal guarantee of application latency. Filesystem, device-mapper, storage hardware and kernel implementation all affect the result.

---

## 7\. Process-to-cgroup association

A process belongs to a cgroup in each relevant hierarchy.

Inspect the current shell\:

```
cat /proc/$$/cgroup
```



On a cgroup v2 system, an example is\:

```
0::/user.slice/user-1000.slice/session-3.scope
```



This tells us the process is in the session scope under the user's slice.

For another process\:

```
cat /proc/PID/cgroup
```



Inspect the process hierarchy\:

```
systemd-cgls
```



This displays the cgroup tree.

For resource usage\:

```
systemd-cgtop
```



This provides a dynamic view of cgroup resource consumption.

For systemd-managed services\:

```
systemctl status nginx.service
```



The status output usually identifies the service's cgroup.

To see the control group path\:

```
systemctl show nginx.service -p ControlGroup
```



---

## 8\. systemd: slices, scopes and services

Modern Linux systems commonly delegate cgroup management to systemd.

The important unit types are\:

- Slice.
- Scope.
- Service.

These are not interchangeable.

### 8.1 Slice

A slice is a hierarchical grouping of units.

Examples\:

```
-.slice
├── system.slice
├── user.slice
└── machine.slice
```



Typical purposes\:

- `system.slice`\: system services.
- `user.slice`\: user sessions and user services.
- `machine.slice`\: virtual machines and containers managed through systemd integration.

Slices are used to group services and scopes and to establish aggregate resource policies.

A custom slice might be\:

```
workloads.slice
```



A child slice could be\:

```
workloads-critical.slice
```



### 8.2 Service

A service unit manages a process or group of processes started and supervised by systemd.

Examples\:

```
sshd.service
nginx.service
postgresql.service
```



Resource controls are commonly applied through service unit directives.

### 8.3 Scope

A scope unit groups processes that were started externally rather than directly by systemd's service execution mechanism.

Examples include\:

- Interactive user sessions.
- Processes registered with systemd by a session manager.
- Workloads started by another manager and attached to systemd's cgroup hierarchy.

A scope is managed by systemd, but systemd does not necessarily start or supervise the processes in the same way it does a service.

### 8.4 Summary

| Unit type | Purpose |
|--------|--------|
| Slice | Organizes units hierarchically and groups resources |
| Service | Starts and supervises a service process |
| Scope | Groups externally started processes |

The distinction is important in the exam and when troubleshooting cgroup membership.

---

## 9\. systemd resource control

The main reference is\:

```
man systemd.resource-control
```



Official documentation: [systemd.resource-control manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control?utm_source=chatgpt.com)\.

Resource-control properties can be configured in service, scope and slice units where supported.

### 9.1 CPU controls

Example\:

```
[Service]
CPUAccounting=yes
CPUWeight=200
CPUQuota=150%
```



Meaning\:

- Enable CPU accounting.
- Give the service a relative CPU weight of 200.
- Limit CPU usage to 150% of one CPU.

A quota of 150% allows up to one and a half CPU cores' worth of CPU time.

It does not pin the service to particular CPU cores.

For CPU placement, use\:

```
AllowedCPUs=0-3
```



This restricts the service to the specified CPUs, subject to parent constraints and available cpuset support.

### 9.2 Memory controls

Example\:

```
[Service]
MemoryAccounting=yes
MemoryHigh=1G
MemoryMax=2G
```



`MemoryHigh` establishes a reclaim/throttling threshold.

`MemoryMax` is the hard maximum.

A service exceeding its hard memory limit can trigger cgroup-local OOM handling.

A related option is\:

```
MemorySwapMax=512M
```



This limits swap usage for the cgroup where supported.

Be careful when choosing memory limits for databases and JVM applications. The configured limit must account for the process's actual memory footprint and workload peaks.

### 9.3 Task limits

Example\:

```
[Service]
TasksMax=512
```



This limits the number of tasks in the service cgroup.

The systemd directive maps to the cgroup PIDs controller.

It can prevent a service from exhausting system-wide process capacity through uncontrolled process or thread creation.

### 9.4 I/O controls

Example\:

```
[Service]
IOAccounting=yes
IOWeight=200
```



This configures relative I/O weight.

A device-specific bandwidth limit can be configured with\:

```
IOReadBandwidthMax=/dev/sda 10M
IOWriteBandwidthMax=/dev/sda 5M
```



The actual supported syntax and behaviour depend on the systemd version and storage stack.

Do not confuse relative weight with a hard bandwidth cap\:

- `IOWeight`\: relative priority under contention.
- `IOReadBandwidthMax`\: maximum read bandwidth for a device.
- `IOWriteBandwidthMax`\: maximum write bandwidth for a device.

### 9.5 Other useful resource-control directives

| Directive | Purpose |
|--------|--------|
| `CPUWeight=` | Relative CPU allocation |
| `CPUQuota=` | CPU bandwidth limit |
| `AllowedCPUs=` | CPU affinity restriction through cpuset |
| `MemoryHigh=` | Memory reclaim/throttling threshold |
| `MemoryMax=` | Hard memory limit |
| `MemorySwapMax=` | Swap usage limit |
| `TasksMax=` | Maximum number of tasks |
| `IOWeight=` | Relative I/O weight |
| `IOReadBandwidthMax=` | Read bandwidth cap |
| `IOWriteBandwidthMax=` | Write bandwidth cap |
| `IOReadIOPSMax=` | Read IOPS cap |
| `IOWriteIOPSMax=` | Write IOPS cap |

Some directives are version-dependent. Consult the manual installed on the target system.

---

## 10\. Configure a service with resource limits

Suppose a service named `example-worker.service` should be restricted to\:

- 1.5 CPUs.
- 2 GiB memory.
- 512 tasks.
- 10 MiB/s read bandwidth.

Create a drop-in\:

```
sudo systemctl edit example-worker.service
```



Add\:

```
[Service]
CPUAccounting=yes
CPUQuota=150%

MemoryAccounting=yes
MemoryHigh=1536M
MemoryMax=2G

TasksMax=512

IOAccounting=yes
IOReadBandwidthMax=/dev/sda 10M
```



Save the file.

Reload systemd\:

```
sudo systemctl daemon-reload
```



Restart the service if necessary\:

```
sudo systemctl restart example-worker.service
```



Inspect effective configuration\:

```
systemctl show example-worker.service \
  -p CPUQuotaPerSecUSec \
  -p MemoryHigh \
  -p MemoryMax \
  -p TasksMax
```



Inspect its cgroup\:

```
systemctl show example-worker.service -p ControlGroup
```



Then inspect the relevant cgroup files under `/sys/fs/cgroup`\.

**Production warning\:** Restarting a service can interrupt availability. Test changes in a controlled environment and ensure the configured limits are appropriate for the actual workload.

---

## 11\. systemd-run for temporary resource limits

`systemd-run` is useful for testing resource limits without creating a permanent unit.

Example\:

```
sudo systemd-run \
  --unit=lpic-limited-test \
  -p CPUQuota=50% \
  -p MemoryMax=256M \
  -p TasksMax=64 \
  /usr/bin/sleep 600
```



Inspect\:

```
systemctl status lpic-limited-test.service
```



Inspect the cgroup\:

```
systemctl show lpic-limited-test.service -p ControlGroup
```



Terminate\:

```
sudo systemctl stop lpic-limited-test.service
```



This is a convenient way to experiment with resource-control settings on a disposable VM.

A transient service is still a systemd service. It is not the same as a shell-level `ulimit`\.

---

## 12\. Legacy tools: cgmanager and libcgroup

The LPI objectives include awareness of\:

- `cgmanager`
- `libcgroup`

These are associated with older cgroup management approaches.

### 12.1 cgmanager

`cgmanager` was developed to manage cgroups, particularly in container-oriented environments.

It provided a userspace service for cgroup management.

It is not the normal resource-management interface on modern systemd-based distributions.

### 12.2 libcgroup

`libcgroup` provides userspace tools and libraries for managing control groups.

Historically relevant commands include\:

```
cgcreate
cgdelete
cgexec
cgclassify
cgget
cgset
```



Example legacy usage\:

```
cgcreate -g cpu,memory:/testgroup
```



Execute a command in the cgroup\:

```
cgexec -g cpu,memory:/testgroup command
```



Inspect settings\:

```
cgget -r cpu.shares /testgroup
```



These examples illustrate the older cgroup v1 style. Availability and exact syntax depend on the installed libcgroup version and the mounted hierarchy.

**Modern operational guidance\:** On a systemd-managed host, prefer systemd unit resource controls instead of manually creating cgroups with legacy utilities. Manual manipulation can conflict with systemd's ownership and lifecycle management.

---

## 13\. Practical lab

Use a disposable Debian 12 or Ubuntu VM with systemd and cgroup v2. Avoid experimenting with memory or task limits on a production host.

### Lab A — Inspect ulimits

Run\:

```
ulimit -a
```



Inspect hard and soft limits\:

```
ulimit -Sn
ulimit -Hn
```



Inspect the kernel view\:

```
cat /proc/$$/limits
```



Set a temporary limit\:

```
ulimit -n 512
```



Verify\:

```
ulimit -n
```



Start a child shell\:

```
bash
ulimit -n
```



Observe that the limit is inherited.

Exit the child shell and compare.

### Lab B — Configure PAM limits

Create a dedicated test user\:

```
sudo useradd -m lpic-limit-test
```



Add to\:

```
/etc/security/limits.d/90-lpic-lab.conf
```



The contents\:

```
lpic-limit-test soft nofile 512
lpic-limit-test hard nofile 1024
```



Confirm that the relevant PAM login stack includes\:

```
session required pam_limits.so
```



Log in as the test user through a new PAM session.

Check\:

```
ulimit -Sn
ulimit -Hn
```



Do not expect an already-running shell to acquire the new limits automatically.

Remove the test configuration and user when finished.

### Lab C — Inspect cgroup v2

Check the mounted hierarchy\:

```
stat -fc %T /sys/fs/cgroup
```



Check controllers\:

```
cat /sys/fs/cgroup/cgroup.controllers
```



Inspect systemd's cgroup tree\:

```
systemd-cgls
```



Observe resource usage\:

```
systemd-cgtop
```



Inspect your process\:

```
cat /proc/$$/cgroup
```



### Lab D — Run a constrained service

Start a temporary service\:

```
sudo systemd-run \
  --unit=lpic-resource-lab \
  -p CPUQuota=50% \
  -p MemoryMax=256M \
  -p TasksMax=64 \
  /usr/bin/sleep 600
```



Inspect\:

```
systemctl status lpic-resource-lab.service
systemctl show lpic-resource-lab.service -p ControlGroup
```



Find the cgroup path and inspect its files\:

```
cat /sys/fs/cgroup/system.slice/lpic-resource-lab.service/memory.max
cat /sys/fs/cgroup/system.slice/lpic-resource-lab.service/pids.max
cat /sys/fs/cgroup/system.slice/lpic-resource-lab.service/cpu.max
```



The exact cgroup path can vary. Obtain it from `systemctl show` rather than assuming it.

Stop the service\:

```
sudo systemctl stop lpic-resource-lab.service
```



### Lab E — Observe task limits

Run a constrained service that starts a harmless process\:

```
sudo systemd-run \
  --unit=lpic-task-lab \
  -p TasksMax=32 \
  /usr/bin/sleep 600
```



Inspect\:

```
systemctl show lpic-task-lab.service -p ControlGroup
```



Read the relevant `pids.current` and `pids.max` files.

This demonstrates the task limit without launching a fork bomb.

Stop the service afterward.

### Lab F — Configure a persistent service drop-in

Choose a non-critical test service or create a dedicated test unit.

Create a drop-in with\:

```
[Service]
CPUQuota=75%
MemoryMax=512M
TasksMax=128
```



Reload\:

```
sudo systemctl daemon-reload
```



Restart the test service.

Verify effective settings\:

```
systemctl show test.service \
  -p CPUQuotaPerSecUSec \
  -p MemoryMax \
  -p TasksMax
```



Finally, remove the drop-in and reload systemd.

---

## 14\. Troubleshooting scenarios

### Scenario 1 — A user cannot create more processes

Error\:

```
fork: Resource temporarily unavailable
```



Possible causes\:

- `nproc` soft or hard limit reached.
- PAM limit applied to the user.
- cgroup `pids.max` reached.
- System-wide task capacity exhausted.

Investigate\:

```
ulimit -u
cat /proc/$$/limits
cat /proc/$$/cgroup
```



For cgroup v2, inspect\:

```
pids.current
pids.max
pids.events
```



Do not assume the problem is a PAM limit simply because it affects one user.

### Scenario 2 — A service is killed when memory usage increases

Inspect\:

```
systemctl status service-name
journalctl -u service-name
```



Find its cgroup\:

```
systemctl show service-name -p ControlGroup
```



Inspect\:

```
memory.current
memory.max
memory.events
```



If the `oom` or `oom_kill` counters increase, the cgroup memory limit may be responsible.

Also inspect kernel messages\:

```
journalctl -k
```



Distinguish a cgroup-local OOM event from system-wide memory exhaustion.

### Scenario 3 — CPUQuota appears ineffective

Check\:

```
systemctl show service-name -p CPUQuotaPerSecUSec
```



Inspect the cgroup\:

```
cpu.max
cpu.stat
```



Possible causes\:

- The service is not running in the expected cgroup.
- The setting was not applied.
- The parent cgroup imposes a different limit.
- The workload does not use enough CPU to reach the quota.
- The system uses an unexpected hierarchy or compatibility mode.

Remember that `CPUWeight` is a relative share, not a hard cap.

### Scenario 4 — A service receives less memory than expected

A child cgroup is constrained by its parent.

Inspect the full cgroup hierarchy and parent limits.

A service configured with\:

```
MemoryMax=2G
```



cannot consume 2 GiB if its parent slice is constrained to 1 GiB.

Check both child and parent cgroup settings.

### Scenario 5 — PAM limits do not affect a systemd service

This is often expected.

`pam_limits.so` applies limits when a PAM session is established.

A system service started by systemd may not create a PAM session.

Use systemd resource controls for the service.

### Scenario 6 — The process limit is correct but thread creation still fails

Linux counts tasks, including threads, for relevant cgroup and resource-limit accounting.

Check\:

```
pids.current
pids.max
```



Also inspect\:

```
cat /proc/PID/status
```



Relevant fields include\:

```
Threads:
```



A process with relatively few process IDs can still have many threads.

### Scenario 7 — I/O throttling does not behave as expected

Check\:

- Whether the `io` controller is available.
- Whether the service is in the expected cgroup.
- Whether the device major/minor number is correct.
- Whether the storage stack supports the requested control.
- Whether the limit is a relative weight or an absolute cap.

Inspect\:

```
io.stat
io.max
io.weight
```



Do not assume that a filesystem path can be used interchangeably with a block device path.

### Scenario 8 — systemd reports a resource-control property but no visible effect

Possible reasons\:

- The property is not supported by the installed systemd version.
- The relevant controller is unavailable.
- The setting is inherited or overridden by a parent.
- The process is not in the expected cgroup.
- The workload is not actually reaching the configured limit.

Inspect the installed manual\:

```
man systemd.resource-control
```



And verify the kernel interface directly.

---

## 15\. Key facts and terminology

| Term | Remember |
|--------|--------|
| `ulimit` | Shell interface for process resource limits |
| `RLIMIT` | Kernel per-process resource-limit interface |
| Soft limit | Current enforced limit |
| Hard limit | Ceiling for an unprivileged process's soft limit |
| `getrlimit()` | Retrieves resource limits |
| `setrlimit()` | Sets resource limits |
| `/etc/security/limits.conf` | PAM limits configuration |
| `pam_limits.so` | Applies limits when a PAM session is opened |
| cgroup | Kernel mechanism for grouping processes and controlling resources |
| cgroup v1 | Legacy multiple-hierarchy model |
| cgroup v2 | Unified hierarchy |
| Controller | Resource-specific cgroup functionality |
| `cpu.weight` | Relative CPU allocation |
| `cpu.max` | CPU bandwidth limit |
| `memory.high` | Memory reclaim/throttling threshold |
| `memory.max` | Hard memory limit |
| `pids.max` | Maximum number of tasks in a cgroup |
| `io.weight` | Relative block I/O weight |
| `io.max` | Block I/O bandwidth/IOPS limits |
| Slice | systemd hierarchical group |
| Service | systemd-managed service process group |
| Scope | systemd-managed group of externally started processes |
| `systemd-cgls` | Displays the cgroup hierarchy |
| `systemd-cgtop` | Displays cgroup resource usage |
| `cgmanager` | Historical cgroup management daemon |
| `libcgroup` | Userspace library and utilities for cgroup management |

---

## 16. Exam-style questions

Try to answer before looking at the explanation.

### Question 1

What is the difference between a soft and a hard resource limit?

A. A soft limit applies only to root; a hard limit applies to all users.

B. A soft limit is the current enforced limit; a hard limit is the ceiling an unprivileged process can raise its soft limit to.

C. A soft limit is permanent; a hard limit is temporary.

D. A hard limit only applies to CPU usage.

??? success "Reveal Answer"
    **Answer: B**

    A process can generally raise its soft limit up to its hard limit, but cannot raise the hard limit without the appropriate privilege.

### Question 2

Which PAM module applies limits configured in `/etc/security/limits.conf`?

A. `pam_unix.so`

B. `pam_limits.so`

C. `pam_env.so`

D. `pam_systemd.so`

??? success "Reveal Answer"
    **Answer: B — pam\_limits.so**

    The module applies resource limits during PAM session establishment.

### Question 3

Which statement about cgroup v2 is correct?

A. It uses separate hierarchies for every controller.

B. It provides a unified hierarchy.

C. It replaces the Linux process model.

D. It only supports CPU accounting.

??? success "Reveal Answer"
    **Answer: B**

    Cgroup v2 provides a unified hierarchy with a consistent interface for resource control.

### Question 4

Which cgroup v2 file controls the maximum number of tasks in a cgroup?

A. `memory.max`

B. `cpu.max`

C. `pids.max`

D. `io.max`

??? success "Reveal Answer"
    **Answer: C — pids.max**

    The PIDs controller limits the number of tasks, including threads, in the cgroup and its descendants.

### Question 5

What does `CPUWeight=200` primarily control?

A. A hard limit of 200% CPU.

B. Relative CPU allocation among competing sibling cgroups.

C. The number of CPU cores available.

D. The maximum CPU temperature.

??? success "Reveal Answer"
    **Answer: B**

    `CPUWeight` is a relative scheduling weight. `CPUQuota` is used for a CPU bandwidth limit.

### Question 6

Which systemd unit type is primarily used to organize services and scopes hierarchically?

A. Service

B. Socket

C. Slice

D. Timer

??? success "Reveal Answer"
    **Answer: C — Slice**

    Slices provide the hierarchy used to group and apply aggregate resource policies to services and scopes.

### Question 7

What is the difference between a systemd service and a scope?

A. A service is always a user process; a scope is always a kernel process.

B. A service is started and supervised by systemd; a scope groups processes started externally.

C. A scope can only control CPU usage.

D. There is no functional difference.

??? success "Reveal Answer"
    **Answer: B**

    A service is managed as a service lifecycle by systemd. A scope groups externally created processes under systemd's resource-management hierarchy.

### Question 8

A service has\:

```
CPUQuota=150%
```



What does this mean?

A. It can use at most 150% of one CPU's capacity.

B. It is restricted to exactly one and a half CPU cores.

C. It can use 150 CPU cores.

D. It receives 150% of every CPU on the host.

??? success "Reveal Answer"
    **Answer: A**

    The quota represents CPU time relative to one CPU. It does not pin the service to particular cores.

### Question 9

Which command displays the cgroup hierarchy?

A. `systemd-cgtop`

B. `systemd-cgls`

C. `ulimit -a`

D. `cgmanager`

??? success "Reveal Answer"
    **Answer: B — systemd-cgls**

    `systemd-cgls` displays the cgroup tree. `systemd-cgtop` provides a dynamic resource-usage view.

### Question 10

Which statement about `MemoryHigh` and `MemoryMax` is correct?

A. Both are identical hard limits.

B. `MemoryHigh` is a reclaim/throttling threshold; `MemoryMax` is a hard limit.

C. `MemoryMax` only limits swap.

D. `MemoryHigh` limits the number of processes.

??? success "Reveal Answer"
    **Answer: B**

    `MemoryHigh` applies memory pressure and reclaim behaviour when exceeded. `MemoryMax` establishes the hard maximum.

    ---

## 17\. Authoritative references

1. **LPI — Official LPIC-3 Security objectives, version 3.0\:** [303-300 exam objectives](https://www.lpi.org/our-certifications/exam-303-objectives/?utm_source=chatgpt.com)
2. **Linux kernel — Control Group v2\:** [Kernel cgroup v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)
3. **systemd — Resource control\:** [systemd.resource-control manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control?utm_source=chatgpt.com)
4. **Linux man-pages — getrlimit/setrlimit\:** [getrlimit(2)](https://man7.org/linux/man-pages/man2/getrlimit.2.html)
5. **Linux-PAM — pam\_limits\:** [pam_limits(8)](https://man7.org/linux/man-pages/man8/pam_limits.8.html)
6. **Linux-PAM — limits.conf\:** [limits.conf(5)](https://man7.org/linux/man-pages/man5/limits.conf.5.html)
7. **systemd — Control group utilities\:** [systemd-cgls](https://www.freedesktop.org/software/systemd/man/latest/systemd-cgls.html) and [systemd-cgtop](https://www.freedesktop.org/software/systemd/man/latest/systemd-cgtop.html)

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

(Completed) **332.3 — Resource Control**

---

**Next: Topic 333 — Access Control**

(Next) **333.1 — Discretionary Access Control (DAC)**

**Practical checkpoint\:** demonstrate the difference between a PAM-applied `nofile` limit and a systemd service's `TasksMax` limit. Then run a transient service with `CPUQuota` and `MemoryMax`, and verify the corresponding cgroup files. The central lesson is that process limits, user-session limits and cgroup limits operate at different scopes; troubleshooting requires identifying which layer actually enforced the restriction.
