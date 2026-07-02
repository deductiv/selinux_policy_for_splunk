# SELinux Policy for Splunk

Run Splunk as root securely with SELinux. This policy confines Splunk's
daemon (`splunkd`) and its subprocesses (bundled Python, embedded mongod
for KVStore, etc.) to a restricted SELinux domain (`splunk_t`), preventing
unauthorized writes to most of the file system while allowing full read
access for indexing and search.

[![Test Suite](https://github.com/doksu/selinux_policy_for_splunk/actions/workflows/test.yml/badge.svg)](https://github.com/doksu/selinux_policy_for_splunk/actions/workflows/test.yml)

---

## Features

- **Comprehensive TE rules** — covers modern Splunk (9.x) including:
  - Embedded **mongod** (WiredTiger storage engine, KVStore)
  - Bundled **Python 3.7 / 3.9** runtime
  - **OpenSSL**, **node.js**, and other bundled libraries
  - Unrestricted TCP/UDP networking (confine with iptables, not SELinux)
  - DNS resolution, syslog, MTA (email alerting)
- **RHEL 7 / 8 / 9** support — with correct `DISTRO=` flags per major version
- **systemd** integration — unit file contexts, service status interface
- **RBAC** — optional `splunkadm_r` role for delegated administration
- **Automated installer** — dry-run validation, preview mode, rollback

---

## Quick Start

```bash
# Clone the repository
git clone https://github.com/doksu/selinux_policy_for_splunk.git
cd selinux_policy_for_splunk

# Install dependencies (RHEL 8/9)
dnf install -y make policycoreutils policycoreutils-python-utils \
               checkpolicy selinux-policy-devel

# Run a preflight check (no changes)
./install.sh --dry-run

# Install the policy
./install.sh

# Restart Splunk
systemctl restart Splunkd

# Confirm the domain
ps -eZ | grep splunk
```

---

## Installer

The repository includes an automated installer that handles path detection,
policy compilation, installation, and rollback.

### Usage

```
./install.sh [options]
```

| Option | Description |
|---|---|
| `--dry-run` | Preflight validation — checks prerequisites without making changes |
| `--preview` | Print every command that would be executed, in order, without running them |
| `--verbose` | Show full output from each command |
| `--permissive` | Set `splunk_t` domain permissive after installation |
| `--configure-rbac GROUP` | Configure SELinux RBAC for the named POSIX group |
| `--add-fcontext PATH` | Apply `splunk_rw_t` label to PATH (repeatable) |
| `--splunk-home PATH` | Override Splunk installation directory |
| `-h`, `--help` | Show help message |

### Installation steps

The installer performs these steps in order:

1. **Copy** `splunk.if` to `/usr/share/selinux/devel/include/services/`
2. **Compile** the policy module via `make -f /usr/share/selinux/devel/Makefile`
3. **Install** with `semodule -i splunk.pp`
4. **Apply file context labels**:
   - Static paths from `splunk.fc` (compiled defaults)
   - Dynamic `semanage fcontext` rules for the detected SPLUNK_HOME and SPLUNK_DB paths
   - Auto-discovered volume paths from `splunk btool indexes list volume`
   - Any paths provided via `--add-fcontext`
   - `restorecon -R` on all relevant paths
5. **Configure systemd restorecon drop-in** when `Splunkd.service` exists, so
   file contexts under SPLUNK_HOME are repaired before service start
6. **Optional** post-install steps: permissive mode, RBAC configuration

### Dry-run mode

```bash
./install.sh --dry-run
```

The `--dry-run` flag performs a preflight validation that checks:

- Running as root
- SELinux enabled (enforcing or permissive)
- Required tools present (`semodule`, `semanage`, `make`, `checkmodule`, etc.)
- Policy development Makefile exists
- Policy interface directory is writable
- SPLUNK_HOME and SPLUNK_DB directories exist
- Policy `.te` file passes `checkmodule` syntax check

Each check reports **PASS** or **FAIL**. The installer exits 0 only if all
checks pass. **No system changes are made.**

Unlike a normal install, dry-run and help modes do not require Splunk's bundled
Python; `install.sh` will use `python3` or `python` from `PATH` so it can report
missing SPLUNK_HOME as a failed preflight check.

### Preview mode

```bash
./install.sh --preview
```

Prints every command in execution order without running any of them.
Useful for understanding exactly what the installer will do.

### Rollback

If any step fails, the installer automatically rolls back all changes
in reverse order (LIFO). Undo actions include:

- `semodule -r splunk` — remove the policy module
- `semanage fcontext -d <regex>` — remove each file context rule
- Restore backed-up interface files

### Custom Splunk installation paths

The installer detects SPLUNK_HOME using this priority:

1. `--splunk-home PATH` argument
2. `SPLUNK_HOME` environment variable
3. `/opt/splunk`
4. `/opt/splunkforwarder`

SPLUNK_DB is read from `$SPLUNK_HOME/etc/splunk-launch.conf` and falls back
to `$SPLUNK_HOME/var/lib/splunk`. The installer automatically registers
`semanage fcontext` rules for the detected paths.

### Custom index volumes

If your index data lives on dedicated volumes (NFS mounts, separate disks,
etc.), the installer can discover and label them automatically:

```bash
./install.sh --add-fcontext /data/hot --add-fcontext /mnt/nfs/cold
```

Additionally, the installer runs `splunk btool indexes list volume` to
auto-discover custom volume `path = ...` roots from Splunk's configuration.
Paths that fall under SPLUNK_DB (including expanded forms of `$SPLUNK_DB`)
are filtered out and duplicates are removed automatically.

### RBAC configuration

```bash
./install.sh --configure-rbac splunk_admins
```

This automates the RBAC setup documented in the original README:

- Maps the POSIX group to the `staff_u` SELinux user via `semanage login`
- Extends `staff_u`'s allowed roles to include `splunkadm_r`
- Writes the `staff_u` context transition file
- Creates a sudoers fragment at `/etc/sudoers.d/splunk_rbac`
- Validates the sudoers file with `visudo -c`
- Re-labels home directories with `restorecon -RFv /home`

Members of the group can then administer Splunk with `sudo -i`.

---

## Manual installation (without the installer)

If you prefer to install manually, follow the original instructions:

### Dependencies

```bash
# RHEL 7
yum install -y policycoreutils-python setools-console selinux-policy-devel

# RHEL 8/9
dnf install -y policycoreutils policycoreutils-python-utils \
               checkpolicy selinux-policy-devel setools-console
```

### Compile and install

```bash
# Copy the interface file
cp splunk.if /usr/share/selinux/devel/include/services/

# Compile (RHEL 7)
make -f /usr/share/selinux/devel/Makefile DISTRO=rhel7

# Compile (RHEL 8/9)
make -f /usr/share/selinux/devel/Makefile

# Install the module
semodule -i splunk.pp

# Set permissive while testing
semanage permissive -a splunk_t

# Apply file context labels
restorecon -R /opt/splunk
restorecon /etc/rc.d/init.d/splunk  # RHEL 7 only

# Restart Splunk
# RHEL 7: /etc/init.d/splunk restart
# RHEL 8/9: systemctl restart Splunkd
```

---

## Policy details

### Types

| Type | Purpose |
|---|---|
| `splunk_t` | Main daemon domain (splunkd, python, mongod, etc.) |
| `splunk_exec_t` | Executable files under `$SPLUNK_HOME/bin/` |
| `splunk_initrc_exec_t` | SysV init script (`/etc/rc.d/init.d/splunk`) |
| `splunk_tmp_t` | Temporary files |
| `splunk_rw_t` | Read-write data (index buckets, KVStore, logs) |
| `splunkadm_t` | Splunk admin user type |
| `splunkadm_r` | Splunk admin role |

### Capabilities granted to `splunk_t`

- `sys_resource`, `dac_override`, `sys_ptrace`, `kill`
- `sys_nice`, `fowner`, `chown` — mongod 4.0+/WiredTiger
- `capability2 block_suspend` — prevent system sleep during indexing

### Network

The policy allows unrestricted TCP and UDP on all ports. Splunk's network
communication should be confined with `iptables` / `firewalld`, not SELinux,
as Splunk uses a wide and dynamic range of ports for distributed search,
forwarding, and replication.

### File access

- **Write**: restricted to `splunk_rw_t`, `splunk_tmp_t`, `tmp_t` (sockets)
- **Read**: virtually all file types on the system (indexing requirement)
- **Execute**: all binaries and shell scripts

### NFS shares

Mount NFS index volumes in `/etc/fstab` with the SELinux context argument:

```
context="system_u:object_r:splunk_rw_t:s0"
```

Or use the installer's `--add-fcontext` flag.

---

## Confirming the policy is active

```bash
# Verify the module is loaded
semodule -l | grep splunk

# Verify the splunkd process is running in the splunk_t domain
ps -eZ | grep splunk

# Check for denials (before moving to enforcing mode)
ausearch -m avc -ts recent | grep splunk
```

---

## Testing

```bash
# Run the full test suite
./test.sh
```

The test suite uses only Python's standard library `unittest` and
`unittest.mock` — no third-party dependencies required.

```
python3 -m unittest discover -s tests/ -t . -v
```

---

## Role-based Access Controls (RBAC)

For delegated administration in a PaaS environment, use the RBAC feature:

```bash
# If you have a POSIX group called splunk_admins
./install.sh --configure-rbac splunk_admins
```

Alternatively, the manual RBAC steps are documented in the
[original RBAC section](#manual-rbac-configuration).

### Manual RBAC configuration

```bash
semanage login -a -s staff_u %splunk_admins
semanage user -m -r "s0" -R "staff_r splunkadm_r system_r" staff_u
restorecon -RFv /home
```

Create `/etc/selinux/targeted/contexts/users/staff_u`:

```
system_r:local_login_t:s0 staff_r:staff_t:s0 sysadm_r:sysadm_t:s0
system_r:remote_login_t:s0 staff_r:staff_t:s0
system_r:sshd_t:s0 staff_r:staff_t:s0 sysadm_r:sysadm_t:s0
system_r:crond_t:s0 staff_r:staff_t:s0
system_r:xdm_t:s0 staff_r:staff_t:s0
staff_r:staff_su_t:s0 staff_r:staff_t:s0
staff_r:staff_sudo_t:s0 staff_r:staff_t:s0 splunkadm_r:splunkadm_t:s0
system_r:initrc_su_t:s0 staff_r:staff_t:s0
staff_r:staff_t:s0 staff_r:staff_t:s0
sysadm_r:sysadm_su_t:s0 sysadm_r:sysadm_t:s0
sysadm_r:sysadm_sudo_t:s0 sysadm_r:sysadm_t:s0
```

```bash
echo 'splunkadm_r:splunkadm_t' >> /etc/selinux/targeted/contexts/default_type
echo '%splunk_admins ALL=(ALL) TYPE=splunkadm_t ROLE=splunkadm_r ALL' > /etc/sudoers.d/splunk_rbac
```

Splunk administrators can then simply run `sudo -i` and administer Splunk.

---

## Contributing

Found a denied access vector? Open an issue or pull request with the
AVC denial from `/var/log/audit/audit.log`.

---

## License

MIT — see [`LICENSE`](LICENSE).

---

## See also

- [Linux Auditd app for Splunk](https://splunkbase.splunk.com/app/2642/) —
  better understand SELinux audit events in Splunk
