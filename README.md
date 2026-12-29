# Linux Security Audit (`linux-sec-audit`)

A lightweight, read-only Bash security auditing tool for Linux hosts. Designed for baseline hardening verification and Blue Team triage, it inspects 15 security controls across 9 system domains and exports structured reports with zero third-party dependencies (no `jq`, Python, or external packages required).

## Key Characteristics

- **Strictly Read-Only:** Never modifies system files, permissions, services, or firewall rules.
- **Zero External Dependencies:** Pure Bash with standard Linux utilities (`awk`, `grep`, `find`, `stat`, `ss`), including manual JSON escaping.
- **Graceful Privilege Handling:** Runs as a standard user and logs `WARN` for privileged checks (such as `/etc/shadow`, firewall rules, and auth logs) instead of aborting.
- **Multi-Format Reporting:** Generates a human-readable Markdown report (`report.md`), an executive counter summary (`summary.txt`), and an optional SIEM/script-friendly JSON report (`findings.json`).
- **Automation-Ready Exit Codes:** Returns distinct exit codes (`0`, `1`, `2`) for cron jobs, monitoring pipelines, or CI/CD checks.

## Requirements

- Linux environment with **Bash 4.0+**
- Standard core utilities (`awk`, `grep`, `find`, `stat`, `paste`, `tr`)
- `iproute2` (`ss`) for network socket inspection
- `systemd` (`systemctl`, `journalctl`) or `/var/log/auth.log` for logging checks
- **Root privileges (`sudo`)** recommended for full audit coverage

## Usage

```bash
git clone [https://github.com/nawafyussef/linux-sec-audit.git](https://github.com/nawafyussef/linux-sec-audit.git)
cd linux-sec-audit
chmod +x linux_sec_audit_nawaf_alkheder.sh
```

### Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `-o <dir>` | Destination directory for generated reports | `reports` |
| `--json` | Export findings and summary counters to `findings.json` | Disabled (`false`) |
| `-h`, `--help` | Display usage instructions and exit | — |

### Examples

```bash
# Basic audit as a standard user (outputs to ./reports/)
./linux_sec_audit_nawaf_alkheder.sh

# Full privileged audit with JSON export (recommended)
sudo ./linux_sec_audit_nawaf_alkheder.sh --json

# Custom output directory with JSON export
sudo ./linux_sec_audit_nawaf_alkheder.sh --json -o /tmp/host_audit
```

## Audit Coverage (15 Checks / 9 Modules)

| Domain | ID | Check | Root Required | Max Severity |
| :--- | :--- | :--- | :---: | :---: |
| **System** | `SYS-001` | OS version, kernel release, and execution privileges | No | `INFO` / `LOW` |
| **Accounts** | `USR-001` | Non-root accounts with UID `0` in `/etc/passwd` | No | `CRITICAL` |
| **Accounts** | `USR-002` | Ownership and permissions of `/etc/passwd` and `/etc/shadow` | No | `CRITICAL` |
| **Accounts** | `USR-003` | Accounts with empty password hashes in `/etc/shadow` | Yes | `CRITICAL` |
| **SSH** | `SSH-001` | `PermitRootLogin` directive in `/etc/ssh/sshd_config` | Recommended | `HIGH` |
| **SSH** | `SSH-002` | `PasswordAuthentication` directive in `/etc/ssh/sshd_config` | Recommended | `HIGH` |
| **Network** | `NET-001` | TCP/UDP sockets listening on non-loopback interfaces (`ss -tulnH`) | No | `MED` |
| **Firewall** | `FW-001` | Active host firewall state (`ufw`, `nftables`, or `iptables`) | Yes | `HIGH` |
| **Filesystem** | `FILE-001` | High-risk SUID binaries (GTFOBins subset) in standard binary paths | No | `CRITICAL` |
| **Filesystem** | `FILE-002` | World-writable regular files in `/etc` and system binary paths | No | `HIGH` |
| **Persistence** | `CRON-001` | Ownership (`root`) and write permissions on `/etc/crontab` and `/etc/cron.*` | No | `HIGH` |
| **Kernel** | `KERN-001` | ASLR configuration via `/proc/sys/kernel/randomize_va_space` | No | `HIGH` |
| **Kernel** | `KERN-002` | TCP SYN cookies via `/proc/sys/net/ipv4/tcp_syncookies` | No | `MED` |
| **Logging** | `LOG-001` | Active logging daemon (`systemd-journald` or `rsyslog`) | No | `HIGH` |
| **Logging** | `LOG-002` | Failed SSH login volume over the last 24 hours (`journalctl` / `auth.log`) | Yes | `HIGH` |

## Output Artifacts

Running the script populates the target directory (`reports/` by default) with:

1. **`report.md`** — Full Markdown report listing each finding's ID, title, status (`PASS`, `WARN`, `FAIL`, `INFO`), severity, evidence, and remediation guidance.
2. **`summary.txt`** — Quick counter overview of execution metadata and finding totals.
3. **`findings.json`** *(with `--json`)* — Structured JSON document containing host metadata, a `findings` array, and a `summary` object.

### Sample `summary.txt`

```text
user : root | working on : kali | Wed Dec 30 00:05:12 +03 2026

json : true
out : reports
PASS : 11
INFO : 1
FAIL! : 1
WARN! : 2
HIGH! : 1
CRITICAL! : 0
TOTAL Findings : 15
```

### Sample `findings.json` Entry

```json
{
  "id": "KERN-001",
  "title": "Kernel ASLR (randomize_va_space)",
  "status": "PASS",
  "severity": "HIGH",
  "evidence": "ASLR is fully enabled (kernel.randomize_va_space = 2)",
  "recommendation": "No action needed"
}
```

## Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Audit completed with no `FAIL` findings and no `HIGH`/`CRITICAL` alerts. |
| `1` | Execution or CLI usage error (invalid flags, missing `-o` argument, or unwritable output path). |
| `2` | Audit completed, but at least one `FAIL` finding or `HIGH`/`CRITICAL` (`FAIL`/`WARN`) issue was detected. |

## Known Limitations

- **SSH Drop-In Configs (`SSH-001`, `SSH-002`):** Inspects `/etc/ssh/sshd_config` directly (first-match-wins) and does not parse override files in `/etc/ssh/sshd_config.d/*.conf`. Planned for v1.1 via `sshd -T` when running as root.
- **Containerized Hosts & `iptables` (`FW-001`):** On hosts running Docker or Podman, container-managed `-A` rules in `iptables` may trigger a `PASS` even if the host `INPUT` chain has an `ACCEPT` policy with no host-level filtering.
- **Auth Log Fallback & Multi-Line Events (`LOG-002`):** When `journalctl` is unavailable and the script falls back to `/var/log/auth.log`, the entire log file is scanned rather than strictly the last 24 hours. Additionally, a single failed SSH attempt for an invalid user may generate multiple matching log lines (`Invalid user` + `Failed password`).
- **SUID Scope (`FILE-001`):** Scans standard system binary directories against a curated list of common GTFOBins binaries rather than walking the entire root filesystem.

## Disclaimer

This tool is intended strictly for auditing Linux systems you own or have explicit authorization to assess.

## Author

**Nawaf Al-Khader** — [@nawafyussef](https://github.com/nawafyussef)

