# Linux Server Security Hardening & Audit

A hands-on Linux security project focused on server administration, SSH hardening, firewall configuration, Bash automation, and security auditing.

## Project Overview

This project demonstrates practical Linux system administration and security-hardening techniques using an Ubuntu Server virtual machine.

The goal was to configure a more secure remote administration environment and develop a Bash script that automatically evaluates important system security settings and generates timestamped audit reports.

## Environment

- **Operating System:** Ubuntu Server 26.04.1 LTS
- **Architecture:** ARM64 (aarch64)
- **Virtualisation:** UTM
- **Host Machine:** macOS, Apple Silicon
- **Shell:** Bash
- **Firewall:** UFW
- **Remote Administration:** OpenSSH
- **Version Control:** Git

## Security Implementations

### 1. SSH Hardening

Configured OpenSSH to reduce exposure to common authentication risks.

- Disabled direct root login.
- Enabled public-key authentication.
- Disabled password-based authentication.
- Disabled keyboard-interactive authentication.
- Generated a dedicated Ed25519 SSH key pair.
- Verified remote login using key-based authentication.

### 2. Firewall Configuration

Configured UFW with restrictive inbound access.

- Enabled the firewall.
- Set the default incoming policy to deny.
- Allowed outgoing traffic.
- Restricted SSH access to the UTM host-side address `192.168.64.1`.
- Removed unrestricted IPv4 and IPv6 SSH firewall rules.
- Enabled low-level firewall logging.

### 3. Automated Bash Security Audit

Developed `scripts/security_audit.sh` to inspect important Linux security settings and generate timestamped reports.

The script checks:

1. System information and operating system.
2. Available package updates.
3. Firewall status, default incoming policy, and SSH access restrictions.
4. Effective OpenSSH security configuration.
5. Listening TCP and UDP network services.
6. Accounts with UID 0.
7. Interactive user login shells.
8. World-writable directories in selected system paths.
9. Failed password authentication entries in the available authentication log.
10. Overall audit summary and results.

Audit reports are automatically saved in the `reports/` directory.

## Validation Results

Latest successful audit:

| Metric | Result |
|---|---:|
| Passed checks | 11 |
| Warnings | 0 |
| Failed checks | 0 |

**Latest report:** `security_audit_20261203_062003.txt`

These results indicate that all configured checks passed in the tested lab environment. They do not constitute a complete vulnerability assessment or guarantee that the server is free of vulnerabilities.

## Project Structure

```text
linux-server-security-audit/
├── scripts/
│   └── security_audit.sh
├── reports/
│   └── security_audit_YYYYMMDD_HHMMSS.txt
└── README.md
```

## How to Run

Clone the repository:

```bash
git clone https://github.com/Asithmk/linux-server-security-audit.git
cd linux-server-security-audit
```

Make the script executable:

```bash
chmod +x scripts/security_audit.sh
```

Check Bash syntax:

```bash
bash -n scripts/security_audit.sh
```

Run the audit:

```bash
./scripts/security_audit.sh
```

Some checks use `sudo` to inspect privileged system configuration and logs. The script may request your Linux account password.

## Technical Skills Demonstrated

- Linux system administration
- Ubuntu Server configuration
- Bash scripting and automation
- SSH authentication and hardening
- UFW firewall configuration
- Network socket inspection
- Linux user and privilege auditing
- Security configuration validation
- Log inspection
- Technical documentation

## Scope and Limitations

This is an independent educational lab project conducted in a local UTM virtual machine.

- The SSH firewall source address is specific to the UTM virtual network and should not be copied directly into another environment.
- The SSH service listens on IPv4 and IPv6 interfaces; inbound access is restricted by UFW.
- The world-writable directory check covers `/home`, `/etc`, and `/var`, not the entire filesystem.
- Authentication analysis uses available entries in `/var/log/auth.log`.
- Package-update checks identify available APT updates; they do not independently classify security-only updates.
- The audit is a configuration assessment, not a penetration test or comprehensive vulnerability scanner.

## Author

**Asith MK**

B.Sc. Information Engineering  
Technical University of Munich (TUM)

GitHub: [@Asithmk](https://github.com/Asithmk)
