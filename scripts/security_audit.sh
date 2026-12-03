#!/usr/bin/env bash
#
# Linux Server Security Audit
# Project: Linux Server Security Hardening & Audit
# Purpose: Automated security configuration assessment
# Environment: Ubuntu Server

set -uo pipefail

PROJECT_DIR="$HOME/linux-server-security-audit"
REPORT_DIR="$PROJECT_DIR/reports"
TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
REPORT_FILE="$REPORT_DIR/security_audit_${TIMESTAMP}.txt"

mkdir -p "$REPORT_DIR"

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

log() {
    printf '%s\n' "$1" | tee -a "$REPORT_FILE"
}

section() {
    log ""
    log "============================================================"
    log "$1"
    log "============================================================"
}

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    log "[PASS] $1"
}

warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    log "[WARN] $1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    log "[FAIL] $1"
}

check_command() {
    command -v "$1" >/dev/null 2>&1
}

log "LINUX SERVER SECURITY AUDIT"
log "Generated: $(date)"
log "Hostname: $(hostname)"
log "Report: $REPORT_FILE"

# ------------------------------------------------------------
# 1. SYSTEM INFORMATION
# ------------------------------------------------------------

section "1. SYSTEM INFORMATION"

log "Hostname: $(hostname)"
log "Operating system:"

if check_command lsb_release; then
    lsb_release -ds | tee -a "$REPORT_FILE"
else
    log "lsb_release unavailable"
fi

log "Kernel: $(uname -r)"
log "Architecture: $(uname -m)"
log "Uptime: $(uptime -p 2>/dev/null || uptime)"

# ------------------------------------------------------------
# 2. SYSTEM UPDATES
# ------------------------------------------------------------

section "2. SYSTEM UPDATES"

if check_command apt; then
    UPDATES=$(apt list --upgradable 2>/dev/null | tail -n +2 | wc -l)
    UPDATES=$(echo "$UPDATES" | tr -d ' ')

    log "Packages with available updates: $UPDATES"

    if [[ "$UPDATES" -eq 0 ]]; then
        pass "No available package updates detected"
    else
        warn "$UPDATES package updates are available"
    fi
else
    warn "APT package manager not found"
fi

# ------------------------------------------------------------
# 3. FIREWALL CONFIGURATION
# ------------------------------------------------------------

section "3. FIREWALL CONFIGURATION"

EXPECTED_SSH_SOURCE="192.168.64.1"

if check_command ufw; then

    UFW_OUTPUT=$(sudo ufw status verbose 2>&1)
    UFW_STATUS=$(printf '%s\n' "$UFW_OUTPUT" | head -n 1)

    log "UFW status: $UFW_STATUS"

    if [[ "$UFW_STATUS" == "Status: active" ]]; then
        pass "UFW firewall is active"
    else
        fail "UFW firewall is not active"
    fi

    log ""
    log "Firewall configuration:"
    printf '%s\n' "$UFW_OUTPUT" | tee -a "$REPORT_FILE"

    # Check default incoming policy
    if printf '%s\n' "$UFW_OUTPUT" |
        grep -Eq '^Default: deny \(incoming\)'; then
        pass "Default incoming traffic policy is deny"
    else
        fail "Default incoming traffic policy is not deny"
    fi

    # Identify all SSH-related firewall rules
    SSH_RULES=$(printf '%s\n' "$UFW_OUTPUT" |
        awk '$1 == "22/tcp" || $1 == "OpenSSH" || $1 == "22"')

    SSH_RULE_COUNT=$(printf '%s\n' "$SSH_RULES" |
        sed '/^[[:space:]]*$/d' | wc -l | tr -d ' ')

    log ""
    log "SSH firewall rules detected:"
    if [[ -n "$SSH_RULES" ]]; then
        printf '%s\n' "$SSH_RULES" | tee -a "$REPORT_FILE"
    else
        log "No SSH firewall rules detected"
    fi

    # Require exactly one SSH rule, allowing access only
    # from the configured UTM host-side address.
    if [[ "$SSH_RULE_COUNT" -eq 1 ]] &&
        printf '%s\n' "$SSH_RULES" |
        awk -v expected="$EXPECTED_SSH_SOURCE" '
            $2 == "ALLOW" && $3 == "IN" && $4 == expected {
                valid = 1
            }
            END {
                exit(valid ? 0 : 1)
            }
        '; then

        pass "SSH access is restricted to $EXPECTED_SSH_SOURCE"
    else
        fail "SSH firewall rules are missing, unrestricted, or unexpected"
    fi

else
    fail "UFW is not installed"
fi

# ------------------------------------------------------------
# 4. SSH SECURITY CONFIGURATION
# ------------------------------------------------------------

section "4. SSH SECURITY CONFIGURATION"

if check_command sshd; then

    SSH_CONFIG=$(sudo sshd -T 2>/dev/null)

    if [[ -n "$SSH_CONFIG" ]]; then

        check_ssh_setting() {
            local setting="$1"
            local expected="$2"
            local actual

            actual=$(printf '%s\n' "$SSH_CONFIG" |
                awk -v key="$setting" '
                    $1 == key {
                        $1 = ""
                        sub(/^ /, "")
                        print
                        exit
                    }
                ')

            if [[ "$actual" == "$expected" ]]; then
                pass "$setting is $expected"
            else
                fail "$setting is '$actual' (expected '$expected')"
            fi
        }

        check_ssh_setting "permitrootlogin" "no"
        check_ssh_setting "pubkeyauthentication" "yes"
        check_ssh_setting "passwordauthentication" "no"
        check_ssh_setting "kbdinteractiveauthentication" "no"

    else
        fail "Could not retrieve effective SSH configuration"
    fi

else
    warn "OpenSSH server configuration utility not found"
fi

# ------------------------------------------------------------
# 5. NETWORK LISTENING SERVICES
# ------------------------------------------------------------

section "5. NETWORK LISTENING SERVICES"

if check_command ss; then
    log "Listening TCP and UDP sockets:"
    sudo ss -tulpn 2>&1 | tee -a "$REPORT_FILE"
else
    warn "Network socket inspection utility ss not found"
fi

# ------------------------------------------------------------
# 6. PRIVILEGED USER ACCOUNTS
# ------------------------------------------------------------

section "6. PRIVILEGED USER ACCOUNTS"

log "Accounts with UID 0:"

UID_ZERO=$(awk -F: '$3 == 0 {print $1}' /etc/passwd)

printf '%s\n' "$UID_ZERO" | tee -a "$REPORT_FILE"

UID_ZERO_COUNT=$(printf '%s\n' "$UID_ZERO" |
    sed '/^$/d' | wc -l | tr -d ' ')

if [[ "$UID_ZERO_COUNT" -eq 1 && "$UID_ZERO" == "root" ]]; then
    pass "Only the root account has UID 0"
else
    fail "Unexpected additional or missing UID 0 accounts detected"
fi

# ------------------------------------------------------------
# 7. USER LOGIN SHELLS
# ------------------------------------------------------------

section "7. USER LOGIN SHELLS"

log "Accounts with interactive login shells:"

awk -F: '
    $7 ~ /(bash|sh|zsh)$/ {
        printf "%-20s UID=%-8s SHELL=%s\n", $1, $3, $7
    }
' /etc/passwd | tee -a "$REPORT_FILE"

# ------------------------------------------------------------
# 8. WORLD-WRITABLE DIRECTORIES
# ------------------------------------------------------------

section "8. WORLD-WRITABLE DIRECTORIES"

log "Checking common writable locations for world-writable directories..."

WORLD_WRITABLE=$(find /home /etc /var \
    -xdev -type d -perm -0002 \
    ! -perm -1000 -print 2>/dev/null)

if [[ -z "$WORLD_WRITABLE" ]]; then
    pass "No world-writable directories without sticky bit found in scanned paths"
else
    warn "Review the following world-writable directories:"
    printf '%s\n' "$WORLD_WRITABLE" | tee -a "$REPORT_FILE"
fi

# ------------------------------------------------------------
# 9. FAILED AUTHENTICATION ATTEMPTS
# ------------------------------------------------------------

section "9. FAILED AUTHENTICATION ATTEMPTS"

if [[ -r /var/log/auth.log ]]; then

    FAILED_LOGINS=$(grep -i "Failed password" /var/log/auth.log |
        tail -n 10 || true)

    if [[ -n "$FAILED_LOGINS" ]]; then
        warn "Recent failed SSH/password authentication entries:"
        printf '%s\n' "$FAILED_LOGINS" | tee -a "$REPORT_FILE"
    else
        pass "No failed password entries found in the available authentication log"
    fi

else
    warn "Authentication log unavailable or unreadable"
fi

# ------------------------------------------------------------
# 10. AUDIT SUMMARY
# ------------------------------------------------------------

section "10. AUDIT SUMMARY"

log "Audit completed: $(date)"
log "Passed checks: $PASS_COUNT"
log "Warnings: $WARN_COUNT"
log "Failed checks: $FAIL_COUNT"

log ""
log "Full report saved to:"
log "$REPORT_FILE"

printf "\nAudit finished.\n"
printf "PASS: %s | WARN: %s | FAIL: %s\n" \
    "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT"
printf "Report: %s\n" "$REPORT_FILE"

