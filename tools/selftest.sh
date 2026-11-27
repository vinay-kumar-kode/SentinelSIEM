#!/bin/sh
# ---------------------------------------------------------------------------
# SentinelSIEM self-test: runs a few SAFE commands against this machine only
# (127.0.0.1) so you can watch alerts appear on the dashboard.
#
#   sudo sh tools/selftest.sh
#
# Nothing is installed, no system file is changed, nothing leaves the host.
# ---------------------------------------------------------------------------
step() { printf '\n\033[1;34m[*] %s\033[0m\n' "$1"; sleep 2; }

if command -v nmap >/dev/null 2>&1; then
    step "nmap TCP scan of localhost       -> PROC-001 (high) + NET-001 port scan (high)"
    nmap -T4 -p 1-1000 127.0.0.1 >/dev/null
    step "nmap aggressive scan              -> PROC-002 (critical) + NET-003 stealth probes"
    nmap -T4 -A -p 22,80,8000 127.0.0.1 >/dev/null 2>&1
    step "nmap ping sweep                   -> PROC-003 (medium)"
    nmap -sn 127.0.0.1 >/dev/null
else
    echo "nmap not installed - skipping scans (sudo apt install nmap)"
fi

if command -v nc >/dev/null 2>&1; then
    step "netcat listener on 4444           -> PROC-012 (medium)"
    (nc -l -p 4444 >/dev/null 2>&1 || nc -l 4444 >/dev/null 2>&1) &
    NCPID=$!
    sleep 2
    kill $NCPID 2>/dev/null
fi

step "python web server (tool staging)   -> PROC-028 (low)"
python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1 &
PYPID=$!
sleep 2
kill $PYPID 2>/dev/null

step "read /etc/shadow                   -> PROC-021 (high)"
cat /etc/shadow >/dev/null 2>&1

step "timestomp a temp file              -> PROC-023 (medium)"
TMPF=$(mktemp)
touch -d "2001-01-01 00:00" "$TMPF"
rm -f "$TMPF"

printf '\n\033[1;32m[+] done - open the dashboard: Overview and Threat Hunting show the new alerts.\033[0m\n'
