#!/bin/sh
# ---------------------------------------------------------------------------
# SentinelSIEM log forwarder for Metasploitable 2 (or any Linux with syslog)
#
#   sudo sh forward_logs.sh <SIEM_IP>
#
# 1. Adds "*.*  @SIEM_IP" to /etc/syslog.conf (or an rsyslog drop-in), so
#    auth.log, sshd, su, sudo, ... are forwarded over UDP 514.
# 2. Follows Apache (DVWA), vsftpd and Samba log FILES and pipes every new
#    line into syslog with a tag, so they are forwarded too.
# Stop:  sudo sh forward_logs.sh stop
# ---------------------------------------------------------------------------
PIDFILE=/tmp/sentinelsiem_forwarder.pids

if [ "$1" = "stop" ]; then
    [ -f $PIDFILE ] && kill $(cat $PIDFILE) 2>/dev/null
    pkill -f "tail -n0 -F /var/log" 2>/dev/null
    rm -f $PIDFILE
    echo "forwarders stopped"
    exit 0
fi

SIEM="$1"
if [ -z "$SIEM" ]; then
    echo "usage: sudo sh $0 <SIEM_IP>      |   sudo sh $0 stop"
    exit 1
fi

# --- 1. syslog forwarding ----------------------------------------------------
if [ -f /etc/syslog.conf ]; then
    CONF=/etc/syslog.conf
    grep -q "@$SIEM" $CONF || printf '*.*\t\t\t\t@%s\n' "$SIEM" >> $CONF
    /etc/init.d/sysklogd restart >/dev/null 2>&1 || /etc/init.d/syslog restart >/dev/null 2>&1
    echo "[+] sysklogd now forwards to $SIEM:514/udp"
elif [ -d /etc/rsyslog.d ]; then
    echo "*.* @$SIEM:514" > /etc/rsyslog.d/90-sentinelsiem.conf
    (systemctl restart rsyslog || service rsyslog restart) >/dev/null 2>&1
    echo "[+] rsyslog now forwards to $SIEM:514/udp"
fi

# --- 2. follow application log files ----------------------------------------
follow() {   # follow <file> <tag>
    if [ -f "$1" ]; then
        nohup sh -c "tail -n0 -F '$1' 2>/dev/null | logger -t '$2' -p local6.info" >/dev/null 2>&1 &
        echo $! >> $PIDFILE
        echo "[+] forwarding $1  (tag $2)"
    fi
}
rm -f $PIDFILE
follow /var/log/apache2/access.log apache_access
follow /var/log/apache2/error.log  apache_error
follow /var/log/httpd/access_log   apache_access
follow /var/log/vsftpd.log         vsftpd_log
follow /var/log/samba/log.smbd     samba_log

logger -p auth.info "sentinelsiem: forwarder installed on $(hostname)"
echo "[+] done - check the SentinelSIEM Discover page for 'forwarder installed'"
