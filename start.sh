#!/bin/sh
# Start SentinelSIEM in the background.  Extra arguments go to "sentinel.py run".
#   sudo sh start.sh                      # dashboard + every detector (recommended)
#   sudo sh start.sh --sniff eth0         # network sensor on eth0 only
cd "$(dirname "$0")" || exit 1
mkdir -p data

if ! python3 -c "import flask" 2>/dev/null; then
    echo "Flask is missing. Install it with:   sudo apt install -y python3-flask python3-scapy"
    exit 1
fi
if ! python3 -c "import scapy" 2>/dev/null; then
    echo "Note: scapy is missing, the network sensor will be off.  sudo apt install -y python3-scapy"
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "Note: not running as root - the network sensor is off and the process monitor polls /proc."
    echo "      For full detection use:  sudo sh start.sh"
fi

if [ -f data/sentinel.pid ] && kill -0 "$(cat data/sentinel.pid)" 2>/dev/null; then
    echo "SentinelSIEM is already running (pid $(cat data/sentinel.pid)). Stop it first: sudo sh stop.sh"
    exit 1
fi

nohup python3 -u sentinel.py run "$@" > data/sentinel.log 2>&1 &
echo $! > data/sentinel.pid
# wait (max 40 s) until the banner is printed: all detectors are listening by then
i=0
while [ $i -lt 40 ] && kill -0 "$(cat data/sentinel.pid)" 2>/dev/null && ! grep -q "Try it" data/sentinel.log; do
    sleep 1; i=$((i + 1))
done
if kill -0 "$(cat data/sentinel.pid)" 2>/dev/null; then
    grep -v -E "^[0-9]{2}:[0-9]{2}:[0-9]{2} " data/sentinel.log | sed -n '1,24p'
    echo "  Running in the background (pid $(cat data/sentinel.pid))."
    echo "  Live alerts in the terminal:  tail -f data/sentinel.log      Stop:  sudo sh stop.sh"
else
    echo "SentinelSIEM failed to start:"
    cat data/sentinel.log
    rm -f data/sentinel.pid
    exit 1
fi
