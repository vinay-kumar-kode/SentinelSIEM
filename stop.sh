#!/bin/sh
# Stop the SentinelSIEM instance started by start.sh
cd "$(dirname "$0")" || exit 1
if [ -f data/sentinel.pid ]; then
    if kill "$(cat data/sentinel.pid)" 2>/dev/null; then
        echo "SentinelSIEM stopped."
    else
        echo "Not running (stale pid file removed)."
    fi
    rm -f data/sentinel.pid
else
    echo "Not running (no data/sentinel.pid)."
fi
