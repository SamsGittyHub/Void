#!/bin/bash
# Runs Tor and the relay side by side; if either stops, the container stops
# and Railway starts it again. Nothing listens on a public interface: Tor
# reaches out to the network, and the relay listens on loopback only.
set -euo pipefail

DATA="${VOID_DATA_DIR:-/data}"
mkdir -p "$DATA/hs" "$DATA/tor"
chmod 700 "$DATA" "$DATA/hs" "$DATA/tor"

cat > /tmp/torrc <<TORRC
SocksPort 0
DataDirectory $DATA/tor
HiddenServiceDir $DATA/hs
HiddenServicePort 9443 127.0.0.1:9443
Log notice stdout
TORRC

tor -f /tmp/torrc &
tor_pid=$!
# void-relayd writes its progress to stderr, which Railway shows as errors:
# send it to stdout. A relay that fails still stops the container below.
void-relayd --listen 127.0.0.1:9443 --state "$DATA/relay.snapshot" 2>&1 &
relay_pid=$!

# The address is the relay's public key, and nothing secret: it goes in the
# log so whoever deploys can put it in the apps.
(
  for _ in $(seq 1 180); do
    if [ -s "$DATA/hs/hostname" ]; then
      echo "Void relay onion address: $(cat "$DATA/hs/hostname")"
      break
    fi
    sleep 1
  done
) &

# Railway stops a deployment with SIGTERM: the relay writes its snapshot
# before it exits.
trap 'kill -TERM "$relay_pid" "$tor_pid" 2>/dev/null; wait "$relay_pid" 2>/dev/null; exit 0' TERM INT

wait -n "$tor_pid" "$relay_pid"
echo "Tor or the relay stopped; stopping the container." >&2
kill -TERM "$relay_pid" "$tor_pid" 2>/dev/null || true
wait "$relay_pid" 2>/dev/null || true
exit 1
