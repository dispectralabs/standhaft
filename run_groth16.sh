#!/usr/bin/env bash
# groth16 run + log + memory monitoring
set -u
export PATH="/root/.cargo/bin:/root/.sp1/bin:/root/.foundry/bin:/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
cd "$(dirname "$0")/host"
echo "=== RAM before ==="
free -h | sed -n '2p'
echo "=== RUN START: $(date) ==="
cargo run --release --bin groth16 > /tmp/groth16_run.log 2>&1
echo "exit code: $?"
echo "=== LOG TAIL ==="
tail -15 /tmp/groth16_run.log
echo "=== RAM after ==="
free -h | sed -n '2p'
