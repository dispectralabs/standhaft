#!/usr/bin/env bash
# SP1/Foundry setup inside WSL Ubuntu (run as root)
# Installs: SP1 toolchain (cargo-prove + RISC-V) and Foundry (anvil)
set -uo pipefail

export PATH="/root/.cargo/bin:/root/.sp1/bin:/root/.foundry/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

echo "=== 0. Rust status ==="
cargo --version || exit 1

echo "=== 1. running SP1 installer ==="
curl -L https://sp1.succinct.xyz/sp1up | bash
SP1_EXIT=$?
echo "sp1up exit: $SP1_EXIT"

echo "=== 2. cargo-prove verification ==="
/root/.sp1/bin/cargo-prove --version || echo "CARGO_PROVE_MISSING"

echo "=== 3. Foundry install ==="
curl -L https://foundry.paradigm.xyz | bash
/root/.foundry/bin/foundryup
anvil --version | head -1 || echo "ANVIL_MISSING"

echo "=== DONE ==="
