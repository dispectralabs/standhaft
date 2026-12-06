# standhaft :  post-quantum vault engine

**The safe whose lock is never on-chain.**

ERC-4337 / EIP-7702-era smart accounts secured by NIST post-quantum
signatures (ML-DSA-44, FIPS 204) instead of ECDSA :  quantum computers
cannot derive the signing key, even from exposed material.

## Architecture

```
          Ahmet's device                       relay (anyone)
  ┌──────────────────────────┐
  │ PQ key (never leaves)    │   sign      ┌──────────┐  proof   ┌──────────┐
  │ ML-DSA-44 (FIPS 204)     │ ──────────► │ prover / │ ───────► │ EntryPoint│
  └──────────────────────────┘             │  CLI     │          │  v0.8    │
                                           └──────────┘          └────┬─────┘
                                                                       │ validateUserOp
                                                                       ▼
                                             ┌─────────────────────────────────┐
                                             │ StandhaftAccount / Vault        │
                                             │ stores: keccak256(PQ pubkey)    │
                                             │ checks: IVaultVerifier proof    │
                                             │ moves:  funds → target          │
                                             └─────────────────────────────────┘
```

- The chain only ever sees `keccak256(PQ_public_key)` (commitment) plus a proof.
- No admin, no upgrade, no owner key: **only a valid PQ proof moves funds**.
- Relaying is permissionless :  proof, not caller, is the authorization.

## Components

| Path | What |
|---|---|
| `src/engine/Vault.sol` | Direct-mode safe: commitment + nonce + execute/executeBatch |
| `src/engine/VaultFactory.sol` | CREATE2 counterfactual vaults |
| `src/ep/StandhaftAccount.sol` | ERC-4337 v0.8 account (`validateUserOp` → proof) |
| `src/ep/PaymasterSkeleton.sol` | Gas sponsorship skeleton (cap enforced; policy TODO) |
| `src/verifier/MldsaVerifier.sol` | ML-DSA-44 adapter (Skale FIPS 204 core, ACVP-tested :  core itself UNAUDITED) |
| `src/verifier/ZKVerifier.sol` | Zero-disclosure path: SP1 zkVM proof verifier (vkey-pinned) |
| `src/verifier/MockVerifier.sol` | Fast test double |
| `guest/` + `host/` | SP1 zkVM guest (ML-DSA verify) + prover CLI (execute/core/groth16) |
| `crypto/cli/` | Rust CLI: `keygen` / `sign` / `verify` (RustCrypto ml-dsa) |

## Run tests

```bash
forge test            # 124 tests: unit + e2e + fuzz + invariants + audit suites
forge test --match-test test_real_rust_signature_verifies_onchain -vv
                      # cross-language: Rust-signed → Solidity-verified
cargo test --manifest-path crypto/Cargo.toml   # 6 tests: FIPS 204 semantics
```

## Generate a key & signature (CLI)

```bash
cargo run --manifest-path crypto/Cargo.toml -- keygen > keys.json
cargo run --manifest-path crypto/Cargo.toml -- \
  sign --secret-key <seed-hex> --message <msgHash-hex> > sig.json
```

## Deploy

```bash
forge script script/Deploy.s.sol --broadcast --rpc-url $RPC
```

## Live on Sepolia

A real transfer settled by an ML-DSA-44 signature, verified fully on-chain:
0.001 ETH moved from the vault `0xA01c0Bd00214B534104D4388eD20ee481F142968` by a PQ signature alone.

- tx: <https://sepolia.etherscan.io/tx/0x5718f7512f494c6fb694a6be0869ce2fc7920b4a54c551aa28ec4b480584ea98>

All four contracts verified on Etherscan:

| Contract | Address |
|---|---|
| MLDSAVerifier (NIST FIPS 204 core, ACVP-tested, by Skale Networks) | [`0x14f178C3d669ffF5AEA04Bf28dc5D359B65c4339`](https://sepolia.etherscan.io/address/0x14f178C3d669ffF5AEA04Bf28dc5D359B65c4339) |
| MldsaVerifier (adapter) | [`0x1333d06d7614BEB31cFfEadBEA1E23749eE27FD9`](https://sepolia.etherscan.io/address/0x1333d06d7614BEB31cFfEadBEA1E23749eE27FD9) |
| VaultFactory (CREATE2) | [`0x6036985fD01602D7DdD411964dc0d962781700dd`](https://sepolia.etherscan.io/address/0x6036985fD01602D7DdD411964dc0d962781700dd) |
| Vault | [`0xA01c0Bd00214B534104D4388eD20ee481F142968`](https://sepolia.etherscan.io/address/0xA01c0Bd00214B534104D4388eD20ee481F142968) |

## Docs

- `docs/engine-architecture.md` :  full flow, message preimages, ZK roadmap
- `docs/KNOWN_ISSUES.md` :  honest list of what is missing before audit/mainnet

## Status

124 forge + 27 cargo tests green (incl. 2 independent audit suites) · **unaudited :  no mainnet value yet**
