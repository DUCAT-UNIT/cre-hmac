# Ducat BTC/USD publisher on Chainlink CRE

This directory contains the Go files compiled for the mainnet publisher, module
checksums, configuration and reproducible build instructions.

Run `cd releases/mainnet` from the repository root before using the commands
below. Use make, a POSIX shell, a recent Go installation with toolchain
downloads enabled and [CRE CLI v1.43.0](https://github.com/smartcontractkit/cre-cli/releases/tag/v1.43.0).
No login, wallet, signing keys or private environment files are needed.

## Check the active deployment

With Python 3.9+ and Foundry cast installed, run from this directory. You can
substitute your own Ethereum mainnet RPC endpoint.

```sh
python3 verify.py --rpc https://ethereum-rpc.publicnode.com
```

This rebuilds the workflow, checks all three hashes in hashes.json, then compares
the workflow ID, owner, name, tag, DON family and active status with the Ethereum
registry. Omit `--rpc` to check only the local release hashes.

## Check independently

Run both commands from `releases/mainnet`. The checked-in `.env.public` files
select the `mainnet` target and pin Go 1.27.3. Compare the workflow hash with
the first field of getWorkflow, ignoring the 0x prefix. The second field is the
owner and the fourth is the status (0 means active). Confirm the registry and
owner independently before relying on them.

```sh
cre workflow hash ./mainnet --public_key 0x6970d0e3f2bab21c82d670335e180f12d9cd1f84

cast call --rpc-url https://ethereum-rpc.publicnode.com \
  0x4Ac54353FA4Fa961AfcC5ec4B118596d3305E7e5 \
  'getWorkflow(address,string,string)((bytes32,address,uint64,uint8,string,string,string,string,bytes,string))' \
  0x6970d0e3F2bAB21C82d670335E180f12D9Cd1f84 mainnet mainnet
```

The CLI reports the SHA-256 of the Brotli-compressed binary. The raw WASM has
a different digest. Source verification establishes the identity of the registered
workflow. Publication freshness and the validity of individual signed Nostr
events require separate checks. This publisher has no EVM receiver contract.

[Chainlink verification guide](https://docs.chain.link/cre/guides/operations/verifying-workflows-go)

## November 1, 2026 deployment

The live release used Go 1.27.3, CRE SDK v1.19.0 and an externally built
WASM supplied to CRE CLI v1.39.0. Use make and a POSIX shell. For verification
the workflow path points to a custom Makefile that builds from source on every
invocation. The original CLI project pointed to the Go directory and deployed
with `--wasm`. A plain CRE Go build strips symbols,
the build ID and VCS metadata, producing a different binary.

The original `go build -trimpath` recorded the parent console checkout revision
f305d5d254852d1f79adadf2bb7f1eb613d1b6db, Unix time 1793393919 and a modified
working tree. The temporary Git command in `mainnet/build-live.sh` supplies
those two recorded Git responses only for the isolated build. The revision
identifies the parent checkout. The onchain ID is the independent check
that this source reproduces the deployed binary and configuration.

Raw WASM SHA-256 is cf182aa7bfd65e358da0b4421242cf9b73243c268148307f22b46c9213562d87.
The public toolchain pin was reconstructed from the archived binary.
The Vault secret name in the source is a lookup identifier. The signing key
stays in CRE custody and is never needed to build or verify the source.

Expected workflow ID on Ethereum

```text
0x00788746d9efa4d166d9abec0707d43fdfb64f793aa484114132905323e0c506
```

[Deployment transaction](https://etherscan.io/tx/0x70aa676409eccc685d0d623b9eec6d85764c3395b5f084febfb0d0cdb728e11a)
