# merkle-claims-check

Checks synthetic Merkle claim trees and proofs offline.

[![Checks](https://github.com/bde-labs/merkle-claims-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/merkle-claims-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Dependencies](https://img.shields.io/badge/dependencies-zero-green) ![License](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

Run these commands from a clone of this repository to use its sample:

```sh
uvx --from git+https://github.com/bde-labs/merkle-claims-check merkle-claims-check samples/valid-oz.json
pipx install git+https://github.com/bde-labs/merkle-claims-check
merkle-claims-check samples/valid-oz.json
python3 -B -m merkle_claims_check samples/valid-oz.json
```

Example output includes:

```text
files: 1, errors: 0, warnings: 0
```

An offline engineering demo that audits made-up Merkle claim trees: the allowlists and token-distribution lists that are published as one 32-byte root plus a JSON file of entries and proofs. It reads files and writes nothing.

**This is a demo on made-up addresses and amounts. It is not financial or security advice and not an audit of any deployed contract. No token or project is endorsed.** The forgery demo works only on the given synthetic tree. Multiproofs are not supported.

## Run it

```
python3 -B -m merkle_claims_check [--json] FILE...
bash check
```

Each file is UTF-8 JSON of at most 500,000 bytes with a `kind`:
- `oz-standard-v1`: an OpenZeppelin StandardMerkleTree dump (`dump` with `format`, `leafEncoding`, `tree`, `values`), plus `expected_root`, `stated_total`, `fields` (which value positions hold `account`, `amount` and optional `index`) and `proofs`. Leaf = keccak256(keccak256(abi.encode(values))).
- `oz-simple-single`: the same, with `leaf_types` and single-hashed leaves keccak256(abi.encode(values)).
- `uniswap-claims`: `merkleRoot`, `tokenTotal` (hex or decimal) and `claims` (address to `index`, `amount`, `proof`). Leaf = keccak256(abi.encodePacked(uint256 index, address account, uint256 amount)), 84 bytes.

Supported ABI types: `address`, `uint256`, `bool`, `bytes32` (static 32-byte words). Node hash everywhere is keccak256 of the two children sorted and concatenated. Output is one line per finding, then a `summary` line per file and a totals line; `--json` prints one JSON object. Exit 1 if any `error`, else 0; exit 2 with an `error:` line on stderr for invalid input.

## What it checks

- **root**: a Keccak-256 self-test at start-up (Python's `sha3_256` is a different hash, so Keccak is implemented here). OpenZeppelin dumps: every leaf sits at its `treeIndex`, every internal node is the hash of its children, and `tree[0]` equals `expected_root`. Uniswap files: the rebuilt root (sort, drop duplicates, pair left to right, promote an unpaired last node) must equal `merkleRoot`; if the OpenZeppelin shape would match instead, the message says the tree shape is wrong.
- **proofs**: each proof is folded with the sorted-pair hash and must reach the root. Every Uniswap claim must have a proof.
- **allocation**: repeated JSON keys, accounts (case-insensitive), indices or leaves are errors, as are amounts of 0 or less and a sum that differs from the stated total. Indices that are not exactly 0 to n-1 are a warning. Each claim gets an `info` with its position in the on-chain claimed bitmap: word = index >> 8, bit = index & 255.
- **leaf-scheme**: single-hashed 64-byte leaves let two internal nodes be presented as a fake claim (OpenZeppelin issue 3091). When both words are `uint256` or `bytes32` the tool builds the forged value from nodes 3 and 4 with the proof [node 2] (or nodes 1 and 2 with empty proof [] on a two-leaf tree) and reports an `error`; with an `address` or `bool` word it stays a `warning`. Double-hashed trees and 84-byte Uniswap leaves give no finding.

Credits: the algorithms are described from the MIT-licensed OpenZeppelin merkle-tree (https://github.com/OpenZeppelin/merkle-tree) and contracts (`MerkleProof.sol`, `BitMaps.sol`); no code is copied. The Uniswap merkle-distributor (GPL-3.0) was read for the file format only and nothing was copied.

## Contributing

Report bugs and suggest changes in [issues](https://github.com/bde-labs/merkle-claims-check/issues). Discuss ideas in [Discussions](https://github.com/bde-labs/merkle-claims-check/discussions). Run `bash check` before submitting changes.
