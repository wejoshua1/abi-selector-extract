# abi-selector-extract

`abi-selector-extract` reads a contract ABI file and prints the four-byte function
selectors and the 32-byte event topics that the ABI implies. I wrote it while
learning how calldata is laid out, so it stays small and readable on purpose.

## Quick start

```console
$ python -m abiextract token.abi.json --selectors
function transfer(address,uint256) -> 0xa9059cbb
function balanceOf(address) -> 0x70a08231
function approve(address,uint256) -> 0x095ea7b3
```

Swap the flag for `--topics` and you get the event side instead:

```console
$ python -m abiextract token.abi.json --topics
event Transfer(address,address,uint256) -> 0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef
event Approval(address,address,uint256) -> 0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925
```

Pass neither flag and both lists come out in one pass.

## Options

| Flag | Behaviour |
| --- | --- |
| `--selectors` | print `function signature -> 0x` plus the first four bytes |
| `--topics` | print `event signature -> 0x` plus the full 32 bytes |
| `--json` | emit the same data as a JSON document |

Exit codes: `0` on success, `2` when the file is missing, is not valid JSON,
or has no usable entries.

## How it works

1. `abiextract/extract.py` walks the ABI array and keeps the `function` and
   `event` entries; `constructor`, `fallback` and `receive` are counted as
   skipped.
2. Every entry becomes a canonical signature. Tuple components are expanded,
   so a `tuple[]` input turns into `(uint256,address)[]` before hashing.
3. The signature is hashed with keccak-256, implemented in the same module
   without dependencies. The first four bytes are the selector, the whole
   digest is the topic.

## Project layout

- `abiextract/model.py` holds the parameter, signature and report dataclasses
- `abiextract/extract.py` holds keccak-256 and the ABI traversal
- `abiextract/cli.py` is the argparse front end
- `tests/test_extract.py` is the unittest suite

## Development

```console
$ git clone https://github.com/wejoshua1/abi-selector-extract
$ python -m unittest discover -s tests -v
```

## Limitations

The ABI has to be a JSON array of entries; combined artefacts that nest the ABI
inside a larger object are not unpacked. Overloaded functions appear once per
signature, so the same name can show up more than once.

Released under the MIT license, see `LICENSE`.
