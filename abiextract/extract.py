"""Keccak-256 plus the ABI traversal that turns entries into signatures."""

from __future__ import annotations

import json
from pathlib import Path

from .model import EVENT, FUNCTION, AbiReport, Parameter, Signature, canonical_type

_MASK = (1 << 64) - 1
_RATE = 136

_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

_ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


class AbiError(ValueError):
    '''Raised when the ABI file cannot be read or makes no sense.'''


def _rotl(value: int, shift: int) -> int:
    if shift == 0:
        return value & _MASK
    return ((value << shift) | (value >> (64 - shift))) & _MASK


def _permute(state: list[int]) -> None:
    for constant in _ROUND_CONSTANTS:
        columns = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        delta = [columns[(x - 1) % 5] ^ _rotl(columns[(x + 1) % 5], 1) for x in range(5)]
        for index in range(25):
            state[index] ^= delta[index % 5]
        lanes = [0] * 25
        for x in range(5):
            for y in range(5):
                lanes[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[x + 5 * y], _ROTATIONS[x][y])
        for x in range(5):
            for y in range(5):
                current = lanes[x + 5 * y]
                state[x + 5 * y] = current ^ (
                    ~lanes[(x + 1) % 5 + 5 * y] & lanes[(x + 2) % 5 + 5 * y]
                )
        state[0] ^= constant


def keccak256(data: bytes) -> bytes:
    '''Return the 32-byte keccak-256 digest of data.'''
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % _RATE:
        padded.append(0x00)
    padded[-1] |= 0x80
    for offset in range(0, len(padded), _RATE):
        block = padded[offset:offset + _RATE]
        for lane in range(_RATE // 8):
            state[lane] ^= int.from_bytes(block[lane * 8:lane * 8 + 8], 'little')
        _permute(state)
    return b''.join(state[lane].to_bytes(8, 'little') for lane in range(4))


def signature_text(name: str, parameters: tuple[Parameter, ...]) -> str:
    '''Build the canonical name(type,type) string that gets hashed.'''
    return name + '(' + ','.join(item.type for item in parameters) + ')'


def _parameters(raw_inputs: object) -> tuple[Parameter, ...]:
    if not isinstance(raw_inputs, list):
        return ()
    collected = []
    for item in raw_inputs:
        if not isinstance(item, dict):
            continue
        collected.append(
            Parameter(
                name=str(item.get('name', '')),
                type=canonical_type(item),
                indexed=bool(item.get('indexed', False)),
            )
        )
    return tuple(collected)


def _signature(kind: str, entry: dict) -> Signature:
    name = entry.get('name')
    if not isinstance(name, str) or not name:
        raise AbiError(kind + ' entry without a name')
    parameters = _parameters(entry.get('inputs'))
    text = signature_text(name, parameters)
    digest = keccak256(text.encode('utf-8')).hex()
    return Signature(kind=kind, name=name, inputs=parameters, canonical=text, digest=digest)


def load_abi(path: Path) -> list[dict]:
    '''Read an ABI file and return the list of entries it holds.'''
    target = Path(path)
    try:
        raw = json.loads(target.read_text(encoding='utf-8'))
    except OSError as exc:
        raise AbiError('cannot read ' + str(target) + ': ' + str(exc.strerror)) from exc
    except json.JSONDecodeError as exc:
        raise AbiError(str(target) + ' is not valid JSON: ' + exc.msg) from exc
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raise AbiError('ABI must be a JSON array of entries')
    entries = [entry for entry in raw if isinstance(entry, dict)]
    if not entries:
        raise AbiError('ABI contains no usable entries')
    return entries


def build_report(path: Path) -> AbiReport:
    '''Collect every function selector and event topic in one ABI file.'''
    report = AbiReport(path=Path(path))
    for entry in load_abi(path):
        kind = entry.get('type', FUNCTION)
        if kind == FUNCTION:
            report.functions.append(_signature(kind, entry))
        elif kind == EVENT:
            report.events.append(_signature(kind, entry))
        else:
            report.skipped.append(str(kind))
    return report
