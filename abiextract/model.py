"""Dataclasses for the ABI entries this tool cares about."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

FUNCTION = 'function'
EVENT = 'event'


def canonical_type(entry: dict) -> str:
    '''Return the canonical ABI type of one input or output entry.

    Tuples are expanded into their parenthesised component list and any array
    suffix is kept, because that is exactly the text that gets hashed.
    '''
    kind = entry.get('type', '')
    if kind.startswith('tuple'):
        inner = ','.join(canonical_type(part) for part in entry.get('components', []))
        return '(' + inner + ')' + kind[len('tuple'):]
    return kind


@dataclass(frozen=True)
class Parameter:
    '''One named argument of a function or event.'''

    name: str
    type: str
    indexed: bool = False


@dataclass(frozen=True)
class Signature:
    '''A function or event together with its keccak digest.'''

    kind: str
    name: str
    inputs: tuple[Parameter, ...]
    canonical: str
    digest: str

    @property
    def selector(self) -> str:
        '''First four bytes of the digest, the part that rides in calldata.'''
        return '0x' + self.digest[:8]

    @property
    def topic(self) -> str:
        '''The full 32-byte digest used as an event topic.'''
        return '0x' + self.digest


@dataclass
class AbiReport:
    '''Everything extracted from a single ABI file.'''

    path: Path
    functions: list[Signature] = field(default_factory=list)
    events: list[Signature] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)

    def selectors(self) -> list[tuple[str, str]]:
        '''Pairs of canonical signature and selector for each function.'''
        return [(item.canonical, item.selector) for item in self.functions]

    def topics(self) -> list[tuple[str, str]]:
        '''Pairs of canonical signature and topic for each event.'''
        return [(item.canonical, item.topic) for item in self.events]
