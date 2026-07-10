"""argparse front end for the abiextract command."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .extract import AbiError, build_report
from .model import AbiReport


def build_parser() -> argparse.ArgumentParser:
    '''Build the argument parser used by the console script.'''
    parser = argparse.ArgumentParser(
        prog='abiextract',
        description='Print function selectors and event topics from an ABI file.',
    )
    parser.add_argument('abi', type=Path, help='path to the ABI JSON file')
    parser.add_argument(
        '--selectors', action='store_true', help='only print the 4-byte function selectors'
    )
    parser.add_argument(
        '--topics', action='store_true', help='only print the 32-byte event topics'
    )
    parser.add_argument('--json', action='store_true', help='emit a JSON document')
    return parser


def _as_json(report: AbiReport) -> str:
    payload = {
        'abi': str(report.path),
        'functions': [
            {'signature': item.canonical, 'selector': item.selector}
            for item in report.functions
        ],
        'events': [
            {'signature': item.canonical, 'topic': item.topic} for item in report.events
        ],
        'skipped': sorted(set(report.skipped)),
    }
    return json.dumps(payload, indent=2)


def _as_text(report: AbiReport, selectors: bool, topics: bool) -> str:
    lines = []
    if selectors:
        for item in report.functions:
            lines.append('function ' + item.canonical + ' -> ' + item.selector)
    if topics:
        for item in report.events:
            lines.append('event ' + item.canonical + ' -> ' + item.topic)
    return '\n'.join(lines)


def main(argv: list[str] | None = None) -> int:
    '''Run the CLI and return the process exit code.'''
    args = build_parser().parse_args(argv)
    try:
        report = build_report(args.abi)
    except AbiError as exc:
        print('abiextract: ' + str(exc), file=sys.stderr)
        return 2
    if args.json:
        print(_as_json(report))
        return 0
    show_selectors = args.selectors or not args.topics
    show_topics = args.topics or not args.selectors
    body = _as_text(report, show_selectors, show_topics)
    if body:
        print(body)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
