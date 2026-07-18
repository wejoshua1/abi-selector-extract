"""Unit tests for the selector extractor."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from abiextract.cli import main
from abiextract.extract import AbiError, build_report, keccak256
from abiextract.model import canonical_type

SAMPLE_ABI = [
    {'type': 'constructor', 'inputs': [{'name': 'supply', 'type': 'uint256'}]},
    {
        'type': 'function',
        'name': 'transfer',
        'stateMutability': 'nonpayable',
        'inputs': [
            {'name': 'to', 'type': 'address'},
            {'name': 'amount', 'type': 'uint256'},
        ],
        'outputs': [{'name': '', 'type': 'bool'}],
    },
    {
        'type': 'function',
        'name': 'balanceOf',
        'stateMutability': 'view',
        'inputs': [{'name': 'owner', 'type': 'address'}],
        'outputs': [{'name': '', 'type': 'uint256'}],
    },
    {
        'type': 'event',
        'name': 'Transfer',
        'anonymous': False,
        'inputs': [
            {'name': 'from', 'type': 'address', 'indexed': True},
            {'name': 'to', 'type': 'address', 'indexed': True},
            {'name': 'amount', 'type': 'uint256', 'indexed': False},
        ],
    },
]


def write_sample(directory: str) -> Path:
    path = Path(directory) / 'token.abi.json'
    path.write_text(json.dumps(SAMPLE_ABI), encoding='utf-8')
    return path


class KeccakTest(unittest.TestCase):
    def test_known_transfer_selector(self):
        self.assertEqual(keccak256(b'transfer(address,uint256)').hex()[:8], 'a9059cbb')

    def test_digest_is_32_bytes(self):
        self.assertEqual(len(keccak256(b'')), 32)


class CanonicalTypeTest(unittest.TestCase):
    def test_plain_type(self):
        self.assertEqual(canonical_type({'type': 'address'}), 'address')

    def test_tuple_array(self):
        entry = {
            'type': 'tuple[]',
            'components': [{'type': 'uint256'}, {'type': 'address'}],
        }
        self.assertEqual(canonical_type(entry), '(uint256,address)[]')

    def test_nested_tuple(self):
        entry = {
            'type': 'tuple',
            'components': [
                {'type': 'uint256'},
                {'type': 'tuple', 'components': [{'type': 'bool'}]},
            ],
        }
        self.assertEqual(canonical_type(entry), '(uint256,(bool))')


class ReportTest(unittest.TestCase):
    def test_functions_and_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = build_report(write_sample(tmp))
        self.assertEqual(
            [item.selector for item in report.functions],
            ['0xa9059cbb', '0x70a08231'],
        )
        self.assertEqual(report.events[0].canonical, 'Transfer(address,address,uint256)')
        self.assertEqual(report.skipped, ['constructor'])

    def test_invalid_json_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'broken.abi.json'
            path.write_text('{not json', encoding='utf-8')
            with self.assertRaises(AbiError):
                build_report(path)


class CliTest(unittest.TestCase):
    def test_missing_file_exits_two(self):
        self.assertEqual(main(['/nonexistent/abi.json', '--selectors']), 2)

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = main([str(write_sample(tmp)), '--json'])
        self.assertEqual(code, 0)
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload['functions'][0]['selector'], '0xa9059cbb')
