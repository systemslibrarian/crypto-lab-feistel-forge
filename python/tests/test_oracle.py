from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest

from oracle import (
    FeistelRecoveryOracle,
    OPERATION_BUDGET,
    des_block,
    double_des,
    key_from_index,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = json.loads((ROOT / "fixtures" / "oracle-fixtures.json").read_text())


def load_solution():
    path = ROOT / "solutions" / "meet_in_the_middle.py"
    spec = importlib.util.spec_from_file_location("solution", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.recover


class OracleTests(unittest.TestCase):
    def test_published_single_des_vector(self) -> None:
        vector = FIXTURES["published_single_des"]
        key = bytes.fromhex(vector["key"])
        plaintext = bytes.fromhex(vector["plaintext"])
        ciphertext = bytes.fromhex(vector["ciphertext"])
        self.assertEqual(des_block(key, plaintext), ciphertext)
        self.assertEqual(des_block(key, ciphertext, decrypt=True), plaintext)

    def test_independent_double_des_fixtures(self) -> None:
        for fixture in FIXTURES["cases"]:
            base = bytes.fromhex(fixture["base"])
            key_one = key_from_index(fixture["k1_index"], fixture["key_bits"], base)
            key_two = key_from_index(fixture["k2_index"], fixture["key_bits"], base)
            self.assertEqual(key_one.hex(), fixture["k1"])
            self.assertEqual(key_two.hex(), fixture["k2"])
            for pair in fixture["pairs"]:
                self.assertEqual(
                    double_des(key_one, key_two, bytes.fromhex(pair["plaintext"])).hex(),
                    pair["ciphertext"],
                )

    def test_reference_solution_recovers_both_fixture_keys(self) -> None:
        recover = load_solution()
        for fixture in FIXTURES["cases"]:
            oracle = FeistelRecoveryOracle(fixture)
            won, record = oracle.judge(recover(oracle))
            self.assertTrue(won)
            self.assertTrue(record["pair_one_match"])
            self.assertTrue(record["pair_two_match"])
            self.assertLessEqual(record["des_operations"], OPERATION_BUDGET)

    def test_wrong_pair_and_schema_fail_closed(self) -> None:
        oracle = FeistelRecoveryOracle(FIXTURES["cases"][0])
        won, record = oracle.judge(bytes(16))
        self.assertFalse(won)
        self.assertFalse(record["pair_one_match"])
        with self.assertRaisesRegex(TypeError, "exactly 16 bytes"):
            oracle.judge(bytes(15))

    def test_operation_budget_is_enforced(self) -> None:
        oracle = FeistelRecoveryOracle(FIXTURES["cases"][0])
        argument = (bytes.fromhex("0101010101010101"), bytes(8))
        for _ in range(OPERATION_BUDGET):
            oracle.encrypt(argument)
        with self.assertRaisesRegex(RuntimeError, "Over budget"):
            oracle.decrypt(argument)


if __name__ == "__main__":
    unittest.main()
