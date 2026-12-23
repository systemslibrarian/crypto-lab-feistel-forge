"""Tests of the take-home kit: the same rules, limits and words as the page.

Run them from the python/ folder:  python -m unittest discover -s tests -v
"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
import run_game  # noqa: E402
from oracle import (  # noqa: E402
    ANSWER_RULE,
    FIRST_PAIR_FAILS,
    KEY_COUNT,
    LOSS_TITLE,
    PUBLIC_LIMIT,
    QUERY_BUDGET,
    SECOND_PAIR_FAILS,
    WIN_TITLE,
    FeistelRecoveryGame,
    GameError,
    des_block,
    double_des,
    explain_result,
    key_from_index,
    query_cost,
    win_detail,
)

FIXTURES = json.loads((ROOT / "fixtures" / "oracle-fixtures.json").read_text(encoding="utf-8"))
DECISIONS = json.loads((ROOT / "fixtures" / "decisions.json").read_text(encoding="utf-8"))
SOLUTION = (ROOT / "solutions" / "meet_in_the_middle.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
CONTROL = SOLUTION.replace("oracle.decrypt(", "oracle.encrypt(")
ALL = list(range(KEY_COUNT))


def from_wire(text):
    """What the game receives from the runner: JSON with bytes as {"__bytes__": hex}."""
    return run_game.decode(json.loads(text))


def fixture_game(index=0):
    return FeistelRecoveryGame(FIXTURES["cases"][index])


TEMPLATE = fixture_game(0)


def fresh_copy():
    """A copy of one fixture game: as good as a new game, without searching the slice again."""
    return copy.deepcopy(TEMPLATE)


def play(source, game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit=time_limit) as runner:
        return runner.play(game)


class FixtureTests(unittest.TestCase):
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


class GameTests(unittest.TestCase):
    def test_contract_constants(self) -> None:
        self.assertEqual((oracle.KEY_BITS, KEY_COUNT, QUERY_BUDGET, PUBLIC_LIMIT), (8, 256, 520, 2))

    def test_info_discloses_only_the_public_facts(self) -> None:
        fixture = FIXTURES["cases"][1]
        info = fixture_game(1).info()
        self.assertEqual(sorted(info), ["key_bits", "key_count", "pairs", "query_budget"])
        self.assertEqual((info["key_bits"], info["key_count"], info["query_budget"]), (8, 256, 520))
        self.assertEqual(
            [(pair["plaintext"].hex(), pair["ciphertext"].hex()) for pair in info["pairs"]],
            [(pair["plaintext"], pair["ciphertext"]) for pair in fixture["pairs"]],
        )

    def test_solution_wins_both_fixture_games(self) -> None:
        for index, fixture in enumerate(FIXTURES["cases"]):
            outcome = play(SOLUTION, fixture_game(index))
            self.assertTrue(outcome.won)
            self.assertEqual(outcome.title, WIN_TITLE)
            self.assertEqual(outcome.detail, win_detail(514))
            self.assertEqual(outcome.record, {
                "returned_key_numbers": [fixture["k1_index"], fixture["k2_index"]],
                "pair_one_match": True,
                "pair_two_match": True,
                "key_bits_per_side": 8,
                "queries_used": 514,
                "query_budget": 520,
            })

    def test_control_without_the_meeting_step_loses(self) -> None:
        self.assertNotEqual(CONTROL, SOLUTION)
        outcome = play(CONTROL, fresh_copy())
        self.assertFalse(outcome.won)

    def test_starter_runs_and_loses(self) -> None:
        outcome = play(STARTER, fresh_copy())
        self.assertFalse(outcome.won)
        self.assertEqual((outcome.title, outcome.detail), (LOSS_TITLE, FIRST_PAIR_FAILS))

    def test_each_condition_and_its_explanation(self) -> None:
        self.assertEqual(explain_result(False, True, 3), FIRST_PAIR_FAILS)
        self.assertEqual(explain_result(True, False, 3), SECOND_PAIR_FAILS)
        self.assertEqual(explain_result(True, True, 514), win_detail(514))
        self.assertEqual(
            win_detail(514),
            "Your two key numbers turn both known plaintexts into their ciphertexts. Your program used 514 of 520 queries.",
        )
        fixture = FIXTURES["cases"][0]
        swapped = fresh_copy().finish([fixture["k2_index"], fixture["k1_index"]])
        self.assertFalse(swapped.won)
        self.assertEqual(swapped.record["pair_one_match"], False)
        # A pair that matches the first known pair only: the second check alone decides.
        game = fresh_copy()
        with mock.patch.object(oracle, "double_des", side_effect=[game._pairs[0][1], b"\0" * 8]):
            outcome = game.finish([fixture["k1_index"], fixture["k2_index"]])
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.detail, SECOND_PAIR_FAILS)
        self.assertEqual((outcome.record["pair_one_match"], outcome.record["pair_two_match"]), (True, False))

    def test_answers_are_decided_as_on_the_page(self) -> None:
        for case in DECISIONS["answers"]:
            with self.subTest(wire=case["wire"]):
                game = fresh_copy()
                if case["accept"]:
                    outcome = game.finish(from_wire(case["wire"]))
                    self.assertIn(outcome.won, (True, False))
                else:
                    with self.assertRaises(GameError) as caught:
                        game.finish(from_wire(case["wire"]))
                    self.assertEqual(str(caught.exception), case["message"])
                    self.assertEqual(str(caught.exception), ANSWER_RULE)

    def test_calls_are_decided_as_on_the_page(self) -> None:
        base = bytes.fromhex(FIXTURES["cases"][0]["base"])
        for case in DECISIONS["calls"]:
            with self.subTest(method=case["method"], wire=case["wire"]):
                game = fresh_copy()
                argument = from_wire(case["wire"])
                method = getattr(game, case["method"])
                if case["accept"]:
                    keys, block = oracle.read_call(argument, case["method"])
                    decrypt = case["method"] == "decrypt"
                    run = lambda key: des_block(key_from_index(key, 8, base), block, decrypt=decrypt)  # noqa: E731
                    self.assertEqual(method(argument), run(keys) if type(keys) is int else [run(key) for key in keys])
                else:
                    with self.assertRaises(GameError) as caught:
                        method(argument)
                    self.assertEqual(str(caught.exception), case["message"])
                    with self.assertRaisesRegex(GameError, "game has ended"):
                        game.info()

    def test_query_budget_counts_every_key_number(self) -> None:
        block = bytes(8)
        game = fresh_copy()
        for call in range(QUERY_BUDGET):
            game.encrypt([call % 256, block])
        with self.assertRaisesRegex(GameError, "Over budget: this game allows 520 queries in total, and this call to oracle.decrypt with 1 input brings your total to 521"):
            game.decrypt([0, block])

        batched = fresh_copy()
        batched.encrypt([ALL, block])
        batched.decrypt([ALL, block])
        batched.encrypt([ALL[:8], block])
        with self.assertRaisesRegex(GameError, "Over budget.*with 1 input brings your total to 521"):
            batched.encrypt([[0], block])

        self.assertEqual(query_cost([ALL, block]), 256)
        self.assertEqual(query_cost([[], block]), 1)
        self.assertEqual(query_cost([5, block]), 1)
        self.assertEqual(query_cost("nonsense"), 1)
        # The cost is charged before the call is checked, as on the page.
        with self.assertRaisesRegex(GameError, "Over budget"):
            fresh_copy().encrypt([ALL + ALL + [0] * 9, bytes(3)])

    def test_public_call_limit(self) -> None:
        game = fresh_copy()
        game.info()
        game.info()
        with self.assertRaisesRegex(GameError, "at most 2 calls"):
            game.info()

    def test_fresh_secrets_from_the_secrets_module(self) -> None:
        with mock.patch.object(oracle.secrets, "token_bytes", wraps=oracle.secrets.token_bytes) as token_bytes, \
                mock.patch.object(oracle.secrets, "randbelow", wraps=oracle.secrets.randbelow) as randbelow:
            games = [oracle.create_game() for _ in range(3)]
        self.assertGreaterEqual(token_bytes.call_count, 9)
        self.assertGreaterEqual(randbelow.call_count, 6)
        self.assertEqual(len({game._base for game in games}), 3)
        self.assertEqual(len({game.info()["pairs"][0]["ciphertext"] for game in games}), 3)
        for game in games:
            self.assertNotEqual(game._k1_index, game._k2_index)
            self.assertNotEqual(game._base, bytes.fromhex("0101010101010101"))


class RunnerTests(unittest.TestCase):
    def test_a_caught_error_still_ends_the_game(self) -> None:
        fixture = FIXTURES["cases"][0]
        source = (
            "def recover(oracle):\n"
            "    try:\n"
            "        oracle.encrypt(5, bytes(7))\n"
            "    except Exception:\n"
            "        pass\n"
            f"    return ({fixture['k1_index']}, {fixture['k2_index']})\n"
        )
        with self.assertRaisesRegex(run_game.GameStopped, "exactly 8 bytes"):
            play(source, fresh_copy())

    def test_wrong_return_type_and_missing_return(self) -> None:
        with self.assertRaisesRegex(run_game.GameStopped, "two key numbers"):
            play("def recover(oracle):\n    return bytes(16)\n", fresh_copy())
        with self.assertRaisesRegex(run_game.GameStopped, "without returning anything"):
            play("def recover(oracle):\n    pass\n", fresh_copy())

    def test_the_program_cannot_reach_the_game(self) -> None:
        with self.assertRaisesRegex(run_game.GameStopped, "no method '_base'"):
            play("def recover(oracle):\n    return oracle._base\n", fresh_copy())
        with self.assertRaisesRegex(run_game.GameStopped, "no method 'finish'"):
            play("def recover(oracle):\n    return oracle.finish((1, 2))\n", fresh_copy())
        # Look for the game object itself, by its class name or by its field values.
        finder = (
            "import gc\n"
            "def find():\n"
            "    for item in gc.get_objects():\n"
            "        if type(item).__name__ == 'FeistelRecoveryGame':\n"
            "            return (item._k1_index, item._k2_index)\n"
            "        if isinstance(item, dict) and isinstance(item.get('_base'), bytes) and isinstance(item.get('_k1_index'), int):\n"
            "            return (item['_k1_index'], item['_k2_index'])\n"
            "    return None\n"
            "def recover(oracle):\n"
            "    return find() or (0, 0)\n"
        )
        self.assertFalse(play(finder, fresh_copy()).won)
        # The same search finds a game that lives in its own process (here: this test's games).
        namespace = {}
        exec(finder, namespace)
        game = fixture_game(1)
        self.assertIn(namespace["find"](), {(TEMPLATE._k1_index, TEMPLATE._k2_index), (game._k1_index, game._k2_index)})

    def test_time_limit(self) -> None:
        with self.assertRaisesRegex(run_game.GameStopped, "longer than 0.5 seconds"):
            play("def recover(oracle):\n    while True:\n        pass\n", fresh_copy(), time_limit=0.5)

    def test_async_program_and_tuple_or_list_answers(self) -> None:
        fixture = FIXTURES["cases"][0]
        source = (
            "async def recover(oracle):\n"
            "    info = await oracle.info()\n"
            "    await oracle.encrypt([1, 2], info['pairs'][0]['plaintext'])\n"
            f"    return [{fixture['k1_index']}.0, {fixture['k2_index']}]\n"
        )
        outcome = play(source, fresh_copy())
        self.assertTrue(outcome.won)
        self.assertEqual(outcome.record["queries_used"], 2)

    def test_run_game_as_a_command(self) -> None:
        for path, wins in (("solutions/meet_in_the_middle.py", "2/2 wins"), ("starters/recover.py", "0/2 wins")):
            result = subprocess.run(
                [sys.executable, "run_game.py", path, "--trials", "2"],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(wins, result.stdout)
        stopped = subprocess.run(
            [sys.executable, "-c", "import run_game, sys; sys.exit(run_game.main(['/dev/null', '--trials', '0']))"],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        self.assertNotEqual(stopped.returncode, 0)
        self.assertIn("--trials must be from 1 to 1000", stopped.stderr)


if __name__ == "__main__":
    unittest.main()
