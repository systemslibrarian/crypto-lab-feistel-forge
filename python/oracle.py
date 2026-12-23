"""The Feistel Forge Challenge on your own computer: double DES with key numbers.

This file is the game. Your program never sees it: run_game.py runs your program
in a separate Python process and passes only the oracle's answers to it, as the
page does. The DES below is written from FIPS 46-3 for this classroom game only.

Each game draws, with the secrets module:
- 48 secret key bits that every candidate key shares (the "key base"),
- two different key numbers k1 and k2 from 0 to 255,
- two different 8-byte plaintexts.
Key number i is the DES key whose eight free bits hold i and whose other bits come
from the secret key base (key_from_index). The known pairs are encrypted twice:
C = E(K2, E(K1, P)).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field

KEY_BITS = 8
KEY_COUNT = 1 << KEY_BITS
QUERY_BUDGET = 520
PUBLIC_LIMIT = 2
EXERCISES = ("double-des-recovery",)

IP = (58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7)
FP = (40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25)
E = (32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1)
P = (16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25)
PC1 = (57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4)
PC2 = (14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32)
SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)
SBOX = (
    (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
)


def _permute(value: int, input_bits: int, table: tuple[int, ...]) -> int:
    output = 0
    for position in table:
        output = (output << 1) | ((value >> (input_bits - position)) & 1)
    return output


def _subkeys(key: bytes) -> list[int]:
    reduced = _permute(int.from_bytes(key, "big"), 64, PC1)
    left, right = reduced >> 28, reduced & ((1 << 28) - 1)
    keys: list[int] = []
    for shift in SHIFTS:
        left = ((left << shift) | (left >> (28 - shift))) & ((1 << 28) - 1)
        right = ((right << shift) | (right >> (28 - shift))) & ((1 << 28) - 1)
        keys.append(_permute((left << 28) | right, 56, PC2))
    return keys


def _round_function(right: int, subkey: int) -> int:
    mixed = _permute(right, 32, E) ^ subkey
    substituted = 0
    for box in range(8):
        six = (mixed >> (42 - 6 * box)) & 0x3F
        row = ((six & 0x20) >> 4) | (six & 1)
        column = (six >> 1) & 0xF
        substituted = (substituted << 4) | SBOX[box][row * 16 + column]
    return _permute(substituted, 32, P)


def des_block(key: bytes, block: bytes, decrypt: bool = False) -> bytes:
    if type(key) is not bytes or len(key) != 8 or type(block) is not bytes or len(block) != 8:
        raise TypeError("DES key and block must each be exactly eight bytes")
    value = _permute(int.from_bytes(block, "big"), 64, IP)
    left, right = value >> 32, value & 0xFFFFFFFF
    keys = _subkeys(key)
    if decrypt:
        keys.reverse()
    for subkey in keys:
        left, right = right, left ^ _round_function(right, subkey)
    output = _permute((right << 32) | left, 64, FP)
    return output.to_bytes(8, "big")


def double_des(key_one: bytes, key_two: bytes, block: bytes) -> bytes:
    return des_block(key_two, des_block(key_one, block))


def fix_odd_parity(key: bytes) -> bytes:
    output = bytearray(key)
    for index, value in enumerate(output):
        data = value & 0xFE
        output[index] = data | (0 if data.bit_count() % 2 else 1)
    return bytes(output)


def key_from_index(index: int, bits: int, base: bytes) -> bytes:
    """The lab's keyFromIndex: put `bits` bits of index into the key's free bits, then fix the parity."""
    if type(index) is not int or not 0 <= index < 1 << bits or not 1 <= bits <= 56:
        raise ValueError("key index is outside the declared reduced space")
    output = bytearray(base)
    for position in range(bits):
        bit = (index >> (bits - 1 - position)) & 1
        byte = position // 7
        mask = 1 << (7 - position % 7)
        output[byte] = output[byte] | mask if bit else output[byte] & ~mask
    return fix_odd_parity(bytes(output))


# ─── what a program may send: the page's rules, words and order ──────────────
# src/challenge/feistel-recovery.ts makes the same checks; both test suites read
# fixtures/decisions.json. Values arrive as the page receives them: bytes, list,
# dict, str, int, float, bool or None (tuples arrive as lists).

ANSWER_RULE = (
    f"recover(oracle) must return two key numbers (k1, k2), each a whole number from 0 to {KEY_COUNT - 1}, "
    "for example return (17, 203)."
)


def call_shape(name: str) -> str:
    return f"oracle.{name} takes a key number (or a list of key numbers) and an 8-byte block, for example oracle.{name}(5, block)."


def key_number_rule(name: str) -> str:
    return (
        f"oracle.{name}: a key number is a whole number from 0 to {KEY_COUNT - 1}. "
        "The 8-byte keys are secret in this game, so you send key numbers, not key bytes."
    )


def empty_key_list(name: str) -> str:
    return f"oracle.{name}: the list of key numbers is empty."


def block_rule(name: str) -> str:
    return f"oracle.{name}: the block must be exactly 8 bytes."


class GameError(Exception):
    """A broken rule. The game ends as an error, never as a win or a loss."""


def _whole(value, low: int, high: int) -> bool:
    """A whole number as the page sees it: 3 and 3.0 are the same number; True and False are not numbers."""
    if type(value) is int:
        return low <= value <= high
    if type(value) is float:
        return value.is_integer() and low <= value <= high
    return False


def _is_key_number(value) -> bool:
    return _whole(value, 0, KEY_COUNT - 1)


def query_cost(argument) -> int:
    """How many queries one call costs: one for each key number. It is charged before the call is checked."""
    if type(argument) is list and len(argument) == 2 and type(argument[0]) is list:
        return max(1, len(argument[0]))
    return 1


def _read_block(value, name: str) -> bytes:
    if type(value) is bytes:
        if len(value) != 8:
            raise GameError(block_rule(name))
        return value
    if type(value) is list and len(value) == 8 and all(_whole(item, 0, 255) for item in value):
        return bytes(int(item) for item in value)
    raise GameError(block_rule(name))


def read_call(argument, name: str):
    """Return (key numbers, block): one int, or a list of ints."""
    if type(argument) is not list or len(argument) != 2:
        raise GameError(call_shape(name))
    keys, block = argument
    if type(keys) is list:
        if not keys:
            raise GameError(empty_key_list(name))
        if not all(_is_key_number(key) for key in keys):
            raise GameError(key_number_rule(name))
        numbers = [int(key) for key in keys]
    else:
        if not _is_key_number(keys):
            raise GameError(key_number_rule(name))
        numbers = int(keys)
    return numbers, _read_block(block, name)


def read_answer(answer) -> tuple[int, int]:
    if type(answer) is not list or len(answer) != 2 or not all(_is_key_number(value) for value in answer):
        raise GameError(ANSWER_RULE)
    return int(answer[0]), int(answer[1])


# ─── judging ────────────────────────────────────────────────────────────────

WIN_TITLE = "Both keys recovered"
LOSS_TITLE = "Wrong key numbers"
FIRST_PAIR_FAILS = "These two key numbers do not turn the first known plaintext into the first known ciphertext."
SECOND_PAIR_FAILS = (
    "These two key numbers match the first known pair but not the second. "
    "Check every candidate on the second pair before you return it."
)


def win_detail(queries: int) -> str:
    return (
        "Your two key numbers turn both known plaintexts into their ciphertexts. "
        f"Your program used {queries} of {QUERY_BUDGET} queries."
    )


def explain_result(first_match: bool, second_match: bool, queries: int) -> str:
    if not first_match:
        return FIRST_PAIR_FAILS
    if not second_match:
        return SECOND_PAIR_FAILS
    return win_detail(queries)


def _survivors(base: bytes, pairs) -> list[tuple[int, int]]:
    """Every key-number pair in the slice that explains both known pairs."""
    table: dict[bytes, list[int]] = {}
    for index in range(KEY_COUNT):
        table.setdefault(des_block(key_from_index(index, KEY_BITS, base), pairs[0][0]), []).append(index)
    survivors = []
    for second in range(KEY_COUNT):
        key_two = key_from_index(second, KEY_BITS, base)
        for first in table.get(des_block(key_two, pairs[0][1], decrypt=True), []):
            if double_des(key_from_index(first, KEY_BITS, base), key_two, pairs[1][0]) == pairs[1][1]:
                survivors.append((first, second))
    return survivors


@dataclass(frozen=True)
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict = field(default_factory=dict)


class FeistelRecoveryGame:
    """One game. The public methods are the oracle: info, encrypt and decrypt."""

    def __init__(self, fixture: dict | None = None) -> None:
        self._public_calls = 0
        self._queries = 0
        self._over = False
        if fixture is not None:
            self._base = bytes.fromhex(fixture["base"])
            self._k1_index, self._k2_index = fixture["k1_index"], fixture["k2_index"]
            plaintexts = tuple(bytes.fromhex(pair["plaintext"]) for pair in fixture["pairs"])
        else:
            self._base = secrets.token_bytes(8)
            while True:
                first, second = secrets.randbelow(KEY_COUNT), secrets.randbelow(KEY_COUNT)
                plaintexts = (secrets.token_bytes(8), secrets.token_bytes(8))
                if first != second and plaintexts[0] != plaintexts[1]:
                    break
            self._k1_index, self._k2_index = first, second
        if self._k1_index == self._k2_index or plaintexts[0] == plaintexts[1] or len(self._base) != 8:
            raise ValueError("a game needs two different key numbers, two different plaintexts and an 8-byte key base")
        k1 = self._key(self._k1_index)
        k2 = self._key(self._k2_index)
        self._pairs = tuple((plaintext, double_des(k1, k2, plaintext)) for plaintext in plaintexts)
        if _survivors(self._base, self._pairs) != [(self._k1_index, self._k2_index)]:
            raise RuntimeError("generated game does not have one unique two-pair survivor")

    def _key(self, index: int) -> bytes:
        return key_from_index(index, KEY_BITS, self._base)

    def _open(self) -> None:
        if self._over:
            raise GameError("This game has ended. Start a fresh game.")

    def _fail(self, error: Exception):
        self._over = True
        raise error

    def info(self, argument=None) -> dict:
        """The public facts: the slice size, the budget and both known pairs. It is free, at most twice."""
        self._open()
        self._public_calls += 1
        if self._public_calls > PUBLIC_LIMIT:
            self._fail(GameError(f"This game allows at most {PUBLIC_LIMIT} calls to its public helper oracles."))
        return {
            "key_bits": KEY_BITS,
            "key_count": KEY_COUNT,
            "query_budget": QUERY_BUDGET,
            "pairs": [{"plaintext": plaintext, "ciphertext": ciphertext} for plaintext, ciphertext in self._pairs],
        }

    def _des(self, name: str, argument, decrypt: bool):
        self._open()
        cost = query_cost(argument)
        self._queries += cost
        if self._queries > QUERY_BUDGET:
            self._fail(GameError(
                f"Over budget: this game allows {QUERY_BUDGET} queries in total, and this call to oracle.{name} "
                f"with {cost} {'input' if cost == 1 else 'inputs'} brings your total to {self._queries}. "
                "The game ends as an error, never a win."
            ))
        try:
            keys, block = read_call(argument, name)
        except GameError as error:
            self._fail(error)
        if type(keys) is int:
            return des_block(self._key(keys), block, decrypt=decrypt)
        return [des_block(self._key(key), block, decrypt=decrypt) for key in keys]

    def encrypt(self, argument) -> bytes | list[bytes]:
        """oracle.encrypt(k, block): DES-encrypt block under key number k (or a list of key numbers). One query per key number."""
        return self._des("encrypt", argument, decrypt=False)

    def decrypt(self, argument) -> bytes | list[bytes]:
        """oracle.decrypt(k, block): DES-decrypt block under key number k (or a list of key numbers). One query per key number."""
        return self._des("decrypt", argument, decrypt=True)

    def finish(self, answer) -> Outcome:
        """Judge the answer (k1, k2). Not part of the oracle: run_game.py calls it."""
        self._open()
        try:
            first, second = read_answer(answer)
        except GameError as error:
            self._fail(error)
        self._over = True
        key_one, key_two = self._key(first), self._key(second)
        first_match = double_des(key_one, key_two, self._pairs[0][0]) == self._pairs[0][1]
        second_match = double_des(key_one, key_two, self._pairs[1][0]) == self._pairs[1][1]
        won = first_match and second_match
        return Outcome(
            won=won,
            title=WIN_TITLE if won else LOSS_TITLE,
            detail=explain_result(first_match, second_match, self._queries),
            record={
                "returned_key_numbers": [first, second],
                "pair_one_match": first_match,
                "pair_two_match": second_match,
                "key_bits_per_side": KEY_BITS,
                "queries_used": self._queries,
                "query_budget": QUERY_BUDGET,
            },
        )


def create_game(exercise: str = EXERCISES[0]) -> FeistelRecoveryGame:
    if exercise not in EXERCISES:
        raise ValueError(f"unknown exercise {exercise!r}; this kit has {', '.join(EXERCISES)}")
    return FeistelRecoveryGame()
