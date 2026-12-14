"""Dependency-free local oracle for Feistel Forge's 2DES recovery game."""

from __future__ import annotations

import secrets

KEY_BITS = 8
KEY_COUNT = 1 << KEY_BITS
OPERATION_BUDGET = 520
PUBLIC_LIMIT = 2
PUBLIC_BASE = bytes.fromhex("0101010101010101")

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


def key_from_index(index: int, bits: int = KEY_BITS, base: bytes = PUBLIC_BASE) -> bytes:
    if type(index) is not int or not 0 <= index < 1 << bits or not 1 <= bits <= 56:
        raise ValueError("key index is outside the declared reduced space")
    output = bytearray(base)
    for position in range(bits):
        bit = (index >> (bits - 1 - position)) & 1
        byte = position // 7
        mask = 1 << (7 - position % 7)
        output[byte] = output[byte] | mask if bit else output[byte] & ~mask
    return fix_odd_parity(bytes(output))


def _read_call(argument: tuple[bytes, bytes], name: str) -> tuple[bytes, bytes]:
    if type(argument) is not tuple or len(argument) != 2:
        raise TypeError(f"{name} expects (key, block)")
    key, block = argument
    if type(key) is not bytes or len(key) != 8 or type(block) is not bytes or len(block) != 8:
        raise TypeError(f"{name} key and block must each be exactly eight bytes")
    return key, block


def _survivors(base: bytes, pairs: tuple[tuple[bytes, bytes], tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    table: dict[bytes, list[bytes]] = {}
    for index in range(KEY_COUNT):
        key = key_from_index(index, KEY_BITS, base)
        table.setdefault(des_block(key, pairs[0][0]), []).append(key)
    survivors: list[tuple[bytes, bytes]] = []
    for index in range(KEY_COUNT):
        key_two = key_from_index(index, KEY_BITS, base)
        for key_one in table.get(des_block(key_two, pairs[0][1], decrypt=True), []):
            if double_des(key_one, key_two, pairs[1][0]) == pairs[1][1]:
                survivors.append((key_one, key_two))
    return survivors


class FeistelRecoveryOracle:
    def __init__(self, fixture: dict | None = None) -> None:
        self._public_calls = 0
        self._operations = 0
        if fixture is not None:
            self._base = bytes.fromhex(fixture["base"])
            self._k1 = key_from_index(fixture["k1_index"], fixture["key_bits"], self._base)
            self._k2 = key_from_index(fixture["k2_index"], fixture["key_bits"], self._base)
            plaintexts = tuple(bytes.fromhex(pair["plaintext"]) for pair in fixture["pairs"])
        else:
            self._base = PUBLIC_BASE
            while True:
                first, second = secrets.randbelow(KEY_COUNT), secrets.randbelow(KEY_COUNT)
                if first != second:
                    break
            self._k1 = key_from_index(first)
            self._k2 = key_from_index(second)
            plaintexts = (secrets.token_bytes(8), secrets.token_bytes(8))
            while plaintexts[0] == plaintexts[1]:
                plaintexts = (plaintexts[0], secrets.token_bytes(8))
        self._pairs = (
            (plaintexts[0], double_des(self._k1, self._k2, plaintexts[0])),
            (plaintexts[1], double_des(self._k1, self._k2, plaintexts[1])),
        )
        survivors = _survivors(self._base, self._pairs)
        if survivors != [(self._k1, self._k2)]:
            raise RuntimeError("generated trial does not have one unique two-pair survivor")

    def info(self) -> dict:
        self._public_calls += 1
        if self._public_calls > PUBLIC_LIMIT:
            raise RuntimeError(f"Over public-call limit: info may be called {PUBLIC_LIMIT} times")
        return {
            "key_bits": KEY_BITS,
            "key_count": KEY_COUNT,
            "key_base": self._base,
            "operation_budget": OPERATION_BUDGET,
            "pairs": tuple(
                {"plaintext": plaintext, "ciphertext": ciphertext}
                for plaintext, ciphertext in self._pairs
            ),
        }

    def _count(self) -> None:
        self._operations += 1
        if self._operations > OPERATION_BUDGET:
            raise RuntimeError(f"Over budget: this game allows {OPERATION_BUDGET} DES operations")

    def encrypt(self, argument: tuple[bytes, bytes]) -> bytes:
        self._count()
        key, block = _read_call(argument, "encrypt")
        return des_block(key, block)

    def decrypt(self, argument: tuple[bytes, bytes]) -> bytes:
        self._count()
        key, block = _read_call(argument, "decrypt")
        return des_block(key, block, decrypt=True)

    def judge(self, answer: bytes) -> tuple[bool, dict]:
        if type(answer) is not bytes or len(answer) != 16:
            raise TypeError("recover must return exactly 16 bytes containing K1||K2")
        key_one, key_two = answer[:8], answer[8:]
        first = double_des(key_one, key_two, self._pairs[0][0]) == self._pairs[0][1]
        second = double_des(key_one, key_two, self._pairs[1][0]) == self._pairs[1][1]
        return first and second, {
            "pair_one_match": first,
            "pair_two_match": second,
            "des_operations": self._operations,
            "operation_budget": OPERATION_BUDGET,
        }
