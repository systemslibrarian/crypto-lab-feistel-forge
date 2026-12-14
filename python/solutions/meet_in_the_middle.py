def _fix_odd_parity(key: bytes) -> bytes:
    output = bytearray(key)
    for index, value in enumerate(output):
        data = value & 0xFE
        output[index] = data | (0 if data.bit_count() % 2 else 1)
    return bytes(output)


def _key_from_index(index: int, bits: int, base: bytes) -> bytes:
    output = bytearray(base)
    for position in range(bits):
        bit = (index >> (bits - 1 - position)) & 1
        byte = position // 7
        mask = 1 << (7 - position % 7)
        if bit:
            output[byte] |= mask
        else:
            output[byte] &= ~mask
    return _fix_odd_parity(bytes(output))


def recover(oracle) -> bytes:
    public = oracle.info()
    bits = public["key_bits"]
    count = public["key_count"]
    base = bytes(public["key_base"])
    first, second = public["pairs"]

    table: dict[bytes, list[bytes]] = {}
    for index in range(count):
        key = _key_from_index(index, bits, base)
        middle = bytes(oracle.encrypt((key, bytes(first["plaintext"]))))
        table.setdefault(middle, []).append(key)

    for index in range(count):
        key_two = _key_from_index(index, bits, base)
        middle = bytes(oracle.decrypt((key_two, bytes(first["ciphertext"]))))
        for key_one in table.get(middle, []):
            inner = bytes(oracle.encrypt((key_one, bytes(second["plaintext"]))))
            candidate = bytes(oracle.encrypt((key_two, inner)))
            if candidate == bytes(second["ciphertext"]):
                return key_one + key_two
    raise RuntimeError("the declared two-pair survivor was not found")
