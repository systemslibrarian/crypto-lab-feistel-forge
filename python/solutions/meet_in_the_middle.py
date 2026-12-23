def recover(oracle) -> tuple[int, int]:
    public = oracle.info()
    numbers = list(range(public["key_count"]))  # every candidate key number: 0 to 255
    first, second = public["pairs"]

    # Step 1, forward: encrypt the first plaintext under every candidate first key.
    # One list call costs 256 queries. Remember which key number gave each middle value.
    table = {}
    for k1, middle in zip(numbers, oracle.encrypt(numbers, first["plaintext"])):
        table.setdefault(middle, []).append(k1)

    # Step 2, backward: decrypt the first ciphertext under every candidate second key
    # (256 queries). The right pair meets in the middle: E(K1, P) == D(K2, C).
    for k2, middle in zip(numbers, oracle.decrypt(numbers, first["ciphertext"])):
        for k1 in table.get(middle, []):
            # Step 3: a meeting can happen by chance, so check it on the second pair (2 queries).
            inner = oracle.encrypt(k1, second["plaintext"])
            if oracle.encrypt(k2, inner) == second["ciphertext"]:
                return (k1, k2)

    # Not reached: every game has exactly one pair that explains both known pairs.
    return (0, 0)
