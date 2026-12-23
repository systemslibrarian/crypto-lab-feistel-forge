def recover(oracle) -> tuple[int, int]:
    public = oracle.info()
    print(public["key_count"], "candidate keys on each side, numbered 0 to", public["key_count"] - 1)
    first, second = public["pairs"]
    # first["plaintext"] and first["ciphertext"] are 8 bytes each, and so is the second pair.
    # The secret keys K1 and K2 gave first["ciphertext"] = E(K2, E(K1, first["plaintext"])).
    #
    # oracle.encrypt(k, block) runs DES on 8 bytes under key number k and returns 8 bytes.
    # oracle.decrypt(k, block) undoes it. Give a list of key numbers to get a list of blocks.
    # Each key number costs 1 query, and a game has 520 queries.
    #
    # TODO: find the key numbers k1 and k2 of K1 and K2, then return them as (k1, k2).
    return (0, 1)
