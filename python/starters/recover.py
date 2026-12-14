def recover(oracle) -> bytes:
    public = oracle.info()
    base = public["key_base"]
    pairs = public["pairs"]

    # TODO: meet in the middle over public["key_count"] candidates per side.
    # oracle.encrypt((key, block)) and oracle.decrypt((key, block)) each accept
    # two eight-byte values and return one eight-byte DES block.
    _ = (base, pairs)
    return bytes(16)
