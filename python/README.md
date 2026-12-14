# Feistel Forge Python kit

This dependency-free kit mirrors the browser Challenge. It uses the same real
16-round DES wiring, two fresh eight-bit public key slices, two fresh known
plaintext/ciphertext pairs and the same 520-operation budget.

Write `recover(oracle) -> bytes` in `starters/recover.py`. Return exactly 16
bytes: the first eight-byte DES key followed by the second. `oracle.info()`
returns the public key base, slice width and both known pairs.
`oracle.encrypt((key, block))` and `oracle.decrypt((key, block))` each consume
one operation and require two eight-byte values.

Run the starter:

```bash
python run_game.py --trials 5 --solution starters/recover.py
```

Run the reference meet-in-the-middle program:

```bash
python run_game.py --trials 5 --solution solutions/meet_in_the_middle.py
```

Run the independent fixture and contract tests from this directory:

```bash
python -m unittest discover -s tests -v
```

The included keyspace is intentionally browser-sized. Successful recovery here
demonstrates the meet-in-the-middle structure and its measured operation count;
it does not make full-width DES key search inexpensive.
