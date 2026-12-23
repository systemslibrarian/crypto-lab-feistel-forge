# Feistel Forge Python kit

This kit plays the same game as the Challenge on the Feistel Forge page, on your
own computer. It needs Python 3.10 or newer and nothing else.

## Start here

1. Open `starters/recover.py` and write your attack in `recover(oracle)`.
2. From this folder, run it:

   ```bash
   python run_game.py starters/recover.py
   ```

3. When you are stuck, read `solutions/meet_in_the_middle.py`.

## The game

A plaintext P was encrypted twice with DES: C = E(K2, E(K1, P)). The candidate
keys differ only in 8 key bits, so there are 256 candidate keys for K1 and the
same 256 for K2, numbered 0 to 255. The other 48 key bits are new and secret in
every game, so you cannot run DES under a candidate key yourself: the oracle
does it for you and counts every run.

Every game draws two different secret keys and two different known plaintexts,
and the game checks that exactly one pair of candidate keys explains both known
pairs.

Your program receives an `oracle` with three methods:

- `oracle.info()` returns a dictionary: `key_bits` (8), `key_count` (256),
  `query_budget` (520) and `pairs`, a list of two known pairs. Each pair is a
  dictionary with `plaintext` and `ciphertext`, 8 bytes each. It is free, at
  most 2 times in a game.
- `oracle.encrypt(k, block)` runs DES on the 8-byte `block` under key number
  `k` and returns 8 bytes.
- `oracle.decrypt(k, block)` undoes `encrypt`.

Instead of one key number `k` you can give a list of key numbers, for example
`oracle.encrypt([0, 1, 2], block)`. Then you get a list of blocks, one for each
key number. Each key number costs 1 query, and a game has 520 queries.

## How to win

Return two whole numbers, `(k1, k2)`: the key number of K1 and then the key
number of K2. You win if these two keys turn both known plaintexts into their
ciphertexts.

A game ends as an error, never as a win, and the batch stops, if your program
breaks a rule: a wrong call, a wrong return type, more than 520 queries, a third
`info()`, an error, or more than 4 seconds in one game. This holds even when
your program catches the error. As on the page, your program runs in a separate
Python process and sees only the oracle's answers.

A random guess wins about 1 game in 65,000. The worked solution wins every game
with 514 queries.

## What is in the kit

- `starters/recover.py`: the starter, the same as on the page.
- `solutions/meet_in_the_middle.py`: the worked solution, the same as on the page.
- `run_game.py`: plays fresh games and counts your wins. Add `--trials 20` for
  more games (up to 1,000).
- `oracle.py`: the game itself, with a DES written from FIPS 46-3 for this
  classroom game only.
- `labkit/helpers.py`: the helpers that the page also gives you: `hex`, `xor`,
  `blocks`, `concat`, `equal`, `complement` and `fill`.
- `fixtures/`: test values. `oracle-fixtures.json` has the FIPS 46-3 worked
  example and two double-DES games made with OpenSSL; `decisions.json` lists
  what the page and the kit accept and refuse.
- `tests/`: run them with `python -m unittest discover -s tests -v`.

The 8-bit key slices make the game fast enough for a browser. With real 56-bit
keys the same attack needs about 2^57 DES operations and a table of 2^56
entries, so it shows how double DES is weak; it does not make real DES key
search cheap.
