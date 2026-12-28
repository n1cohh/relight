# Adding a game

1. Check that its official servers are closed, and that you have your own copy.
2. `relight watch -- the-game` shows who it calls. `relight ask --port N -- the-game` often finds the first replies.
3. Write a pack in `games/<name>`: [docs/packs.md](docs/packs.md) explains the format.
4. In `NOTES.md`, say how each field was found and which ones are guesses.
5. Run `relight check games/<name>` and add a test like the ones in `tests/test_server.py`.

A pack may not contain game files, decompiled code, keys, or player data from captures.

# Working on Relight

```sh
pip install -e ".[dev]"
ruff check .
pytest
```

The tests compile the small clients in `tests/clients` and run them under Frida, so they need Linux and gcc
(`gcc-multilib` for the 32-bit ones). `agent.js` runs inside the game, `taint.py` follows the bytes, `interview.py`
makes the guesses, `server.py` runs packs.
