# Relight

**Bring back the servers of dead online games by asking the game what they used to say.**

When a company turns off a game's servers, the server program is gone, but every player still has the other half of the
conversation: the game. It knows how to read the server's answers, because it has to. Relight runs the game, answers in
the server's place, and watches the game's own machine code to see what it does with each byte.

![Two copies of Warmux in the same online battle](docs/battle.jpg)

Two copies of [Warmux](games/warmux) in one online battle. Its last release was in 2011 and its list of servers no longer
works. Relight worked out the protocol from the game alone. [Watch it](docs/warmux-online.mp4).

## What it looks like

Ask an unknown service's port what the game wants to hear. Nobody tells Relight anything about the protocol:

```console
$ relight ask --port 9997 --pack games/warmux --turns 1 --screen \
    --do "wait 4.5" --do "click 336 236" -- /usr/games/warmux --size 800x600
  00 00 00 00   4 read, 238 new places in the code
  00 00 00 01 00 00 00 00   8 read, 241 new places in the code
  00 00 00 01 00 00 00 14 01 01 01 01 …   28 read, 141 new places in the code
  00 00 00 01 00 00 00 0b 4d 61 73 73 …   19 read, and the game answered 00 00 00 03 00 00 00 08
solved with 19 questions in 35 s

  [0-3]      u32 big-endian: compared with 1
  [4-7]      u32 big-endian: compared with 20 (0x14); used as a size in SDLNet_TCP_Recv
  [8-18]     text: compared with the text 'Bad version'; compared with the text 'MassMurder!'
```

(Shortened.) `MassMurder!` is the password the real server had to say. The game had been waiting to hear it.

## How it works

1. **Every connection comes to Relight.** [Frida](https://frida.re) loads a small script into the game that redirects
   its name lookups and connections. The game's files are not changed.
2. **X-ray.** When the game receives data, Relight records each instruction that its code runs. It then replays that log
   and follows every received byte through registers and memory. It sees that bytes 0 to 3 are a big-endian number
   compared with 1, that the next four are a length, and which text the rest is compared with.
3. **Ask.** `relight ask` turns each x-ray into better guesses, runs the game again, and develops the guess that got
   furthest. There is no AI in this step.
4. **Pack.** What is learned goes in a [game pack](docs/packs.md): the shape of the messages in TOML, and what the
   server does in a few lines of Python.
5. **Claude, or another agent, does the rest.** `relight mcp` gives an agent the same tools: start the game, press its
   buttons, see its screen, send it something, take an x-ray, fix the pack, try again.

## Install

Python 3.11 or later.

```sh
git clone https://github.com/n1cohh/relight && cd relight
pip install .
```

With Claude Code: `claude mcp add relight -- relight mcp`, then ask it to work on your game.

## Use

| Command | What it does |
| --- | --- |
| `relight watch -- game.exe` | Start a game and see who it calls, what it says, and an x-ray of what it does with the answers |
| `relight ask --port N -- game.exe` | Find out by trial what the game wants to hear. `--save` writes the start of a pack |
| `relight play games/warmux -- /usr/games/warmux` | Play with the revived server |
| `relight serve games/warmux --bind 0.0.0.0` | Run the server for other people |
| `relight play games/warmux --at HOST -- /usr/games/warmux` | Play on the server a friend runs |
| `relight check games/warmux` | Look for mistakes in a pack |

Web services listen on port 80, which needs administrator rights on some systems. `--port list=8080` picks another one,
for `serve` and for `play --at`.

## Does it get it right?

Warmux is a good test because Ubuntu still ships its original server. It was kept aside until the pack was finished.
Then both servers were given the same bytes: **6 of 8 answers are identical, byte for byte**. The other two are written up
in [the pack's notes](games/warmux/NOTES.md), and [`tests/compare_warmux.py`](tests/compare_warmux.py) repeats the
comparison.

That is one game with a small protocol. It does not say how Relight does on a big one.

## Limits

- **One game so far.** Warmux needed a server that lists battles; the battles run on the players' computers. A game whose
  server ran the world needs much more work in `rules.py`, and nothing can recover rules that only the server knew.
- **Encryption.** The x-ray follows bytes from the network. Data the game decrypts in a library first is not followed yet.
- **Windows and macOS.** On 64-bit Windows the x-ray and `ask` are tested on small programs built for the purpose, not on a
  real game yet. The code for 32-bit Windows games is written and untested. The Warmux results above are from Linux.
  macOS and ARM are not supported.
- **Anti-cheat and packed programs** usually refuse to run this way. Relight does not try to get around them.
- **Text protocols.** `watch` shows the words a game compares. `ask` is made for binary protocols over TCP.

## Rules of the house

Relight is for games whose official servers are closed, with a copy you already have. Packs contain no game files and no
code from the game. Do not point it at a service that is still running. Laws on this differ between countries.

A pack's `rules.py` is ordinary Python and runs with your permissions: read it before running a stranger's pack.

## Help wanted

The most useful thing anyone can do is [add a game](CONTRIBUTING.md). Capture its traffic too if its servers are still up
and closing soon: afterwards that is impossible.

[MIT](LICENSE)
