"""Relight as an MCP server, so that an agent can work on a dead game.

JSON-RPC 2.0, one message per line, on stdin and stdout.
"""

from __future__ import annotations

import base64
import json
import re
import sys
import traceback
from pathlib import Path

from . import __version__
from .harness import HarnessError
from .pack import PackError, load
from .player import StepError, parse, play
from .screen import ScreenError
from .wire import WireError

INSTRUCTIONS = """\
Relight runs a game whose servers are gone and answers in their place, so that you can work out \
how the servers talked and write a pack that replaces them.

How to go about it:
1. start the game. Every address it calls reaches Relight. look shows who it called and what it said.
2. If a service is unknown, say something to it and take an xray: it shows which bytes of the answer \
the game read, in what order, and which values and texts it compared them with. ask does this on its own \
for binary protocols and usually finds the first replies.
3. Write what you learn in the pack (pack.toml for the shape of messages, rules.py for what the server \
does), then reload and try again. One change at a time.
4. A field is known when an xray shows the game reading it that way. Say in NOTES.md which ones are guesses.

Only work on games whose official servers are closed, with a copy of the game the user has. Do not get \
around copy protection, and do not point this at a live service."""


def _schema(required=(), **properties):
    return {"type": "object", "properties": properties, "required": list(required)}


def _s(text, **more):
    return {"type": "string", "description": text, **more}


def _i(text):
    return {"type": "integer", "description": text}


def _list(text):
    return {"type": "array", "items": {"type": "string"}, "description": text}


class Tools:
    def __init__(self):
        self.lab = None
        self.seen = 0

    # Each method is a tool; its docstring is the description, `SCHEMAS` its arguments.

    def start(self, command, pack=None, port=None, screen=None, modules=(), do=(), folder=None):
        """Start a game with its network answered by Relight. Stops the one that was running."""
        from .lab import Lab
        steps = parse(do)
        self.stop()
        self.lab = Lab(command, load(pack) if pack else None, port=port, screen=screen, modules=modules, cwd=folder)
        self.seen = 0
        self.lab.start()
        play(self.lab, steps)
        return self.look()

    def look(self, wait=5):
        """What happened since the last look: who the game called, what it said, what it was told."""
        lab = self._lab()
        lab.wait_quiet(min(1.0, wait), wait)
        lines, self.seen = lab.lines[self.seen:], len(lab.lines)
        state = "running" if lab.harness.running else "the game has ended"
        return "\n".join([*lines[-200:], f"({state})"])

    def xray(self):
        """What the game's code did with every byte it received since the last xray."""
        return self._lab().xray_text()

    def say(self, hex=None, text=None, message=None, values=None, client=None):
        """Send something to the game on a connection it has open: hex, text, or a message of the pack."""
        lab = self._lab()
        clients = [c for c in lab.server.world.clients() if client in (None, c.id)]
        if not clients:
            raise PackError("the game has no such connection open")
        target = clients[-1]
        if message:
            done = lab.server.run(target.say, message, **(values or {}))
        elif hex is not None:
            done = lab.server.run(target.say_raw, bytes.fromhex(hex))
        else:
            done = lab.server.run(target.say_raw, (text or "").encode())
        done.result(5)
        return self.look(3)

    def ask(self, command, port, pack=None, screen=None, do=(), turns=1, limit=40):
        """Find by trial the reply a game wants from an unknown binary service. Runs the game many times."""
        from .interview import Interview
        from .lab import Lab
        from .report import render_pieces
        steps, loaded, lines = parse(do), load(pack) if pack else None, []
        it = Interview(lambda: Lab(command, loaded, screen=screen, port=port), port,
                       lambda lab: play(lab, steps), tell=lines.append)
        solved = it.run(turns, limit)
        for i, t in enumerate(solved):
            lines.append(f"reply {i + 1}: {t.reply.hex(' ')}\n{render_pieces(t.found)}")
        if it.furthest:
            lines.append(f"not solved; this got furthest: {it.furthest.full()[:64].hex(' ')}\n"
                         + render_pieces(it.furthest.pieces))
        return "\n".join(lines)

    def press(self, steps):
        """Press the game's buttons: "click 336 236", "key Return", "type hello", "wait 2"."""
        play(self._lab(), parse(steps))
        return self.look(3)

    def screenshot(self):
        """The game's screen as a picture. Only when it was started with a screen."""
        lab = self._lab()
        if lab.screen is None:
            raise ScreenError("the game was started without a screen of its own")
        return lab.screen.shot()

    def strings(self, file, contains, limit=60):
        """Texts inside a game file that match a regular expression: hosts, messages, formats."""
        data, want, out = Path(file).read_bytes(), re.compile(contains, re.IGNORECASE), []
        found = [m.group().decode("latin-1") for m in re.finditer(rb"[\x20-\x7e]{4,}", data)]
        found += [m.group().decode("utf-16-le") for m in re.finditer(rb"(?:[\x20-\x7e]\0){4,}", data)]
        for text in found:
            if want.search(text) and text not in out:
                out.append(text)
        return "\n".join(out[:limit]) or "nothing matches"

    def reload(self):
        """Read the pack again after changing it. The game keeps running."""
        lab = self._lab()
        if lab.server.pack is None:
            raise PackError("the game was started without a pack")
        lab.server.reload()
        return "read again"

    def stop(self):
        """Stop the game."""
        if self.lab:
            self.lab.close()
            self.lab = None
        return "stopped"

    def _lab(self):
        if self.lab is None:
            raise HarnessError("no game is running: use start")
        return self.lab


_COMMAND = _list("the game's program and its options, one item each")
_STEPS = _list('buttons to press, in order: "wait 4", "click 336 236", "key Return", "type hello"')
_PACK = _s("folder of the game's pack")
_SCREEN = _s('size of a hidden screen to run the game on, such as "800x600" (Linux)')
SCHEMAS = {
    "start": _schema(["command"], command=_COMMAND, pack=_PACK, port=_i("record only what comes from this port"),
                     screen=_SCREEN, modules=_list("libraries of the game to look inside too"), do=_STEPS,
                     folder=_s("folder to run the game in")),
    "look": _schema(wait=_i("seconds to wait for something to happen (5)")),
    "xray": _schema(),
    "say": _schema(hex=_s("bytes, in hexadecimal"), text=_s("text"), message=_s("name of a message of the pack"),
                   values={"type": "object", "description": "the message's fields"},
                   client=_i("connection number, from look; the newest if left out")),
    "ask": _schema(["command", "port"], command=_COMMAND, port=_i("the unknown service's port"), pack=_PACK,
                   screen=_SCREEN, do=_STEPS, turns=_i("replies to look for (1)"),
                   limit=_i("the most times to run the game for each reply (40)")),
    "press": _schema(["steps"], steps=_STEPS),
    "screenshot": _schema(),
    "strings": _schema(["file", "contains"], file=_s("path of the file"), contains=_s("regular expression")),
    "reload": _schema(),
    "stop": _schema(),
}


def answer(tools, request):
    """The result of one request, or None for a notification."""
    method, params = request.get("method"), request.get("params") or {}
    if "id" not in request:
        return None
    if method == "initialize":
        return {"protocolVersion": params.get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                "serverInfo": {"name": "relight", "version": __version__}, "instructions": INSTRUCTIONS}
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": [{"name": n, "description": getattr(Tools, n).__doc__, "inputSchema": schema}
                          for n, schema in SCHEMAS.items()]}
    if method == "tools/call":
        name = params.get("name")
        if name not in SCHEMAS:
            raise LookupError(f"no tool is called {name!r}")
        try:
            out = getattr(tools, name)(**(params.get("arguments") or {}))
        except (PackError, WireError, HarnessError, ScreenError, StepError, OSError, ValueError, TypeError, re.error) as exc:
            return {"content": [{"type": "text", "text": f"{exc}"}], "isError": True}
        if isinstance(out, bytes):
            return {"content": [{"type": "image", "data": base64.b64encode(out).decode(), "mimeType": "image/png"}]}
        return {"content": [{"type": "text", "text": out}]}
    raise LookupError(f"no method is called {method!r}")


def serve(reader=None, writer=None):
    reader, writer = reader or sys.stdin, writer or sys.stdout
    tools = Tools()
    try:
        for line in reader:
            if not line.strip():
                continue
            try:
                request = json.loads(line)
            except ValueError:
                writer.write(json.dumps({"jsonrpc": "2.0", "id": None,
                                         "error": {"code": -32700, "message": "not JSON"}}) + "\n")
                writer.flush()
                continue
            reply = {"jsonrpc": "2.0", "id": request.get("id")}
            try:
                result = answer(tools, request)
                if result is None:
                    continue
                reply["result"] = result
            except LookupError as exc:
                reply["error"] = {"code": -32601, "message": str(exc)}
            except Exception as exc:                                    # noqa: BLE001
                traceback.print_exc(file=sys.stderr)
                reply["error"] = {"code": -32603, "message": f"{type(exc).__name__}: {exc}"}
            writer.write(json.dumps(reply) + "\n")
            writer.flush()
    finally:
        tools.stop()
