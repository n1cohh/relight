"""The `relight` command."""

from __future__ import annotations

import argparse
import socket
import sys
import time
from pathlib import Path

from . import __version__
from .harness import HarnessError
from .pack import PackError, load
from .player import StepError, parse, play
from .screen import ScreenError
from .wire import WireError


def _game(p, needed=True):
    p.add_argument("game", nargs="+" if needed else "*", metavar="-- game", help="the game and its options")
    p.add_argument("--do", action="append", default=[], metavar="STEP",
                   help='press something: "wait 4", "click 336 236", "key Return", "type hello"')
    p.add_argument("--screen", nargs="?", const="800x600", metavar="SIZE", help="run it on a hidden screen (Linux)")
    p.add_argument("--module", action="append", default=[], metavar="NAME",
                   help="also look inside this library of the game")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="relight", description="Bring back the servers of dead online games.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("watch", help="start a game and see who it calls and what it says")
    p.add_argument("--pack", help="answer with this pack")
    p.add_argument("--port", type=int, help="x-ray only what arrives from this port")
    p.add_argument("--seconds", type=float, help="stop after this long")
    p.add_argument("--no-xray", action="store_true", help="do not look at what the game does with the answers")
    _game(p)

    p = sub.add_parser("ask", help="find out by trial what the game wants to hear")
    p.add_argument("--port", type=int, required=True, help="the port whose server is unknown")
    p.add_argument("--pack", help="a pack that answers the other ports")
    p.add_argument("--turns", type=int, default=2, help="how many replies to look for (2)")
    p.add_argument("--limit", type=int, default=60, help="the most questions to ask for each reply (60)")
    p.add_argument("--workers", type=int, default=4, help="games to run at the same time (4)")
    p.add_argument("--save", metavar="FOLDER", help="write what was found as the start of a pack")
    _game(p)

    p = sub.add_parser("serve", help="run a pack's server for everybody")
    p.add_argument("pack")
    p.add_argument("--bind", default="127.0.0.1", help="address to listen on (127.0.0.1: only this computer)")
    p.add_argument("--port", action="append", default=[], metavar="SERVICE=PORT", help="use another port for a service")

    p = sub.add_parser("play", help="play a game with its revived server")
    p.add_argument("pack")
    p.add_argument("--at", metavar="HOST", help="use the server a friend is running, instead of your own")
    p.add_argument("--port", action="append", default=[], metavar="SERVICE=PORT", help="the port a friend's service uses")
    _game(p)

    p = sub.add_parser("check", help="look for mistakes in a pack")
    p.add_argument("pack")

    sub.add_parser("mcp", help="let Claude, or another agent, work on a game (MCP over stdio)")

    args = parser.parse_args(argv)
    try:
        return globals()[f"_{args.command}"](args) or 0
    except (PackError, WireError, HarnessError, ScreenError, StepError, OSError) as exc:
        print(f"relight: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def _ports(items, pack):
    out = {}
    for item in items:
        name, _, port = item.partition("=")
        if name not in pack.services or not port.isdigit():
            raise PackError(f"--port {item}: write SERVICE=PORT, where the service is one of {', '.join(pack.services)}")
        out[name] = int(port)
    return out


def _watch(args):
    from .lab import Lab
    steps = parse(args.do)
    lab = Lab(args.game, load(args.pack) if args.pack else None, screen=args.screen, port=args.port,
              record=not args.no_xray, modules=args.module, on_line=lambda line: print(line, flush=True))
    with lab:
        play(lab, steps)
        try:
            lab.harness.wait(args.seconds)
        except KeyboardInterrupt:
            pass
        if not args.no_xray:
            print("\n" + lab.xray_text())


def _ask(args):
    from .interview import Interview, draft
    from .lab import Lab
    from .report import render_pieces
    steps, pack = parse(args.do), load(args.pack) if args.pack else None

    def open_lab():
        return Lab(args.game, pack, screen=args.screen, port=args.port, modules=args.module)

    interview = Interview(open_lab, args.port, lambda lab: play(lab, steps), workers=args.workers,
                          tell=lambda line: print(line, flush=True))
    solved = interview.run(args.turns, args.limit)
    for i, turn in enumerate(solved):
        print(f"\nreply {i + 1}: {turn.reply.hex(' ')}\n{render_pieces(turn.found)}")
    if interview.furthest:
        print("\nThe next reply is not solved: the game said nothing more. The guess that got furthest:")
        print(interview.furthest.full()[:64].hex(" ") + "\n" + render_pieces(interview.furthest.pieces))
    if args.save and solved:
        folder = Path(args.save)
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / "pack.toml"
        if target.exists():
            raise PackError(f"{target} exists already and was left alone")
        target.write_text(draft(solved, args.port, name=folder.name), encoding="utf-8")
        load(folder)
        print(f"\nsaved {target}")
    return 0 if solved else 3


def _serve(args):
    from .server import Server
    pack = load(args.pack)
    ports = _ports(args.port, pack)
    with Server(pack, bind=args.bind, ports=ports, tell=lambda line: print(line, flush=True)):
        for s in pack.services.values():
            print(f"{pack.title}: {s.name} on {args.bind}:{ports.get(s.name, s.port)} ({s.kind})", flush=True)
        while True:
            time.sleep(3600)


def _play(args):
    from .harness import Harness
    pack, steps = load(args.pack), parse(args.do)
    ports = _ports(args.port, pack)
    if not args.at:
        from .lab import Lab
        with Lab(args.game, pack, screen=args.screen, record=False,
                 on_line=lambda line: print(line, flush=True)) as lab:
            play(lab, steps)
            lab.harness.wait()
        return
    address = socket.gethostbyname(args.at)

    def listen(host, port, udp):
        service = pack.find(host, port, udp)
        return (address, ports.get(service.name, service.port)) if service else None

    with Harness(args.game, listen, quiet=False, on_event=lambda e: print(f"game {e}", flush=True)) as harness:
        harness.wait()


def _check(args):
    from .server import _load_rules
    pack = load(args.pack)
    rules = _load_rules(pack)
    known = set()
    for s in pack.services.values():
        known |= {f"{s.name}.{m}" for m in s.hears.messages} | {f"{s.name}.{e}" for e in ("opened", "closed", "unknown")}
    wrong = [n for n in rules.handlers
             if n not in known and not (n.split(".")[0] in pack.services
                                        and pack.services[n.split(".")[0]].kind == "http")]
    silent = [f"{s.name}.{m}" for s in pack.services.values() for m in s.hears.messages
              if not rules.get(f"{s.name}.{m}")]
    print(f"{pack.title}: {len(pack.services)} services, "
          f"{sum(len(s.hears.messages) for s in pack.services.values())} messages from the game, "
          f"{sum(len(s.says.messages) for s in pack.services.values())} from the server")
    for n in wrong:
        print(f"  rules.py answers {n!r}, which the pack does not have")
    for n in silent:
        print(f"  nothing answers {n!r}")
    return 1 if wrong or silent else 0


def _mcp(args):
    from .mcp import serve
    serve()


if __name__ == "__main__":
    sys.exit(main())
