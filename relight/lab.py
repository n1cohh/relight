"""A game running with its dead server replaced, open for questions."""

from __future__ import annotations

import os
import threading
import time

from .harness import Harness
from .report import name_pieces, pieces, render
from .screen import Screen
from .server import Server
from .taint import analyze


class Lab:
    def __init__(self, argv, pack=None, *, screen=None, record=True, port=None, modules=(), env=None, cwd=None,
                 instructions=400000, on_line=None):
        self.lines: list[str] = []
        self.on_line = on_line
        self._lock = threading.Lock()
        self.screen = Screen(screen) if screen else None
        self.server = Server(pack, tell=self._tell)
        full = {**(self.screen.env if self.screen else os.environ), **(env or {})}
        self.harness = Harness(argv, self.server, record=record, record_port=port, modules=modules, env=full,
                               cwd=cwd, instructions=instructions, on_event=self._event)
        self._conns: dict[int, str] = {}

    def start(self):
        self.server.start()
        try:
            self.harness.start()
        except BaseException:
            self.close()
            raise
        return self

    __enter__ = start

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self.harness.pid is not None:
            self.harness.stop()
        self.server.stop()
        if self.screen:
            self.screen.close()
            self.screen = None

    def _tell(self, line):
        with self._lock:
            self.lines.append(line)
        if self.on_line:
            self.on_line(line)

    def _event(self, event):
        if event.kind == "open":
            self._conns[event.data["conn"]] = f"({event.data['host']}:{event.data['port']})"
        if event.kind == "recv" and event.data["got"] < 0:
            return
        self._tell(f"game {event}")

    def wait_quiet(self, quiet=1.0, timeout=10.0):
        """Wait until nothing has happened for a while."""
        until = time.monotonic() + timeout
        seen, since = len(self.lines), time.monotonic()
        while time.monotonic() < until and self.harness.running:
            time.sleep(0.05)
            if len(self.lines) != seen:
                seen, since = len(self.lines), time.monotonic()
            elif time.monotonic() - since > quiet:
                return

    def _sent(self):
        """What the server said, by the game's own connection numbers.

        The two ends number their connections separately. They match on order: the nth
        connection the game opened to a service is the nth client that service saw.
        """
        theirs, ours = {}, {}
        for e in self.harness.events:
            if e.kind == "open":
                key = self.server.addresses.get((e.data["host"], e.data["port"], e.data["udp"]))
                theirs.setdefault(key, []).append(e.data["conn"])
        by_client = {}
        for s in self.server.history:
            if s.direction == "said":
                by_client.setdefault(s.client, []).append((s.start, s.spans, s.name))
        for number, address in self.server.joined:
            ours.setdefault(address, []).append(number)
        return {conn: by_client.get(client, []) for address, conns in theirs.items()
                for conn, client in zip(conns, ours.get(address, []))}

    def xray(self):
        """(report, pieces) of everything the game received since the last time."""
        trace = self.harness.finish_trace()
        if trace is None:
            return None, []
        report = analyze(trace)
        found = name_pieces(pieces(report), self._sent())
        if self.harness.running:
            self.harness.arm()
        return report, found

    def xray_text(self):
        report, found = self.xray()
        if report is None:
            return "the game has received nothing since the last x-ray"
        return render(report, found, self._conns)
