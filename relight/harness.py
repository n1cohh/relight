"""Start a game with its network under Relight's control and write down what it does."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .taint import Trace

AGENT = Path(__file__).with_name("agent.js")


class HarnessError(Exception):
    pass


@dataclass
class Event:
    at: float
    kind: str                   # name, open, send, recv, close, exit, error
    data: dict = field(default_factory=dict)

    def __str__(self):
        d = self.data
        if self.kind == "name":
            return f"looks up {d['host']}"
        if self.kind == "open":
            return f"#{d['conn']} connects to {d['host']}:{d['port']}{'/udp' if d['udp'] else ''}"
        if self.kind == "send":
            return f"#{d['conn']} sends {d['size']} bytes  {preview(bytes.fromhex(d['data']))}"
        if self.kind == "recv":
            if d["got"] < 0:
                return f"#{d['conn']} has nothing to read yet"
            return f"#{d['conn']} asks for {d['asked']} bytes, gets {d['got']}"
        if self.kind == "close":
            return f"#{d['conn']} is closed by the game"
        return f"{self.kind} {d}"


def preview(data: bytes, limit=48) -> str:
    shown = data[:limit]
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in shown)
    more = " …" if len(data) > limit else ""
    if shown and printable >= 0.85 * len(shown):
        return repr(shown.decode("latin-1")) + more
    return shown.hex(" ") + more


class Harness:
    """Runs one game.

    `listen(host, port, udp)` is called the first time the game connects to an
    address and returns the local `(ip, port)` that should answer in its place.
    """

    def __init__(self, argv, listen, *, record=False, record_port=None, modules=(), env=None, cwd=None,
                 instructions=400000, on_event=None, quiet=True):
        self.argv, self.listen = list(argv), listen
        self.options = {"record": record, "port": record_port, "modules": list(modules),
                        "instructions": instructions}
        self.env, self.cwd, self.quiet = env, cwd, quiet
        self.events: list[Event] = []
        self.on_event = on_event
        self.names: dict[str, str] = {}
        self.trace: Trace | None = None
        self._parts, self._code, self._constants = [], [], []
        self._traced, self._exited = threading.Event(), threading.Event()
        self._lock = threading.Lock()
        self.pid = None

    def start(self):
        try:
            import frida
        except ImportError as exc:
            raise HarnessError("Relight needs Frida to watch a game: pip install frida") from exc
        self.started = time.monotonic()
        self.device = frida.get_local_device()
        extra = {"env": self.env} if self.env else {}
        if self.cwd:
            extra["cwd"] = str(self.cwd)
        try:
            self.pid = self.device.spawn(self.argv, stdio="pipe" if self.quiet else "inherit", **extra)
        except (frida.ExecutableNotFoundError, frida.NotSupportedError, frida.PermissionDeniedError) as exc:
            raise HarnessError(f"could not start {self.argv[0]}: {exc}") from exc
        self.session = self.device.attach(self.pid)
        self.session.on("detached", self._detached)
        self.script = self.session.create_script(AGENT.read_text(encoding="utf-8"))
        self.script.on("message", self._message)
        self.script.load()
        self.script.exports_sync.start(self.options)
        self.device.resume(self.pid)
        return self

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()

    def _detached(self, reason, *_):
        self._add("exit", {"reason": reason})
        self._exited.set()
        self._traced.set()

    def _add(self, kind, data):
        event = Event(time.monotonic() - self.started, kind, data)
        with self._lock:
            self.events.append(event)
        if self.on_event:
            self.on_event(event)

    def _message(self, message, data):
        if message["type"] == "error":
            self._add("error", {"message": message.get("description"), "stack": message.get("stack")})
            return
        m = message["payload"]
        kind = m.pop("type")
        if kind == "name":
            ip = self.names.get(m["host"])
            if ip is None:
                n = len(self.names) + 1
                ip = self.names[m["host"]] = f"127.77.{n // 250}.{n % 250 + 1}"
            self.script.post({"type": f"answer-{m['id']}", "ip": ip})
            self._add("name", {"host": m["host"], "ip": ip})
        elif kind == "route":
            self.script.post({"type": f"answer-{m['id']}", **self._route(m)})
        elif kind == "flushed":
            self.script.post({"type": f"answer-{m['id']}"})
        elif kind == "code":
            self._code.append((int(m["base"], 16), data, m["module"], int(m["start"], 16)))
        elif kind == "constants":
            self._constants.append((int(m["base"], 16), data))
        elif kind == "trace-part":
            self._parts.append(data)
        elif kind == "trace":
            self.trace = Trace(b"".join(self._parts), self._code, m["slots"], m["abi"], m["full"],
                               [(n, int(b, 16), z) for n, b, z in m["modules"]], m["stubs"],
                               m["targets"], self._constants)
            self._parts, self._code, self._constants = [], [], []
            self._traced.set()
        else:
            self._add(kind, m)

    def _route(self, m):
        host = next((h for h, ip in self.names.items() if ip == m["ip"]), None)
        if host is None:
            if m["ip"].startswith("127.") or m["ip"] == "0.0.0.0":
                return {}               # the game talking to its own computer
            host = m["ip"]
        try:
            where = self.listen(host, m["port"], m["udp"])
        except OSError as exc:
            self._add("error", {"message": f"nobody can answer {host}:{m['port']}: {exc}"})
            return {}
        if where is None:
            return {}
        return {"ip": where[0], "port": where[1], "host": host, "original": m["port"]}

    def arm(self):
        """Forget what was recorded and start again with the next bytes the game receives."""
        self.trace, self._parts, self._code, self._constants = None, [], [], []
        self._traced.clear()
        import frida
        try:
            self.script.exports_sync.arm()
        except frida.InvalidOperationError:     # the game ended in the meantime
            pass

    def finish_trace(self, timeout=20.0) -> Trace | None:
        """Stop recording and fetch the log. None if the game received nothing."""
        import frida
        if self.trace is None and not self._exited.is_set():
            try:
                if self.script.exports_sync.instructions():
                    self.script.exports_sync.finish("asked")
                    self._traced.wait(timeout)
            except (frida.InvalidOperationError, frida.core.RPCException, frida.TransportError):
                pass
        return self.trace

    def wait(self, timeout=None):
        return self._exited.wait(timeout)

    @property
    def running(self):
        return not self._exited.is_set()

    def stop(self):
        import frida
        if self.pid is not None:
            try:
                self.device.kill(self.pid)
            except (frida.ProcessNotFoundError, frida.InvalidOperationError, frida.PermissionDeniedError,
                    frida.NotSupportedError):       # it ended first
                pass
            self._exited.wait(3)
