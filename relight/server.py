"""The server that answers in place of the dead one."""

from __future__ import annotations

import asyncio
import importlib.util
import itertools
import logging
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field

from .pack import Pack, Service, load
from .wire import WireError

log = logging.getLogger("relight")
REASONS = {200: "OK", 204: "No Content", 301: "Moved Permanently", 302: "Found", 400: "Bad Request",
           403: "Forbidden", 404: "Not Found", 500: "Internal Server Error"}
MAX_BODY = 16 << 20


class Rules:
    """What rules.py registers with `@on("service.message")`."""

    def __init__(self):
        self.handlers: dict[str, list] = {}

    def on(self, *names):
        def register(function):
            for name in names:
                self.handlers.setdefault(name, []).append(function)
            return function
        return register

    def get(self, name):
        return self.handlers.get(name, [])


@dataclass
class Said:
    """One message in either direction, for the log and for the x-ray."""

    at: float
    client: int
    service: str
    direction: str              # "heard" or "said"
    name: str | None
    values: dict | None
    raw: bytes
    start: int                  # where it begins in this connection's stream
    spans: list = field(default_factory=list)
    answered: bool = True


class Client:
    """One connection (or one address, over UDP)."""

    def __init__(self, server, service: Service, number, peer, write, close):
        self.server, self.service, self.id, self.peer = server, service, number, peer
        self._write, self._close = write, close
        self.data: dict = {}
        self.sent = self.received = 0
        self.open = True

    @property
    def ip(self):
        return self.peer[0]

    def say(self, name, **values):
        raw, spans = self.service.says.build(name, values)
        self._send(raw, name, values, spans)

    def say_raw(self, data: bytes):
        self._send(bytes(data), None, None, [])

    def _send(self, raw, name, values, spans):
        if not self.open:
            return
        self.server._note(Said(time.time(), self.id, self.service.name, "said", name, values, raw, self.sent, spans))
        self.sent += len(raw)
        self._write(raw)

    def close(self):
        if self.open:
            self._close()


class Request:
    """An HTTP request. A rule returns the body, or (status, body), or (status, body, headers)."""

    def __init__(self, method, path, query, headers, body, client):
        self.method, self.path, self.query, self.headers, self.body = method, path, query, headers, body
        self.client = client


class World:
    """Everything the rules share. `data` starts empty each time the server starts."""

    def __init__(self, server):
        self._server = server
        self.data: dict = {}

    @property
    def now(self):
        return time.time()

    def clients(self, service=None):
        return [c for c in self._server.clients.values() if service in (None, c.service.name)]

    def after(self, seconds, function, *args):
        """Call something later."""
        return self._server.loop.call_later(seconds, self._server._guard, function, *args)

    def reachable(self, ip, port, then, timeout=4.0):
        """Try to connect to a player's computer, then call `then(True or False)`."""
        async def attempt():
            try:
                _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
                writer.close()
                reached = True
            except (TimeoutError, OSError):
                reached = False
            self._server._guard(then, reached)

        task = self._server.loop.create_task(attempt())
        self._server.tasks.add(task)
        task.add_done_callback(self._server.tasks.discard)

    def log(self, text):
        self._server._tell(f"  {text}")


def _load_rules(pack: Pack) -> Rules:
    rules = Rules()
    if not pack.rules.exists():
        return rules
    spec = importlib.util.spec_from_file_location(f"relight_rules_{pack.name}", pack.rules)
    module = importlib.util.module_from_spec(spec)
    module.on = rules.on
    dont, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = dont
    return rules


class Server:
    """Runs a pack in its own thread.

    With `bind` set, every service listens on its real port there. As the `listen`
    callback of a Harness it opens local ports only when the game asks for them, and
    answers for hosts the pack does not know by listening and writing down what is said.
    """

    def __init__(self, pack: Pack | None = None, *, bind=None, ports=None, tell=None):
        self.pack, self.bind, self.ports = pack, bind, ports or {}
        self.rules = _load_rules(pack) if pack else Rules()
        self.world = World(self)
        self.clients: dict[int, Client] = {}
        self.history: list[Said] = []
        self.keep = 5000
        self.addresses: dict[tuple, tuple] = {}
        self.joined: list[tuple[int, tuple]] = []       # (client, the local address it came to)
        self.scripts: dict[int, list] = {}      # port -> replies to give, in turn, instead of the rules
        self.loop = asyncio.new_event_loop()
        self._numbers = itertools.count(1)
        self._tell = tell or (lambda text: None)
        self._listeners = []
        self.tasks: set = set()
        self._thread = None
        self._lock = threading.Lock()

    # -- starting and stopping -------------------------------------------

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True, name="relight-server")
        self._thread.start()
        if self.bind and self.pack:
            for service in self.pack.services.values():
                port = self.ports.get(service.name, service.port)
                asyncio.run_coroutine_threadsafe(self._listen(service, self.bind, port), self.loop).result(10)
        return self

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def stop(self):
        if self._thread is None:
            return

        async def close():
            for listener in self._listeners:
                listener.close()
            for client in list(self.clients.values()):
                client.close()
            await asyncio.sleep(0)
            tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

        try:
            asyncio.run_coroutine_threadsafe(close(), self.loop).result(5)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self._thread.join(5)
            self._thread = None

    __enter__ = start

    def __exit__(self, *_):
        self.stop()

    def run(self, function, *args, **kwargs):
        """Do something on the server's own thread. Returns a future."""
        async def call():
            return function(*args, **kwargs)
        return asyncio.run_coroutine_threadsafe(call(), self.loop)

    def reload(self):
        """Read the pack again. World data and open connections stay."""
        pack = load(self.pack.folder)
        rules = _load_rules(pack)
        self.pack, self.rules = pack, rules
        for client in self.clients.values():
            client.service = pack.services.get(client.service.name, client.service)

    def __call__(self, host, port, udp):
        """Where the game should go when it wants (host, port)."""
        key = (host, port, udp)
        with self._lock:
            if key not in self.addresses:
                service = self.pack.find(host, port, udp) if self.pack else None
                if service is None:
                    self._tell(f"  no service answers {host}:{port}{'/udp' if udp else ''}: only listening")
                    service = _listener(host, port, udp)
                self.addresses[key] = asyncio.run_coroutine_threadsafe(
                    self._listen(service, "127.0.0.1", 0), self.loop).result(10)
            return self.addresses[key]

    async def _listen(self, service, host, port):
        if service.kind == "udp":
            transport, _ = await self.loop.create_datagram_endpoint(
                lambda: _Datagrams(self, service), local_addr=(host, port))
            self._listeners.append(transport)
            return transport.get_extra_info("sockname")[:2]
        handler = self._http if service.kind == "http" else self._tcp
        server = await asyncio.start_server(lambda r, w: handler(service, r, w), host, port)
        self._listeners.append(server)
        return server.sockets[0].getsockname()[:2]

    # -- talking -----------------------------------------------------------

    def _note(self, said: Said):
        self.history.append(said)
        if len(self.history) > self.keep:
            del self.history[:len(self.history) - self.keep]
        arrow = "<-" if said.direction == "heard" else "->"
        what = f"{said.name} {said.values}" if said.name else said.raw[:48].hex(" ")
        self._tell(f"{arrow} #{said.client} {said.service}: {what}")

    def _guard(self, function, *args):
        """Run a rule. A mistake in it is logged and does not take the server down."""
        try:
            return function(*args)
        except Exception as exc:
            where = traceback.extract_tb(exc.__traceback__)[-1]
            self._tell(f"!! {function.__name__}: {type(exc).__name__}: {exc} ({where.filename}:{where.lineno})")
            log.debug("rule failed", exc_info=True)
            return None

    def _call(self, event, *args):
        handlers = self.rules.get(event)
        for function in handlers:
            self._guard(function, *args, self.world)
        return bool(handlers)

    def _heard(self, client, name, values, raw):
        said = Said(time.time(), client.id, client.service.name, "heard", name, values, raw, client.received)
        client.received += len(raw)
        self._note(said)
        script = self.scripts.get(client.service.port)
        if script is not None:
            turn = client.data.setdefault("turn", 0)
            client.data["turn"] += 1
            if turn < len(script):
                client.say_raw(script[turn])
            else:
                said.answered = False
            return
        service = client.service.name
        said.answered = self._call(f"{service}.{name}" if name else f"{service}.unknown", _Values(values), client)

    def _join(self, service, peer, write, close, local=None):
        client = Client(self, service, next(self._numbers), peer, write, close)
        self.clients[client.id] = client
        self.joined.append((client.id, local))
        self._tell(f"++ #{client.id} {service.name} from {peer[0]}")
        self._call(f"{service.name}.opened", client)
        return client

    def _leave(self, client):
        client.open = False
        if self.clients.pop(client.id, None):
            self._tell(f"-- #{client.id} {client.service.name} left")
            self._call(f"{client.service.name}.closed", client)

    async def _tcp(self, service, reader, writer):
        client = self._join(service, writer.get_extra_info("peername"), writer.write, writer.close,
                            writer.get_extra_info("sockname")[:2])
        data = b""
        try:
            while chunk := await reader.read(65536):
                data += chunk
                while data:
                    name, values, raw, used = client.service.hears.cut(data)
                    if not used:
                        break
                    data = data[used:]
                    self._heard(client, name, values, raw)
                await writer.drain()
        except WireError as exc:
            self._tell(f"!! #{client.id} said something that does not fit the pack: {exc}: {data[:48].hex(' ')}")
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            self._leave(client)
            writer.close()

    async def _http(self, service, reader, writer):
        client = self._join(service, writer.get_extra_info("peername"), writer.write, writer.close,
                            writer.get_extra_info("sockname")[:2])
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                method, target, version = (lines[0].split(" ") + ["", ""])[:3]
                headers = {}
                for line in lines[1:]:
                    key, _, value = line.partition(":")
                    if key:
                        headers[key.strip().lower()] = value.strip()
                size = int(headers.get("content-length", 0))
                if not 0 <= size <= MAX_BODY:
                    raise ValueError(f"a body of {size} bytes")
                body = await reader.readexactly(size) if size else b""
                path, _, query = target.partition("?")
                if "://" in path:
                    path = "/" + path.split("://", 1)[1].partition("/")[2]
                request = Request(method, path, query, headers, body, client)
                said = Said(time.time(), client.id, service.name, "heard", f"{method} {path}", {"query": query},
                            head + body, client.received)
                self._note(said)
                client.received += len(head) + size
                status, body, extra, said.answered = self._route(service, request)
                keep = version == "HTTP/1.1" and headers.get("connection", "").lower() != "close"
                out = {"Content-Length": len(body), "Connection": "keep-alive" if keep else "close", **extra}
                raw = (f"HTTP/1.1 {status} {REASONS.get(status, 'Unknown')}\r\n"
                       + "".join(f"{k}: {v}\r\n" for k, v in out.items()) + "\r\n").encode("latin-1") + body
                client._send(raw, f"{status}", {"body": body[:200]}, [])
                await writer.drain()
                if not keep:
                    break
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ValueError,
                asyncio.CancelledError):
            pass
        finally:
            self._leave(client)
            writer.close()

    def _route(self, service, request):
        for name in (f"{service.name}.{request.method} {request.path}", f"{service.name}.unknown"):
            for function in self.rules.get(name):
                answer = self._guard(function, request, self.world)
                if answer is None:
                    return 500, b"", {}, True
                status, body, headers = 200, answer, {}
                if isinstance(answer, tuple):
                    status, body, headers = (*answer, {})[:3]
                return status, body.encode() if isinstance(body, str) else bytes(body), dict(headers), True
        return 404, b"", {}, False

    def unanswered(self):
        """Messages the game sent that no rule dealt with."""
        return [s for s in self.history if s.direction == "heard" and not s.answered]


class _Values(dict):
    """A message's fields, also as attributes: msg.version"""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(f"the message has no field called {name!r}") from None


class _Datagrams(asyncio.DatagramProtocol):
    def __init__(self, server, service):
        self.server, self.service, self.peers = server, service, {}

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        client = self.peers.get(peer)
        if client is None:
            if len(self.peers) > 10000:         # addresses are free to forge
                self.server._leave(self.peers.pop(next(iter(self.peers))))
            client = self.peers[peer] = self.server._join(
                self.service, peer, lambda raw: self.transport.sendto(raw, peer),
                lambda: self.server._leave(self.peers.pop(peer, client)),
                self.transport.get_extra_info("sockname")[:2])
        try:
            name, values, raw, used = client.service.hears.cut(data)
            if not used:
                raise WireError("the datagram ends too soon")
        except WireError as exc:
            self.server._tell(f"!! #{client.id} said something that does not fit the pack: {exc}")
            return
        self.server._heard(client, name, values, raw)


def _listener(host, port, udp):
    from .pack import Side
    return Service(f"{host}:{port}", "udp" if udp else "tcp", port, [host], Side(), Side())
