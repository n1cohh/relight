"""A game pack: a folder that says how one dead server talked and what it did.

    pack.toml     which game it is, its services, and the shape of every message
    rules.py      what the server does when it hears each one
    NOTES.md      how that was found out

`rules.py` is ordinary Python and runs with your permissions. Read a pack from
somebody else before you run it.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .wire import NeedMore, Struct, WireError

KINDS = ("tcp", "udp", "http")


class PackError(Exception):
    pass


@dataclass
class Message:
    name: str
    struct: Struct | None = None
    id: object = None
    match: re.Pattern | None = None


@dataclass
class Side:
    """How one end of a service speaks."""

    mode: str = "raw"                   # raw, header, line
    header: Struct | None = None
    type_field: str | None = None
    size_field: str | None = None
    counts: str = "body"                # what the size counts: body or message
    end: bytes = b"\n"
    limit: int = 1 << 20
    encoding: str = "utf-8"
    messages: dict = field(default_factory=dict)

    # -- reading -----------------------------------------------------------

    def cut(self, data: bytes):
        """(message name or None, values, raw bytes, bytes used). used is 0 if more is needed."""
        if self.mode == "raw":
            return None, {"data": data}, data, len(data)
        if self.mode == "line":
            end = data.find(self.end)
            if end < 0:
                if len(data) > self.limit:
                    raise WireError("a line that does not end")
                return None, None, b"", 0
            raw, used = data[:end], end + len(self.end)
            text = raw.rstrip(b"\r").decode(self.encoding, "replace")
            for m in self.messages.values():
                found = m.match.fullmatch(text) if m.match else None
                if found:
                    return m.name, found.groupdict() | {"line": text}, data[:used], used
            return None, {"line": text}, data[:used], used
        try:
            head, at = self.header.decode(data)
        except NeedMore:
            return None, None, b"", 0
        wanted = head.get(self.type_field)
        m = next((m for m in self.messages.values() if m.id == wanted), None)
        if self.size_field:
            total = head[self.size_field] + (0 if self.counts == "message" else at)
            if total < at or total > self.limit:
                raise WireError(f"a message that says it is {total} bytes long")
            if len(data) < total:
                return None, None, b"", 0
            body = data[at:total]
            if m is None:
                return None, head | {"data": body}, data[:total], total
            values, _ = m.struct.decode(body, whole=True)
            return m.name, head | values, data[:total], total
        if m is None:                   # nothing says where it ends: take what there is
            return None, head | {"data": data[at:]}, data, len(data)
        try:
            values, end = m.struct.decode(data, at)
        except NeedMore:
            return None, None, b"", 0
        return m.name, head | values, data[:end], end

    # -- writing -----------------------------------------------------------

    def build(self, name: str, values: dict):
        """(bytes, spans) of a message this side says."""
        m = self.messages.get(name)
        if m is None:
            raise WireError(f"no message is called {name!r}; there are: {', '.join(self.messages) or 'none'}")
        body, spans = m.struct.encode_spans(values)
        if self.mode != "header":
            return body + (self.end if self.mode == "line" else b""), spans
        head = {}
        if self.type_field:
            head[self.type_field] = m.id
        if self.size_field:
            head[self.size_field] = 0
            size = len(self.header.encode(head))
            head[self.size_field] = len(body) + (size if self.counts == "message" else 0)
        raw, head_spans = self.header.encode_spans(head)
        for s in spans:
            s.start += len(raw)
            s.end += len(raw)
        return raw + body, head_spans + spans


@dataclass
class Service:
    name: str
    kind: str
    port: int
    hosts: list
    hears: Side
    says: Side

    def answers(self, host, port, udp):
        if port != self.port or udp != (self.kind == "udp"):
            return False
        return not self.hosts or "*" in self.hosts or host.lower() in self.hosts


@dataclass
class Pack:
    folder: Path
    name: str
    title: str
    game: dict
    services: dict

    @property
    def rules(self) -> Path:
        return self.folder / "rules.py"

    def find(self, host, port, udp=False):
        return next((s for s in self.services.values() if s.answers(host, port, udp)), None)


def _side(table, types, where) -> Side:
    known = {"frame", "header", "type", "size", "counts", "end", "limit", "encoding", "messages"}
    extra = set(table) - known
    if extra:
        raise PackError(f"{where}: nothing here is called {', '.join(sorted(extra))}")
    encoding = table.get("encoding", "utf-8")
    side = Side(mode=table.get("frame", "raw"), encoding=encoding, limit=table.get("limit", 1 << 20),
                end=table.get("end", "\n").encode("latin-1"), counts=table.get("counts", "body"),
                type_field=table.get("type"), size_field=table.get("size"))
    if side.mode not in ("raw", "header", "line"):
        raise PackError(f"{where}: frame is raw, header or line, not {side.mode!r}")
    if side.counts not in ("body", "message"):
        raise PackError(f"{where}: counts is body or message, not {side.counts!r}")
    if side.mode == "header":
        if "header" not in table:
            raise PackError(f"{where}: frame = \"header\" needs a header")
        side.header = Struct(table["header"], types, encoding)
        names = {f.name for f in side.header.fields}
        for key in (side.type_field, side.size_field):
            if key and key not in names:
                raise PackError(f"{where}: the header has no field called {key!r}")
    for name, m in table.get("messages", {}).items():
        if isinstance(m, list):
            m = {"fields": m}
        bad = set(m) - {"id", "fields", "match", "about"}
        if bad:
            raise PackError(f"{where}, {name}: nothing here is called {', '.join(sorted(bad))}")
        struct = Struct(m.get("fields", []), types, encoding)
        struct.check()
        if side.mode == "header" and side.type_field and "id" not in m:
            raise PackError(f"{where}, {name}: needs an id")
        side.messages[name] = Message(name, struct, m.get("id"),
                                      re.compile(m["match"]) if "match" in m else None)
    return side


def load(folder) -> Pack:
    folder = Path(folder)
    path = folder / "pack.toml"
    try:
        table = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise PackError(f"{folder} is not a game pack: it has no pack.toml") from None
    except tomllib.TOMLDecodeError as exc:
        raise PackError(f"{path}: {exc}") from exc
    try:
        types: dict = {}
        for name, fields in table.get("types", {}).items():
            types[name] = Struct(fields, types)
        for struct in types.values():
            struct.check()
        services = {}
        for name, s in table.get("services", {}).items():
            kind = s.get("kind", "tcp")
            if kind not in KINDS:
                raise PackError(f"{name}: kind is one of {', '.join(KINDS)}, not {kind!r}")
            if "port" not in s:
                raise PackError(f"{name}: needs a port")
            services[name] = Service(name, kind, s["port"], [h.lower() for h in s.get("hosts", [])],
                                     _side(s.get("hears", {}), types, f"{name}.hears"),
                                     _side(s.get("says", {}), types, f"{name}.says"))
    except (WireError, re.error) as exc:
        raise PackError(f"{path}: {exc}") from exc
    if not services:
        raise PackError(f"{path}: no services")
    game = table.get("game", {})
    return Pack(folder, folder.name, game.get("title", folder.name), game, services)
