"""Messages described as text, turned into bytes and back.

A field is `name:type`, optionally `name:type=value` when it never changes:

    id:u32be=1          sign:text(u32be)=MassMurder!        games:list(u32be, game)

Types: u8 i8, u16 u24 u32 u64 i16 i32 i64 f32 f64 with `le` or `be`, varint, ip4 (and ip4le, back to front),
bool(<number>), text(<size>), bytes(<size>), text0 (ends in a zero byte), rest,
textrest, and list(<count>, <type name>). A <size> or <count> is a number, a number
type sent in front of the data, or the name of an earlier field.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass


class WireError(ValueError):
    pass


class NeedMore(WireError):
    """The data ends before the message does."""


_NUMBERS = {"u8": "B", "i8": "b"}
for _order, _mark in (("le", "<"), ("be", ">")):
    for _name, _code in (("u16", "H"), ("u32", "I"), ("u64", "Q"), ("i16", "h"), ("i32", "i"),
                         ("i64", "q"), ("f32", "f"), ("f64", "d")):
        _NUMBERS[_name + _order] = _mark + _code

_FIELD = re.compile(r"^\s*(\w+)\s*:\s*([^=]+?)\s*(?:=(.*))?$", re.DOTALL)
MAX_ITEMS = 1 << 20


@dataclass(frozen=True)
class Kind:
    name: str
    args: tuple = ()


def parse_kind(text: str) -> Kind:
    text = text.strip()
    m = re.fullmatch(r"(\w+)\s*(?:\((.*)\))?", text, re.DOTALL)
    if not m:
        raise WireError(f"cannot read the type {text!r}")
    name, inner = m.groups()
    args = tuple(a.strip() for a in inner.split(",")) if inner is not None else ()
    if name in _NUMBERS or name in ("u24be", "u24le", "varint", "ip4", "ip4le", "text0", "rest", "textrest"):
        want = 0
    elif name in ("bool", "text", "bytes"):
        want = 1
    elif name == "list":
        want = 2
    else:
        raise WireError(f"there is no type called {name!r}")
    if len(args) != want or any(not a for a in args):
        raise WireError(f"{name} needs {want} argument(s), not {len(args)}: {text!r}")
    if name == "bool" and args[0] not in _NUMBERS:
        raise WireError(f"bool needs a number type, not {args[0]!r}")
    return Kind(name, args)


@dataclass(frozen=True)
class Field:
    name: str
    kind: Kind
    fixed: object = None


def parse_field(text: str) -> Field:
    m = _FIELD.match(text)
    if not m:
        raise WireError(f"cannot read the field {text!r}: write it as name:type")
    name, kind_text, value = m.groups()
    kind = parse_kind(kind_text)
    fixed = None
    if value is not None:
        if kind.name in _NUMBERS and _NUMBERS[kind.name][-1] in "fd":
            fixed = float(value)
        elif kind.name in _NUMBERS or kind.name in ("varint", "u24be", "u24le"):
            fixed = int(value, 0)
        elif kind.name == "bool":
            fixed = value.strip().lower() in ("1", "true", "yes")
        elif kind.name in ("bytes", "rest"):
            fixed = bytes.fromhex(value)
        elif kind.name == "list":
            raise WireError(f"{name}: a list cannot have a fixed value")
        else:
            fixed = value
    return Field(name, kind, fixed)


@dataclass
class Span:
    """Which bytes of an encoded message belong to which field."""

    path: str
    start: int
    end: int
    kind: str


class Struct:
    """An ordered set of fields."""

    def __init__(self, fields, types=None, encoding="utf-8"):
        self.fields = [f if isinstance(f, Field) else parse_field(f) for f in fields]
        self.types, self.encoding = types if types is not None else {}, encoding
        seen = set()
        for f in self.fields:
            if f.name in seen:
                raise WireError(f"two fields are called {f.name!r}")
            seen.add(f.name)

    def check(self):
        """Raise if a list names a type that does not exist, or a size a field that does not."""
        before = set()
        for f in self.fields:
            if f.kind.name == "list" and f.kind.args[1] not in self.types:
                raise WireError(f"{f.name}: there is no type called {f.kind.args[1]!r}")
            if f.kind.name in ("text", "bytes", "list"):
                size = f.kind.args[0]
                if not (size.isdigit() or size in _NUMBERS or size in ("varint", "u24be", "u24le")
                        or size in before):
                    raise WireError(f"{f.name}: {size!r} is not a number, a number type or an earlier field")
            before.add(f.name)

    # -- writing -----------------------------------------------------------

    def encode(self, values=None) -> bytes:
        return self.encode_spans(values)[0]

    def encode_spans(self, values=None, prefix=""):
        """(bytes, [Span])"""
        values = dict(values or {})
        sized = {f.kind.args[0]: f for f in self.fields
                 if f.kind.name in ("text", "bytes", "list") and f.kind.args[0] in {g.name for g in self.fields}}
        out, spans = bytearray(), []
        for f in self.fields:
            if f.name in values:
                value = values.pop(f.name)
            elif f.fixed is not None:
                value = f.fixed
            elif f.name in sized:           # a size that is its own field fills itself in
                target = sized[f.name]
                value = len(self._raw(target, values.get(target.name, target.fixed)))
            else:
                raise WireError(f"{prefix or 'the message'} needs a value for {f.name!r}")
            start = len(out)
            path = f"{prefix}{f.name}"
            try:
                self._write(f, value, out, spans, path)
            except (struct.error, TypeError, ValueError, AttributeError) as exc:
                if isinstance(exc, WireError):
                    raise
                raise WireError(f"{path}: {value!r} does not fit in {f.kind.name}: {exc}") from exc
            if f.kind.name != "list":
                spans.append(Span(path, start, len(out), f.kind.name))
        if values:
            raise WireError(f"no field is called {', '.join(sorted(values))}")
        return bytes(out), spans

    def _raw(self, f, value):
        if value is None:
            raise WireError(f"a value for {f.name!r} is missing")
        if f.kind.name == "text":
            return value.encode(self.encoding) if isinstance(value, str) else bytes(value)
        return value

    def _count(self, size, n, out, spans, path):
        if size.isdigit():
            if n != int(size):
                raise WireError(f"{path}: needs exactly {size}, not {n}")
        elif size in _NUMBERS or size in ("varint", "u24be", "u24le"):
            start = len(out)
            out += _pack(size, n)
            spans.append(Span(f"{path}.size", start, len(out), size))

    def _write(self, f, value, out, spans, path):
        name, args = f.kind.name, f.kind.args
        if name in _NUMBERS or name in ("varint", "u24be", "u24le"):
            out += _pack(name, value)
        elif name == "bool":
            out += _pack(args[0], 1 if value else 0)
        elif name in ("ip4", "ip4le"):
            out += _ip(value) if name == "ip4" else _ip(value)[::-1]
        elif name in ("text", "bytes"):
            raw = self._raw(f, value)
            if args[0].isdigit() and name == "text" and len(raw) < int(args[0]):
                raw = raw.ljust(int(args[0]), b"\0")        # a fixed box of text is padded
            self._count(args[0], len(raw), out, spans, path)
            out += raw
        elif name == "text0":
            raw = value.encode(self.encoding) if isinstance(value, str) else bytes(value)
            if b"\0" in raw:
                raise WireError(f"{path}: the text has a zero byte in it")
            out += raw + b"\0"
        elif name in ("rest", "textrest"):
            out += value.encode(self.encoding) if isinstance(value, str) else bytes(value)
        elif name == "list":
            items = list(value)
            self._count(args[0], len(items), out, spans, path)
            for i, item in enumerate(items):
                raw, inner = self.types[args[1]].encode_spans(item, f"{path}[{i}].")
                spans += [Span(s.path, s.start + len(out), s.end + len(out), s.kind) for s in inner]
                out += raw

    # -- reading -----------------------------------------------------------

    def decode(self, data: bytes, start=0, *, whole=False):
        """(values, position after them)"""
        values, at = {}, start
        for f in self.fields:
            values[f.name], at = self._read(f, data, at, values)
            if f.fixed is not None and values[f.name] != f.fixed:
                raise WireError(f"{f.name} is {values[f.name]!r}, not {f.fixed!r}")
        if whole and at != len(data):
            raise WireError(f"{len(data) - at} bytes are left over after the last field")
        return values, at

    def _size(self, size, data, at, values):
        if size.isdigit():
            return int(size), at
        if size in _NUMBERS or size in ("varint", "u24be", "u24le"):
            n, at = _unpack(size, data, at)
        else:
            n = values[size]
        if n < 0:
            raise WireError(f"a size of {n}")
        return n, at

    def _read(self, f, data, at, values):
        name, args = f.kind.name, f.kind.args
        if name in _NUMBERS or name in ("varint", "u24be", "u24le"):
            return _unpack(name, data, at)
        if name == "bool":
            n, at = _unpack(args[0], data, at)
            return n != 0, at
        if name in ("ip4", "ip4le"):
            raw = _take(data, at, 4)
            return ".".join(str(b) for b in (raw if name == "ip4" else raw[::-1])), at + 4
        if name in ("text", "bytes"):
            n, at = self._size(args[0], data, at, values)
            raw = _take(data, at, n)
            if name == "text":
                if args[0].isdigit():
                    raw = raw.split(b"\0")[0]
                return raw.decode(self.encoding, "replace"), at + n
            return bytes(raw), at + n
        if name == "text0":
            end = data.find(b"\0", at)
            if end < 0:
                raise NeedMore(f"{f.name} has no end")
            return data[at:end].decode(self.encoding, "replace"), end + 1
        if name == "rest":
            return bytes(data[at:]), len(data)
        if name == "textrest":
            return data[at:].decode(self.encoding, "replace"), len(data)
        n, at = self._size(args[0], data, at, values)
        if n > MAX_ITEMS:
            raise WireError(f"{f.name} says it has {n} items")
        items = []
        for _ in range(n):
            item, at = self.types[args[1]].decode(data, at)
            items.append(item)
        return items, at


def _take(data, at, n):
    if at + n > len(data):
        raise NeedMore(f"{n} bytes are needed and {len(data) - at} are left")
    return data[at:at + n]


def _ip(value):
    parts = [int(p) for p in str(value).split(".")]
    if len(parts) != 4:
        raise WireError(f"{value!r} is not an address")
    return bytes(parts)


def _pack(name, value):
    if name == "varint":
        if value < 0:
            raise WireError("a varint cannot be negative")
        out = bytearray()
        while value > 0x7F:
            out.append(value & 0x7F | 0x80)
            value >>= 7
        out.append(value)
        return bytes(out)
    if name.startswith("u24"):
        return int(value).to_bytes(3, "big" if name.endswith("be") else "little")
    code = _NUMBERS[name]
    return struct.pack(code, value if code[-1] in "fd" else int(value))


def _unpack(name, data, at):
    if name == "varint":
        value = shift = 0
        while True:
            b = _take(data, at, 1)[0]
            at += 1
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value, at
            shift += 7
            if shift > 63:
                raise WireError("a varint that does not end")
    if name.startswith("u24"):
        return int.from_bytes(_take(data, at, 3), "big" if name.endswith("be") else "little"), at + 3
    size = struct.calcsize(_NUMBERS[name])
    return struct.unpack(_NUMBERS[name], _take(data, at, size))[0], at + size
