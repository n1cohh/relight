"""Turn an x-ray into something a person, or Claude, can act on."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field

from .taint import Report

ROLES = ("text", "number", "scan", "compare", "minus", "size", "bits", "index", "passed")


@dataclass
class Piece:
    """Bytes of the conversation that the game handled as one value."""

    conn: int
    start: int
    size: int
    order: str                  # "big", "little", "" for one byte or text
    uses: list = field(default_factory=list)
    name: str = ""

    @property
    def end(self):
        return self.start + self.size


def _shape(use):
    offsets = use.offsets
    lo, hi = min(offsets), max(offsets)
    if hi - lo + 1 != len(offsets):
        return None
    if len(offsets) == 1:
        return lo, 1, ""
    if use.kind in ("text", "number", "scan"):
        return lo, len(offsets), ""
    if list(offsets) == list(range(lo, hi + 1)):
        return lo, len(offsets), "little"
    if list(offsets) == list(range(hi, lo - 1, -1)):
        return lo, len(offsets), "big"
    return None


def pieces(report: Report) -> list[Piece]:
    """Group the uses by the bytes they touch. Overlapping guesses: the widest wins."""
    found: OrderedDict = OrderedDict()
    for use in report.uses:
        shape = _shape(use)
        if shape:
            found.setdefault((use.conn, *shape), []).append(use)
    # A byte swap leaves traces of both orders. The one the game compares is the real one.
    weight = {"compare": 3, "minus": 3, "index": 2, "size": 2, "text": 4, "number": 4}
    out = []
    for (conn, start, size, order), uses in found.items():
        score = max((weight.get(u.kind, 1) + (1 if u.detail not in (None, 0) else 0)) for u in uses)
        out.append((score, Piece(conn, start, size, order, uses)))
    kept: list[Piece] = []
    for _, p in sorted(out, key=lambda t: (-(t[1].size > 1), -t[0], -t[1].size, t[1].start)):
        clash = next((k for k in kept if k.conn == p.conn and p.start < k.end and k.start < p.end), None)
        if clash is None:
            kept.append(p)
        elif (p.start, p.size) == (clash.start, clash.size) or p.start >= clash.start and p.end <= clash.end:
            clash.uses += p.uses
    return sorted(kept, key=lambda p: (p.conn, p.start))


def name_pieces(found, history):
    """Give each piece the name of the pack field those bytes were sent as.

    `history` maps a connection to a list of (offset, [Span], message name)."""
    for p in found:
        width = None
        for start, spans, message in history.get(p.conn, []):
            for s in spans:
                inside = start + s.start <= p.start and p.end <= start + s.end
                if inside and (width is None or s.end - s.start < width):
                    width = s.end - s.start
                    p.name = f"{message}.{s.path}"
    return found


def sayings(piece: Piece) -> list[str]:
    """What the game did with it, in words, most telling first."""
    out = []
    for kind in ROLES:
        for u in piece.uses:
            if u.kind != kind:
                continue
            if kind == "text":
                text = f"compared with the text {u.detail.decode('latin-1')!r}"
            elif kind == "number":
                text = "read as a number written in text"
            elif kind == "scan":
                text = f"searched for {u.detail.decode('latin-1')!r}"
            elif kind in ("compare", "minus"):
                text = "compared with a value that is not fixed" if u.detail is None else f"compared with {_number(u.detail)}"
            elif kind == "bits":
                text = f"masked with {u.detail:#x}"
            elif kind == "size":
                text = f"used as a size in {u.detail}"
            elif kind == "index":
                text = "used to compute an address"
            else:
                text = f"passed to {u.detail}"
            if text not in out:
                out.append(text)
    return out


def _number(n):
    return str(n) if n < 10 else f"{n} ({n:#x})"


def render(report: Report, found=None, conn_names=None) -> str:
    """The whole x-ray as text."""
    found = pieces(report) if found is None else found
    lines = []
    conns = []
    for r in report.received:
        if r.conn not in conns:
            conns.append(r.conn)
    for conn in conns:
        got = [r for r in report.received if r.conn == conn]
        total = max(r.offset + r.data_size for r in got)
        lines.append(f"connection #{conn}{' ' + conn_names[conn] if conn_names and conn in conn_names else ''}: "
                     f"the game took {total} bytes")
        lines.append("  it asked for: " + ", ".join(str(r.asked or r.data_size) for r in got[:24])
                     + (" …" if len(got) > 24 else ""))
        at = min(r.offset for r in got)
        for p in [p for p in found if p.conn == conn] + [None]:
            until = p.start if p else total
            if until > at:
                lines.append(f"  {_range(at, until)}  read, nothing seen being done with it")
            if p is None:
                break
            kind = f"u{p.size * 8} {p.order}-endian" if p.order else ("text" if any(
                u.kind in ("text", "number", "scan") for u in p.uses) else f"u{p.size * 8}" if p.size == 1 else "bytes")
            lines.append(f"  {_range(p.start, p.end)}  {kind}{'  = ' + p.name if p.name else ''}")
            for s in sayings(p)[:8]:
                lines.append(f"             {s}")
            at = max(at, p.end)
    texts = []
    for _, _, text in report.literals:
        t = text.decode("latin-1")
        if t not in texts and len(t) > 1:
            texts.append(t)
    if texts:
        lines.append("text from the game's own file that this code looked at: " + ", ".join(repr(t) for t in texts[:20]))
    if report.full:
        lines.append("the log filled up: what the game did afterwards is missing")
    if not conns:
        lines.append("the game received nothing while this was recording")
    return "\n".join(lines)


def render_pieces(found) -> str:
    lines = []
    for p in found:
        kind = f"u{p.size * 8}" + (f" {p.order}-endian" if p.order else "")
        if any(u.kind in ("text", "number", "scan") for u in p.uses):
            kind = "text"
        lines.append(f"  {_range(p.start, p.end)}  {kind}: {'; '.join(sayings(p)[:5])}")
    return "\n".join(lines)


def _range(a, b):
    return f"[{a}]".ljust(9) if b - a == 1 else f"[{a}-{b - 1}]".ljust(9)
