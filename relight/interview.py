"""Find out, with nobody's help, what a game wants to hear.

Each question is one run of the game with a guessed reply. The x-ray of that run
says which bytes were compared with what, so the next guess is not random: it is
the value the game was looking for. The guess that got the game furthest is
developed first, until the game answers.
"""

from __future__ import annotations

import heapq
import itertools
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .report import pieces

PAD = 8192
FILLERS = (b"\0", b"\x01", b"A")


@dataclass
class Outcome:
    reply: bytes                    # the guess, without padding
    filler: bytes
    said: bytes | None              # what the game answered, if it did
    consumed: int                   # bytes of the guess it had read when it answered or gave up
    pieces: list
    literals: list
    visited: frozenset
    crashed: bool = False
    heard: bytes = b""              # what the game had said just before

    def full(self):
        """The bytes the game really read."""
        return (self.reply + self.filler * PAD)[:self.consumed]


@dataclass
class Turn:
    """One step of the conversation, solved."""

    heard: bytes
    reply: bytes
    answer: bytes | None
    found: list = field(default_factory=list)
    questions: int = 0
    seconds: float = 0.0


class Interview:
    """`open_lab()` returns a Lab that is not started; `drive(lab)` presses the game's buttons."""

    def __init__(self, open_lab, port, drive=None, *, workers=4, quiet=1.0, patience=12.0, tell=None):
        self.open_lab, self.port, self.drive = open_lab, port, drive
        self.workers, self.quiet, self.patience = workers, quiet, patience
        self.tell = tell or (lambda text: None)
        self.furthest: Outcome | None = None    # when a turn is not solved: the guess that got furthest

    # -- one question ------------------------------------------------------

    def ask(self, before: list[bytes], guess: bytes, filler=b"\0") -> Outcome | None:
        """Play `before`, then the guess, and see what the game does. None if it never got there."""
        lab = self.open_lab()
        lab.server.scripts[self.port] = [*before, guess + filler * max(0, PAD - len(guess))]
        turn, skip = len(before), sum(map(len, before))
        with lab:
            if self.drive:
                self.drive(lab)
            until = time.monotonic() + self.patience
            seen, since = -1, time.monotonic()
            while time.monotonic() < until and lab.harness.running:
                time.sleep(0.03)
                if len(lab.harness.events) != seen:
                    seen, since = len(lab.harness.events), time.monotonic()
                talk = self._talk(lab)
                if talk and len(talk[1]) > turn + 1:
                    break
                if talk and len(talk[1]) > turn and time.monotonic() - since > self.quiet:
                    break
            running = lab.harness.running
            report, _ = lab.xray()
            talk = self._talk(lab)
        if not talk or len(talk[1]) <= turn:
            return None
        conn, sends, reads = talk
        said = sends[turn + 1] if len(sends) > turn + 1 else None
        read = reads[turn + 1] if said is not None else reads[-1]
        found = [p for p in pieces(report) if p.conn == conn and p.start >= skip] if report else []
        for p in found:
            p.start -= skip
        found = [p for p in found if said is None or p.end <= read - skip]
        literals = [t for _, _, t in report.literals] if report else []
        return Outcome(guess, filler, said, max(0, read - skip), found, literals,
                       report.visited if report else frozenset(), not running and said is None, sends[turn])

    def _talk(self, lab):
        """(connection, what the game said, bytes read before each time it spoke and at the end)"""
        conns = [e.data["conn"] for e in lab.harness.events
                 if e.kind == "open" and e.data["port"] == self.port]
        best = None
        for conn in conns:
            sends, reads, read = [], [], 0
            for e in list(lab.harness.events):
                if e.data.get("conn") != conn:
                    continue
                if e.kind == "send":
                    sends.append(bytes.fromhex(e.data["data"]))
                    reads.append(read)
                elif e.kind == "recv" and e.data["got"] > 0:
                    read += e.data["got"]
            if sends and best is None:
                best = (conn, sends, [*reads, read])
        return best

    # -- one turn of the conversation ----------------------------------------

    def solve(self, before: list[bytes], limit=60) -> Turn | None:
        """Look for a reply that makes the game say something else."""
        started = time.monotonic()
        queue, seen, covered = [], set(), set()
        ticket = itertools.count()
        asked = 0

        def push(priority, guess, filler):
            key = (guess.rstrip(filler), filler)
            if key not in seen:
                seen.add(key)
                heapq.heappush(queue, (*priority, next(ticket), guess, filler))

        for n, filler in enumerate(FILLERS):
            push((0, n), b"", filler)
        best, self.furthest, most = None, None, -1
        with ThreadPoolExecutor(self.workers) as pool:
            while queue and asked < limit and best is None:
                batch = [heapq.heappop(queue) for _ in range(min(self.workers, len(queue), limit - asked))]
                outcomes = list(pool.map(lambda b: self.ask(before, b[-2], b[-1]), batch))
                asked += len(batch)
                for outcome in outcomes:
                    if outcome is None:
                        continue
                    new = len(outcome.visited - covered)
                    covered |= outcome.visited
                    if (outcome.consumed, len(outcome.visited)) > (0, most):
                        self.furthest, most = outcome, len(outcome.visited)
                    self.tell(f"  {outcome.full()[:24].hex(' ') or '(nothing read)'}{' …' if outcome.consumed > 24 else ''}"
                              f"   {outcome.consumed} read, {new} new places in the code"
                              + (f", and the game answered {outcome.said[:16].hex(' ')}" if outcome.said is not None else ""))
                    if outcome.said is not None:
                        if best is None or outcome.consumed < best.consumed:
                            best = outcome
                        continue
                    for n, (guess, why) in enumerate(self._next(outcome)):
                        push((-new, n), guess, outcome.filler)
            if best is None:
                return None
            best, extra = self._shrink(before, best)
        self.furthest = None
        return Turn(best.heard, best.full(), best.said, best.pieces, asked + extra, time.monotonic() - started)

    def _next(self, outcome: Outcome):
        """Better guesses, the ones about the last thing the game looked at first."""
        base = outcome.full()
        uses = sorted(((u, p) for p in outcome.pieces for u in p.uses), key=lambda t: -t[0].order)
        done = set()

        def make(changes):
            size = max([len(base), *(at + len(b) for at, b in changes)])
            guess = bytearray(base.ljust(size, outcome.filler))
            for at, b in changes:
                guess[at:at + len(b)] = b
            return bytes(guess)

        numbers = [p for p in outcome.pieces
                   if any(u.kind in ("size", "compare", "minus", "index", "bits") for u in p.uses)]
        texts = [(u.detail, p.start) for u, p in uses if u.kind == "text"]
        out = []
        # A text the game compares, with the number in front of it (if any) as its length.
        for text, start in texts[:8]:
            for p in numbers:
                if p.end == start:
                    out.append((make([(p.start, _number(len(text), p)), (start, text)]), "text"))
        # A text the game only looked at: a wrong length may have ended the comparison early.
        sizes = [p for p in numbers if any(u.kind == "size" for u in p.uses)] or numbers
        for text in [t for t in dict.fromkeys(reversed(outcome.literals)) if t not in [t for t, _ in texts]][:8]:
            for p in sizes[-2:]:
                out.append((make([(p.start, _number(len(text), p)), (p.end, text)]), "text"))
        for u, p in uses:
            if u.kind == "text":
                out.append((make([(p.start, u.detail)]), "text"))
            elif u.kind in ("compare", "minus") and isinstance(u.detail, int):
                now = int.from_bytes(base[p.start:p.end].ljust(p.size, outcome.filler),
                                     "little" if p.order == "little" else "big")
                for value in (u.detail, u.detail - 1, u.detail + 1):
                    if 0 <= value < 1 << (8 * p.size) and value != now and (p.start, value) not in done:
                        done.add((p.start, value))
                        out.append((make([(p.start, _number(value, p))]), "value"))
        return out

    def _shrink(self, before, best: Outcome):
        """Take out what the game reads but never looks at."""
        extra = 0
        for p in [p for p in best.pieces if any(u.kind == "size" for u in p.uses)]:
            looked = max((q.end for q in best.pieces if q.start >= p.end), default=p.end)
            now = int.from_bytes(best.full()[p.start:p.end], "little" if p.order == "little" else "big")
            wanted = now - (best.consumed - looked)
            if not 0 <= wanted < now:
                continue
            guess = bytearray(best.full()[:looked])
            guess[p.start:p.end] = _number(wanted, p)
            outcome = self.ask(before, bytes(guess), best.filler)
            extra += 1
            if outcome and outcome.said is not None and outcome.consumed < best.consumed:
                best = outcome
        return best, extra

    def run(self, turns=3, limit=60) -> list[Turn]:
        """Solve one turn after another. Stops when the game says nothing new."""
        solved: list[Turn] = []
        for number in range(turns):
            self.tell(f"turn {number + 1}")
            turn = self.solve([t.reply for t in solved], limit)
            if turn is None:
                break
            solved.append(turn)
            self.tell(f"solved with {turn.questions} questions in {turn.seconds:.0f} s: {turn.reply[:64].hex(' ')}")
        return solved


def _number(value, piece):
    return value.to_bytes(piece.size, "little" if piece.order == "little" else "big")


def draft(turns, port, host="*", name="game") -> str:
    """A first pack.toml with what an interview found. Names are for a person to choose."""
    lines = ["[game]", f'title = "{name}"', "", "[services.main]", 'kind = "tcp"', f"port = {port}",
             f'hosts = ["{host}"]', ""]
    lines += [f"# The game says, before reply {i + 1}: {t.heard[:64].hex(' ')}" for i, t in enumerate(turns)]
    lines += ["", "[services.main.says.messages]"]
    for i, turn in enumerate(turns):
        fields, at, n = [], 0, 0
        found = [p for p in turn.found if p.end <= len(turn.reply)]
        for k, p in enumerate(found):
            if p.start < at:
                continue
            if p.start > at:
                fields.append(f"gap{n}:bytes({p.start - at})={turn.reply[at:p.start].hex()}")
                n += 1
            raw = turn.reply[p.start:p.end]
            after = found[k + 1] if k + 1 < len(found) else None
            if p.order or p.size == 1:
                kind = f"u{p.size * 8}" + {"big": "be", "little": "le", "": ""}[p.order]
                value = int.from_bytes(raw, "little" if p.order == "little" else "big")
                if (p.size in (1, 2, 4, 8) and after and not after.order and after.start == p.end
                        and any(u.kind == "text" for u in after.uses) and value == after.size):
                    text = turn.reply[after.start:after.end].decode("latin-1")
                    fields.append(f"text{n}:text({kind})={text}")
                    at, n = after.end, n + 1
                    continue
                fields.append(f"value{n}:{kind}={value}" if p.size in (1, 2, 4, 8) else f"value{n}:bytes({p.size})={raw.hex()}")
            else:
                fields.append(f"text{n}:bytes({p.size})={raw.hex()}")
            at, n = p.end, n + 1
        if at < len(turn.reply):
            fields.append(f"gap{n}:bytes({len(turn.reply) - at})={turn.reply[at:].hex()}")
        lines.append(f"reply{i + 1} = [" + ", ".join(_toml(f) for f in fields) + "]")
    return "\n".join(lines) + "\n"


def _toml(text):
    out = "".join(c if c >= " " and c not in '"\\\x7f' else f"\\u{ord(c):04x}" for c in text)
    return f'"{out}"'
