"""Work out what a game does with the bytes it received.

The agent writes one record per instruction the game ran after a `recv`. This
module replays that log and follows every received byte through registers and
memory. When the game compares one of them, uses it as a size or as an index,
or hands it to a function, that is written down as a `Use`.

The game is never asked nicely: a server that has been dead for ten years left
no documentation, but the client still has to parse what it said.
"""

from __future__ import annotations

import struct
from bisect import bisect_right
from dataclasses import dataclass, field

import capstone
from capstone import x86_const as x

RECORD = struct.Struct("<QQ16Q")
SHADOW_CALLER_SAVED = {"sysv": ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"),
                       "win64": ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11"),
                       "ia32": ("rax", "rcx", "rdx")}
ARGUMENTS = {"sysv": ("rdi", "rsi", "rdx", "rcx", "r8", "r9"), "win64": ("rcx", "rdx", "r8", "r9")}
REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")

COPIES = {"memcpy", "memmove", "__memcpy_chk", "__memmove_chk", "bcopy", "mempcpy"}
TEXT_COPIES = {"strcpy", "strncpy", "strdup", "_strdup", "__strcpy_chk", "stpcpy"}
COMPARES = {"strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp", "bcmp", "strcoll", "strstr",
            "_stricmp", "_strnicmp", "stricmp", "strnicmp", "lstrcmpA", "lstrcmpiA"}
NUMBERS = {"atoi", "atol", "atof", "strtol", "strtoul", "strtod", "strtof", "strtoll", "strtoull",
           "__isoc23_strtol", "__isoc23_strtoul", "__isoc23_strtoll", "__isoc23_strtoull"}
SCANS = {"strchr", "strrchr", "memchr", "sscanf", "__isoc99_sscanf", "__isoc23_sscanf"}
SIZES = {"malloc": 0, "_Znwm": 0, "_Znam": 0, "_Znwj": 0, "_Znaj": 0, "calloc": 0, "realloc": 1,
         "memcpy": 2, "memmove": 2, "memset": 2, "recv": 2, "SDLNet_TCP_Recv": 2, "read": 2,
         "strncpy": 2, "strncmp": 2, "memcmp": 2, "fwrite": 1}
SWAPS = {"ntohl": 4, "htonl": 4, "ntohs": 2, "htons": 2}

EMPTY: frozenset = frozenset()


@dataclass(frozen=True)
class Use:
    """One thing the game did with received bytes."""

    kind: str                   # compare, bits, index, size, text, number, scan, passed
    offsets: tuple              # stream offsets, least significant byte first
    detail: object = None       # the constant, the text or the function
    pc: int = 0
    conn: int = 0
    order: int = 0


@dataclass
class Received:
    conn: int
    offset: int
    data_size: int
    asked: int
    order: int


@dataclass
class Trace:
    records: bytes
    code: list = field(default_factory=list)    # (base, bytes, module name, module start)
    slots: dict = field(default_factory=dict)   # import slot address -> function name
    abi: str = "sysv"
    full: bool = False
    modules: list = field(default_factory=list)     # (name, start, size)
    stubs: dict = field(default_factory=dict)       # address of a jump to an import -> function name
    targets: dict = field(default_factory=dict)     # address of an imported function -> its name
    constants: list = field(default_factory=list)   # (base, bytes) of data the program cannot change

    def __len__(self):
        return len(self.records) // RECORD.size


@dataclass
class Report:
    uses: list
    received: list
    asked: list                 # (connection, size, labels of the size if it came from the wire)
    instructions: int = 0
    full: bool = False
    literals: list = field(default_factory=list)    # (order, function, text) from the game's own file
    calls: list = field(default_factory=list)       # (order, function)
    visited: frozenset = frozenset()                # places in the game's code that ran


def _register(cs, reg):
    """capstone register -> (64-bit name, first byte, size), or None."""
    if not reg:
        return None
    name = cs.reg_name(reg)
    if name in _REGISTER_CACHE:
        return _REGISTER_CACHE[name]
    return None


def _build_registers():
    table = {}
    for letter in "abcd":
        table[f"r{letter}x"] = (f"r{letter}x", 0, 8)
        table[f"e{letter}x"] = (f"r{letter}x", 0, 4)
        table[f"{letter}x"] = (f"r{letter}x", 0, 2)
        table[f"{letter}l"] = (f"r{letter}x", 0, 1)
        table[f"{letter}h"] = (f"r{letter}x", 1, 1)
    for name in ("si", "di", "bp", "sp"):
        table[f"r{name}"] = (f"r{name}", 0, 8)
        table[f"e{name}"] = (f"r{name}", 0, 4)
        table[name] = (f"r{name}", 0, 2)
        table[f"{name}l"] = (f"r{name}", 0, 1)
    for n in range(8, 16):
        for suffix, size in (("", 8), ("d", 4), ("w", 2), ("b", 1)):
            table[f"r{n}{suffix}"] = (f"r{n}", 0, size)
    for n in range(32):
        table[f"xmm{n}"] = (f"xmm{n}", 0, 16)
        table[f"ymm{n}"] = (f"xmm{n}", 0, 32)
    return table


_REGISTER_CACHE = _build_registers()

_MOVES = {"mov", "movabs", "movzx", "movd", "movq", "movups", "movaps", "movdqu", "movdqa", "movupd",
          "movapd", "movss", "movsd", "vmovdqu", "vmovdqa", "vmovups", "vmovaps", "vmovd", "vmovq", "lddqu"}
_SIGNED_MOVES = {"movsx", "movsxd"}
_BYTEWISE = {"or", "xor", "add", "sub", "adc", "sbb", "pxor", "por", "xorps", "paddd", "paddb"}
_SHIFTS = {"shl", "sal", "shr", "sar", "rol", "ror"}


class _Insn:
    __slots__ = ("address", "branch", "mem", "mnemonic", "ops", "read", "size", "text", "written")

    def __init__(self, cs, insn):
        self.mnemonic = insn.mnemonic.split()[-1] if " " in insn.mnemonic else insn.mnemonic
        self.size, self.address = insn.size, insn.address
        self.text = f"{insn.mnemonic} {insn.op_str}".strip()
        self.ops = []
        self.mem = None
        for op in insn.operands:
            if op.type == x.X86_OP_REG:
                self.ops.append(("r", _register(cs, op.reg), op.size))
            elif op.type == x.X86_OP_IMM:
                self.ops.append(("i", op.imm, op.size))
            elif op.type == x.X86_OP_MEM:
                m = op.mem
                mem = (_register(cs, m.base), _register(cs, m.index), m.scale, m.disp,
                       cs.reg_name(m.base) in ("rip", "eip") if m.base else False,
                       bool(m.segment and cs.reg_name(m.segment) in ("fs", "gs")))
                self.ops.append(("m", mem, op.size))
                self.mem = mem
        try:
            read, written = insn.regs_access()
        except capstone.CsError:
            read, written = (), ()
        self.read = [r for r in (_register(cs, i) for i in read) if r]
        self.written = [r for r in (_register(cs, i) for i in written) if r]
        self.branch = None


class Analyzer:
    """Follow received bytes through one trace."""

    def __init__(self, trace: Trace):
        self.trace = trace
        self.wide = trace.abi != "ia32"
        self.pointer = 8 if self.wide else 4
        self.cs = capstone.Cs(capstone.CS_ARCH_X86,
                              capstone.CS_MODE_64 if self.wide else capstone.CS_MODE_32)
        self.cs.detail = True
        self.code = sorted(trace.code, key=lambda c: c[0])
        self.bases = [c[0] for c in self.code]
        self.constants = sorted(trace.constants, key=lambda c: c[0])
        self.constant_bases = [c[0] for c in self.constants]
        self.loaded = {}        # register -> address of the single byte it was loaded from
        self.literal = (0, 0)   # the text being compared letter by letter: first and last address
        self.decoded = {}
        self.memory = {}        # address -> label
        self.regs = {}          # name -> list of labels, one per byte
        self.uses = []
        self.seen = set()
        self.order = 0
        self.literals, self.calls = [], []
        self.stubs = {int(k, 0) if isinstance(k, str) else k: v for k, v in trace.stubs.items()}
        self.targets = {int(k, 0) if isinstance(k, str) else k: v for k, v in trace.targets.items()}
        self.slots = {int(k, 0) if isinstance(k, str) else k: v for k, v in trace.slots.items()}

    # -- code ------------------------------------------------------------

    def _decode(self, pc):
        insn = self.decoded.get(pc)
        if insn is None:
            i = bisect_right(self.bases, pc) - 1
            if i < 0:
                return None
            base, code = self.code[i][0], self.code[i][1]
            raw = next(self.cs.disasm(code[pc - base:pc - base + 16], pc, 1), None)
            if raw is None:
                return None
            insn = self.decoded[pc] = _Insn(self.cs, raw)
        return insn

    # -- labels ----------------------------------------------------------

    def _get_reg(self, reg):
        name, low, size = reg
        labels = self.regs.get(name)
        if labels is None:
            return None
        part = labels[low:low + size]
        return part if any(part) else None

    def _set_reg(self, reg, labels):
        name, low, size = reg
        width = 32 if name.startswith("xmm") else 8
        old = self.regs.get(name)
        if labels is None and old is None:
            return
        new = list(old) if old else [EMPTY] * width
        part = list(labels or ())[:size]
        part += [EMPTY] * (size - len(part))
        new[low:low + size] = part
        if size == 4 and width == 8:            # writing eax clears the top half of rax
            new[4:8] = [EMPTY] * 4
        if any(new):
            self.regs[name] = new
        else:
            self.regs.pop(name, None)

    def _get_mem(self, address, size):
        memory = self.memory
        labels = [memory.get(address + i, EMPTY) for i in range(size)]
        return labels if any(labels) else None

    def _set_mem(self, address, size, labels):
        memory = self.memory
        for i in range(size):
            label = labels[i] if labels and i < len(labels) else EMPTY
            if label:
                memory[address + i] = label
            else:
                memory.pop(address + i, None)

    def _address(self, mem, insn, values):
        base, index, scale, disp, rip, segment = mem
        if segment:
            return None
        address = disp
        if rip:
            address += insn.address + insn.size
        elif base:
            address += self._value(base, values)
        if index:
            address += self._value(index, values) * scale
        return address & (0xFFFFFFFFFFFFFFFF if self.wide else 0xFFFFFFFF)

    def _value(self, reg, values):
        name, low, size = reg
        try:
            v = values[REGISTERS.index(name)]
        except ValueError:
            return 0
        return (v >> (8 * low)) & ((1 << (8 * size)) - 1)

    def _read(self, op, insn, values):
        kind, what, size = op
        if kind == "r":
            return self._get_reg(what) if what else None
        if kind == "m":
            address = self._address(what, insn, values)
            return None if address is None else self._get_mem(address, size)
        return None

    def _write(self, op, insn, values, labels):
        kind, what, size = op
        if kind == "r" and what:
            self._set_reg(what, labels)
        elif kind == "m":
            address = self._address(what, insn, values)
            if address is not None:
                self._set_mem(address, size, labels)

    # -- what the game did -----------------------------------------------

    def _use(self, kind, labels, detail, pc):
        """Record a use. `labels` are per byte, least significant first."""
        flat = _offsets(labels)
        if not flat:
            return
        conn = flat[0] >> 32
        offsets = tuple(o & 0xFFFFFFFF for o in flat)
        key = (kind, offsets, detail if not isinstance(detail, list) else tuple(detail), pc)
        if key in self.seen:
            return
        self.seen.add(key)
        self.uses.append(Use(kind, offsets, detail, pc, conn, self.order))

    def _check_address(self, insn, values):
        if insn.mem is None or insn.mnemonic == "nop":
            return
        for part in insn.mem[:2]:
            if part:
                labels = self._get_reg(part)
                if labels:
                    self._use("index", labels, None, insn.address)

    # -- the replay ------------------------------------------------------

    def run(self) -> Report:
        records, received, asked = self.trace.records, [], []
        previous_labels = None
        pending = None
        for position in range(0, len(records) - RECORD.size + 1, RECORD.size):
            pc, kind, *values = RECORD.unpack_from(records, position)
            self.order += 1
            if kind == 0:
                insn = self._decode(pc)
                if insn is None:
                    continue
                if insn.mnemonic in ("call", "jmp"):
                    name = self._import(insn, values)
                    if name:
                        # A traced call into an untraced function: apply its effect now.
                        pending = (name, values, pc, insn.mnemonic == "jmp")
                        previous_labels = self._call(name, values, pc, insn.mnemonic == "jmp")
                        continue
                pending = None
                if self.regs or self.memory:
                    self._step(insn, values)
                    self._track_loads(insn, values)
            elif kind == 2 and pending:
                blob = struct.pack("<16Q", *values)
                self._compare_text(pending, blob[:64], blob[64:], previous_labels)
            elif kind == 1:
                buf, size, conn, offset = values[:4]
                for i in range(size):
                    self.memory[buf + i] = frozenset(((conn << 32) | (offset + i),))
                for name in SHADOW_CALLER_SAVED[self.trace.abi]:
                    self.regs.pop(name, None)
                want = asked[-1][1] if asked and asked[-1][0] == conn else 0
                received.append(Received(conn, offset, size, want, self.order))
            elif kind == 3:
                size, conn = values[:2]
                asked.append((conn, size, self.order))
        return Report(self.uses, received, asked, len(records) // RECORD.size, self.trace.full,
                      self.literals, self.calls, self._visited())

    def _import(self, insn, values):
        if not insn.ops:
            return None
        if insn.ops[0][0] == "r":
            return self.targets.get(self._value(insn.ops[0][1], values)) if insn.ops[0][1] else None
        if insn.ops[0][0] == "i":               # call stub; stub: jmp [slot]
            if insn.branch is None:
                insn.branch = self._stub(insn.ops[0][1]) or False
            return insn.branch or None
        if insn.ops[0][0] != "m":
            return None
        address = self._address(insn.ops[0][1], insn, values)
        return self.slots.get(address)

    def _visited(self):
        starts = {base: start for base, _, _, start in (c for c in self.code if len(c) > 3)}
        out = set()
        for pc in self.decoded:
            base = self.bases[bisect_right(self.bases, pc) - 1]
            out.add((starts.get(base, 0), pc - starts.get(base, 0)))
        # Where a module is loaded changes from run to run; its order among the others does not.
        order = {start: i for i, start in enumerate(sorted({m for m, _ in out}))}
        return frozenset((order[m], offset) for m, offset in out)

    def _in_game(self, address):
        return any(start <= address < start + size for _, start, size in self.trace.modules)

    def _stub(self, target):
        if target in self.stubs:
            return self.stubs[target]
        stub = self._decode(target)
        if stub and stub.mnemonic.startswith("endbr"):
            stub = self._decode(target + stub.size)
        if stub and stub.mnemonic == "jmp" and stub.ops and stub.ops[0][0] == "m":
            mem = stub.ops[0][1]
            if mem[4] or not (mem[0] or mem[1]):
                return self.slots.get(self._address(mem, stub, None))
        return None

    def _arguments(self, values, jumped):
        """(value, labels) of the first arguments of the call being made."""
        if self.trace.abi == "ia32":
            skip = 1 if jumped else 0           # a jump comes after the return address was pushed
            return [(values[8 + skip + i], self._get_mem(values[4] + 4 * (skip + i), 4)) for i in range(5)]
        out = []
        for name in ARGUMENTS[self.trace.abi]:
            out.append((values[REGISTERS.index(name)], self._get_reg((name, 0, 8))))
        return out

    def _call(self, name, values, pc, jumped):
        """An untraced library function: note what it was given, keep copies going."""
        plain = name.split("@")[0]
        self.calls.append((self.order, plain))
        self.loaded.clear()
        args = self._arguments(values, jumped)
        size_at = SIZES.get(plain)
        for i, (value, labels) in enumerate(args):
            if labels:
                self._use("size" if i == size_at else "passed", labels, plain, pc)
        first = [self._get_mem(v, 1) if v else None for v, _ in args[:2]]
        held = [self._text_labels(v) if f else None for (v, _), f in zip(args, first)]
        result = None
        if plain in COPIES and args[0][0] is not None:
            to, source, n = args[0][0], args[1][0], args[2][0]
            if plain == "bcopy":
                to, source = source, to
            if n < 1 << 20:
                self._set_mem(to, n, self._get_mem(source, n))
        elif plain in TEXT_COPIES and args[0][0] is not None and "dup" not in plain:
            if held[1]:
                self._set_mem(args[0][0], len(held[1]), held[1])
        elif plain in SWAPS and args[0][1]:
            result = list(reversed(args[0][1][:SWAPS[plain]]))
        elif plain in NUMBERS and held[0]:
            result = [frozenset().union(*held[0])] * 4
        for reg in SHADOW_CALLER_SAVED[self.trace.abi]:
            self.regs.pop(reg, None)
        for reg in [r for r in self.regs if r.startswith("xmm")]:
            self.regs.pop(reg, None)
        if result:
            self._set_reg(("rax", 0, 8), result + [EMPTY] * (8 - len(result)))
        return held

    def _text_labels(self, address, limit=256):
        labels = []
        for i in range(limit):
            label = self.memory.get(address + i, EMPTY)
            if not label:
                break
            labels.append(label)
        return labels

    def _compare_text(self, pending, left, right, held):
        name, values, pc, jumped = pending
        plain = name.split("@")[0]
        held = held or [None, None]
        size = None
        for (address, _), blob in zip(self._arguments(values, jumped)[:1 if plain == "strlen" else 2],
                                      (left, right)):
            text = blob.split(b"\0")[0]
            if text and self._in_game(address):
                self.literals.append((self.order, plain, text))
        args = self._arguments(values, jumped)
        if plain in ("strncmp", "strncasecmp", "memcmp", "bcmp", "_strnicmp", "strnicmp"):
            size = args[2][0]
        if plain in COMPARES:
            for mine, other in ((held[0], right), (held[1], left)):
                if not mine:
                    continue
                if plain in ("memcmp", "bcmp"):
                    text = other[:min(size if size is not None else 64, 64)]
                else:
                    text = other.split(b"\0")[0]
                    if size is not None:
                        text = text[:size]
                if text:
                    self._use("text", mine[:max(len(text), 1)], text, pc)
        elif plain in NUMBERS and held[0]:
            digits = 0
            for ch in left:
                if ch not in b"0123456789+-. ":
                    break
                digits += 1
            self._use("number", held[0][:max(digits, 1)], plain, pc)
        elif plain in SCANS and held[0]:
            if "sscanf" in plain:
                self._use("scan", held[0], right.split(b"\0")[0], pc)
            else:
                self._use("scan", held[0], bytes([args[1][0] & 0xFF]), pc)

    # Compilers often write strcmp out as a loop in the game's own code.

    def _constant(self, address, size):
        i = bisect_right(self.constant_bases, address) - 1
        if i < 0:
            return b""
        base, data = self.constants[i]
        return data[address - base:address - base + size]

    def _track_loads(self, insn, values):
        if self.loaded:
            for reg in insn.written:
                self.loaded.pop(reg[0], None)
        if insn.mnemonic in ("mov", "movzx", "movsx") and insn.ops[1][0] == "m" and insn.ops[1][2] == 1:
            address = self._address(insn.ops[1][1], insn, values)
            if address is not None and insn.ops[0][1]:
                self.loaded[insn.ops[0][1][0]] = address

    def _byte_source(self, op, insn, values):
        if op[0] == "m" and op[2] == 1:
            return self._address(op[1], insn, values)
        return self.loaded.get(op[1][0]) if op[0] == "r" and op[1] else None

    def _letter(self, insn, values):
        """Is this one letter of a received text against one of a text in the program?"""
        here, there = (self._byte_source(op, insn, values) for op in insn.ops)
        if here is None or there is None:
            return False
        if not self._constant(there, 1):
            here, there = there, here
        if there in self.memory or self._constant(here, 1):
            return False
        first, last = self.literal
        if first < there <= last:
            return here in self.memory
        # The first letter is sometimes compared on its own, before the loop.
        before = self._constant(there - 1, 1)
        if before and any(u.kind == "compare" and u.detail == before[0]
                          and u.offsets == tuple(o & 0xFFFFFFFF for o in _offsets([self.memory.get(here - 1, EMPTY)]))
                          for u in self.uses[-4:]):
            here, there = here - 1, there - 1
        text, end, _ = self._constant(there, 256).partition(b"\0")
        if not end or len(text) < 2 or not all(32 <= c < 127 for c in text):
            return False
        self.literal = (there, there + len(text))
        self.literals.append((self.order, "strcmp", text))
        if here not in self.memory:
            return False
        self._use("text", self._text_labels(here)[:len(text)], text, insn.address)
        return True

    def _step(self, insn, values):
        m, ops = insn.mnemonic, insn.ops
        self._check_address(insn, values)
        if m in ("cmp", "test"):
            self._compare(insn, values)
            return
        if m in ("ucomiss", "comiss", "ucomisd", "comisd"):
            for op in ops:
                labels = self._read(op, insn, values)
                if labels:
                    self._use("compare", labels, None, insn.address)
            return
        if m == "call":
            sp = values[4] - self.pointer
            self._set_mem(sp, self.pointer, None)
            return
        if m == "push":
            labels = self._read(ops[0], insn, values)
            self._set_mem(values[4] - self.pointer, self.pointer, labels)
            return
        if m == "pop":
            labels = self._get_mem(values[4], self.pointer)
            self._write(ops[0], insn, values, labels)
            return
        if len(ops) == 2 and m in _MOVES:
            labels = self._read(ops[1], insn, values)
            if labels or self.regs or ops[0][0] == "m":
                size = ops[0][2]
                labels = list(labels or ())
                if ops[0][0] == "r" and ops[0][1] and ops[0][1][0].startswith("xmm") and m != "movss" and m != "movsd":
                    ops = [("r", (ops[0][1][0], 0, 32), 32), ops[1]]
                self._write(ops[0], insn, values, (labels + [EMPTY] * size)[:max(size, len(labels))])
            return
        if len(ops) == 2 and m in _SIGNED_MOVES:
            labels = self._read(ops[1], insn, values)
            self._write(ops[0], insn, values, labels)
            return
        if m == "lea":
            base, index, scale, *_ = ops[1][1]
            parts = [self._get_reg(r) for r in (base, index) if r]
            shift = {1: 0, 2: 0, 4: 0, 8: 0}.get(scale, 0)
            self._write(ops[0], insn, values, _merge(parts, ops[0][2], shift))
            return
        if m == "bswap":
            labels = self._get_reg(ops[0][1])
            if labels:
                self._set_reg(ops[0][1], list(reversed(labels)))
            return
        if m == "movbe":
            labels = self._read(ops[1], insn, values)
            self._write(ops[0], insn, values, list(reversed(labels)) if labels else None)
            return
        if m in _SHIFTS and ops:
            labels = self._read(ops[0], insn, values)
            if labels:
                amount = ops[1][1] if len(ops) > 1 and ops[1][0] == "i" else None
                self._write(ops[0], insn, values, _shift(m, labels, amount))
            return
        if m in _BYTEWISE and len(ops) == 2:
            if m in ("xor", "pxor", "xorps", "sub") and ops[0] == ops[1]:
                self._write(ops[0], insn, values, None)
                return
            left, right = self._read(ops[0], insn, values), self._read(ops[1], insn, values)
            if m == "sub" and ops[1][0] == "i" and left:
                # `sub eax, 5` / `je` is how some compilers write a comparison.
                self._use("minus", left, ops[1][1], insn.address)
            elif m == "sub":
                self._letter(insn, values)
            if left or right:
                self._write(ops[0], insn, values, _merge([left, right], ops[0][2]))
            return
        if m == "and" and len(ops) == 2:
            left, right = self._read(ops[0], insn, values), self._read(ops[1], insn, values)
            if not left and not right:
                return
            merged = _merge([left, right], ops[0][2])
            if ops[1][0] == "i":
                mask = ops[1][1] & ((1 << (8 * ops[0][2])) - 1)
                merged = [label if (mask >> (8 * i)) & 0xFF else EMPTY for i, label in enumerate(merged)]
                if any(merged) and any(0 < (mask >> (8 * i)) & 0xFF < 0xFF for i in range(ops[0][2])):
                    self._use("bits", merged, mask, insn.address)
            self._write(ops[0], insn, values, merged)
            return
        if m == "xchg" and len(ops) == 2:
            left, right = self._read(ops[0], insn, values), self._read(ops[1], insn, values)
            self._write(ops[0], insn, values, right)
            self._write(ops[1], insn, values, left)
            return
        if m.startswith("set") or m in ("nop", "endbr64", "endbr32", "leave", "ret"):
            if m.startswith("set"):
                self._write(ops[0], insn, values, None)
            return
        if m.startswith("j"):
            return
        # Anything else: every output depends on every input.
        labels = frozenset()
        for op in ops:
            found = self._read(op, insn, values)
            if found:
                labels = labels.union(*found)
        for reg in insn.read:
            found = self._get_reg(reg)
            if found and reg not in [r for r in (insn.mem or ())[:2] if r]:
                labels = labels.union(*found)
        for reg in insn.written:
            self._set_reg(reg, [labels] * reg[2] if labels else None)
        if ops and ops[0][0] == "m" and m not in ("bt", "prefetcht0"):
            self._write(ops[0], insn, values, [labels] * ops[0][2] if labels else None)

    def _compare(self, insn, values):
        left, right = (self._read(op, insn, values) for op in insn.ops)
        if insn.mnemonic == "test":
            if insn.ops[0] == insn.ops[1] and left:
                self._use("compare", left, 0, insn.address)
            elif left and insn.ops[1][0] == "i":
                self._use("bits", left, insn.ops[1][1] & ((1 << (8 * insn.ops[0][2])) - 1), insn.address)
            return
        if self._letter(insn, values):
            return
        for mine, other, op in ((left, right, insn.ops[1]), (right, left, insn.ops[0])):
            if not mine or other:
                continue
            detail = None
            if op[0] == "i":
                detail = op[1] & ((1 << (8 * insn.ops[0][2])) - 1)
            elif op[0] == "r" and op[1] and not op[1][0].startswith("xmm"):
                detail = self._value(op[1], values)
            elif op[0] == "m" and op[2] <= 8:
                address = self._address(op[1], insn, values)
                fixed = self._constant(address, op[2]) if address is not None else b""
                detail = int.from_bytes(fixed, "little") if len(fixed) == op[2] else None
            self._use("compare", mine, detail, insn.address)


def _merge(parts, size, shift=0):
    out = [EMPTY] * size
    for labels in parts:
        if labels:
            for i, label in enumerate(labels[:size]):
                if label:
                    out[i] = out[i] | label if out[i] else label
    return out


def _shift(mnemonic, labels, amount):
    size = len(labels)
    if amount is None or amount % 8:
        everything = frozenset().union(*labels)
        return [everything] * size
    k = (amount // 8) % size if mnemonic in ("rol", "ror") else amount // 8
    if mnemonic in ("shl", "sal"):
        return ([EMPTY] * k + labels)[:size]
    if mnemonic in ("shr", "sar"):
        return (labels[k:] + [EMPTY] * size)[:size]
    if mnemonic == "rol":
        return labels[size - k:] + labels[:size - k] if k else labels
    return labels[k:] + labels[:k] if k else labels


def _offsets(labels):
    """Offsets of a value, low byte first; [] if it does not come from the wire."""
    if not labels:
        return []
    out = []
    for label in labels:
        if len(label) == 1:
            (offset,) = label
            if offset not in out:
                out.append(offset)
        elif label:
            for offset in sorted(label):
                if offset not in out:
                    out.append(offset)
    return out


def analyze(trace: Trace) -> Report:
    return Analyzer(trace).run()
