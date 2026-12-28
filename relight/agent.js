'use strict';
/*
 * Runs inside the game client. Two jobs:
 *
 *  1. Send every connection the game opens to Relight instead of the dead server.
 *  2. After the game receives data, write down what its own code does with it:
 *     one record per instruction, with the registers. taint.py reads that log.
 *
 * Frida loads this file; `rpc.exports.start` is called before the game's first
 * instruction runs.
 */

const RECORD = 144;             // bytes per log record: pc, kind, 16 registers
const X64 = Process.arch === 'x64';
const WINDOWS = Process.platform === 'windows';

let options = {};
let log = null;                 // the CModule and its buffer
const connections = new Map();  // fd -> {id, rx, tx}
let nextConnection = 1;
let followed = null;            // id of the thread being recorded
let paused = false;             // there is a log, and nobody is being recorded now
let finished = false;           // the log was sent

const C_SOURCE = `
#include <gum/gumstalker.h>
#include <string.h>

typedef struct { guint64 pc, kind, regs[16]; } Record;

extern Record * log_base;
extern volatile gint log_count;
extern gint log_limit;
extern volatile gint log_on;

static void
save_regs (Record * r, GumCpuContext * c)
{
#if GLIB_SIZEOF_VOID_P == 8
  r->regs[0] = c->rax; r->regs[1] = c->rcx; r->regs[2] = c->rdx; r->regs[3] = c->rbx;
  r->regs[4] = c->rsp; r->regs[5] = c->rbp; r->regs[6] = c->rsi; r->regs[7] = c->rdi;
  r->regs[8] = c->r8;  r->regs[9] = c->r9;  r->regs[10] = c->r10; r->regs[11] = c->r11;
  r->regs[12] = c->r12; r->regs[13] = c->r13; r->regs[14] = c->r14; r->regs[15] = c->r15;
#else
  r->regs[0] = c->eax; r->regs[1] = c->ecx; r->regs[2] = c->edx; r->regs[3] = c->ebx;
  r->regs[4] = c->esp; r->regs[5] = c->ebp; r->regs[6] = c->esi; r->regs[7] = c->edi;
  {
    /* 32-bit code passes arguments on the stack: keep its top. */
    guint32 * sp = (guint32 *) c->esp;
    gint i;
    for (i = 0; i != 6; i++) r->regs[8 + i] = sp[i];
  }
#endif
}

void
on_insn (GumCpuContext * c, gpointer where)
{
  Record * r;
  if (!log_on || log_count >= log_limit) return;
  r = &log_base[log_count++];
  r->pc = (guint64) (gsize) where;
  r->kind = 0;
  save_regs (r, c);
}

static void
copy_page_safe (guint8 * to, gsize from)
{
  gsize n = 64, left = 4096 - (from & 4095);
  memset (to, 0, 64);
  if (from < 65536) return;
  if (left < n) n = left;
  memcpy (to, (void *) from, n);
}

/* A jump or call through the import table to a function that compares text or
 * memory: keep what both arguments point to. */
void
on_compare (GumCpuContext * c, gpointer where)
{
  Record * r;
  gsize a, b;
  if (!log_on || log_count + 1 >= log_limit) return;
  on_insn (c, where);
#if GLIB_SIZEOF_VOID_P == 8
# ifdef RELIGHT_WINDOWS
  a = c->rcx; b = c->rdx;
# else
  a = c->rdi; b = c->rsi;
# endif
#else
  /* A call has not pushed its return address yet; a jump comes after one. */
  {
    guint8 * code = (guint8 *) where;
    gboolean is_jump = code[0] == 0xff && (code[1] & 0x38) == 0x20;
    if (code[0] == 0xe9 || code[0] == 0xeb) is_jump = TRUE;
    gsize * sp = (gsize *) c->esp;
    if (is_jump) sp++;
    a = sp[0]; b = sp[1];
  }
#endif
  r = &log_base[log_count++];
  r->pc = (guint64) (gsize) where;
  r->kind = 2;
  copy_page_safe ((guint8 *) r->regs, a);
  copy_page_safe ((guint8 *) r->regs + 64, b);
}

/* Game code received bytes: buf, count, connection, offset in its stream. */
void
mark (guint64 kind, guint64 a, guint64 b, guint64 c, guint64 d)
{
  Record * r;
  if (!log_on || log_count >= log_limit) return;
  r = &log_base[log_count++];
  r->pc = 0; r->kind = kind;
  r->regs[0] = a; r->regs[1] = b; r->regs[2] = c; r->regs[3] = d;
}
`;

const COMPARES = new Set(['strlen', 'strcmp', 'strncmp', 'strcasecmp', 'strncasecmp', 'memcmp', 'bcmp',
  'strcoll', '_stricmp', '_strnicmp', 'stricmp', 'strnicmp', 'lstrcmpA', 'lstrcmpiA',
  'strstr', 'strchr', 'strrchr', 'memchr', 'atoi', 'atol', 'atof', 'strtol', 'strtoul',
  'strtod', 'strtof', 'strtoll', 'strtoull', '__isoc99_sscanf', '__isoc23_sscanf', 'sscanf',
  '__isoc23_strtol', '__isoc23_strtoul', '__isoc23_strtoll', '__isoc23_strtoull']);

function findExport(name) {
  for (const module of WINDOWS ? ['ws2_32.dll', 'wsock32.dll'] : [null]) {
    try {
      const p = module === null
        ? Module.findGlobalExportByName(name)
        : Process.getModuleByName(module).findExportByName(name);
      if (p !== null) return p;
    } catch (e) { /* module not loaded */ }
  }
  return null;
}

function hook(name, callbacks) {
  const p = findExport(name);
  if (p !== null) Interceptor.attach(p, callbacks);
  return p !== null;
}

/* ---- the recorder ------------------------------------------------------ */

let tracedModules = [];
let importSlots = new Map();    // address of an import table slot -> function name
let targets = {};               // address of an imported function -> its name
let stubs = {};                 // address of a stub that jumps through a slot -> function name

function wantModule(m) {
  if (m.path === Process.mainModule.path) return true;
  const base = m.name.toLowerCase();
  if (/^(libstdc\+\+|libc\+\+\.|msvcp)/.test(base)) return true;
  return (options.modules || []).some(w => base.indexOf(w.toLowerCase()) !== -1);
}

function prepareRecorder() {
  const limit = options.instructions || 400000;
  const base = Memory.alloc(limit * RECORD);
  const count = Memory.alloc(4), on = Memory.alloc(4);
  const basePtr = Memory.alloc(Process.pointerSize).writePointer(base);
  const limitPtr = Memory.alloc(4).writeS32(limit);
  const source = (WINDOWS ? '#define RELIGHT_WINDOWS 1\n' : '') + C_SOURCE;
  const cm = new CModule(source, {
    log_base: basePtr, log_count: count, log_limit: limitPtr, log_on: on,
  });
  log = { cm, base, count, on, limit,
    mark: new NativeFunction(cm.mark, 'void', ['uint64', 'uint64', 'uint64', 'uint64', 'uint64']) };
}

/* Programs built without stubs keep imports in a part of the table that Frida does
 * not list. The relocations say which slot is for which function. */
function addTableEntries(m) {
  const sections = {};
  for (const x of m.enumerateSections()) sections[x.name] = x;
  const relocations = sections[X64 ? '.rela.dyn' : '.rel.dyn'];
  const symbols = sections['.dynsym'], strings = sections['.dynstr'];
  if (!relocations || !symbols || !strings) return;
  const size = X64 ? 24 : 8, GLOB_DAT = 6;
  for (let at = 0; at + size <= relocations.size; at += size) {
    const r = relocations.address.add(at);
    const type = X64 ? r.add(8).readU32() : r.add(4).readU32() & 255;
    if (type !== GLOB_DAT) continue;
    const index = X64 ? r.add(12).readU32() : r.add(4).readU32() >>> 8;
    const name = strings.address.add(symbols.address.add(index * (X64 ? 24 : 16)).readU32()).readUtf8String();
    // Offsets are from where the file was meant to go: 0, unless it has a fixed place.
    const offset = ptr((X64 ? r.readU64() : r.readU32()).toString());
    const slot = offset.compare(m.base) >= 0 ? offset : m.base.add(offset);
    if (!importSlots.has(slot.toString())) importSlots.set(slot.toString(), { slot, name });
  }
}

let winsock = null;

/* Windows programs often import network functions by number instead of by name. */
function winsockName(target) {
  if (winsock === null) {
    winsock = new Map();
    for (const m of Process.enumerateModules()) {
      if (!/^(ws2_32|wsock32)\.dll$/i.test(m.name)) continue;
      for (const e of m.enumerateExports()) if (e.name) winsock.set(e.address.toString(), e.name);
    }
  }
  return winsock.get(target.toString());
}

/* Frida leaves out what is imported by number. The table itself has every address. */
function addNumberedImports(m) {
  const pe = m.base.add(m.base.add(0x3c).readU32());
  const directory = pe.add(24 + (X64 ? 112 : 96) + 12 * 8);     // where the import address table is
  const start = m.base.add(directory.readU32()), size = directory.add(4).readU32();
  for (let at = 0; at < size; at += Process.pointerSize) {
    const slot = start.add(at);
    const name = importSlots.has(slot.toString()) ? undefined : winsockName(slot.readPointer());
    if (name) importSlots.set(slot.toString(), { slot, name });
  }
}

function refreshModules() {
  tracedModules = [];
  importSlots = new Map();
  for (const m of Process.enumerateModules()) {
    if (!wantModule(m)) {
      Stalker.exclude({ base: m.base, size: m.size });
      continue;
    }
    tracedModules.push(m);
    for (const i of m.enumerateImports()) {
      if (i.slot) importSlots.set(i.slot.toString(), i);
    }
    if (WINDOWS) addNumberedImports(m);
    else addTableEntries(m);
  }
  // Calls into code that is recorded too are followed, not summarized.
  for (const [slot, i] of importSlots) {
    let target = i.address || null;
    if (target === null) {
      try { target = i.slot.readPointer(); } catch (e) { /* unreadable */ }
    }
    if (target === null || target.isNull()) importSlots.delete(slot);
    else if (tracedAt(target)) importSlots.delete(slot);
    else {
      const name = (WINDOWS && winsockName(target)) || i.name;
      if (!name) { importSlots.delete(slot); continue; }
      importSlots.set(slot, name);
      targets[target.toString()] = name;
      // On Linux the table may hold the variant of a function chosen for this processor.
      try { targets[i.slot.readPointer().toString()] = name; } catch (e) { /* unreadable */ }
    }
  }
}

function tracedAt(address) {
  for (const m of tracedModules) {
    if (address.compare(m.base) >= 0 && address.compare(m.base.add(m.size)) < 0) return true;
  }
  return false;
}

const gots = new Map();

function gotOf(address) {
  const m = Process.getModuleByAddress(address);
  if (!gots.has(m.name)) {
    const sections = m.enumerateSections();
    const got = sections.find(s => s.name === '.got.plt') || sections.find(s => s.name === '.got');
    gots.set(m.name, got ? got.address : ptr(0));
  }
  return gots.get(m.name);
}

/* The import table slot this call or jump goes through, directly or by a stub. */
function slotOf(insn, deep) {
  if (!/(^| )(jmp|call)$/.test(insn.mnemonic)) return null;
  const op = insn.operands[0];
  if (!op) return null;
  if (op.type === 'imm' && !deep) {
    const target = ptr(op.value.toString());
    if (!tracedAt(target)) return null;
    try {
      let stub = Instruction.parse(target);
      if (stub.mnemonic.startsWith('endbr')) stub = Instruction.parse(stub.next);
      const slot = slotOf(stub, true);
      if (slot !== null && importSlots.has(slot)) stubs[target.toString()] = importSlots.get(slot);
      return slot;
    } catch (e) { return null; }
  }
  if (op.type !== 'mem') return null;
  const v = op.value;
  // Not insn.next: inside the recorder that is not an address in the program.
  if (v.base === 'rip') return insn.address.add(insn.size + v.disp).toString();
  if (!v.base && !v.index) return ptr(v.disp).toString();
  // 32-bit position independent stubs reach the table through ebx.
  if (v.base === 'ebx' && !v.index && deep) return gotOf(insn.address).add(v.disp).toString();
  return null;
}

function transform(iterator) {
  let insn = iterator.next();
  if (insn === null) return;
  const wanted = tracedAt(insn.address);
  do {
    if (wanted) {
      const slot = slotOf(insn);
      const name = slot === null ? undefined : importSlots.get(slot);
      // A call through a register: only the log can tell where it went.
      const blind = insn.mnemonic === 'call' && insn.operands[0].type === 'reg';
      iterator.putCallout(blind || COMPARES.has(name) ? log.cm.on_compare : log.cm.on_insn, insn.address);
    }
    iterator.keep();
  } while ((insn = iterator.next()) !== null);
}

function follow(threadId) {
  if (followed !== null || finished) return;
  if (!paused) {
    refreshModules();
    log.count.writeS32(0);
  }
  paused = false;
  log.on.writeS32(1);
  followed = threadId;
  Stalker.trustThreshold = 0;
  Stalker.follow(threadId, { transform });
}

/* Stop recording for now; the next bytes received start it again. */
function pause() {
  if (followed === null) return;
  log.on.writeS32(0);
  const thread = followed;
  followed = null;
  paused = true;
  Stalker.unfollow(thread);
}

/* Recorded code runs from copies, which a C++ exception cannot find its way out of. */
function hookExceptions() {
  for (const name of ['__cxa_throw', '_CxxThrowException', 'longjmp', '_longjmp', '__longjmp_chk',
                      'pthread_exit']) {
    const p = Module.findGlobalExportByName(name);
    if (p === null) continue;
    try {
      Interceptor.attach(p, { onEnter() { if (followed === this.threadId) pause(); } });
    } catch (e) { /* not a function we can hook */ }
  }
  // The log has to leave before the game does.
  for (const name of ['exit', '_exit', 'abort', 'ExitProcess', 'TerminateProcess']) {
    const p = Module.findGlobalExportByName(name);
    if (p === null) continue;
    try {
      Interceptor.attach(p, { onEnter() { lastWords('exit'); } });
    } catch (e) { /* not a function we can hook */ }
  }
  Process.setExceptionHandler(details => {
    if (details.type === 'access-violation' && followed !== null) lastWords('crash');
    return false;
  });
}

function lastWords(reason) {
  if (finished || (followed === null && !paused)) return;
  finish(reason);
  ask({ type: 'flushed' });
}

const CONSTANTS_LIMIT = 16 << 20;

function finish(reason) {
  if ((followed === null && !paused) || finished) return;
  pause();
  finished = true;
  const n = log.count.readS32();
  const slots = {};
  importSlots.forEach((name, slot) => { slots[slot] = name; });
  const code = [];
  for (const m of tracedModules) {
    for (const r of m.enumerateRanges('--x')) {
      code.push({ base: r.base.toString(), size: r.size, module: m.name, start: m.base.toString() });
    }
  }
  code.forEach((r, i) => {
    let bytes = null;
    try { bytes = ptr(r.base).readByteArray(r.size); } catch (e) { return; }
    send({ type: 'code', index: i, base: r.base, module: r.module, start: r.start }, bytes);
  });
  // Text the program compares with is often read by its own code, so the reader needs it too.
  for (const m of tracedModules) {
    for (const r of m.enumerateRanges('r--')) {
      if (r.protection !== 'r--' || r.size > CONSTANTS_LIMIT) continue;
      let bytes = null;
      try { bytes = r.base.readByteArray(r.size); } catch (e) { continue; }
      send({ type: 'constants', base: r.base.toString() }, bytes);
    }
  }
  const chunk = 50000;
  for (let i = 0; i < n; i += chunk) {
    const k = Math.min(chunk, n - i);
    send({ type: 'trace-part' }, log.base.add(i * RECORD).readByteArray(k * RECORD));
  }
  send({ type: 'trace', records: n, full: n >= log.limit, reason, slots, stubs, targets,
         modules: Process.enumerateModules().map(m => [m.name, m.base.toString(), m.size]),
         abi: X64 ? (WINDOWS ? 'win64' : 'sysv') : 'ia32' });
  setTimeout(() => Stalker.garbageCollect(), 50);
}

/* ---- the network ------------------------------------------------------- */

function readAddress(p) {
  const family = p.readU16();
  const port = (p.add(2).readU8() << 8) | p.add(3).readU8();
  if (family === 2) {
    return { family, port, ip: [4, 5, 6, 7].map(i => p.add(i).readU8()).join('.') };
  }
  if (family === 10 || family === 23) return { family, port, ip: 'ipv6' };
  return null;
}

let questions = 0;

/* Ask Relight something. Blocks this thread of the game until it answers. */
function ask(question) {
  let answer = null;
  const id = ++questions;
  send(Object.assign({ id }, question));
  recv('answer-' + id, m => { answer = m; }).wait();
  return answer;
}

function rewrite(p, where) {
  where.ip.split('.').forEach((v, i) => p.add(4 + i).writeU8(parseInt(v, 10)));
  p.add(2).writeU8(where.port >> 8);
  p.add(3).writeU8(where.port & 255);
}

const routes = new Map();

function redirect(p, udp) {
  const address = readAddress(p);
  if (address === null || address.family !== 2) return null;
  const key = `${address.ip}:${address.port}:${udp}`;
  if (!routes.has(key)) routes.set(key, ask({ type: 'route', ip: address.ip, port: address.port, udp }));
  const where = routes.get(key);
  if (where.ip) {
    rewrite(p, where);
    return where;
  }
  return null;
}

function opened(fd, where, udp) {
  const c = { id: nextConnection++, rx: 0, tx: 0, port: where.original, host: where.host, udp };
  connections.set(fd, c);
  send({ type: 'open', conn: c.id, host: c.host, port: c.port, udp, thread: Process.getCurrentThreadId() });
  return c;
}

function hex(p, n) {
  const m = Math.min(n, 4096);
  return m <= 0 ? '' : Array.from(new Uint8Array(p.readByteArray(m)),
    b => ('0' + b.toString(16)).slice(-2)).join('');
}

function hookNames() {
  const names = new Map();
  function rename(args, i) {
    if (args[i].isNull()) return null;
    const host = args[i].readUtf8String();
    if (/^[0-9.]+$/.test(host) || host === 'localhost' || host.indexOf(':') !== -1) return null;
    if (!names.has(host)) {
      names.set(host, Memory.allocUtf8String(ask({ type: 'name', host }).ip));
    }
    return names.get(host);
  }
  hook('getaddrinfo', { onEnter(args) { const r = rename(args, 0); if (r) args[0] = r; } });
  hook('gethostbyname', { onEnter(args) { const r = rename(args, 0); if (r) args[0] = r; } });
}

function received(threadId, c, buf, n, asked) {
  send({ type: 'recv', conn: c.id, offset: c.rx, asked, got: n });
  if (n > 0 && options.record && (!options.port || options.port === c.port)) {
    follow(threadId);
    if (followed === threadId) {
      log.mark(1, uint64(buf.toString()), n, c.id, c.rx);
    }
  }
  if (n > 0) c.rx += n;
}

function hookNetwork() {
  const connect = {
    onEnter(args) {
      const where = redirect(args[1], false);
      if (where) opened(args[0].toInt32(), where, false);
    },
  };
  hook('connect', connect);
  if (WINDOWS) hook('WSAConnect', connect);

  function sending(fd, buf, n) {
    const c = connections.get(fd);
    if (!c || n <= 0) return;
    send({ type: 'send', conn: c.id, offset: c.tx, size: n, data: hex(buf, n) });
    c.tx += n;
  }
  hook('send', { onEnter(a) { sending(a[0].toInt32(), a[1], a[2].toInt32()); } });
  hook('sendto', {
    onEnter(a) {
      const fd = a[0].toInt32();
      if (!a[4].isNull()) {
        const where = redirect(a[4], true);
        if (where && !connections.has(fd)) opened(fd, where, true);
      }
      sending(fd, a[1], a[2].toInt32());
    },
  });

  const receiving = {
    onEnter(a) {
      this.c = connections.get(a[0].toInt32());
      if (!this.c) return;
      this.buf = a[1];
      this.asked = a[2].toInt32();
      this.peek = (a[3].toInt32() & 2) !== 0;
      if (followed === this.threadId) log.mark(3, this.asked, this.c.id, 0, 0);
    },
    onLeave(ret) {
      if (this.c && !this.peek) {
        received(this.threadId, this.c, this.buf, ret.toInt32(), this.asked);
      }
    },
  };
  hook('recv', receiving);
  hook('recvfrom', receiving);
  if (!WINDOWS) {
    const plain = (then) => ({
      onEnter(a) { this.c = connections.get(a[0].toInt32()); if (this.c) then.call(this, a); },
    });
    hook('read', Object.assign(plain(function (a) {
      this.buf = a[1]; this.asked = a[2].toInt32();
      if (followed === this.threadId) log.mark(3, this.asked, this.c.id, 0, 0);
    }), { onLeave(ret) { if (this.c) received(this.threadId, this.c, this.buf, ret.toInt32(), this.asked); } }));
    hook('write', plain(function (a) { sending(a[0].toInt32(), a[1], a[2].toInt32()); }));
  }
  const closing = {
    onEnter(a) {
      const c = connections.get(a[0].toInt32());
      if (!c) return;
      connections.delete(a[0].toInt32());
      if (followed === this.threadId) pause();
      send({ type: 'close', conn: c.id });
    },
  };
  hook(WINDOWS ? 'closesocket' : 'close', closing);
}

rpc.exports = {
  start(o) {
    options = o || {};
    if (options.record) { prepareRecorder(); hookExceptions(); }
    hookNames();
    hookNetwork();
  },
  arm() {                       // forget the log and record what comes next
    if (followed !== null) pause();
    log.count.writeS32(0);
    paused = finished = false;
  },
  finish(reason) { finish(reason || 'asked'); },
  instructions() { return log === null ? 0 : log.count.readS32(); },
};
