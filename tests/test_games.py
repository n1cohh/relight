"""Real programs, watched for real: compiled from tests/clients and run under Frida."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from relight.interview import Interview, draft
from relight.lab import Lab
from relight.pack import load
from relight.report import pieces

CLIENTS = Path(__file__).parent / "clients"
WINDOWS = sys.platform == "win32"
pytestmark = pytest.mark.skipif(not (WINDOWS or sys.platform == "linux") or not shutil.which("gcc"),
                                reason="needs gcc on Linux or Windows")
LOGIN = bytes.fromhex("000a07 39300000 05") + b"guest"


def build(folder, name, *flags):
    out = folder / (f"{name}.exe" if WINDOWS else name)
    libraries = ["-lws2_32"] if WINDOWS else []
    done = subprocess.run(["gcc", *flags, "-o", out, CLIENTS / f"{name}.c", *libraries], capture_output=True, text=True,
                          check=False)
    if done.returncode:
        if "-m32" in flags:
            pytest.skip("no 32-bit compiler")
        raise AssertionError(done.stderr)
    return str(out)


def build_visual_c(folder, name, machine):
    """What most Windows games were made with. Its programs call through the import table directly."""
    programs = os.environ.get("ProgramFiles(x86)", "")
    where = Path(programs, "Microsoft Visual Studio", "Installer", "vswhere.exe")
    if not where.exists():
        pytest.skip("no Visual C++ here")
    studio = subprocess.run([where, "-latest", "-products", "*", "-property", "installationPath"],
                            capture_output=True, text=True, check=True).stdout.strip()
    script = folder / "build.bat"
    script.write_text(f'call "{studio}\\VC\\Auxiliary\\Build\\vcvarsall.bat" {machine}\n'
                      f'cl /nologo /O2 /MD "{CLIENTS / name}.c" /Fe"{folder / name}.exe" ws2_32.lib\n')
    done = subprocess.run(["cmd", "/c", str(script)], cwd=folder, capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    return str(folder / f"{name}.exe")


VISUAL_C = ["visual-c x64", "visual-c x86"] if WINDOWS else []


@pytest.fixture(params=["-O0", "-O2", "-O2 -fno-plt", "-O2 -DOWN_STRCMP", "-m32 -O2", *VISUAL_C])
def binary(tmp_path, request):
    if request.param.startswith("visual-c"):
        return build_visual_c(tmp_path, "binary", request.param.split()[1])
    return build(tmp_path, "binary", *request.param.split())


def test_xray_reads_the_format_out_of_the_program(binary):
    with Lab([binary], port=4000) as lab:
        lab.server.scripts[4000] = [LOGIN]
        lab.wait_quiet(0.5, 8)
        report, found = lab.xray()
    assert [e.data["host"] for e in lab.harness.events if e.kind == "open"] == ["login.long-dead-game.example"]
    by_start = {p.start: p for p in found}
    assert (by_start[0].size, by_start[0].order) == (2, "big")
    assert any(u.kind == "size" and u.detail == "recv" for u in by_start[0].uses)
    assert any(u.kind == "compare" and u.detail == 7 for u in by_start[2].uses)
    assert (by_start[3].size, by_start[3].order) == (4, "little")
    # `length >= 32` is written as "above 31" by gcc and as "32 or more" by Visual C++.
    assert any(u.kind == "compare" and u.detail in (31, 32) for u in by_start[7].uses)
    assert any(u.kind == "text" and u.detail == b"guest" for u in by_start[8].uses)
    assert pieces(report)


def test_ask_finds_the_login_alone(binary, tmp_path):
    interview = Interview(lambda: Lab([binary], port=4000), 4000, quiet=0.4, patience=6)
    (turn,) = interview.run(turns=1, limit=80)
    assert turn.heard == b"\x00\x04\x01hey!"
    assert turn.answer == b"\x00\x01\x02k"
    assert turn.reply[:3] == b"\x00\x0a\x07" and turn.reply[7:] == b"\x05guest"
    folder = tmp_path / "found"
    folder.mkdir()
    (folder / "pack.toml").write_text(draft([turn], 4000))
    says = load(folder).services["main"].says
    assert says.build("reply1", {})[0] == turn.reply


def test_text_over_udp_to_a_bare_address(tmp_path):
    game = build(tmp_path, "text")
    with Lab([game]) as lab:
        lab.server.scripts[5000] = [b"GOODBYE 150"]
        lab.wait_quiet(0.5, 8)
        _, found = lab.xray()
    assert any(u.kind == "text" and u.detail == b"WELCOME " for p in found for u in p.uses)
    assert lab.harness.events[0].data == {"conn": 1, "host": "203.0.113.9", "port": 5000, "udp": True} | {
        "thread": lab.harness.events[0].data["thread"]}


def test_an_agent_can_do_it_over_mcp(binary):
    calls = [("initialize", {}), ("tools/list", {}),
             ("tools/call", {"name": "start", "arguments": {"command": [binary], "port": 4000}}),
             ("tools/call", {"name": "say", "arguments": {"hex": LOGIN.hex()}}),
             ("tools/call", {"name": "xray", "arguments": {}}),
             ("tools/call", {"name": "screenshot", "arguments": {}}),
             ("tools/call", {"name": "strings", "arguments": {"file": binary, "contains": "dead"}}),
             ("nope", {})]
    lines = "\n".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": m, "params": p}) for i, (m, p) in enumerate(calls))
    done = subprocess.run([sys.executable, "-m", "relight", "mcp"], input=lines + "\n", capture_output=True, text=True,
                          timeout=60, check=False)
    replies = [json.loads(line) for line in done.stdout.splitlines()]
    assert [r["id"] for r in replies] == list(range(len(calls))), done.stderr

    def text(i):
        return replies[i]["result"]["content"][0]["text"]

    assert {t["name"] for t in replies[1]["result"]["tools"]} >= {"start", "xray", "say", "ask"}
    assert "login.long-dead-game.example:4000" in text(2)
    assert "00 01 02 6b" in text(3)
    assert "'guest'" in text(4)
    assert replies[5]["result"]["isError"]
    assert "login.long-dead-game.example" in text(6)
    assert replies[7]["error"]["code"] == -32601
