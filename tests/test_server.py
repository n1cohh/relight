import socket
import time
import urllib.request
from pathlib import Path

import pytest

from relight.pack import PackError, load
from relight.server import Server

WARMUX = Path(__file__).parent.parent / "games" / "warmux"
HELLO = bytes.fromhex("00000001 00000011 00000005 31312e3034")
LIST = bytes.fromhex("00000003 00000008")


@pytest.fixture
def warmux():
    with Server(load(WARMUX)) as s:
        yield s


def exactly(s, n):
    s.settimeout(5)
    data = b""
    while len(data) < n:
        chunk = s.recv(n - len(data))
        assert chunk, f"closed after {data!r}"
        data += chunk
    return data


def join(server):
    s = socket.create_connection(server("anything", 9997, False))
    s.sendall(HELLO)
    assert exactly(s, 19) == b"\0\0\0\1\0\0\0\x0bMassMurder!"
    return s


def test_the_page_with_the_servers(warmux):
    ip, port = warmux("www.warmux.org", 80, False)
    request = urllib.request.Request(f"http://{ip}:{port}/server_list", headers={"Host": "www.warmux.org"})
    assert urllib.request.urlopen(request).read() == b"www.warmux.org:9997\n"


def test_a_battle_is_listed_until_its_host_leaves(warmux):
    with socket.create_server(("127.0.0.1", 0)) as game:
        port = game.getsockname()[1]
        host = join(warmux)
        body = b"\0\0\0\5party" + b"\0\0\0\1" + port.to_bytes(4, "big")
        message = b"\0\0\0\2" + (8 + len(body)).to_bytes(4, "big") + body
        host.sendall(message[:9])           # a message may come in pieces
        time.sleep(0.05)
        host.sendall(message[9:])
        assert exactly(host, 6) == b"\0\0\0\2OK"
        player = join(warmux)
        player.sendall(LIST)
        assert exactly(player, 25) == (b"\0\0\0\1" + b"\1\0\0\x7f" + port.to_bytes(4, "big") + b"\0\0\0\1" + b"\0\0\0\5party")
        host.close()
        time.sleep(0.1)
        player.sendall(LIST)
        assert exactly(player, 4) == bytes(4)


def test_a_battle_nobody_can_reach_is_refused(warmux):
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    host = join(warmux)
    body = b"\0\0\0\1x" + bytes(4) + port.to_bytes(4, "big")
    host.sendall(b"\0\0\0\2" + (8 + len(body)).to_bytes(4, "big") + body)
    assert exactly(host, 6) == b"\0\0\0\2NO"


def test_nonsense_closes_that_connection_only(warmux):
    bad = socket.create_connection(warmux("x", 9997, False))
    bad.sendall(b"\xff" * 8)
    bad.settimeout(5)
    assert bad.recv(10) == b""
    join(warmux)


def write(folder, toml, rules=""):
    (folder / "pack.toml").write_text(toml)
    (folder / "rules.py").write_text(rules)
    return load(folder)


LINES = """
[services.chat]
kind = "{kind}"
port = 5000
[services.chat.hears]
frame = "line"
[services.chat.hears.messages]
hello = {{ match = "HELLO (?P<name>\\\\w+)" }}
[services.chat.says]
frame = "line"
[services.chat.says.messages]
welcome = ["text:textrest"]
"""


def test_lines_and_a_rule_that_fails(tmp_path):
    rules = """
@on("chat.hello")
def hello(msg, client, world):
    if msg.name == "bad":
        raise RuntimeError("oops")
    client.say("welcome", text="WELCOME " + msg.name)
"""
    lines = []
    with Server(write(tmp_path, LINES.format(kind="tcp"), rules), tell=lines.append) as server:
        s = socket.create_connection(server("h", 5000, False))
        s.sendall(b"HELLO bad\r\nwhat\nHELLO nico\n")
        assert exactly(s, 13) == b"WELCOME nico\n"
        assert [u.values["line"] for u in server.unanswered()] == ["what"]
    assert any("oops" in line for line in lines)


def test_reload_changes_the_rules_under_an_open_connection(tmp_path):
    rule = '@on("chat.hello")\ndef hello(msg, client, world):\n    client.say("welcome", text="{}")\n'
    with Server(write(tmp_path, LINES.format(kind="tcp"), rule.format("one"))) as server:
        s = socket.create_connection(server("h", 5000, False))
        s.sendall(b"HELLO a\n")
        assert exactly(s, 4) == b"one\n"
        (tmp_path / "rules.py").write_text(rule.format("two"))
        server.reload()
        s.sendall(b"HELLO a\n")
        assert exactly(s, 4) == b"two\n"


@pytest.mark.parametrize("toml, why", [
    ("", "no services"),
    ("[services.a]", "needs a port"),
    ('[services.a]\nport = 1\nkind = "pigeon"', "pigeon"),
    ('[services.a]\nport = 1\n[services.a.hears]\nframe = "header"', "needs a header"),
    ('[services.a]\nport = 1\n[services.a.says.messages]\nx = ["a:u99"]', "u99"),
])
def test_mistakes_in_a_pack_are_explained(tmp_path, toml, why):
    with pytest.raises(PackError, match=why):
        write(tmp_path, toml)
