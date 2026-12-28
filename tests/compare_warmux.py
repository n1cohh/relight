"""Give the original Warmux index server and this pack the same bytes.

    apt-get download warmux-servers && dpkg-deb -x warmux-servers_*.deb original
    python tests/compare_warmux.py original/usr/games/warmux-index-server

The original refuses to run as root. Not part of the test suite: it needs that program.
"""

import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from relight.pack import load
from relight.server import Server

HELLO = bytes.fromhex("00000001 00000011 00000005 31312e3034")
LIST = bytes.fromhex("00000003 00000008")


def battle(port, name=b"Warmux party"):
    body = len(name).to_bytes(4, "big") + name + bytes(4) + port.to_bytes(4, "big")
    return b"\0\0\0\2" + (8 + len(body)).to_bytes(4, "big") + body


def talk(s, data):
    s.sendall(data)
    s.settimeout(1.5)
    out = b""
    try:
        while chunk := s.recv(999):
            out += chunk
            s.settimeout(0.3)
    except TimeoutError:
        pass
    return out


def conversation(port, open_port):
    def player(hello=HELLO):
        s = socket.create_connection(("127.0.0.1", port))
        return s, talk(s, hello)

    out = {}
    a, out["hello"] = player()
    out["empty list"] = talk(a, LIST)
    host, _ = player()
    out["open a battle"] = talk(host, battle(open_port))
    out["list with one battle"] = talk(player()[0], LIST)
    out["open a battle nobody can reach"] = talk(player()[0], battle(9))
    out["list after that"] = talk(player()[0], LIST)
    out["an old version"] = player(HELLO[:-5] + b"09.99")[1]
    host.close()
    time.sleep(0.5)
    out["list after the host left"] = talk(player()[0], LIST)
    return out


def main(program):
    listener = socket.create_server(("127.0.0.1", 0))
    open_port = listener.getsockname()[1]
    with tempfile.TemporaryDirectory() as folder:
        Path(folder).chmod(0o777)
        config = Path(folder, "index.conf")
        config.write_text(f"port=9797\nmy_hostname=localhost\nconnexion_max=-2\nworking_dir={folder}/\n"
                          "chroot=false\nlocal=true\nversions=11.04\nhidden_versions=svn\nverbose=true\n")
        original = subprocess.Popen([*program.split(), "-f", str(config)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1.5)
            theirs = conversation(9797, open_port)
        finally:
            original.kill()
            original.wait()
    pack = load(Path(__file__).parent.parent / "games" / "warmux")
    with Server(pack, bind="127.0.0.1", ports={"list": 0, "index": 9798}):
        ours = conversation(9798, open_port)
    for what in theirs:
        same = theirs[what] == ours[what]
        print(f"{'same' if same else 'DIFFERENT':10} {what}")
        if not same:
            print(f"           original {theirs[what]!r}\n           relight  {ours[what]!r}")


if __name__ == "__main__":
    main(sys.argv[1])
