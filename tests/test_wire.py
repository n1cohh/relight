import pytest

from relight.wire import NeedMore, Struct, WireError

GAME = Struct(["ip:ip4le", "port:u32be", "name:text(u16le)"])


@pytest.mark.parametrize("fields, values, raw", [
    (["a:u8", "b:u16be", "c:u16le"], {"a": 1, "b": 2, "c": 3}, "01 0002 0300"),
    (["a:u24be", "b:u24le"], {"a": 0x010203, "b": 0x010203}, "010203 030201"),
    (["a:i32le", "b:f32be"], {"a": -2, "b": 1.5}, "feffffff 3fc00000"),
    (["n:varint"], {"n": 300}, "ac02"),
    (["ok:bool(u32be)"], {"ok": True}, "00000001"),
    (["ip:ip4", "pi:ip4le"], {"ip": "10.1.2.3", "pi": "10.1.2.3"}, "0a010203 0302010a"),
    (["t:text(u8)", "u:text0"], {"t": "hé", "u": "x"}, "03 68c3a9 7800"),
    (["t:text(6)"], {"t": "abc"}, "616263000000"),
    (["n:u8", "t:u8", "d:bytes(n)"], {"n": 2, "t": 9, "d": b"zz"}, "02 09 7a7a"),
    (["t:u8", "r:rest"], {"t": 1, "r": b"\x05\x06"}, "010506"),
])
def test_both_ways(fields, values, raw):
    s = Struct(fields)
    data = bytes.fromhex(raw)
    assert s.encode(values) == data
    assert s.decode(data, whole=True)[0] == values


def test_lists_and_spans():
    s = Struct(["games:list(u8, game)"], {"game": GAME})
    raw, spans = s.encode_spans({"games": [{"ip": "1.2.3.4", "port": 5, "name": "ab"}]})
    assert raw.hex() == "0104030201000000050200" + "6162"
    assert [(p.path, p.start, p.end) for p in spans if "port" in p.path] == [("games[0].port", 5, 9)]
    assert s.decode(raw)[0]["games"][0]["name"] == "ab"


def test_a_size_in_its_own_field_fills_itself_in():
    assert Struct(["n:u16be", "kind:u8", "t:text(n)"]).encode({"kind": 1, "t": "hey"}).hex() == "000301686579"


def test_fixed_values():
    s = Struct(["id:u8=7", "sign:text(u8)=ok"])
    assert s.encode().hex() == "07026f6b"
    with pytest.raises(WireError, match="id is 8"):
        s.decode(bytes.fromhex("08026f6b"))


def test_short_data_asks_for_more():
    with pytest.raises(NeedMore):
        GAME.decode(b"\1\2\3\4\0\0\0\5\5\0ab")


@pytest.mark.parametrize("bad", ["a", "a:u99", "a:text", "a:list(u8)", "a:bool(text0)", "a:list(u8,x)=1"])
def test_bad_fields(bad):
    with pytest.raises(WireError):
        Struct([bad]).check()


def test_bad_values():
    with pytest.raises(WireError, match="needs a value"):
        GAME.encode({"ip": "1.2.3.4", "port": 1})
    with pytest.raises(WireError, match="no field"):
        GAME.encode({"ip": "1.2.3.4", "port": 1, "name": "", "extra": 1})
    with pytest.raises(WireError, match="port"):
        GAME.encode({"ip": "1.2.3.4", "port": -1, "name": ""})
