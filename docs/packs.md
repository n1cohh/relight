# Game packs

A pack is a folder with three files. [games/warmux](../games/warmux) is a complete one.

## pack.toml

```toml
[game]
title = "Warmux"

[services.index]            # one for each kind of server the game talks to
kind = "tcp"                # tcp, udp or http
port = 9997
hosts = ["index.example"]   # leave it out to answer for any host

[services.index.hears]      # what the game says
frame = "header"
header = ["id:u32be", "size:u32be"]
type = "id"                 # the header field that says which message it is
size = "size"               # the one that says how long it is
counts = "message"          # "message" if the size includes the header, "body" if not

[services.index.hears.messages]
hello = { id = 1, fields = ["version:text(u32be)"] }

[services.index.says.messages]      # what the server says; it can have a frame too
welcome = ["id:u32be=1", "sign:text(u32be)=MassMurder!"]
games = ["games:list(u32be, game)"]

[types]
game = ["ip:ip4le", "port:u32be", "name:text(u32be)"]
```

`frame` is `header`, `line` (each message is a line; give each one a `match` expression with named groups) or `raw`.
Over UDP every packet is one message.

### Fields

`name:type`, or `name:type=value` when it never changes.

| Type | Meaning |
| --- | --- |
| `u8 u16be u16le u24be u32be u64le i32be f32le f64be` … | numbers |
| `varint` | a number in 7-bit groups |
| `bool(u32be)` | true or false sent as that number |
| `ip4`, `ip4le` | an address, front to back or back to front |
| `text(u16be)`, `bytes(u8)` | a length, then the data |
| `text(16)`, `bytes(4)` | a fixed size |
| `text(size)` | the length is the earlier field `size`, which fills itself in |
| `text0` | text that ends in a zero byte |
| `rest`, `textrest` | everything left |
| `list(u8, game)` | a count, then that many of a type from `[types]` |

## rules.py

```python
@on("index.hello")
def hello(msg, client, world):
    client.data["version"] = msg.version
    client.say("welcome")
```

| | |
| --- | --- |
| `@on("service.message")` | also `service.opened`, `service.closed` (called with `client, world`) and `service.unknown` |
| `@on("web.GET /path")` | for http: called with `request, world`; returns a body, or `(status, body, headers)` |
| `client.say(name, **fields)` | send a message; `client.say_raw(bytes)` sends anything |
| `client.data`, `world.data` | dictionaries for whatever you need to remember |
| `client.ip`, `client.close()` | |
| `world.clients("index")` | everybody connected to a service |
| `world.after(seconds, function)` | do something later |
| `world.reachable(ip, port, then)` | try to connect to a player and call `then(True or False)` |

A rule that fails is written to the log and the server goes on.

## NOTES.md

How each part was found, and which parts are guesses.
