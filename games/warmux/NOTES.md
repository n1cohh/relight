# Warmux

A turn-based artillery game with penguins, called Wormux until 2010. Version 11.04 is the last one and is still
packaged by Debian and Ubuntu. Battles run on the players' computers. An *index server* kept the list of public
battles, and a page on the project's site listed the index servers. Without that page the "Public battles" list is empty.

## How each part was found

Everything came from watching the packaged 11.04 client for Linux (x86-64). The original server and its source were not
used until the pack was finished.

| What | How it was found |
| --- | --- |
| `GET /server_list` on `www.warmux.org` | The game asked for it when "Network Game" was pressed |
| One `host:port` per line | Four formats were tried. This is the only one after which the game called the host in it |
| `hello`: id 1, whole size, version | Sent by the game |
| `welcome.id` is 1 | X-ray: compared with 1 |
| `welcome.sign` is `MassMurder!` | X-ray: a length of at most 20, then text compared with `Bad version` and `MassMurder!` |
| `games`: a count, then ip, port, locked, name | X-ray: the count drives a loop, the name is at most 40 bytes. The ip shows back to front on screen, and `locked` draws a padlock |
| `host`: name, locked, port | Sent by the game when a battle was opened |
| `hosted` is `OK` | X-ray: a text of at most 5 bytes compared with `OK` |

The port of the index server (9997) is in no answer the game needs: any port in the list works.

## Compared with the original

Ubuntu still packages the original program as `warmux-servers`. With the pack finished, both servers were given the same
bytes (`tests/compare_warmux.py`). Six of eight answers are the same, byte for byte. The other two:

- **A battle nobody can reach.** The original says `UNREACHABLE`, this pack says `NO`. The game takes anything but `OK` as a no.
- **An old version of the game.** The original refuses it with `Bad version` and the versions it accepts. This pack
  welcomes every version and only shows each player the battles of their own.

The original also exchanged lists with other index servers. This pack does not.

## Playing

The player who opens a battle needs TCP port 3826 reachable from outside, as before. On Linux the game crashes when it
opens a battle and the `USER` environment variable is empty. That is a bug of the game and has nothing to do with the server.
