"""What the Warmux index server does."""


@on("list.GET /server_list")
def server_list(request, world):
    # One host:port per line. The game picks one and opens it twice: once to see
    # that somebody is there, once to talk.
    host = request.headers.get("host", "").partition(":")[0] or "www.warmux.org"
    return f"{host}:9997\n"


@on("index.hello")
def hello(msg, client, world):
    client.data["version"] = msg.version
    client.say("welcome")


@on("index.list")
def list_games(msg, client, world):
    battles = [c.data["battle"] for c in world.clients("index")
               if "battle" in c.data and c.data["version"] == client.data.get("version")]
    client.say("games", games=battles)


@on("index.host")
def host(msg, client, world):
    # The game only lists itself if others can reach it, so try, as the real one did.
    def answer(reached):
        if reached:
            client.data["battle"] = {"ip": client.ip, "port": msg.port, "locked": msg.locked, "name": msg.name}
        client.say("hosted", answer="OK" if reached else "NO")

    world.reachable(client.ip, msg.port, answer)
