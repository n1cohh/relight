/* A small game client. Its login message from the server is
 *   u16 big-endian length | u8 type | body
 * type 7: u32 little-endian player id (not 0), u8 name length, the name "guest"
 * type 9: u16 big-endian map number, must be below 12 */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int get(int s, uint8_t *b, int n) {
  int have = 0;
  while (have < n) {
    int r = recv(s, (char *)b + have, n - have, 0);
    if (r <= 0) return 0;
    have += r;
  }
  return 1;
}

#ifdef OWN_STRCMP
/* The loop Visual C++ writes in place of strcmp. */
static int same(const char *a, const char *b) {
  for (; *a == *b; a++, b++) if (!*a) return 0;
  return 1;
}
#define strcmp same
#endif

int main(int argc, char **argv) {
#ifdef _WIN32
  WSADATA w;
  WSAStartup(MAKEWORD(2, 2), &w);
#endif
  struct addrinfo hint = {0}, *where;
  hint.ai_family = AF_INET;
  hint.ai_socktype = SOCK_STREAM;
  if (getaddrinfo("login.long-dead-game.example", argc > 1 ? argv[1] : "4000", &hint, &where)) return 2;
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (connect(s, where->ai_addr, where->ai_addrlen)) return 3;
  send(s, "\x00\x04\x01hey!", 7, 0);
  for (;;) {
    uint8_t head[3], body[4096];
    if (!get(s, head, 3)) return 4;
    unsigned size = head[0] << 8 | head[1];
    if (size > sizeof body) return 5;
    if (!get(s, body, size)) return 6;
    if (head[2] == 7) {
      uint32_t id;
      if (size < 5) return 10;
      memcpy(&id, body, 4);
      char name[32] = {0};
      if (id == 0 || body[4] >= sizeof name) return 7;
      memcpy(name, body + 5, body[4]);
      if (strcmp(name, "guest") != 0) return 42;   /* the server only knew one account */
      send(s, "\x00\x01\x02k", 4, 0);
    } else if (head[2] == 9) {
      unsigned map = body[0] << 8 | body[1];
      if (map >= 12) return 8;
      return 0;
    } else {
      return 9;
    }
  }
}
