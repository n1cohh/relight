/* A client that speaks lines of text over UDP: it says "HELLO <name>" and waits for
 * "WELCOME <number>", with a number above 100. */
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
#ifdef _WIN32
  WSADATA w;
  WSAStartup(MAKEWORD(2, 2), &w);
#endif
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  struct sockaddr_in to = {0};
  to.sin_family = AF_INET;
  to.sin_port = htons(5000);
  to.sin_addr.s_addr = inet_addr("203.0.113.9");
  sendto(s, "HELLO nico", 10, 0, (struct sockaddr *)&to, sizeof to);
  char line[200] = {0};
  if (recv(s, line, sizeof line - 1, 0) <= 0) return 1;
  if (strncmp(line, "WELCOME ", 8)) return 2;
  return atoi(line + 8) > 100 ? 0 : 3;
}
