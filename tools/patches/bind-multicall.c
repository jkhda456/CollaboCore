/* BIND 9's DNS tools in one program: dig, host and nslookup (Debian's bind9-host and
 * bind9-dnsutils), delv, nsupdate and mdig share nearly all their code (libisc, libdns, libisccfg,
 * libuv, liburcu, nghttp2, OpenSSL), which the image then carries once. Each tool's main() is
 * compiled again as bind_main_<tool> (tools/build-bind.sh), and the name this program runs as
 * (each tool is a link to it) picks one, as with busybox. */
#include <stdio.h>
#include <string.h>

#define COMMANDS(X) X(dig) X(host) X(nslookup) X(delv) X(nsupdate) X(mdig)

#define DECLARE(name) int bind_main_##name(int argc, char *argv[]);
COMMANDS(DECLARE)

static const struct command {
  const char *name;
  int (*main)(int argc, char *argv[]);
} commands[] = {
#define ENTRY(name) {#name, bind_main_##name},
  COMMANDS(ENTRY)
};

int main(int argc, char *argv[])
{
  const char *name = argc > 0 ? argv[0] : "dig";
  const char *slash = strrchr(name, '/');
  size_t i;

  if (slash)
    name = slash + 1;
  for (i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
    if (strcmp(name, commands[i].name) == 0)
      return commands[i].main(argc, argv);
  fprintf(stderr, "%s: not one of BIND's tools; this program runs as", name);
  for (i = 0; i < sizeof(commands) / sizeof(commands[0]); i++)
    fprintf(stderr, " %s", commands[i].name);
  fputc('\n', stderr);
  return 1;
}
