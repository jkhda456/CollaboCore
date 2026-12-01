/* portshim: lets an unprivileged server have the ports it insists on (SoftEther's IPsec: UDP
 * 500, 4500 and 1701), for tests/test_vpn.py.
 *
 * LD_PRELOAD=portshim.so COLLABO_PORT_MAP=500:10500,4500:14500,1701:11701 program ...: a bind()
 * to one of the ports on the left binds the one on its right instead, and getsockname() on such
 * a socket says the port that was asked for (the server goes on believing it has 500). The
 * client is pointed at the ports on the right (the engine's COLLABO_IKE_PORTS and
 * COLLABO_L2TP_PORT). Nothing else changes.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

/* The port `port` maps to (reverse: the one that maps to it), or 0. */
static int mapped(int port, int reverse) {
    const char *map = getenv("COLLABO_PORT_MAP");
    while (map && *map) {
        char *end;
        long from = strtol(map, &end, 10);
        if (*end != ':') return 0;
        long to = strtol(end + 1, &end, 10);
        if (!reverse && from == port) return (int)to;
        if (reverse && to == port) return (int)from;
        if (*end != ',') return 0;
        map = end + 1;
    }
    return 0;
}

static in_port_t *port_of(struct sockaddr_storage *address) {
    if (address->ss_family == AF_INET) return &((struct sockaddr_in *)address)->sin_port;
    if (address->ss_family == AF_INET6) return &((struct sockaddr_in6 *)address)->sin6_port;
    return NULL;
}

int bind(int fd, const struct sockaddr *addr, socklen_t len) {
    static int (*real)(int, const struct sockaddr *, socklen_t);
    if (!real) real = dlsym(RTLD_NEXT, "bind");
    if (addr && len <= sizeof(struct sockaddr_storage)) {
        struct sockaddr_storage copy;
        memset(&copy, 0, sizeof(copy));
        memcpy(&copy, addr, len);
        in_port_t *port = port_of(&copy);
        int to = port ? mapped(ntohs(*port), 0) : 0;
        if (to) {
            *port = htons(to);
            return real(fd, (struct sockaddr *)&copy, len);
        }
    }
    return real(fd, addr, len);
}

int getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    static int (*real)(int, struct sockaddr *, socklen_t *);
    if (!real) real = dlsym(RTLD_NEXT, "getsockname");
    int result = real(fd, addr, len);
    if (result == 0 && addr && *len <= sizeof(struct sockaddr_storage)) {
        struct sockaddr_storage copy;
        memset(&copy, 0, sizeof(copy));
        memcpy(&copy, addr, *len);
        in_port_t *port = port_of(&copy);
        int from = port ? mapped(ntohs(*port), 1) : 0;
        if (from) {
            *port = htons(from);
            memcpy(addr, &copy, *len);
        }
    }
    return result;
}
