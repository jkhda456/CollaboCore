/* tunshim: lets an unprivileged openvpn or strongSwan charon have a tun device, for
 * tests/test_vpn.py.
 *
 * LD_PRELOAD=tunshim.so COLLABO_TUN_FD=N program ...: opening /dev/net/tun returns a copy of
 * descriptor N (one end of a SOCK_SEQPACKET socketpair, so each read and write is one packet),
 * and TUNSETIFF on it succeeds with the name asked for ("ipsec%d" becomes ipsec0; none or "tun",
 * tun0). The interface ioctls a program then makes on an ordinary socket for that name (its MTU,
 * its flags, its index: strongSwan's tun_device.c) succeed without touching anything. Whatever is
 * at the other end of the pair (tests/vpn/wgpeer -tunfd) is the network behind the server. Run
 * openvpn with --ifconfig-noexec --route-noexec --disable-dco, charon with kernel-libipsec, ocserv
 * with isolate-workers = false: nothing else of the host's network is touched.
 *
 * COLLABO_FAKE_ROOT=1 also makes geteuid() and getuid() 0: strongSwan built without capability
 * support takes only root to have CAP_NET_ADMIN, which kernel-libipsec asks for (and needs for
 * nothing here); ocserv will not start but as root (and then, with no run-as-user, stays as it is).
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <linux/sockios.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int tun_copy = -1;
static char tun_name[IFNAMSIZ] = "tun0";

uid_t geteuid(void) {
    static uid_t (*real)(void);
    if (getenv("COLLABO_FAKE_ROOT")) return 0;
    if (!real) real = dlsym(RTLD_NEXT, "geteuid");
    return real();
}

/* (ocserv asks getuid() before it starts.) */
uid_t getuid(void) {
    static uid_t (*real)(void);
    if (getenv("COLLABO_FAKE_ROOT")) return 0;
    if (!real) real = dlsym(RTLD_NEXT, "getuid");
    return real();
}

static int is_tun(const char *path) { return path && strcmp(path, "/dev/net/tun") == 0; }

static int open_tun(void) {
    const char *fd = getenv("COLLABO_TUN_FD");
    if (!fd) return -1;
    tun_copy = dup(atoi(fd));
    return tun_copy;
}

int open(const char *path, int flags, ...) {
    if (is_tun(path)) return open_tun();
    static int (*real)(const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "open");
    va_list args;
    va_start(args, flags);
    int mode = va_arg(args, int);
    va_end(args);
    return real(path, flags, mode);
}

int open64(const char *path, int flags, ...) {
    if (is_tun(path)) return open_tun();
    static int (*real)(const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "open64");
    va_list args;
    va_start(args, flags);
    int mode = va_arg(args, int);
    va_end(args);
    return real(path, flags, mode);
}

int openat(int dir, const char *path, int flags, ...) {
    if (is_tun(path)) return open_tun();
    static int (*real)(int, const char *, int, ...);
    if (!real) real = dlsym(RTLD_NEXT, "openat");
    va_list args;
    va_start(args, flags);
    int mode = va_arg(args, int);
    va_end(args);
    return real(dir, path, flags, mode);
}

/* The name TUNSETIFF gives: the one asked for, its %d as 0. */
static void name_tun(struct ifreq *request) {
    char *at = strstr(request->ifr_name, "%d");
    if (at) {
        at[0] = '0';
        memmove(at + 1, at + 2, strlen(at + 2) + 1);
    }
    if (!request->ifr_name[0] || strcmp(request->ifr_name, "tun") == 0) strcpy(request->ifr_name, "tun0");
    strncpy(tun_name, request->ifr_name, IFNAMSIZ - 1);
}

int ioctl(int fd, unsigned long request, ...) {
    va_list args;
    va_start(args, request);
    void *argument = va_arg(args, void *);
    va_end(args);
    if (fd >= 0 && fd == tun_copy) {
        if (request == TUNSETIFF) name_tun((struct ifreq *)argument);
        return 0;
    }
    if (tun_copy >= 0 && argument) {
        struct ifreq *ifr = (struct ifreq *)argument;
        switch (request) {
        case SIOCSIFADDR: case SIOCSIFNETMASK: case SIOCSIFFLAGS: case SIOCSIFMTU: case SIOCDIFADDR:
        case SIOCSIFDSTADDR: case SIOCGIFFLAGS: case SIOCGIFMTU: case SIOCGIFINDEX:
            if (strncmp(ifr->ifr_name, tun_name, IFNAMSIZ) != 0) break;
            if (request == SIOCGIFFLAGS) ifr->ifr_flags = IFF_UP | IFF_RUNNING | IFF_POINTOPOINT;
            if (request == SIOCGIFMTU) ifr->ifr_mtu = 1500;
            if (request == SIOCGIFINDEX) ifr->ifr_ifindex = 4242;
            return 0;
        }
    }
    static int (*real)(int, unsigned long, ...);
    if (!real) real = dlsym(RTLD_NEXT, "ioctl");
    return real(fd, request, argument);
}
