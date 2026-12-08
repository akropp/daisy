/* Winsock on the Mac's own sockets. A socket handle is the descriptor + 0x100, as for files. */
#include "w64.h"
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/un.h>
#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <pthread.h>
void *w64_native_fn(const char *, const char *); int w64_wide(const uint16_t *, char *, int);
static __thread int g_e;
/* W64_NTRACE=1: every Winsock failure on stderr (the program's log), with the Mac errno and the caller */
static int mape_(int e);
static int mape(int e) { static int on = -1; if (on < 0) on = getenv("W64_NTRACE") != 0;
    if (on) { fprintf(stderr, "w64: winsock error: errno %d (%s) from %p\n", e, strerror(e), __builtin_return_address(0)); fflush(stderr); }
    return mape_(e); }
static int mape_(int e) { static const int t[][2] = {{EWOULDBLOCK, 10035}, {EINPROGRESS, 10035}, {EINTR, 10004}, {EBADF, 10038}, {EACCES, 10013}, {EFAULT, 10014}, {EINVAL, 10022}, {EMFILE, 10024}, {EALREADY, 10037}, {ENOTSOCK, 10038}, {EDESTADDRREQ, 10039}, {EMSGSIZE, 10040}, {EPROTOTYPE, 10041}, {ENOPROTOOPT, 10042}, {EPROTONOSUPPORT, 10043}, {EOPNOTSUPP, 10045}, {EAFNOSUPPORT, 10047}, {EADDRINUSE, 10048}, {EADDRNOTAVAIL, 10049}, {ENETDOWN, 10050}, {ENETUNREACH, 10051}, {ECONNABORTED, 10053}, {ECONNRESET, 10054}, {EPIPE, 10054}, {ENOBUFS, 10055}, {EISCONN, 10056}, {ENOTCONN, 10057}, {ETIMEDOUT, 10060}, {ECONNREFUSED, 10061}, {EHOSTUNREACH, 10065}}; for (unsigned i = 0; i < sizeof t / sizeof *t; i++) if (t[i][0] == e) return t[i][1]; return 10022; }
static int rc(int r) { if (r < 0) g_e = mape(errno); return r; }
/* W64_NTRACE=2: also every successful call of the socket-pair path (curl's resolver wake-up: socket, bind, listen,
   connect, accept, send, recv, ioctlsocket, close) with its result and the first bytes moved, so a run shows whether
   the pair completed and with what data, or where it stopped */
static int nt2(void) { static int v = -1; if (v < 0) { const char *e = getenv("W64_NTRACE"); v = e ? atoi(e) : 0; } return v >= 2; }
static void nt_bytes(const char *what, uint64_t s, const void *p, int r) {
    if (!nt2()) return; char h[3 * 16 + 1] = {0}; for (int i = 0; i < r && i < 16; i++) snprintf(h + 3 * i, 4, "%02x ", ((const uint8_t *)p)[i]);
    fprintf(stderr, "w64: %s(%#llx) = %d [%s]\n", what, (unsigned long long)s, r, h); fflush(stderr); }
#define NT(...) do { if (nt2()) { fprintf(stderr, "w64: " __VA_ARGS__); fflush(stderr); } } while (0)
#define FD(s) ((int)(s) - 0x100)
static int toM(const uint8_t *w, int n, struct sockaddr_storage *o) { memset(o, 0, sizeof *o); if (!w || n < 2 || n > 128) return 0; uint16_t f; memcpy(&f, w, 2); memcpy((uint8_t *)o + 2, w + 2, n - 2); o->ss_family = f == 23 ? AF_INET6 : f; int l = f == 23 ? 28 : f == AF_UNIX ? (n < (int)sizeof(struct sockaddr_un) ? n : (int)sizeof(struct sockaddr_un)) : 16; o->ss_len = l; return l; }
static void toW(const struct sockaddr_storage *m, socklen_t l, uint8_t *w, int *n) { if (!w || !n) return; uint16_t f = m->ss_family == AF_INET6 ? 23 : m->ss_family; int k = l; if (k > *n) k = *n; if (k > 2) memcpy(w + 2, (uint8_t *)m + 2, k - 2); if (k >= 2) memcpy(w, &f, 2); *n = l; }
/* events on sockets: one watcher looks at every socket a program asked about */
static struct { int fd; uint64_t ev; uint32_t want, armed, got; int conn, lis; uint64_t hw; uint32_t msg; } g_s[256]; static pthread_mutex_t g_m = PTHREAD_MUTEX_INITIALIZER;
static int slot(int fd, int mk) { int f = -1; for (int i = 0; i < 256; i++) { if (g_s[i].fd == fd + 1) return i; if (!g_s[i].fd && f < 0) f = i; } if (mk && f >= 0) { memset(&g_s[f], 0, sizeof g_s[f]); g_s[f].fd = fd + 1; return f; } return -1; }
static void *watch(void *x) { w64_thread_attach(); WINAPI64 int (*set)(uint64_t) = w64_native_fn("KERNEL32.dll", "SetEvent");
    WINAPI64 int (*post)(uint64_t, uint32_t, uint64_t, int64_t) = w64_native_fn("user32.dll", "PostMessageW");
    struct { uint64_t hw, s; uint32_t msg; int64_t lp; } pq[64]; int np = 0;
    for (;;) { struct pollfd p[256]; int ix[256], n = 0; pthread_mutex_lock(&g_m); for (int i = 0; i < 256; i++) if (g_s[i].fd && (g_s[i].ev || g_s[i].hw) && g_s[i].armed) { p[n].fd = g_s[i].fd - 1; p[n].events = (g_s[i].armed & 0x29 ? POLLIN : 0) | (g_s[i].armed & 0x12 ? POLLOUT : 0); p[n].revents = 0; ix[n++] = i; } pthread_mutex_unlock(&g_m);
        if (!n) { usleep(2000); continue; } poll(p, n, 10);
        pthread_mutex_lock(&g_m); for (int k = 0; k < n; k++) { int i = ix[k]; if (g_s[i].fd != p[k].fd + 1) continue; uint32_t g = 0; if (p[k].revents & (POLLIN | POLLHUP)) g |= 0x29; if (p[k].revents & POLLOUT) g |= g_s[i].conn ? 0x12 : 2; if (p[k].revents & (POLLERR | POLLHUP)) g |= g_s[i].conn ? 0x10 : 0x20;
            if (g & 0x20 && !(p[k].revents & (POLLHUP | POLLERR))) { char c; if (g_s[i].lis || recv(p[k].fd, &c, 1, MSG_PEEK | MSG_DONTWAIT) != 0) g &= ~0x20; } if (!g_s[i].lis) g &= ~8; else g &= ~1; g &= g_s[i].armed; if (g) { g_s[i].got |= g; g_s[i].armed &= ~g; if (g & 0x10) g_s[i].conn = 0;
                if (g_s[i].hw && np < 64) { int x = 0; socklen_t xl = 4; if (g & 0x30) getsockopt(p[k].fd, SOL_SOCKET, SO_ERROR, &x, &xl);
                    for (uint32_t b = 1; b <= 0x20; b <<= 1) if (g & b && np < 64) { pq[np].hw = g_s[i].hw; pq[np].msg = g_s[i].msg; pq[np].s = (uint64_t)p[k].fd + 0x100; pq[np++].lp = b | (b & 0x30 && x ? (uint32_t)mape(x) << 16 : 0); } }
                else if (g_s[i].ev) { NT("event for socket %#x: %#x, signalled\n", p[k].fd + 0x100, g); set(g_s[i].ev); } } } pthread_mutex_unlock(&g_m);
        /* WSAAsyncSelect: one message per event, posted outside the lock (the window's thread may be in a socket call) */
        for (int q = 0; q < np; q++) post(pq[q].hw, pq[q].msg, pq[q].s, pq[q].lp); np = 0; }
    return 0; }
/* Windows finishes a loopback TCP connection, and delivers loopback data, before connect and send return. curl 7.80
   (Unity 2021.3's engine) relies on both for the wake-up pair of its resolver thread: it accepts on a non-blocking
   listener right after connect and reads its check bytes at once, and a miss is reported as "getaddrinfo() thread
   failed to start". The Mac completes both a moment later (measured: an immediate accept fails 178 times in 200, an
   immediate read 499 in 500). Sockets of this program connected over loopback are kept here, so a non-blocking accept
   or read that would fail while the other end, in this same program, is still in flight waits for it, bounded at
   one second. Nothing waits when the other end is another program or nothing is on its way. */
typedef struct { int fd; struct sockaddr_storage me, peer; } lpair;
static lpair g_lb[64];
static int isloop(const struct sockaddr_storage *a) { if (a->ss_family == AF_INET) return ntohl(((const struct sockaddr_in *)a)->sin_addr.s_addr) >> 24 == 127;
    if (a->ss_family == AF_INET6) { const struct in6_addr *i = &((const struct sockaddr_in6 *)a)->sin6_addr; return IN6_IS_ADDR_LOOPBACK(i) || (IN6_IS_ADDR_V4MAPPED(i) && i->s6_addr[12] == 127); } return 0; }
/* same address; w = a may be the wildcard address (a listener bound to any) */
static int same(const struct sockaddr_storage *a, const struct sockaddr_storage *b, int w) { if (a->ss_family != b->ss_family) return 0;
    if (a->ss_family == AF_INET) { const struct sockaddr_in *x = (const void *)a, *y = (const void *)b; return x->sin_port == y->sin_port && (x->sin_addr.s_addr == y->sin_addr.s_addr || (w && !x->sin_addr.s_addr)); }
    if (a->ss_family == AF_INET6) { const struct sockaddr_in6 *x = (const void *)a, *y = (const void *)b; return x->sin6_port == y->sin6_port && (!memcmp(&x->sin6_addr, &y->sin6_addr, 16) || (w && IN6_IS_ADDR_UNSPECIFIED(&x->sin6_addr))); }
    return 0; }
static void lb_add(int fd) { struct sockaddr_storage me, peer; socklen_t l1 = sizeof me, l2 = sizeof peer;
    if (getsockname(fd, (void *)&me, &l1) || getpeername(fd, (void *)&peer, &l2) || !isloop(&peer)) return;
    /* the socket's own slot first (a number reused after a close that did not pass closesocket keeps no stale twin
       that lb_far would match first), else the first free one */
    pthread_mutex_lock(&g_m); int k = -1; for (int i = 0; i < 64; i++) if (g_lb[i].fd == fd + 1) { k = i; break; }
    if (k < 0) for (int i = 0; i < 64; i++) if (!g_lb[i].fd) { k = i; break; }
    if (k >= 0) { g_lb[k].fd = fd + 1; g_lb[k].me = me; g_lb[k].peer = peer; } pthread_mutex_unlock(&g_m); }
static void lb_del(int fd) { pthread_mutex_lock(&g_m); for (int i = 0; i < 64; i++) if (g_lb[i].fd == fd + 1) g_lb[i].fd = 0; pthread_mutex_unlock(&g_m); }
/* the far end of entry i, when it is a socket of this program; -1 when not */
static int lb_far(int i) { for (int j = 0; j < 64; j++) if (j != i && g_lb[j].fd && same(&g_lb[j].me, &g_lb[i].peer, 0) && same(&g_lb[j].peer, &g_lb[i].me, 0)) return j; return -1; }
/* 1: fd's other end is a socket of this program with bytes it has sent and the network has not yet handed over */
static int lb_inflight_read(int fd) { int r = 0; pthread_mutex_lock(&g_m); for (int i = 0; i < 64; i++) if (g_lb[i].fd == fd + 1) { int j = lb_far(i); if (j >= 0) { int n = 0; socklen_t k = sizeof n; if (!getsockopt(g_lb[j].fd - 1, SOL_SOCKET, SO_NWRITE, &n, &k) && n > 0) r = 1; } break; }
    pthread_mutex_unlock(&g_m); return r; }
/* 1: a socket of this program connected to the listener and its accepted end does not exist yet */
static int lb_inflight_accept(int fd) { struct sockaddr_storage la; socklen_t l = sizeof la; if (getsockname(fd, (void *)&la, &l)) return 0; int r = 0;
    pthread_mutex_lock(&g_m); for (int i = 0; i < 64 && !r; i++) if (g_lb[i].fd && same(&la, &g_lb[i].peer, 1) && lb_far(i) < 0) r = 1; pthread_mutex_unlock(&g_m); return r; }
static void lb_wait(int fd) { struct pollfd p = {fd, POLLIN, 0}; int r; do r = poll(&p, 1, 1000); while (r < 0 && errno == EINTR); }
static void rearm(int fd, uint32_t b) { pthread_mutex_lock(&g_m); int i = slot(fd, 0); if (i >= 0) g_s[i].armed |= b & g_s[i].want; pthread_mutex_unlock(&g_m); }
#define WS(n, r, ...) W64(wsock32, n, r, __VA_ARGS__)
WS(WSAStartup, uint32_t, uint16_t v, uint8_t *d) { memset(d, 0, 408); memcpy(d, &v, 2); memcpy(d + 2, &v, 2); return 0; }
WS(WSACleanup, int, void) { return 0; }
WS(WSAGetLastError, int, void) { return g_e; }
WS(WSASetLastError, void, int e) { g_e = e; }
WS(WSACancelBlockingCall, int, void) { return 0; }
/* an app built for single player only (its anti-cheat is left out) reaches nothing but this machine */
__attribute__((weak)) int w64_offline;
static int away(const uint8_t *a) { if (!w64_offline || !a) return 0; uint16_t f = *(const uint16_t *)a; if (f == 2) return a[4] != 127; if (f == 23) { static const uint8_t l[16] = {[15] = 1}; return memcmp(a + 8, l, 16) != 0; } return 1; }
WS(socket, uint64_t, int a, int t, int p) { int s = socket(a == 23 ? AF_INET6 : a, t, p); if (s < 0) { g_e = mape(errno); return ~0ull; } int one = 1; setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, 4); NT("socket(%d, %d, %d) = %#x\n", a, t, p, s + 0x100); return s + 0x100; }
WS(WSASocketW, uint64_t, int a, int t, int p, void *i, uint32_t g, uint32_t f) { return w_wsock32_socket(a, t, p); }
WS(WSASocketA, uint64_t, int a, int t, int p, void *i, uint32_t g, uint32_t f) { return w_wsock32_socket(a, t, p); }
WS(closesocket, int, uint64_t s) { lb_del(FD(s)); pthread_mutex_lock(&g_m); int i = slot(FD(s), 0); if (i >= 0) g_s[i].fd = 0; pthread_mutex_unlock(&g_m); return rc(close(FD(s))); }
WS(bind, int, uint64_t s, const uint8_t *a, int n) { struct sockaddr_storage m; int l = toM(a, n, &m); return rc(bind(FD(s), (void *)&m, l)); }
WS(connect, int, uint64_t s, const uint8_t *a, int n) { if (away(a)) { g_e = 10050; return -1; } struct sockaddr_storage m; int l = toM(a, n, &m); int r = connect(FD(s), (void *)&m, l); if (!r) lb_add(FD(s)); NT("connect(%#llx) = %d\n", (unsigned long long)s, r); if (r < 0) { g_e = mape(errno); pthread_mutex_lock(&g_m); int i = slot(FD(s), 1); if (i >= 0) { g_s[i].conn = 1; g_s[i].armed |= g_s[i].want & 0x10; } pthread_mutex_unlock(&g_m); } return r; }
WS(listen, int, uint64_t s, int n) { pthread_mutex_lock(&g_m); int i = slot(FD(s), 1); if (i >= 0) g_s[i].lis = 1; pthread_mutex_unlock(&g_m); return rc(listen(FD(s), n)); }
WS(accept, uint64_t, uint64_t s, uint8_t *a, int *n) { struct sockaddr_storage m; socklen_t l = sizeof m; int r = accept(FD(s), (void *)&m, &l); int e = errno; if (r < 0 && e == EWOULDBLOCK && lb_inflight_accept(FD(s))) { lb_wait(FD(s)); l = sizeof m; r = accept(FD(s), (void *)&m, &l); e = errno; } rearm(FD(s), 8); if (r < 0) { g_e = mape(e); return ~0ull; } lb_add(r); int one = 1; setsockopt(r, SOL_SOCKET, SO_NOSIGPIPE, &one, 4); toW(&m, l, a, n); NT("accept(%#llx) = %#x\n", (unsigned long long)s, r + 0x100); return r + 0x100; }
static int fl(int f) { return f & 7 & 0xf; }   /* OOB, PEEK, DONTROUTE have the same values */
WS(send, int, uint64_t s, const void *p, int n, int f) { int r = rc((int)send(FD(s), p, n, fl(f))); if (r < 0) rearm(FD(s), 2); nt_bytes("send", s, p, r); return r; }
WS(recv, int, uint64_t s, void *p, int n, int f) { int r = (int)recv(FD(s), p, n, fl(f) | (f & 8 ? MSG_WAITALL : 0)); if (r < 0 && errno == EWOULDBLOCK && lb_inflight_read(FD(s))) { lb_wait(FD(s)); r = (int)recv(FD(s), p, n, fl(f) | (f & 8 ? MSG_WAITALL : 0)); } rc(r); rearm(FD(s), 0x21); nt_bytes("recv", s, p, r); return r; }
WS(sendto, int, uint64_t s, const void *p, int n, int f, const uint8_t *a, int an) { if (away(a)) { g_e = 10050; return -1; } struct sockaddr_storage m; int l = a ? toM(a, an, &m) : 0; return rc((int)sendto(FD(s), p, n, fl(f), l ? (void *)&m : 0, l)); }
WS(recvfrom, int, uint64_t s, void *p, int n, int f, uint8_t *a, int *an) { struct sockaddr_storage m; socklen_t l = sizeof m; int r = rc((int)recvfrom(FD(s), p, n, fl(f), (void *)&m, &l)); rearm(FD(s), 0x21); if (r >= 0) toW(&m, l, a, an); return r; }
typedef struct { uint32_t len; void *p; } wbuf;
WS(WSASend, int, uint64_t s, wbuf *b, uint32_t n, uint32_t *out, uint32_t f, void *ov, void *cr) { if (ov) { g_e = 10045; return -1; } uint32_t t = 0; for (uint32_t i = 0; i < n; i++) { int r = w_wsock32_send(s, b[i].p, b[i].len, f); if (r < 0) { if (t) break; return -1; } t += r; if ((uint32_t)r < b[i].len) break; } if (out) *out = t; return 0; }
WS(WSARecv, int, uint64_t s, wbuf *b, uint32_t n, uint32_t *out, uint32_t *f, void *ov, void *cr) { if (ov) { g_e = 10045; return -1; } int r = n ? w_wsock32_recv(s, b[0].p, b[0].len, f ? *f : 0) : 0; if (r < 0) return -1; if (out) *out = r; return 0; }
WS(WSASendTo, int, uint64_t s, wbuf *b, uint32_t n, uint32_t *out, uint32_t f, const uint8_t *a, int an, void *ov, void *cr) { if (away(a)) { g_e = 10050; return -1; } if (ov) { g_e = 10045; return -1; } uint64_t t = 0; for (uint32_t i = 0; i < n; i++) t += b[i].len; if (t > 65535) { g_e = 10040; return -1; } uint8_t *q = malloc(t + 1); if (!q) { g_e = 10055; return -1; } uint32_t k = 0; for (uint32_t i = 0; i < n; i++) { memcpy(q + k, b[i].p, b[i].len); k += b[i].len; } int r = w_wsock32_sendto(s, q, t, f, a, an); free(q); if (r < 0) return -1; if (out) *out = r; return 0; }
WS(WSARecvFrom, int, uint64_t s, wbuf *b, uint32_t n, uint32_t *out, uint32_t *f, uint8_t *a, int *an, void *ov, void *cr) { if (ov) { g_e = 10045; return -1; } int r = n ? w_wsock32_recvfrom(s, b[0].p, b[0].len, f ? *f : 0, a, an) : 0; if (r < 0) return -1; if (out) *out = r; return 0; }
WS(shutdown, int, uint64_t s, int h) { return rc(shutdown(FD(s), h)); }
WS(ioctlsocket, int, uint64_t s, uint32_t c, uint32_t *v) { if (c == 0x8004667e) { int f = fcntl(FD(s), F_GETFL); int r = rc(fcntl(FD(s), F_SETFL, *v ? f | O_NONBLOCK : f & ~O_NONBLOCK)); NT("ioctlsocket(%#llx, FIONBIO, %u) = %d\n", (unsigned long long)s, *v, r); return r; } if (c == 0x4004667f) { int n; int r = rc(ioctl(FD(s), FIONREAD, &n)); *v = n; return r; } g_e = 10022; return -1; }
WS(WSAIoctl, int, uint64_t s, uint32_t c, void *in, uint32_t il, void *out, uint32_t ol, uint32_t *ret, void *ov, void *cr) { if (c == 0x8004667e || c == 0x4004667f) return w_wsock32_ioctlsocket(s, c, in ? in : out); if (c == 0x9800000c) return 0; if (c == 0x98000004) return 0; g_e = 10045; return -1; }
WS(setsockopt, int, uint64_t s, int l, int o, const void *v, int n) { int x = 0; if (v && n >= 4) memcpy(&x, v, 4); else if (v && n) x = *(uint8_t *)v;
    if (l == 0xffff) { if (o == 0x1005 || o == 0x1006) { struct timeval t = {x / 1000, x % 1000 * 1000}; return rc(setsockopt(FD(s), SOL_SOCKET, o, &t, sizeof t)); } if (o == 0x80) { struct linger g = {((uint16_t *)v)[0], ((uint16_t *)v)[1]}; return rc(setsockopt(FD(s), SOL_SOCKET, o, &g, sizeof g)); } if (o == ~4 || o == 0x3000 + 5 || o == 0x3006 || o == 0x700b || o == 0x7010 || o == ~0x80) return 0; return rc(setsockopt(FD(s), SOL_SOCKET, o, &x, 4)); }
    if (l == 6) { if (o == 3) o = 0x10; else if (o == 17) o = 0x101; else if (o == 16) o = 0x102; return rc(setsockopt(FD(s), 6, o, &x, 4)); }
    return rc(setsockopt(FD(s), l, o, v, n)); }
WS(getsockopt, int, uint64_t s, int l, int o, void *v, int *n) { if (l == 0xffff && (o == 0x1005 || o == 0x1006)) { struct timeval t; socklen_t k = sizeof t; int r = rc(getsockopt(FD(s), l, o, &t, &k)); int ms = (int)(t.tv_sec * 1000 + t.tv_usec / 1000); memcpy(v, &ms, 4); *n = 4; return r; } int x = 0; socklen_t k = 4; int r = rc(getsockopt(FD(s), l, o, &x, &k)); if (l == 0xffff && o == 0x1007 && x) x = mape(x); if (*n >= 4) { memcpy(v, &x, 4); *n = 4; } else if (*n) { *(uint8_t *)v = x; *n = 1; } return r; }
WS(getsockname, int, uint64_t s, uint8_t *a, int *n) { struct sockaddr_storage m; socklen_t l = sizeof m; int r = rc(getsockname(FD(s), (void *)&m, &l)); if (!r) toW(&m, l, a, n); return r; }
WS(getpeername, int, uint64_t s, uint8_t *a, int *n) { struct sockaddr_storage m; socklen_t l = sizeof m; int r = rc(getpeername(FD(s), (void *)&m, &l)); if (!r) toW(&m, l, a, n); return r; }
typedef struct { uint32_t n; uint64_t s[64]; } wset;
static int pl(struct pollfd *p, int n, int ms) { int r; do r = poll(p, n, ms); while (r < 0 && errno == EINTR); return r; }
/* select and WSAPoll on the Mac's poll, with one pollfd per socket. The Mac's poll is built on kqueue and keys each
   entry by descriptor and filter: the same socket given twice (curl puts a socket in both the read and the error set)
   made the second entry replace the first, so a listening socket with a connection waiting never read as ready and
   curl's resolver wake-up pair waited out its whole timeout (measured: POLLIN alone 1, POLLIN and POLLPRI as two
   entries 0, one entry with both 1). A socket of this program read while the other end, in this program, is still on
   its way (lb_*, as accept and recv) is waited for first: on Windows it is ready as soon as connect or send returned. */
static int pmerge(struct pollfd *p, int *n, int cap, int fd, short ev) {
    for (int k = 0; k < *n; k++) if (p[k].fd == fd) { p[k].events |= ev; return k; }
    if (*n >= cap) return -1;
    p[*n].fd = fd; p[*n].events = ev; p[*n].revents = 0; return (*n)++;
}
static void pin_flight(int fd) { if (fd >= 0 && (lb_inflight_accept(fd) || lb_inflight_read(fd))) lb_wait(fd); }
WS(select, int, int nf, wset *r, wset *w, wset *e, const int32_t *tv) {
    struct pollfd p[192]; int n = 0, at[3][64]; wset *S[3] = {r, w, e}; static const short want[3] = {POLLIN, POLLOUT, POLLPRI};
    for (int j = 0; j < 3; j++) for (uint32_t i = 0; S[j] && i < S[j]->n && i < 64; i++) at[j][i] = pmerge(p, &n, 192, FD(S[j]->s[i]), want[j]);
    for (uint32_t i = 0; r && i < r->n && i < 64; i++) pin_flight(FD(r->s[i]));
    int ms_ = tv ? tv[0] * 1000 + (tv[1] + 999) / 1000 : -1;
    if (nt2()) { char b[256]; int k2 = 0; for (int i = 0; i < n && k2 < 200; i++) k2 += snprintf(b + k2, sizeof b - k2, " %#x%s%s%s", p[i].fd + 0x100, p[i].events & POLLIN ? "r" : "", p[i].events & POLLOUT ? "w" : "", p[i].events & POLLPRI ? "e" : ""); b[k2] = 0; NT("select(%d sockets:%s, %d ms) ...\n", n, b, ms_); }
    int q = pl(p, n, ms_); if (q < 0) return rc(-1);
    if (nt2()) { char b[256]; int k2 = 0; for (int i = 0; i < n && k2 < 200; i++) if (p[i].revents) k2 += snprintf(b + k2, sizeof b - k2, " %#x:%#x", p[i].fd + 0x100, p[i].revents); b[k2] = 0; NT("select = %d ready:%s\n", q, b); }
    q = 0;
    for (int j = 0; j < 3; j++) if (S[j]) { uint32_t c = S[j]->n > 64 ? 64 : S[j]->n, o = 0;
        for (uint32_t i = 0; i < c; i++) { int k = at[j][i]; if (k < 0) continue; int f = p[k].revents;
            if (j == 0 ? f & (POLLIN | POLLHUP) : j == 1 ? (f & POLLOUT) && !(f & POLLERR) : f & (POLLERR | POLLPRI)) S[j]->s[o++] = S[j]->s[i]; }
        S[j]->n = o; q += o; }
    return q; }
WS(__WSAFDIsSet, int, uint64_t s, wset *w) { for (uint32_t i = 0; i < w->n && i < 64; i++) if (w->s[i] == s) return 1; return 0; }
typedef struct { uint64_t fd; int16_t ev, rev; } wpoll;
WS(WSAPoll, int, wpoll *f, uint32_t n, int ms) { struct pollfd p[512]; int np = 0, at[512]; if (n > 512) { g_e = 10022; return -1; }
    for (uint32_t i = 0; i < n; i++) at[i] = f[i].fd == ~0ull ? -1 : pmerge(p, &np, 512, FD(f[i].fd), (short)((f[i].ev & 0x300 ? POLLIN : 0) | (f[i].ev & 0x10 ? POLLOUT : 0)));
    for (uint32_t i = 0; i < n; i++) if (at[i] >= 0 && (f[i].ev & 0x300)) pin_flight(FD(f[i].fd));
    if (nt2()) { char b[256]; int k2 = 0; for (uint32_t i = 0; i < n && k2 < 200; i++) k2 += snprintf(b + k2, sizeof b - k2, " %#llx:%#x", (unsigned long long)f[i].fd, f[i].ev & 0xffff); b[k2] = 0; NT("WSAPoll(%u:%s, %d ms) ...\n", n, b, ms); }
    int r = pl(p, np, ms); if (r < 0) return rc(-1); r = 0;
    for (uint32_t i = 0; i < n; i++) { int k = at[i]; short v = k < 0 ? 0 : p[k].revents;
        f[i].rev = (v & POLLIN ? 0x100 & f[i].ev : 0) | (v & POLLOUT ? 0x10 & f[i].ev : 0) | (v & POLLERR ? 1 : 0) | (v & POLLHUP ? 2 : 0) | (v & POLLNVAL ? 4 : 0); r += f[i].rev != 0; }
    NT("WSAPoll = %d\n", r); return r; }
static uint64_t K1(const char *n, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) { return ((WINAPI64 uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))w64_native_fn("KERNEL32.dll", n))(a, b, c, d, e); }
WS(WSACreateEvent, uint64_t, void) { return K1("CreateEventW", 0, 1, 0, 0, 0); }
WS(WSACloseEvent, int, uint64_t e) { return (int)K1("CloseHandle", e, 0, 0, 0, 0); }
WS(WSASetEvent, int, uint64_t e) { return (int)K1("SetEvent", e, 0, 0, 0, 0); }
WS(WSAResetEvent, int, uint64_t e) { return (int)K1("ResetEvent", e, 0, 0, 0, 0); }
WS(WSAWaitForMultipleEvents, uint32_t, uint32_t n, void *h, int all, uint32_t ms, int al) { uint64_t t0 = nt2() ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) : 0; uint32_t r = (uint32_t)K1("WaitForMultipleObjects", n, (uint64_t)h, all, ms, 0);
    NT("WSAWaitForMultipleEvents(%u events, %u ms) = %#x after %llu ms\n", n, ms, r, (unsigned long long)((clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - t0) / 1000000)); return r; }
WS(WSAEventSelect, int, uint64_t s, uint64_t ev, uint32_t mask) { static int on; pthread_mutex_lock(&g_m); if (!on) { on = 1; pthread_t t; pthread_create(&t, 0, watch, 0); } int i = slot(FD(s), 1); if (i >= 0) { g_s[i].ev = mask ? ev : 0; g_s[i].want = mask; g_s[i].armed = mask & ~(g_s[i].conn ? 0 : 0x10); g_s[i].got = 0; } pthread_mutex_unlock(&g_m); int f = fcntl(FD(s), F_GETFL); fcntl(FD(s), F_SETFL, f | O_NONBLOCK); NT("WSAEventSelect(%#llx, %#llx, %#x) = %d\n", (unsigned long long)s, (unsigned long long)ev, mask, i < 0 ? -1 : 0); return i < 0 ? -1 : 0; }
/* Qt's socket notifiers (and older programs): the same watcher, a window message for each event instead of an event
   object. The socket becomes non-blocking, as on Windows. */
WS(WSAAsyncSelect, int, uint64_t s, uint64_t hw, uint32_t msg, int32_t mask) { static int on; pthread_mutex_lock(&g_m); if (!on) { on = 1; pthread_t t; pthread_create(&t, 0, watch, 0); }
    int i = slot(FD(s), 1); if (i >= 0) { g_s[i].ev = 0; g_s[i].hw = mask ? hw : 0; g_s[i].msg = msg; g_s[i].want = (uint32_t)mask; g_s[i].armed = (uint32_t)mask & ~(g_s[i].conn ? 0 : 0x10); g_s[i].got = 0; } pthread_mutex_unlock(&g_m);
    int f = fcntl(FD(s), F_GETFL); fcntl(FD(s), F_SETFL, f | O_NONBLOCK); return i < 0 ? -1 : 0; }
WS(WSAConnect, int, uint64_t s, const uint8_t *a, int n, void *cd, void *ce, void *sq, void *gq) { return w_wsock32_connect(s, a, n); }
WS(WSANtohl, int, uint64_t s, uint32_t v, uint32_t *o) { if (!o) { g_e = 10014; return -1; } *o = ntohl(v); return 0; }
WS(WSANtohs, int, uint64_t s, uint16_t v, uint16_t *o) { if (!o) { g_e = 10014; return -1; } *o = ntohs(v); return 0; }
WS(WSAHtonl, int, uint64_t s, uint32_t v, uint32_t *o) { if (!o) { g_e = 10014; return -1; } *o = htonl(v); return 0; }
WS(WSAHtons, int, uint64_t s, uint16_t v, uint16_t *o) { if (!o) { g_e = 10014; return -1; } *o = htons(v); return 0; }
WS(WSAEnumNetworkEvents, int, uint64_t s, uint64_t ev, uint32_t *o) { memset(o, 0, 44); pthread_mutex_lock(&g_m); int i = slot(FD(s), 0); if (i >= 0) { o[0] = g_s[i].got; g_s[i].got = 0; if (o[0] & 0x10) { int x = 0; socklen_t k = 4; getsockopt(FD(s), SOL_SOCKET, SO_ERROR, &x, &k); if (x) o[1 + 4] = mape(x); } } pthread_mutex_unlock(&g_m); if (ev) K1("ResetEvent", ev, 0, 0, 0, 0); return 0; }
WS(htons, uint16_t, uint16_t v) { return __builtin_bswap16(v); }
WS(ntohs, uint16_t, uint16_t v) { return __builtin_bswap16(v); }
WS(htonl, uint32_t, uint32_t v) { return __builtin_bswap32(v); }
WS(ntohl, uint32_t, uint32_t v) { return __builtin_bswap32(v); }
WS(inet_addr, uint32_t, const char *s) { return inet_addr(s); }
WS(inet_ntoa, char *, uint32_t a) { struct in_addr i = {a}; return inet_ntoa(i); }
WS(inet_pton, int, int f, const char *s, void *o) { return inet_pton(f == 23 ? AF_INET6 : f, s, o); }
WS(inet_ntop, const char *, int f, const void *a, char *o, uint64_t n) { return inet_ntop(f == 23 ? AF_INET6 : f, a, o, (socklen_t)n); }
/* the fixed name GetComputerName gives, never the Mac's own: games log it and send it to servers */
WS(gethostname, int, char *o, int n) { if (!o || n < 4) { g_e = 10014; return -1; } strcpy(o, "MAC"); return 0; }
typedef struct { char *name, **al; int16_t ty, len; char **ad; } whost;
static whost *hst(struct hostent *h) { static __thread whost w; if (!h) { g_e = 11001; return 0; } w.name = h->h_name; w.al = h->h_aliases; w.ty = h->h_addrtype == AF_INET6 ? 23 : h->h_addrtype; w.len = h->h_length; w.ad = h->h_addr_list; return &w; }
WS(gethostbyname, whost *, const char *n) { if (w64_offline && n && strcmp(n, "localhost")) { g_e = 11001; return 0; } return hst(gethostbyname(n)); }
/* protocols by name and number (the three every program asks for, plus IP and IPv6 themselves) */
typedef struct { char *name, **al; int16_t proto; } wproto;
static wproto *proto_of(const char *n, int num) {
    static const struct { const char *n; int p; } t[] = {{"ip", 0}, {"icmp", 1}, {"tcp", 6}, {"udp", 17}, {"ipv6", 41}, {"icmpv6", 58}};
    static __thread wproto w; static char *none[1];
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) if (n ? !strcasecmp(n, t[i].n) : num == t[i].p) { w.name = (char *)t[i].n; w.al = none; w.proto = (int16_t)t[i].p; return &w; }
    g_e = 11001; return 0; }
WS(getprotobyname, wproto *, const char *n) { return n ? proto_of(n, 0) : (g_e = 10014, (wproto *)0); }
WS(getprotobynumber, wproto *, int n) { return proto_of(0, n); }
WS(WSASendDisconnect, int, uint64_t s, void *data) { return rc(shutdown(FD(s), SHUT_WR)); }
/* WSAAsyncGetHostByName: resolved now; the answer is laid out in the caller's buffer as a Windows hostent (its pointers
   into the same buffer) and the window gets its message with the request's handle, error in the high word */
static uint64_t g_async = 1;
WS(WSAAsyncGetHostByName, uint64_t, uint64_t hwnd, uint32_t msg, const char *n, char *buf, int len) {
    whost *h = (w64_offline && n && strcmp(n, "localhost")) ? 0 : hst(n ? gethostbyname(n) : 0);
    int err = 0;
    if (!h) err = 11001;
    else {
        int na = 0; while (h->ad[na]) na++;
        size_t nl = strlen(h->name) + 1, need = sizeof(whost) + sizeof(char *) + (size_t)(na + 1) * sizeof(char *) + (size_t)na * (size_t)h->len + nl;
        if (!buf || (size_t)len < need) err = 10055;   /* WSAENOBUFS */
        else {
            whost *o = (whost *)buf; char **al = (char **)(buf + sizeof(whost)), **ad = al + 1; char *p = (char *)(ad + na + 1);
            *al = 0; for (int i = 0; i < na; i++) { memcpy(p, h->ad[i], (size_t)h->len); ad[i] = p; p += h->len; } ad[na] = 0;
            memcpy(p, h->name, nl); o->name = p; o->al = al; o->ty = h->ty; o->len = h->len; o->ad = ad; } }
    uint64_t id = __atomic_fetch_add(&g_async, 1, __ATOMIC_RELAXED);
    WINAPI64 int (*post)(uint64_t, uint32_t, uint64_t, int64_t) = w64_native_fn("user32.dll", "PostMessageW");
    if (post) post(hwnd, msg, id, (int64_t)((uint32_t)err << 16)); else { g_e = 10022; return 0; }
    return id; }
WS(WSACancelAsyncRequest, int, uint64_t id) { g_e = 10037; return -1; }   /* WSAEALREADY: every request is answered at once */
WS(gethostbyaddr, whost *, const void *a, int n, int t) { if (w64_offline) { g_e = 11001; return 0; } return hst(gethostbyaddr(a, n, t == 23 ? AF_INET6 : t)); }
typedef struct wai { int fl, fam, ty, pr; uint64_t len; char *cn; uint8_t *ad; struct wai *next; } wai;
static int eai(int r) { return !r ? 0 : r == EAI_AGAIN ? 11002 : r == EAI_FAMILY ? 10047 : r == EAI_SERVICE ? 10109 : r == EAI_BADFLAGS ? 10022 : 11001; }
static int gai(const char *n, const char *s, const wai *h, wai **o);
/* W64_NTRACE=2: each lookup with its host, service, family, result and time (curl's resolver thread: a lookup that
   never returns and a wake-up that never arrives both end as "Resolving timed out") */
WS(getaddrinfo, int, const char *n, const char *s, const wai *h, wai **o) {
    uint64_t t0 = nt2() ? clock_gettime_nsec_np(CLOCK_UPTIME_RAW) : 0;
    NT("getaddrinfo(%s, %s, family %d) ...\n", n ? n : "(null)", s ? s : "(null)", h ? h->fam : -1);
    int r = gai(n, s, h, o);
    NT("getaddrinfo(%s) = %d after %llu ms\n", n ? n : "(null)", r, (unsigned long long)((clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - t0) / 1000000));
    return r; }
static int gai(const char *n, const char *s, const wai *h, wai **o) { if (w64_offline && n && strcmp(n, "localhost")) { struct in_addr i4; struct in6_addr i6; if (!(inet_pton(AF_INET, n, &i4) == 1 && (ntohl(i4.s_addr) >> 24) == 127) && !(inet_pton(AF_INET6, n, &i6) == 1 && IN6_IS_ADDR_LOOPBACK(&i6))) return 11001; } struct addrinfo q = {0}, *r = 0; if (h) { q.ai_flags = h->fl & 7; q.ai_family = h->fam == 23 ? AF_INET6 : h->fam; q.ai_socktype = h->ty; q.ai_protocol = h->pr; } *o = 0; int e = getaddrinfo(n, s, h ? &q : 0, &r); if (e) return g_e = eai(e); wai **t = o; for (struct addrinfo *a = r; a; a = a->ai_next) { if (a->ai_family != AF_INET && a->ai_family != AF_INET6) continue; wai *w = calloc(1, sizeof *w + 128); w->fam = a->ai_family == AF_INET6 ? 23 : 2; w->ty = a->ai_socktype; w->pr = a->ai_protocol; w->ad = (uint8_t *)(w + 1); int k = 128; toW((void *)a->ai_addr, a->ai_addrlen, w->ad, &k); w->len = k; if (a->ai_canonname) w->cn = strdup(a->ai_canonname); *t = w; t = &w->next; } freeaddrinfo(r); return 0; }
WS(freeaddrinfo, void, wai *a) { while (a) { wai *n = a->next; free(a->cn); free(a); a = n; } }
WS(getnameinfo, int, const uint8_t *a, int n, char *h, uint32_t hn, char *s, uint32_t sn, int f) { if (w64_offline && away(a)) f |= 2; struct sockaddr_storage m; int l = toM(a, n, &m); int g = (f & 1 ? NI_NOFQDN : 0) | (f & 2 ? NI_NUMERICHOST : 0) | (f & 4 ? NI_NAMEREQD : 0) | (f & 8 ? NI_NUMERICSERV : 0) | (f & 16 ? NI_DGRAM : 0); return eai(getnameinfo((void *)&m, l, h, hn, s, sn, g)); }
typedef struct { char *n, **al, *pr; int16_t port; } wserv;   /* 64-bit order: name, aliases, proto, port */
WS(getservbyname, void *, const char *n, const char *p) { struct servent *s = getservbyname(n, p); static __thread wserv w; if (!s) { g_e = 11004; return 0; } w.n = s->s_name; w.al = s->s_aliases; w.pr = s->s_proto; w.port = s->s_port; return &w; }
W64(iphlpapi, if_nametoindex, uint32_t, const char *n) { return if_nametoindex(n); }
W64(iphlpapi, GetAdaptersInfo, uint32_t, void *o, uint32_t *n) { return 232; }
W64(iphlpapi, GetAdaptersAddresses, uint32_t, uint32_t f, uint32_t g, void *r, void *o, uint32_t *n) { return 232; }
/* the old numbered names */
const char *w64_ws_ord(int n) { static const struct { int n; const char *s; } t[] = {{1, "accept"}, {2, "bind"}, {3, "closesocket"}, {4, "connect"}, {5, "getpeername"}, {6, "getsockname"}, {7, "getsockopt"}, {8, "htonl"}, {9, "htons"}, {10, "ioctlsocket"}, {11, "inet_addr"}, {12, "inet_ntoa"}, {13, "listen"}, {14, "ntohl"}, {15, "ntohs"}, {16, "recv"}, {17, "recvfrom"}, {18, "select"}, {19, "send"}, {20, "sendto"}, {21, "setsockopt"}, {22, "shutdown"}, {23, "socket"}, {51, "gethostbyaddr"}, {101, "WSAAsyncSelect"}, {52, "gethostbyname"}, {53, "getprotobyname"}, {54, "getprotobynumber"}, {103, "WSAAsyncGetHostByName"}, {108, "WSACancelAsyncRequest"}, {55, "getservbyname"}, {57, "gethostname"}, {111, "WSAGetLastError"}, {112, "WSASetLastError"}, {113, "WSACancelBlockingCall"}, {115, "WSAStartup"}, {116, "WSACleanup"}, {151, "__WSAFDIsSet"}}; for (unsigned i = 0; i < sizeof t / sizeof *t; i++) if (t[i].n == n) return t[i].s; return 0; }
const char *w64_ole_ord(int n) { switch (n) { case 2: return "SysAllocString"; case 4: return "SysAllocStringLen"; case 6: return "SysFreeString"; case 7: return "SysStringLen"; case 8: return "VariantInit"; case 9: return "VariantClear"; case 10: return "VariantCopy"; case 149: return "SysStringByteLen"; case 150: return "SysAllocStringByteLen"; case 3: return "SysReAllocString"; case 5: return "SysReAllocStringLen"; case 11: return "VariantCopyInd"; case 12: return "VariantChangeType"; case 15: return "SafeArrayCreate"; case 16: return "SafeArrayDestroy"; case 17: return "SafeArrayGetDim"; case 18: return "SafeArrayGetElemsize"; case 19: return "SafeArrayGetUBound"; case 20: return "SafeArrayGetLBound"; case 21: return "SafeArrayLock"; case 22: return "SafeArrayUnlock"; case 23: return "SafeArrayAccessData"; case 24: return "SafeArrayUnaccessData"; case 25: return "SafeArrayGetElement"; case 26: return "SafeArrayPutElement"; case 40: return "SafeArrayRedim"; case 94: return "VarDateFromStr"; case 148: return "SafeArrayPtrOfIndex"; case 161: return "LoadTypeLib"; case 162: return "LoadRegTypeLib"; case 163: return "RegisterTypeLib"; case 184: return "SystemTimeToVariantTime"; case 185: return "VariantTimeToSystemTime"; case 186: return "UnRegisterTypeLib"; case 200: return "GetErrorInfo"; case 201: return "SetErrorInfo"; case 202: return "CreateErrorInfo"; case 277: return "VarUI4FromStr"; } return 0; }   /* numbers from the Windows oleaut32 export table */
