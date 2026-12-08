/* What the mips64 n64 ABI numbers differently from the Linux layer (generic Linux numbering, linux/lx_sys.c), both
   ways: linux/la_rt.c calls mp_in on a system call's arguments before lx_sys and mp_out on its result after it.

   MIPS kept the numbers of the systems Linux was first ported from, so they differ in places no other route has to
   care about (asm/errno.h, fcntl.h, mman.h, socket.h, resource.h, ioctls.h, termbits.h, stat.h of
   mips64el-linux-gnuabi64): errno past 34, the open flags, the mmap flags, the socket types and SOL_SOCKET options
   (SOL_SOCKET itself is 0xffff), the resource numbers, the terminal ioctls and termios (23 control characters in
   another order, three local-mode bits), and struct stat (32-bit device numbers and times). A structure the layer
   writes in the generic layout goes to a scratch buffer first and is rewritten into the program's. Signal numbers,
   sigaction, sigaltstack and the signal frame are linux/la_rt.c's (LA_ISA_MIPS64). */
#include "mp_cpu.h"
#include "lx_sysnr.h"
#include <string.h>

/* generic errno -> MIPS errno (1-34 are the same) */
static const uint16_t gen2mips[134] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 45, 78, 46, 89, 93, 90, 41, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 50, 51, 52, 53,
    54, 55, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 74, 73, 77, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 91,
    92, 94, 95, 96, 97, 98, 99, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 143, 144, 145,
    146, 147, 148, 149, 150, 151, 135, 137, 138, 139, 140, 1133, 159, 160, 158, 161, 162, 163, 164, 165, 166, 167, 168};
int mp_errno(int64_t r) { int64_t e = -r; return e > 0 && e < 134 ? gen2mips[e] : (int)e; }

/* open flags: MIPS -> generic (x86-64 numbering, which lx_sys reads) and back */
static const uint32_t ofl[][2] = {{0x8, 0x400}, {0x10, 0x1000}, {0x80, 0x800}, {0x100, 0x40}, {0x200, 0x200}, {0x400, 0x80},
    {0x800, 0x100}, {0x4000, 0x100000}, {0x2000, 0x8000}, {0x8000, 0x4000}};
static uint64_t oflags_in(uint64_t m) {
    uint64_t g = m & ~(uint64_t)0xeff8;                       /* the access mode and the generic high flags stay */
    for (unsigned k = 0; k < sizeof ofl / sizeof *ofl; k++) if (m & ofl[k][0]) g |= ofl[k][1];
    return g;
}
static uint64_t oflags_out(uint64_t g) {
    uint64_t m = g & ~(uint64_t)(0x40 | 0x80 | 0x100 | 0x400 | 0x800 | 0x1000 | 0x4000 | 0x8000 | 0x100000);
    for (unsigned k = 0; k < sizeof ofl / sizeof *ofl; k++) if (g & ofl[k][1]) m |= ofl[k][0];
    return m;
}
/* O_NONBLOCK in the flags of pipe2, dup3, eventfd2, timerfd_create, accept4 and the socket types (O_CLOEXEC is equal) */
static uint64_t nb_in(uint64_t m) { return (m & ~(uint64_t)0x80) | ((m & 0x80) ? 0x800 : 0); }
static uint64_t sock_type_in(uint64_t m) {
    uint64_t t = m & 0xf, g = t == 1 ? 2 : t == 2 ? 1 : t;   /* SOCK_DGRAM 1 and SOCK_STREAM 2 are swapped */
    return (nb_in(m) & ~(uint64_t)0xf) | g;
}
static int sockopt_in(int o) {
    switch (o) {
    case 0x0004: return 2;  case 0x0008: return 9;  case 0x0010: return 5;  case 0x0020: return 6;  case 0x0080: return 13;
    case 0x0100: return 10; case 0x0200: return 15; case 0x1008: return 3;  case 0x1007: return 4;  case 0x1001: return 7;
    case 0x1002: return 8;  case 0x1003: return 19; case 0x1004: return 18; case 0x1005: return 21; case 0x1006: return 20;
    case 0x1009: return 30; case 0x1028: return 38; case 0x1029: return 39; case 17: return 16; case 18: return 17;
    default: return o;
    }
}
static uint64_t mmap_in(uint64_t m) {
    static const uint32_t t[][2] = {{0x400, 0x4000}, {0x800, 0x20}, {0x1000, 0x100}, {0x2000, 0x800}, {0x4000, 0x1000}, {0x8000, 0x2000}};
    uint64_t g = m & ~(uint64_t)0xfc00;
    for (unsigned k = 0; k < sizeof t / sizeof *t; k++) if (m & t[k][0]) g |= t[k][1];
    return g;
}
static uint64_t rlimit_in(uint64_t r) {
    switch (r) { case 5: return 7; case 6: return 9; case 7: return 5; case 8: return 6; case 9: return 8; default: return r; }
}
/* terminals: the request numbers, and termios (iflag, oflag, cflag, lflag, c_line, c_cc[23]: 40 bytes; generic 36) */
static uint32_t ioctl_in(uint32_t q) {
    switch (q) {
    case 0x540d: return 0x5401; case 0x540e: return 0x5402; case 0x540f: return 0x5403; case 0x5410: return 0x5404;
    case 0x5405: return 0x5409; case 0x5406: return 0x540a; case 0x5407: return 0x540b; case 0x40087468: return 0x5413;
    case 0x80087467: return 0x5414; case 0x40047477: return 0x540f; case 0x80047476: return 0x5410; case 0x7472: return 0x5411;
    case 0x467f: return 0x541b; case 0x667e: return 0x5421; case 0x5480: return 0x540e; case 0x5471: return 0x5422;
    default: return q;
    }
}
static const int8_t cc_m2g[23] = {0, 1, 2, 3, 6, 5, 16, 7, 8, 9, 10, -1, 12, 13, 14, 15, 4, 11, -1, -1, -1, -1, -1};
static uint32_t lflag_swap(uint32_t v, int to_generic) {
    /* IEXTEN 0x100 <-> 0x8000, FLUSHO 0x2000 <-> 0x1000, TOSTOP 0x8000 <-> 0x100 */
    uint32_t keep = v & ~(0x100u | 0x2000 | 0x8000 | 0x1000), out = keep;
    if (to_generic) { if (v & 0x100) out |= 0x8000; if (v & 0x2000) out |= 0x1000; if (v & 0x8000) out |= 0x100; }
    else { if (v & 0x8000) out |= 0x100; if (v & 0x1000) out |= 0x2000; if (v & 0x100) out |= 0x8000; }
    return out;
}
static void termios_in(const uint8_t *m, uint8_t *g) {
    uint32_t w[4]; memcpy(w, m, 16); w[3] = lflag_swap(w[3], 1); memcpy(g, w, 16);
    g[16] = m[16]; memset(g + 17, 0, 19);
    for (int k = 0; k < 23; k++) if (cc_m2g[k] >= 0) g[17 + cc_m2g[k]] = m[17 + k];
}
static void termios_out(const uint8_t *g, uint8_t *m) {
    uint32_t w[4]; memcpy(w, g, 16); w[3] = lflag_swap(w[3], 0); memcpy(m, w, 16);
    m[16] = g[16]; memset(m + 17, 0, 23);
    for (int k = 0; k < 23; k++) if (cc_m2g[k] >= 0) m[17 + k] = g[17 + cc_m2g[k]];
}
/* struct stat: generic (lx_sys's put_stat_a64, 128 bytes) -> n64 (104 bytes: 32-bit dev, rdev and times) */
static void stat_out(const uint8_t *g, uint8_t *m) {
    uint64_t dev, ino, rdev, size, blocks, at, an, mt, mn, ct, cn; uint32_t mode, nlink, uid, gid, blksize;
    memcpy(&dev, g, 8); memcpy(&ino, g + 8, 8); memcpy(&mode, g + 16, 4); memcpy(&nlink, g + 20, 4); memcpy(&uid, g + 24, 4);
    memcpy(&gid, g + 28, 4); memcpy(&rdev, g + 32, 8); memcpy(&size, g + 48, 8); memcpy(&blksize, g + 56, 4);
    memcpy(&blocks, g + 64, 8); memcpy(&at, g + 72, 8); memcpy(&an, g + 80, 8); memcpy(&mt, g + 88, 8); memcpy(&mn, g + 96, 8);
    memcpy(&ct, g + 104, 8); memcpy(&cn, g + 112, 8);
    memset(m, 0, 104);
    uint32_t v;
    v = (uint32_t)dev; memcpy(m, &v, 4); memcpy(m + 16, &ino, 8); memcpy(m + 24, &mode, 4); memcpy(m + 28, &nlink, 4);
    memcpy(m + 32, &uid, 4); memcpy(m + 36, &gid, 4); v = (uint32_t)rdev; memcpy(m + 40, &v, 4); memcpy(m + 56, &size, 8);
    v = (uint32_t)at; memcpy(m + 64, &v, 4); v = (uint32_t)an; memcpy(m + 68, &v, 4);
    v = (uint32_t)mt; memcpy(m + 72, &v, 4); v = (uint32_t)mn; memcpy(m + 76, &v, 4);
    v = (uint32_t)ct; memcpy(m + 80, &v, 4); v = (uint32_t)cn; memcpy(m + 84, &v, 4);
    memcpy(m + 88, &blksize, 4); memcpy(m + 96, &blocks, 8);
}
static int stat_arg(int id) {
    if (id == LX_fstat || id == LX_stat || id == LX_lstat) return 1;
    if (id == LX_newfstatat) return 2;
    return -1;
}

void mp_in(int id, uint64_t *a, mp_scratch *s) {
    s->user = 0;
    int k = stat_arg(id);
    if (k >= 0 && a[k]) { s->user = a[k]; a[k] = (uint64_t)(uintptr_t)s->buf; return; }
    switch (id) {
    case LX_open: a[1] = oflags_in(a[1]); break;
    case LX_openat: a[2] = oflags_in(a[2]); break;
    case LX_fcntl: if (a[1] == 4) a[2] = oflags_in(a[2]); break;
    case LX_mmap: a[3] = mmap_in(a[3]); break;
    case LX_pipe2: case LX_eventfd2: case LX_timerfd_create: a[1] = nb_in(a[1]); break;
    case LX_dup3: a[2] = nb_in(a[2]); break;
    case LX_accept4: a[3] = nb_in(a[3]); break;
    case LX_socket: case LX_socketpair: a[1] = sock_type_in(a[1]); break;
    case LX_setsockopt: case LX_getsockopt:
        if (a[1] == 0xffff) { a[1] = 1; a[2] = (uint64_t)sockopt_in((int)a[2]); }
        break;
    case LX_getrlimit: a[0] = rlimit_in(a[0]); break;
    case LX_prlimit64: a[1] = rlimit_in(a[1]); break;
    case LX_ioctl: {
        uint32_t q = (uint32_t)a[1], g = ioctl_in(q);
        if ((q == 0x540e || q == 0x540f || q == 0x5410) && a[2]) {
            termios_in((const uint8_t *)(uintptr_t)a[2], s->buf); s->user = a[2]; a[2] = (uint64_t)(uintptr_t)s->buf;
        } else if (q == 0x540d && a[2]) { s->user = a[2]; a[2] = (uint64_t)(uintptr_t)s->buf; }
        a[1] = g;
        break;
    }
    }
}

int64_t mp_out(int id, const uint64_t *a, int64_t r, mp_scratch *s) {
    if (s->user && r >= 0) {
        if (stat_arg(id) >= 0) stat_out(s->buf, (uint8_t *)(uintptr_t)s->user);
        else if (id == LX_ioctl && a[1] == 0x5401) termios_out(s->buf, (uint8_t *)(uintptr_t)s->user);
    }
    if (id == LX_fcntl && a[1] == 3 && r >= 0) r = (int64_t)oflags_out((uint64_t)r);
    if (id == LX_getsockopt && r == 0 && a[1] == 1 && a[2] == 3 && a[3]) {   /* SO_TYPE: the socket type back */
        int32_t *v = (int32_t *)(uintptr_t)a[3]; if (*v == 1) *v = 2; else if (*v == 2) *v = 1;
    }
    return r;
}
