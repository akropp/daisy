/* Linux system calls on macOS, by name (linux/lx_sysnr.h, generated from tools/elf2mac.py's table).

   Each case does the call with the macOS function of the same meaning and converts what differs: flag bits
   (open, mmap, fcntl, at-flags), structure layouts (stat, utsname, sysinfo, dirent64, termios), constants (AT_FDCWD,
   clock ids, resource numbers) and errno numbers. A call with no case answers -ENOSYS and is named once on stderr, so
   a program that needs it says so instead of failing somewhere later. Structures are the x86-64 layouts unless
   lx_abi_a64 is set (a lifted arm64 program, linux/la_rt.c): then the arm64 ones where they differ (open flags,
   struct stat, uname's machine). lx_abi_rv (riscv64): the generic struct stat with the x86-64 open flags. lx_abi_ppc
   (ppc64le): the x86-64 struct stat with POWER's own open flags, mmap flags, socket option numbers and terminal ioctls
   (its termios has other bits, another c_cc order and the speeds). */
#include "lx.h"
#include "lx_sysnr.h"
#include "lx_common.h"
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/event.h>
#include <sys/times.h>
#include <sys/mount.h>
#include <sys/xattr.h>

enum { LX_EPERM = 1, LX_ENOENT = 2, LX_EBADF = 9, LX_EAGAIN = 11, LX_EFAULT = 14, LX_EEXIST = 17, LX_EINVAL = 22,
       LX_ENOTTY = 25, LX_ERANGE = 34, LX_ENOSYS = 38, LX_ETIMEDOUT = 110 };
#define LX_AT_FDCWD (-100)

/* ---------------------------------------------------------------- errno */
int lx_errno(int e) {
    /* 1-34 are the same on both systems (the old Unix numbers); past that macOS and Linux numbered separately */
    if (e > 0 && e <= 34) return e;
    switch (e) {
    case EAGAIN: return 11; case EINPROGRESS: return 115; case EALREADY: return 114; case ENOTSOCK: return 88;
    case EDESTADDRREQ: return 89; case EMSGSIZE: return 90; case EPROTOTYPE: return 91; case ENOPROTOOPT: return 92;
    case EPROTONOSUPPORT: return 93; case ESOCKTNOSUPPORT: return 94; case ENOTSUP: return 95; case EPFNOSUPPORT: return 96;
    case EAFNOSUPPORT: return 97; case EADDRINUSE: return 98; case EADDRNOTAVAIL: return 99; case ENETDOWN: return 100;
    case ENETUNREACH: return 101; case ENETRESET: return 102; case ECONNABORTED: return 103; case ECONNRESET: return 104;
    case ENOBUFS: return 105; case EISCONN: return 106; case ENOTCONN: return 107; case ESHUTDOWN: return 108;
    case ETOOMANYREFS: return 109; case ETIMEDOUT: return 110; case ECONNREFUSED: return 111; case ELOOP: return 40;
    case ENAMETOOLONG: return 36; case EHOSTDOWN: return 112; case EHOSTUNREACH: return 113; case ENOTEMPTY: return 39;
    case EUSERS: return 87; case EDQUOT: return 122; case ESTALE: return 116; case ENOLCK: return 37; case ENOSYS: return 38;
    case EOVERFLOW: return 75; case ECANCELED: return 125; case EIDRM: return 43; case ENOMSG: return 42;
    case EILSEQ: return 84; case EBADMSG: return 74; case ENODATA: return 61; case EPROTO: return 71;
    case EOPNOTSUPP: return 95; case EPROCLIM: return 11; case EFTYPE: return 22;
    default: return 22;   /* EINVAL: a macOS-only error has no Linux twin */
    }
}
#define RET(x) do { int64_t r_ = (int64_t)(x); return r_ < 0 ? -(int64_t)lx_errno(errno) : r_; } while (0)
#define P(k) ((void *)(uintptr_t)a[k])
#define S(k) ((const char *)(uintptr_t)a[k])
#define I(k) ((int)a[k])
/* a path the program reads by: the package's copy when the Mac lacks it (lxc_pkg_path), two at once per thread */
static __thread char pkbuf[2][PATH_MAX + 64];
#define PK(k) lxc_pkg_path(S(k), lx_exe, pkbuf[(k) & 1], sizeof pkbuf[0])
static inline void w64(uint8_t *o, uint64_t v) { memcpy(o, &v, 8); }
static inline void w32(uint8_t *o, uint32_t v) { memcpy(o, &v, 4); }

/* ---------------------------------------------------------------- flags */
int lx_abi_a64;   /* the program is arm64 Linux (linux/la_rt.c sets it before the first call) */
int lx_abi_rv, lx_abi_ppc, lx_abi_mips;   /* riscv64, ppc64le, mips64el (the same runtime, built for that machine;
                                            mips64el's own numbers are converted around lx_sys, linux/mp_abi.c) */
static int dfd(uint64_t v) { return (int)v == LX_AT_FDCWD ? AT_FDCWD : (int)v; }
/* arm64 Linux numbers four open flags differently: O_DIRECTORY 040000, O_NOFOLLOW 0100000, O_DIRECT 0200000,
   O_LARGEFILE 0400000 (x86-64: 0200000, 0400000, 040000, 0100000); moved to the x86-64 bits, the rest is equal */
static uint64_t a64_oflags(uint64_t l) {
    uint64_t r = l & ~(uint64_t)0x3c000;
    if (l & 0x4000) r |= 0x10000; if (l & 0x8000) r |= 0x20000; if (l & 0x10000) r |= 0x4000; if (l & 0x20000) r |= 0x8000;
    return r;
}
/* ppc64: O_DIRECTORY 040000, O_NOFOLLOW 0100000, O_LARGEFILE 0200000, O_DIRECT 0400000 */
static uint64_t ppc_oflags(uint64_t l) {
    uint64_t r = l & ~(uint64_t)0x3c000;
    if (l & 0x4000) r |= 0x10000; if (l & 0x8000) r |= 0x20000; if (l & 0x10000) r |= 0x8000; if (l & 0x20000) r |= 0x4000;
    return r;
}
static int open_flags(uint64_t l) {
    if (lx_abi_a64) l = a64_oflags(l);
    else if (lx_abi_ppc) l = ppc_oflags(l);
    int f = (int)(l & 3);
    if (l & 0x40) f |= O_CREAT;      if (l & 0x80) f |= O_EXCL;      if (l & 0x100) f |= O_NOCTTY;
    if (l & 0x200) f |= O_TRUNC;     if (l & 0x400) f |= O_APPEND;   if (l & 0x800) f |= O_NONBLOCK;
    if (l & 0x1000) f |= O_DSYNC;    if (l & 0x10000) f |= O_DIRECTORY; if (l & 0x20000) f |= O_NOFOLLOW;
    if (l & 0x80000) f |= O_CLOEXEC; if (l & 0x101000) f |= O_SYNC;
    return f;   /* O_PATH (0x200000) opens for reading, which is what most O_PATH users then do with it; O_DIRECT has no twin */
}
static int64_t lx_open_flags(int f) {
    int64_t l = f & 3;
    if (f & O_APPEND) l |= 0x400; if (f & O_NONBLOCK) l |= 0x800; if (f & O_DSYNC) l |= 0x1000;
    return l;
}
static int at_flags(uint64_t l) {
    int f = 0;
    if (l & 0x100) f |= AT_SYMLINK_NOFOLLOW; if (l & 0x200) f |= AT_REMOVEDIR; if (l & 0x400) f |= AT_SYMLINK_FOLLOW;
    return f;
}
static int prot(uint64_t p) { return (int)(p & (PROT_READ | PROT_WRITE)); }   /* PROT_EXEC: the program never runs code from its memory */

/* ---------------------------------------------------------------- POWER's own numbers */
/* SOL_SOCKET options POWER numbers differently (asm/socket.h): RCVLOWAT 16, SNDLOWAT 17, RCVTIMEO 18, SNDTIMEO 19,
   PASSCRED 20, PEERCRED 21 (generic: 18, 19, 20, 21, 16, 17) */
static int ppc_sockopt(int level, int opt) {
    if (!lx_abi_ppc || level != 1) return opt;
    switch (opt) { case 16: return 18; case 17: return 19; case 18: return 20; case 19: return 21; case 20: return 16; case 21: return 17; }
    return opt;
}
/* the terminal on POWER (asm/termbits.h, asm/ioctls.h): its termios is iflag, oflag, cflag, lflag, c_cc[19], c_line,
   c_ispeed, c_ospeed (44 bytes); bits and c_cc slots differ from the generic layout lx_common.c converts, so a
   request is moved to the generic one and back, bit by bit */
typedef struct { uint32_t p, g; } bitmap_;
static const bitmap_ ppc_if[] = {{0x200, 0x400}, {0x400, 0x1000}, {0x1000, 0x200}};
static const bitmap_ ppc_of[] = {{0x2, 0x4}, {0x4, 0x2}, {0x100, 0x100}, {0xc00, 0x1800}, {0x1000, 0x200}, {0x2000, 0x400},
                                 {0x4000, 0x8000}, {0x8000, 0x2000}, {0x10000, 0x4000}};
static const bitmap_ ppc_cf[] = {{0x100, 0x10}, {0x200, 0x20}, {0x400, 0x40}, {0x800, 0x80}, {0x1000, 0x100}, {0x2000, 0x200},
                                 {0x4000, 0x400}, {0x8000, 0x800}};
static const bitmap_ ppc_lf[] = {{0x80, 0x1}, {0x100, 0x2}, {0x4000, 0x4}, {0x8, 0x8}, {0x2, 0x10}, {0x4, 0x20}, {0x10, 0x40},
                                 {0x80000000u, 0x80}, {0x400000, 0x100}, {0x40, 0x200}, {0x20, 0x400}, {0x1, 0x800}, {0x800000, 0x1000},
                                 {0x20000000, 0x4000}, {0x400, 0x8000}, {0x10000000, 0x10000}};
/* c_cc: the generic slot of each POWER slot (VINTR VQUIT VERASE VKILL VEOF VMIN VEOL VTIME VEOL2 VSWTC VWERASE VREPRINT
   VSUSP VSTART VSTOP VLNEXT VDISCARD) */
static const uint8_t ppc_cc[17] = {0, 1, 2, 3, 4, 6, 11, 5, 16, 7, 14, 12, 10, 8, 9, 15, 13};
static uint32_t mapbits(uint32_t v, const bitmap_ *m, int n, uint32_t keep, int to_generic) {
    uint32_t out = v & keep;
    for (int k = 0; k < n; k++) {
        uint32_t from = to_generic ? m[k].p : m[k].g, to = to_generic ? m[k].g : m[k].p;
        /* a multi-bit field (TABDLY, CSIZE, ...) moves as a field: shift it by the distance of the low bits */
        if (v & from) { int sf = __builtin_ctz(from), st = __builtin_ctz(to); out |= ((v & from) >> sf) << st; }
    }
    return out;
}
static void ppc_to_generic(const uint8_t *p, uint8_t *g) {
    uint32_t w[4]; memcpy(w, p, 16);
    uint32_t iw = mapbits(w[0], ppc_if, 3, w[0] & ~(0x200u | 0x400 | 0x1000), 1);
    uint32_t ow = mapbits(w[1], ppc_of, 9, w[1] & (0x1 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80), 1);
    uint32_t spd = w[2] & 0xff;                            /* B0-B38400 are 0-15 on both; above, generic sets CBAUDEX */
    uint32_t cw = mapbits(w[2] & ~0xffu, ppc_cf, 8, 0, 1) | (spd < 16 ? spd : 0x1000 | (spd - 0x10 + 1));
    uint32_t lw = mapbits(w[3], ppc_lf, 16, 0, 1);
    memcpy(g, (uint32_t[]){iw, ow, cw, lw}, 16);
    g[16] = p[35];                                         /* c_line */
    memset(g + 17, 0, 19);
    for (int k = 0; k < 17; k++) g[17 + ppc_cc[k]] = p[16 + k];
}
static void generic_to_ppc(const uint8_t *g, uint8_t *p) {
    uint32_t w[4]; memcpy(w, g, 16);
    uint32_t iw = mapbits(w[0], ppc_if, 3, w[0] & ~(0x200u | 0x400 | 0x1000), 0);
    uint32_t ow = mapbits(w[1], ppc_of, 9, w[1] & (0x1 | 0x8 | 0x10 | 0x20 | 0x40 | 0x80), 0);
    uint32_t sp = (w[2] & 0x1000) ? 0x10 + (w[2] & 0xf) - 1 : (w[2] & 0xf);
    uint32_t cw = mapbits(w[2] & ~0x100fu, ppc_cf, 8, 0, 0) | sp;
    uint32_t lw = mapbits(w[3], ppc_lf, 16, 0, 0);
    memcpy(p, (uint32_t[]){iw, ow, cw, lw}, 16);
    memset(p + 16, 0, 28);
    for (int k = 0; k < 17; k++) p[16 + k] = g[17 + ppc_cc[k]];
    p[35] = g[16];
    static const uint32_t baud[] = {0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400};
    uint32_t b = sp < 16 ? baud[sp] : 38400; memcpy(p + 36, &b, 4); memcpy(p + 40, &b, 4);
}
static int64_t ppc_tty_ioctl(int fd, uint32_t req, void *arg) {
    uint32_t g;
    switch (req) {
    case 0x402c7413: g = 0x5401; break;  /* TCGETS */
    case 0x802c7414: g = 0x5402; break;  /* TCSETS */
    case 0x802c7415: g = 0x5403; break;  /* TCSETSW */
    case 0x802c7416: g = 0x5404; break;  /* TCSETSF */
    case 0x2000741d: g = 0x5409; break;  /* TCSBRK */
    case 0x2000741e: g = 0x540a; break;  /* TCXONC */
    case 0x2000741f: g = 0x540b; break;  /* TCFLSH */
    case 0x80087467: g = 0x5414; break;  /* TIOCSWINSZ */
    case 0x40087468: g = 0x5413; break;  /* TIOCGWINSZ */
    case 0x40047473: g = 0x5411; break;  /* TIOCOUTQ */
    case 0x80047476: g = 0x5410; break;  /* TIOCSPGRP */
    case 0x40047477: g = 0x540f; break;  /* TIOCGPGRP */
    case 0x4004667f: g = 0x541b; break;  /* FIONREAD */
    case 0x8004667e: g = 0x5421; break;  /* FIONBIO */
    case 0x540e: case 0x5422: g = req; break;   /* TIOCSCTTY, TIOCNOTTY: the generic numbers */
    default: return -LX_ENOTTY;
    }
    int h; int64_t r;
    if (g == 0x5401) {
        uint8_t gt[LXC_TERMIOS_SIZE];
        r = lxc_tty_ioctl(fd, g, gt, &h);
        if (h && r == 0 && arg) generic_to_ppc(gt, arg);
    } else if (g >= 0x5402 && g <= 0x5404) {
        uint8_t gt[LXC_TERMIOS_SIZE]; ppc_to_generic(arg, gt);
        r = lxc_tty_ioctl(fd, g, gt, &h);
    } else r = lxc_tty_ioctl(fd, g, arg, &h);
    return h ? r : -LX_ENOTTY;
}

/* ---------------------------------------------------------------- structures */
static void put_stat_a64(uint8_t *o, const struct stat *s) {   /* struct stat, arm64 (the generic layout): 128 bytes */
    memset(o, 0, 128);
    w64(o + 0, (uint64_t)s->st_dev); w64(o + 8, s->st_ino); w32(o + 16, s->st_mode); w32(o + 20, s->st_nlink);
    w32(o + 24, s->st_uid); w32(o + 28, s->st_gid); w64(o + 32, (uint64_t)s->st_rdev); w64(o + 48, (uint64_t)s->st_size);
    w32(o + 56, (uint32_t)s->st_blksize); w64(o + 64, (uint64_t)s->st_blocks);
    w64(o + 72, (uint64_t)s->st_atimespec.tv_sec); w64(o + 80, (uint64_t)s->st_atimespec.tv_nsec);
    w64(o + 88, (uint64_t)s->st_mtimespec.tv_sec); w64(o + 96, (uint64_t)s->st_mtimespec.tv_nsec);
    w64(o + 104, (uint64_t)s->st_ctimespec.tv_sec); w64(o + 112, (uint64_t)s->st_ctimespec.tv_nsec);
}
static void put_stat(uint8_t *o, const struct stat *s) {   /* struct stat, x86-64: 144 bytes */
    if (lx_abi_a64 || lx_abi_rv || lx_abi_mips) { put_stat_a64(o, s); return; }
    memset(o, 0, 144);
    w64(o + 0, (uint64_t)s->st_dev); w64(o + 8, s->st_ino); w64(o + 16, s->st_nlink);
    w32(o + 24, s->st_mode); w32(o + 28, s->st_uid); w32(o + 32, s->st_gid);   /* S_IFMT and permission bits are equal */
    w64(o + 40, (uint64_t)s->st_rdev); w64(o + 48, (uint64_t)s->st_size); w64(o + 56, (uint64_t)s->st_blksize);
    w64(o + 64, (uint64_t)s->st_blocks);
    w64(o + 72, (uint64_t)s->st_atimespec.tv_sec); w64(o + 80, (uint64_t)s->st_atimespec.tv_nsec);
    w64(o + 88, (uint64_t)s->st_mtimespec.tv_sec); w64(o + 96, (uint64_t)s->st_mtimespec.tv_nsec);
    w64(o + 104, (uint64_t)s->st_ctimespec.tv_sec); w64(o + 112, (uint64_t)s->st_ctimespec.tv_nsec);
}
static int64_t do_stat(int fd, const char *path, uint64_t lflags, uint8_t *out) {
    struct stat s; int r;
    if ((lflags & 0x1000) && (!path || !*path)) r = fstat(fd, &s);   /* AT_EMPTY_PATH: the descriptor itself */
    else r = fstatat(fd, path, &s, at_flags(lflags));
    if (r < 0) return -lx_errno(errno);
    put_stat(out, &s); return 0;
}
static int clock_id(uint64_t l) {
    switch (l) {
    case 0: case 5: case 8: return CLOCK_REALTIME;           /* REALTIME, REALTIME_COARSE, REALTIME_ALARM */
    case 1: case 6: return CLOCK_UPTIME_RAW;                 /* MONOTONIC stops while the machine sleeps, as UPTIME does */
    case 4: return CLOCK_UPTIME_RAW;                         /* MONOTONIC_RAW */
    case 7: case 9: return CLOCK_MONOTONIC;                  /* BOOTTIME counts sleep */
    case 2: return CLOCK_PROCESS_CPUTIME_ID;
    case 3: return CLOCK_THREAD_CPUTIME_ID;
    default: return -1;
    }
}
static int rlim_res(uint64_t l) {
    static const int m[] = {RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK, RLIMIT_CORE, RLIMIT_RSS, RLIMIT_NPROC,
                            RLIMIT_NOFILE, RLIMIT_MEMLOCK, RLIMIT_AS};
    return l < sizeof m / sizeof *m ? m[l] : -1;
}
static uint64_t lx_rlim(rlim_t v) { return v == RLIM_INFINITY ? ~0ull : (uint64_t)v; }
static rlim_t mac_rlim(uint64_t v) { return v == ~0ull ? RLIM_INFINITY : (rlim_t)v; }

/* /proc and /sys files a program reads for facts about the machine. Made fresh on each open, as Linux does. */
static int special(const char *p) {
    char *s = NULL; size_t n = 0; FILE *f;
    int ncpu = 1; size_t l = sizeof ncpu; sysctlbyname("hw.logicalcpu", &ncpu, &l, 0, 0);
    uint64_t mem = 0; l = sizeof mem; sysctlbyname("hw.memsize", &mem, &l, 0, 0);
    if (!strcmp(p, "/proc/self/exe")) return open(lx_exe, O_RDONLY | O_CLOEXEC);
    if (!strcmp(p, "/proc/cpuinfo")) {
        f = open_memstream(&s, &n);
        for (int k = 0; k < ncpu; k++)   /* the features a64_cpuid offers, and nothing more */
            fprintf(f, "processor\t: %d\nvendor_id\t: GenuineIntel\nmodel name\t: x86-64 (lifted)\ncpu MHz\t\t: 3000.000\n"
                       "cpu cores\t: %d\nflags\t\t: fpu tsc cx8 cmov fxsr sse sse2 pni ssse3 cx16 sse4_1 popcnt lm\n\n", k, ncpu);
    } else if (!strcmp(p, "/proc/meminfo")) {
        f = open_memstream(&s, &n);
        fprintf(f, "MemTotal:       %llu kB\nMemFree:        %llu kB\nMemAvailable:   %llu kB\n",
                (unsigned long long)(mem >> 10), (unsigned long long)(mem >> 11), (unsigned long long)(mem >> 11));
    } else if (!strcmp(p, "/sys/devices/system/cpu/online") || !strcmp(p, "/sys/devices/system/cpu/possible")) {
        f = open_memstream(&s, &n); fprintf(f, "0-%d\n", ncpu - 1);
    } else return -2;
    fclose(f);
    char tmp[] = "/tmp/lxprocXXXXXX"; int fd = mkstemp(tmp);
    if (fd >= 0) { unlink(tmp); if (write(fd, s, n) != (ssize_t)n) { close(fd); fd = -1; } else lseek(fd, 0, SEEK_SET); }
    free(s); return fd;
}

/* directory reading: Linux reads a directory through its descriptor (getdents64); macOS's public way is a DIR *, kept
   here per descriptor and dropped on close */
static DIR *dirs[1024];

/* ---------------------------------------------------------------- futex (linux/lx_common.c) */
/* the fourth argument is a timeout (a timespec) for the waits and a count (val2) for REQUEUE, CMP_REQUEUE, WAKE_OP */
static int64_t futex(const uint64_t *a) {
    int cmd = (int)a[1] & 127; int64_t ns = -1;
    if ((cmd == 0 || cmd == 9) && a[3]) { const int64_t *t = (const int64_t *)(uintptr_t)a[3]; ns = t[0] * 1000000000ll + t[1]; }
    return lxc_futex((uint32_t *)(uintptr_t)a[0], (int)a[1], (uint32_t)a[2], ns, (uint32_t *)(uintptr_t)a[4],
                     (cmd == 3 || cmd == 4 || cmd == 5) ? (uint32_t)a[3] : 0, (uint32_t)a[5]);
}

/* ---------------------------------------------------------------- LuaJIT's code memory (DAISY-1.3.md) */
/* a hint within 2 GB of a module holding LuaJIT (x86-64 and arm64 LuaJIT place their code within jump range of their
   own: ±2 GB, ±128 MB), whether the program links it or carries it in its own image */
static int luajit_near(uint64_t hint) {
    static int n = -1; static uint64_t lo[8], hi[8];
    if (n < 0) {
        n = 0;
        const lx_link *L = lx_img_desc.link;
        for (uint32_t k = 0; L && k < L->nmod && n < 8; k++)
            if (!strncmp(L->mods[k].soname, "libluajit", 9) || memmem((const void *)(uintptr_t)L->mods[k].lo, L->mods[k].hi - L->mods[k].lo, "LuaJIT 2.", 9)) { lo[n] = L->mods[k].lo; hi[n] = L->mods[k].hi; n++; }
        if (!L && memmem((const void *)(uintptr_t)lx_img_desc.base, lx_img_desc.size, "LuaJIT 2.", 9)) { lo[0] = lx_img_desc.base; hi[0] = lx_img_desc.base + lx_img_desc.size; n = 1; }
    }
    for (int k = 0; k < n; k++) if (hint + (2ull << 30) >= lo[k] && hint <= hi[k] + (2ull << 30)) return 1;
    return 0;
}

/* ---------------------------------------------------------------- sockets, another program, timers (lx_common.c) */
/* struct msghdr, 64-bit (x86-64 and arm64): name, namelen, iov, iovlen, control, controllen, flags at 0/8/16/24/32/40/48;
   its iovecs are the Mac's own layout */
static int64_t msg64(int fd, uint8_t *h, int lflags, int send) {
    uint64_t q[6]; memcpy(q, h, 48);
    lxc_msg m = {(void *)(uintptr_t)q[0], (uint32_t)q[1], (struct iovec *)(uintptr_t)q[2], (int)q[3], (uint8_t *)(uintptr_t)q[4], (uint32_t)q[5], 8, 0};
    if (send) return lxc_sendmsg(fd, &m, lflags);
    int64_t r = lxc_recvmsg(fd, &m, lflags);
    if (r >= 0) { w32(h + 8, m.namelen); uint64_t cl = m.ctllen; memcpy(h + 40, &cl, 8); w32(h + 48, (uint32_t)m.flags); }
    return r;
}
/* struct itimerspec, 64-bit: {interval, value} as two 16-byte timespecs */
static void get_its(const uint64_t *p, struct timespec *iv, struct timespec *v) {
    memset(iv, 0, sizeof *iv); memset(v, 0, sizeof *v);
    if (p) { iv->tv_sec = (time_t)p[0]; iv->tv_nsec = (long)p[1]; v->tv_sec = (time_t)p[2]; v->tv_nsec = (long)p[3]; }
}
static void put_its(uint64_t *p, const struct timespec *iv, const struct timespec *v) {
    if (p) { p[0] = (uint64_t)iv->tv_sec; p[1] = (uint64_t)iv->tv_nsec; p[2] = (uint64_t)v->tv_sec; p[3] = (uint64_t)v->tv_nsec; }
}

/* ---------------------------------------------------------------- a glibc set's libraries (docs/LINUX.md 2a) */
/* ld.so maps each library itself: open, read the ELF header, fstat, mmap the whole span, mmap each later segment
   MAP_FIXED from the file, zero the bss with an anonymous MAP_FIXED, mprotect (RELRO, holes), close. Lifted code exists
   only at the address the build placed the library at, so the layer answers that protocol for the build set's
   libraries and nothing else: the open gives a descriptor whose reads come from the file embedded in the program; the
   first mmap of it returns the placed address; file mappings copy the file's bytes into place; anonymous fixed ones
   zero; mprotect and munmap inside a placed module change nothing (the pages stay read-write: code is never run from
   them, and a 16 KB host page could not honour a 4 KB Linux protection anyway). */
static const lx_mod *vmod[1024];
static uint64_t vpos[1024];
const lx_mod *lx_mod_at(uint64_t a, uint64_t len) {
    const lx_link *L = lx_img_desc.link;
    for (uint32_t k = 0; L && k < L->nmod; k++)
        if (a >= L->mods[k].lo && a + len <= L->mods[k].hi && a + len >= a) return &L->mods[k];
    return 0;
}
static int vfd(uint64_t fd) { return fd < 1024 && vmod[fd]; }
/* the slack past a placed library that ld.so reserved and trims again: a library whose segments ask for more than a
   page of alignment (2 MB: Airwindows' Linux plug-ins) is first mapped span + alignment long, and the excess unmapped.
   That excess is no memory of the program's (another module or the heap may be there): its munmap changes nothing */
static struct { uint64_t lo, hi; } vslack[64]; static int nvslack;
/* the library ld.so opened last and has not mapped yet: glibc 2.36+ reserves an aligned library's span with an
   anonymous mapping first (span + alignment), then maps the file MAP_FIXED inside it */
static const lx_mod *vpend;
static int in_slack(uint64_t a, uint64_t len) {
    for (int k = 0; k < nvslack; k++) if (a >= vslack[k].lo && a + len <= vslack[k].hi) return 1;
    return 0;
}
/* a library path ld.so tries (its search list, glibc-hwcaps subfolders, the default folders) */
static int lib_path(const char *p) {
    const char *b = strrchr(p, '/'); b = b ? b + 1 : p;
    return strstr(b, ".so") && (!strncmp(p, "/lib", 4) || !strncmp(p, "/usr/lib", 8) || !strncmp(p, "/usr/local/lib", 14));
}
static int64_t vopen(const char *p) {
    const lx_link *L = lx_img_desc.link; const char *b = strrchr(p, '/'); b = b ? b + 1 : p;
    for (uint32_t k = 0; k < L->nmod; k++) {
        const lx_mod *m = &L->mods[k];
        if (!m->bytes || (strcmp(b, m->soname) && strcmp(b, m->file))) continue;
        int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);   /* a real descriptor number, so nothing else takes it */
        if (fd < 0) return -lx_errno(errno);
        if (fd >= 1024) { close(fd); return -24; }          /* EMFILE */
        vmod[fd] = m; vpos[fd] = 0; vpend = m; return fd;
    }
    /* a library outside the build set has no lifted code: it is missing, whatever the Mac has at that path */
    return lib_path(p) ? -LX_ENOENT : -2;
}
static int64_t vread(int fd, void *buf, uint64_t n, uint64_t at) {
    const lx_mod *m = vmod[fd];
    if (at >= m->size) return 0;
    if (n > m->size - at) n = m->size - at;
    memcpy(buf, m->bytes + at, n); return (int64_t)n;
}
/* 1: the call was a build-set library's (r is its result) */
static int vcall(int id, const uint64_t *a, int64_t *r) {
    int fd = (int)a[0];
    switch (id) {
    case LX_open: case LX_openat: {
        int64_t v = vopen((const char *)(uintptr_t)a[id == LX_openat]);
        if (v == -2) return 0;
        *r = v; return 1;
    }
    case LX_read: if (!vfd(a[0])) return 0; *r = vread(fd, (void *)(uintptr_t)a[1], a[2], vpos[fd]); if (*r > 0) vpos[fd] += (uint64_t)*r; return 1;
    case LX_pread64: if (!vfd(a[0])) return 0; *r = vread(fd, (void *)(uintptr_t)a[1], a[2], a[3]); return 1;
    case LX_lseek: {
        if (!vfd(a[0])) return 0;
        int64_t to = a[2] == 0 ? (int64_t)a[1] : a[2] == 1 ? (int64_t)vpos[fd] + (int64_t)a[1] : (int64_t)vmod[fd]->size + (int64_t)a[1];
        *r = to < 0 ? -LX_EINVAL : (int64_t)(vpos[fd] = (uint64_t)to); return 1;
    }
    case LX_fstat: case LX_newfstatat: {
        if (id == LX_newfstatat && !((a[3] & 0x1000) && !*(const char *)(uintptr_t)a[1])) return 0;
        if (!vfd(a[0])) return 0;
        const lx_mod *m = vmod[fd]; struct stat st; memset(&st, 0, sizeof st);
        /* ld.so tells files apart by device and inode (the same library under two names is loaded once) */
        st.st_dev = 0x4c58; st.st_ino = (ino_t)(m - lx_img_desc.link->mods) + 1; st.st_nlink = 1;
        st.st_mode = S_IFREG | 0644; st.st_size = (off_t)m->size; st.st_blksize = 4096; st.st_blocks = (blkcnt_t)((m->size + 511) / 512);
        put_stat((uint8_t *)(uintptr_t)(id == LX_fstat ? a[1] : a[2]), &st); *r = 0; return 1;
    }
    case LX_close: if (!vfd(a[0])) return 0; vmod[fd] = 0; *r = close(fd) < 0 ? -lx_errno(errno) : 0; return 1;
    case LX_mmap: {
        uint64_t len = a[1], fl = a[3], off = a[5];
        static int tr = -1; if (tr < 0) tr = getenv("DAISY_LX_TRACE_MAP") != 0;   /* ld.so's mappings, for a library that will not load */
        if (tr) { const lx_mod *t = vfd(a[4]) ? vmod[a[4]] : lx_mod_at(a[0], 1);
                  fprintf(stderr, "lx map: at %#llx len %#llx fl %#llx fd %lld off %#llx  module %s [%#llx, %#llx)\n", (unsigned long long)a[0], (unsigned long long)len,
                          (unsigned long long)fl, (long long)a[4], (unsigned long long)off, t ? t->file : "-", t ? (unsigned long long)t->lo : 0, t ? (unsigned long long)t->hi : 0); }
        if (!(fl & 0x20) && vfd(a[4])) {
            const lx_mod *m = vmod[a[4]];
            uint64_t at = (fl & 0x10) ? a[0] : m->lo;           /* the first mapping lands where the build placed it */
            vpend = 0;
            if (!(fl & 0x10) && at + len > m->hi && len - (m->hi - m->lo) <= (64u << 20)) {
                if (nvslack < 64) { vslack[nvslack].lo = m->hi; vslack[nvslack].hi = at + len; nvslack++; }
                len = m->hi - m->lo;   /* only the placed span is the library's */
            }
            if (at < m->lo || at + len > m->hi) { *r = -LX_EINVAL; return 1; }
            uint64_t n = off < m->size ? m->size - off : 0; if (n > len) n = len;
            memcpy((void *)(uintptr_t)at, m->bytes + off, n);
            memset((void *)(uintptr_t)(at + n), 0, len - n);
            *r = (int64_t)at; return 1;
        }
        /* ld.so's reservation is PROT_NONE (_dl_map_segment); its own allocations (link maps, from its minimal malloc) are
           read-write anonymous maps, which for a library under 64 KB (libwebpdemux, 28 KB) passed the length test and were
           handed the library's placed span: its segments then overwrote the new link map (l_ld, l_addr) */
        if (vpend && lxc_is_reservation(len, fl, a[2], vpend->hi - vpend->lo)) {
            const lx_mod *m = vpend; vpend = 0;   /* the reservation for the library just opened: its placed span */
            if (m->lo + len > m->hi && nvslack < 64) { vslack[nvslack].lo = m->hi; vslack[nvslack].hi = m->lo + len; nvslack++; }
            *r = (int64_t)m->lo; return 1;
        }
        if ((fl & 0x10) && (fl & 0x20) && lx_mod_at(a[0], len)) { memset((void *)(uintptr_t)a[0], 0, len); *r = (int64_t)a[0]; return 1; }
        return 0;
    }
    case LX_mprotect: case LX_munmap: {
        if (lx_mod_at(a[0], a[1]) || in_slack(a[0], a[1])) { *r = 0; return 1; }
        /* a trim that starts inside a placed library and runs into its slack */
        const lx_mod *m = lx_mod_at(a[0], 1);
        if (m && in_slack(m->hi, a[0] + a[1] - m->hi)) { *r = 0; return 1; }
        return 0;
    }
    }
    return 0;
}

/* ---------------------------------------------------------------- waiting */
static struct { void *addr; uint64_t size; } shm_seg[64];
int lx_x11_fd(void);
int lx_x11_poll(struct pollfd *fds, int n, int timeout);
/* poll: struct pollfd and POLLIN..POLLNVAL are Linux's. A wait that includes the X display's descriptor goes to the
   X11 layer, which pumps the Mac's events while it waits (they are the display's input) */
static int64_t lx_poll(struct pollfd *fds, int n, int timeout) {
    int xfd = lx_x11_fd();
    if (xfd >= 0) for (int k = 0; k < n; k++) if (fds[k].fd == xfd) { int r = lx_x11_poll(fds, n, timeout); return r < 0 ? -lx_errno(errno) : r; }
    int r = poll(fds, (nfds_t)n, timeout);
    return r < 0 ? -lx_errno(errno) : r;
}

/* ---------------------------------------------------------------- files: statfs, statx, times, xattrs */
/* struct statfs, 64-bit Linux (x86-64 and the generic layout alike): 120 bytes. f_type: ext4's magic on a local
   volume, NFS's on a remote one (GLib asks it to tell local from remote) */
static int64_t put_statfs(uint8_t *o, const struct statfs *s) {
    memset(o, 0, 120);
    w64(o, (s->f_flags & MNT_LOCAL) ? 0xEF53 : 0x6969); w64(o + 8, s->f_bsize); w64(o + 16, s->f_blocks); w64(o + 24, s->f_bfree);
    w64(o + 32, s->f_bavail); w64(o + 40, s->f_files); w64(o + 48, s->f_ffree);
    w32(o + 56, (uint32_t)s->f_fsid.val[0]); w32(o + 60, (uint32_t)s->f_fsid.val[1]); w64(o + 64, 255); w64(o + 72, s->f_bsize);
    w64(o + 80, ((s->f_flags & MNT_RDONLY) ? 1 : 0) | ((s->f_flags & MNT_NOSUID) ? 2 : 0) | ((s->f_flags & MNT_NODEV) ? 4 : 0)
                | ((s->f_flags & MNT_NOEXEC) ? 8 : 0) | 1024 /* ST_VALID */);
    return 0;
}
/* struct statx (256 bytes). The device is given as the major and minor that Linux's makedev turns back into the same
   number stat() reports, so a program comparing the two (GLib) sees one device */
static int64_t do_statx(int fd, const char *path, uint64_t lflags, uint8_t *o) {
    struct stat s; int r;
    if ((lflags & 0x1000) && (!path || !*path)) r = fstat(fd, &s);
    else r = fstatat(fd, path, &s, at_flags(lflags));
    if (r < 0) return -lx_errno(errno);
    memset(o, 0, 256);
    uint64_t d = (uint64_t)(uint32_t)s.st_dev, rd = (uint64_t)(uint32_t)s.st_rdev;
    w32(o, 0x7ff | 0x800);                                   /* STATX_BASIC_STATS | STATX_BTIME */
    w32(o + 4, (uint32_t)s.st_blksize); w32(o + 16, s.st_nlink); w32(o + 20, s.st_uid); w32(o + 24, s.st_gid);
    o[28] = (uint8_t)s.st_mode; o[29] = (uint8_t)(s.st_mode >> 8);
    w64(o + 32, s.st_ino); w64(o + 40, (uint64_t)s.st_size); w64(o + 48, (uint64_t)s.st_blocks);
    const struct timespec *t[4] = {&s.st_atimespec, &s.st_birthtimespec, &s.st_ctimespec, &s.st_mtimespec};
    for (int k = 0; k < 4; k++) { w64(o + 64 + 16 * k, (uint64_t)t[k]->tv_sec); w32(o + 72 + 16 * k, (uint32_t)t[k]->tv_nsec); }
    w32(o + 128, (uint32_t)(((rd >> 8) & 0xfff))); w32(o + 132, (uint32_t)((rd & 0xff) | ((rd >> 12) & ~0xffull)));
    w32(o + 136, (uint32_t)(((d >> 8) & 0xfff))); w32(o + 140, (uint32_t)((d & 0xff) | ((d >> 12) & ~0xffull)));
    return 0;
}
/* utimensat: UTIME_NOW and UTIME_OMIT are (1 << 30) - 1 and - 2 on Linux, -1 and -2 on macOS */
static int64_t do_utimensat(int fd, const char *path, const uint8_t *tv, uint64_t lflags) {
    struct timespec t[2], *tp = 0;
    if (tv) {
        for (int k = 0; k < 2; k++) {
            int64_t sec; int64_t ns; memcpy(&sec, tv + 16 * k, 8); memcpy(&ns, tv + 16 * k + 8, 8);
            t[k].tv_sec = sec; t[k].tv_nsec = ns == (1 << 30) - 1 ? UTIME_NOW : ns == (1 << 30) - 2 ? UTIME_OMIT : ns;
        }
        tp = t;
    }
    int r = path ? utimensat(fd, path, tp, at_flags(lflags)) : futimens(fd, tp);   /* no path: the descriptor (futimens) */
    return r < 0 ? -lx_errno(errno) : 0;
}
static int xattr_flags(uint64_t l) { return (l & 1 ? XATTR_CREATE : 0) | (l & 2 ? XATTR_REPLACE : 0); }
static int64_t xr(ssize_t r) { return r < 0 ? -(errno == ENOATTR ? 61 : lx_errno(errno)) : r; }   /* ENOATTR is Linux's ENODATA */

/* ---------------------------------------------------------------- epoll on kqueue */
/* An epoll descriptor is a kqueue. epoll_ctl's interests are kept here (descriptor, events, the program's 64-bit
   data) and become EVFILT_READ / EVFILT_WRITE filters: EPOLLET is EV_CLEAR, EPOLLONESHOT is EV_DISPATCH (off after one
   report until EPOLL_CTL_MOD). epoll_wait merges each descriptor's filters into one struct epoll_event: 12 bytes,
   packed, on x86-64; 16 (events, padding, data) in the generic layout. A descriptor closed is dropped from every set. */
typedef struct { int ep, fd; uint32_t ev; uint64_t data; } epent;
static epent *eps; static int neps, caps;
static pthread_mutex_t ep_mu = PTHREAD_MUTEX_INITIALIZER;
static int ep_size(void) { return lx_abi_a64 || lx_abi_rv || lx_abi_mips || lx_abi_ppc ? 16 : 12; }
static epent *ep_find(int ep, int fd) { for (int k = 0; k < neps; k++) if (eps[k].ep == ep && eps[k].fd == fd) return &eps[k]; return 0; }
static void ep_forget(int fd) {   /* close: the descriptor leaves every set, and a kqueue closing takes its interests */
    pthread_mutex_lock(&ep_mu);
    for (int k = 0; k < neps; ) if (eps[k].fd == fd || eps[k].ep == fd) eps[k] = eps[--neps]; else k++;
    pthread_mutex_unlock(&ep_mu);
}
static int ep_apply(int ep, int fd, uint32_t ev, int del) {
    struct kevent ch[2]; unsigned short fl = (ev & (1u << 31) ? EV_CLEAR : 0) | (ev & (1u << 30) ? EV_DISPATCH : 0);
    EV_SET(&ch[0], fd, EVFILT_READ, !del && (ev & 0x2003) ? EV_ADD | EV_ENABLE | fl : EV_DELETE, 0, 0, (void *)(intptr_t)fd);
    EV_SET(&ch[1], fd, EVFILT_WRITE, !del && (ev & 4) ? EV_ADD | EV_ENABLE | fl : EV_DELETE, 0, 0, (void *)(intptr_t)fd);
    int bad = 0;
    for (int k = 0; k < 2; k++) {
        struct kevent out;
        if (kevent(ep, &ch[k], 1, &out, 1, &(struct timespec){0, 0}) > 0 && (out.flags & EV_ERROR) && out.data && out.data != ENOENT) bad = (int)out.data;
        else if ((ch[k].flags & EV_ADD) && kevent(ep, &ch[k], 1, 0, 0, 0) < 0) bad = errno;
    }
    return bad;
}
static int64_t ep_ctl(int ep, int op, int fd, const uint8_t *e) {
    uint32_t ev = 0; uint64_t data = 0;
    if (e) { memcpy(&ev, e, 4); memcpy(&data, e + (ep_size() == 16 ? 8 : 4), 8); }
    pthread_mutex_lock(&ep_mu);
    epent *x = ep_find(ep, fd); int64_t r = 0;
    if (op == 1) {                                              /* EPOLL_CTL_ADD */
        if (x) r = -17;                                         /* EEXIST */
        else {
            if (neps == caps) { caps = caps ? caps * 2 : 64; eps = realloc(eps, sizeof *eps * (size_t)caps); }
            int b = ep_apply(ep, fd, ev, 0);
            if (b) r = -lx_errno(b); else eps[neps++] = (epent){ep, fd, ev, data};
        }
    } else if (op == 3) {                                       /* EPOLL_CTL_MOD */
        if (!x) r = -2;                                         /* ENOENT */
        else { ep_apply(ep, fd, 0, 1); int b = ep_apply(ep, fd, ev, 0); if (b) r = -lx_errno(b); else { x->ev = ev; x->data = data; } }
    } else if (op == 2) {                                       /* EPOLL_CTL_DEL */
        if (!x) r = -2; else { ep_apply(ep, fd, 0, 1); *x = eps[--neps]; }
    } else r = -22;
    pthread_mutex_unlock(&ep_mu);
    return r;
}
static int64_t ep_wait(int ep, uint8_t *out, int max, const struct timespec *ts) {
    if (max <= 0) return -22;
    struct kevent kv[128]; int n = max * 2 > 128 ? 128 : max * 2;
    int got = kevent(ep, 0, 0, kv, n, ts);
    if (got < 0) return -lx_errno(errno);
    int sz = ep_size(), m = 0; int fds[128]; uint32_t evs[128];
    for (int k = 0; k < got; k++) {
        int fd = (int)kv[k].ident; uint32_t e = 0;
        if (kv[k].flags & EV_ERROR) e |= 8;                                      /* EPOLLERR */
        else if (kv[k].filter == EVFILT_READ) e |= 1 | ((kv[k].flags & EV_EOF) ? 0x10 | 0x2000 : 0);   /* IN, HUP, RDHUP */
        else if (kv[k].filter == EVFILT_WRITE) e |= 4 | ((kv[k].flags & EV_EOF) ? 0x10 : 0);
        int j = 0; while (j < m && fds[j] != fd) j++;
        if (j == m) { if (m == max) continue; fds[m] = fd; evs[m++] = 0; }
        evs[j] |= e;
    }
    pthread_mutex_lock(&ep_mu);
    for (int k = 0; k < m; k++) {
        epent *x = ep_find(ep, fds[k]); uint64_t data = x ? x->data : 0; uint32_t e = evs[k] & (x ? (x->ev | 0x18) : 0xffffffffu);
        uint8_t *o = out + (size_t)k * sz; memset(o, 0, (size_t)sz); memcpy(o, &e, 4); memcpy(o + (sz == 16 ? 8 : 4), &data, 8);
    }
    pthread_mutex_unlock(&ep_mu);
    return m;
}
static int64_t ep_wait_ms(int ep, uint8_t *out, int max, int ms) {
    struct timespec t = {ms / 1000, (long)(ms % 1000) * 1000000};
    return ep_wait(ep, out, max, ms < 0 ? 0 : &t);
}

/* ---------------------------------------------------------------- the calls */

int64_t lx_sys(int id, const uint64_t *a, cpu_t *c) {
    if (LX_GLIBC()) { int64_t r; if (vcall(id, a, &r)) return r; }
    switch (id) {
    /* files */
    case LX_read:
        if (lxc_is_timerfd(I(0))) return lxc_timerfd_read(I(0), P(1), a[2]);
        if (lxc_is_eventfd(I(0))) return lxc_eventfd_read(I(0), P(1), a[2]);
        RET(read(I(0), P(1), a[2]));
    case LX_write: if (lxc_is_eventfd(I(0))) return lxc_eventfd_write(I(0), P(1), a[2]); RET(write(I(0), P(1), a[2]));
    case LX_pread64: RET(pread(I(0), P(1), a[2], (off_t)a[3]));
    case LX_pwrite64: RET(pwrite(I(0), P(1), a[2], (off_t)a[3]));
    case LX_readv: RET(readv(I(0), P(1), I(2)));      /* struct iovec is the same: pointer, length */
    case LX_writev: RET(writev(I(0), P(1), I(2)));
    case LX_open: { int s = special(S(0)); if (s != -2) RET(s); RET(open(PK(0), open_flags(a[1]), (int)a[2])); }
    case LX_openat: { int s = special(S(1)); if (s != -2) RET(s); RET(openat(dfd(a[0]), PK(1), open_flags(a[2]), (int)a[3])); }
    case LX_close: if (I(0) >= 0 && I(0) < 1024 && dirs[I(0)]) { closedir(dirs[I(0)]); dirs[I(0)] = 0; } lxc_timerfd_close(I(0)); lxc_eventfd_close(I(0)); ep_forget(I(0)); RET(close(I(0)));
    case LX_lseek:   /* a directory rewound to its start reads again from the first entry */
        if (I(0) >= 0 && I(0) < 1024 && dirs[I(0)] && a[1] == 0 && a[2] == 0) { rewinddir(dirs[I(0)]); return 0; }
        RET(lseek(I(0), (off_t)a[1], I(2)));
    case LX_stat: return do_stat(AT_FDCWD, PK(0), 0, P(1));
    case LX_lstat: return do_stat(AT_FDCWD, PK(0), 0x100, P(1));
    case LX_fstat: return do_stat(I(0), "", 0x1000, P(1));
    case LX_newfstatat: return do_stat(dfd(a[0]), PK(1), a[3], P(2));
    case LX_access: RET(access(PK(0), I(1)));
    case LX_faccessat: case LX_faccessat2: RET(faccessat(dfd(a[0]), PK(1), I(2), id == LX_faccessat2 && (a[3] & 0x200) ? AT_EACCESS : 0));
    case LX_readlink: case LX_readlinkat: {
        const char *p = id == LX_readlink ? PK(0) : PK(1); char *buf = id == LX_readlink ? P(1) : P(2);
        size_t n = id == LX_readlink ? a[2] : a[3];
        if (!strcmp(p, "/proc/self/exe")) { size_t l = strlen(lx_exe); if (l > n) l = n; memcpy(buf, lx_exe, l); return (int64_t)l; }
        RET(id == LX_readlink ? readlink(p, buf, n) : readlinkat(dfd(a[0]), p, buf, n));
    }
    case LX_getcwd: { if (!getcwd(P(0), a[1])) return -lx_errno(errno); return (int64_t)strlen(S(0)) + 1; }
    case LX_chdir: RET(chdir(PK(0)));
    case LX_mkdir: RET(mkdir(S(0), (mode_t)a[1]));
    case LX_mkdirat: RET(mkdirat(dfd(a[0]), S(1), (mode_t)a[2]));
    case LX_rmdir: RET(rmdir(S(0)));
    case LX_unlink: RET(unlink(S(0)));
    case LX_unlinkat: RET(unlinkat(dfd(a[0]), S(1), at_flags(a[2])));
    case LX_rename: RET(rename(S(0), S(1)));
    case LX_renameat: RET(renameat(dfd(a[0]), S(1), dfd(a[2]), S(3)));
    case LX_umask: return umask((mode_t)a[0]);
    case LX_fsync: RET(fsync(I(0)));
    case LX_dup: RET(dup(I(0)));
    case LX_dup2: RET(dup2(I(0), I(1)));
    case LX_dup3: { int r = dup2(I(0), I(1)); if (r >= 0 && (a[2] & 0x80000)) fcntl(r, F_SETFD, FD_CLOEXEC); RET(r); }
    case LX_pipe: case LX_pipe2: {
        int fd[2]; if (pipe(fd) < 0) return -lx_errno(errno);
        uint64_t fl = id == LX_pipe2 ? a[1] : 0;
        for (int k = 0; k < 2; k++) { if (fl & 0x80000) fcntl(fd[k], F_SETFD, FD_CLOEXEC); if (fl & 0x800) fcntl(fd[k], F_SETFL, O_NONBLOCK); }
        memcpy(P(0), fd, 8); return 0;
    }
    case LX_fcntl:
        switch (a[1]) {
        case 0: RET(fcntl(I(0), F_DUPFD, I(2)));
        case 1030: RET(fcntl(I(0), F_DUPFD_CLOEXEC, I(2)));
        case 1: RET(fcntl(I(0), F_GETFD));
        case 2: RET(fcntl(I(0), F_SETFD, I(2) & FD_CLOEXEC));
        case 3: { int f = fcntl(I(0), F_GETFL); if (f < 0) return -lx_errno(errno); return lx_open_flags(f); }
        case 4: RET(fcntl(I(0), F_SETFL, open_flags(a[2] & (0x400 | 0x800))));
        default: return -LX_EINVAL;   /* record locks (5-7, 36-38): the flock layout differs, not converted yet */
        }
    case LX_ioctl:
        if (lx_abi_ppc) return ppc_tty_ioctl(I(0), (uint32_t)a[1], P(2));
        switch (a[1]) {
        default: {   /* the terminal ioctls, every termios field converted both ways (linux/lx_common.c) */
            int h; int64_t r = lxc_tty_ioctl(I(0), (uint32_t)a[1], P(2), &h);
            return h ? r : -LX_ENOTTY;
        }
        }
    case LX_poll: return lx_poll(P(0), (int)a[1], I(2));
    case LX_ppoll: {
        /* poll with a timespec (Qt's event loop waits through ppoll: qt_safe_poll). Its signal mask is not applied, as
           pselect6's is not: a signal for the thread is delivered at its next safepoint either way */
        int64_t ms = -1;
        if (a[2]) { const int64_t *t = P(2); ms = t[0] * 1000 + (t[1] + 999999) / 1000000; }
        return lx_poll(P(0), (int)a[1], ms > 0x7fffffff ? 0x7fffffff : (int)ms);
    }
    case LX_select: case LX_pselect6: {
        /* through poll: Linux's fd_set is the same bits (1024 of them, word order aside: both little-endian arrays);
           pselect6's timeout is a timespec, select's a timeval; pselect6's signal mask is not applied */
        int n = I(0); uint8_t *sets[3] = {P(1), P(2), P(3)}; int64_t ms = -1;
        if (a[4]) { const int64_t *t = P(4); ms = id == LX_select ? t[0] * 1000 + t[1] / 1000 : t[0] * 1000 + t[1] / 1000000; }
        if (n > 1024) n = 1024;
        struct pollfd pf[1024]; int m = 0;
        for (int fd = 0; fd < n; fd++) {
            short ev = 0;
            for (int s = 0; s < 3; s++) if (sets[s] && (sets[s][fd >> 3] >> (fd & 7) & 1)) ev |= s == 0 ? POLLIN : s == 1 ? POLLOUT : POLLPRI;
            if (ev) { pf[m].fd = fd; pf[m].events = ev; pf[m].revents = 0; m++; }
        }
        int64_t r = lx_poll(pf, m, (int)ms);
        if (r < 0) return r;
        for (int s = 0; s < 3; s++) if (sets[s]) memset(sets[s], 0, (size_t)(n + 7) / 8);
        int cnt = 0;
        for (int k = 0; k < m; k++) {
            int fd = pf[k].fd; short re = pf[k].revents;
            if (sets[0] && (re & (POLLIN | POLLHUP | POLLERR))) { sets[0][fd >> 3] |= (uint8_t)(1 << (fd & 7)); cnt++; }
            if (sets[1] && (re & POLLOUT)) { sets[1][fd >> 3] |= (uint8_t)(1 << (fd & 7)); cnt++; }
            if (sets[2] && (re & POLLPRI)) { sets[2][fd >> 3] |= (uint8_t)(1 << (fd & 7)); cnt++; }
        }
        if (id == LX_select && a[4] && ms >= 0) memset(P(4), 0, 16);
        return cnt;
    }
    /* SysV shared memory, for MIT-SHM (the X11 layer reads the segment as plain memory): IPC_PRIVATE segments only */
    case LX_shmget: {
        if (a[0]) return -LX_EINVAL;
        uint64_t sz = (a[1] + 4095) & ~4095ull;
        void *m = mmap(0, sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
        if (m == MAP_FAILED) return -lx_errno(errno);
        for (int k = 0; k < 64; k++) if (!shm_seg[k].addr) { shm_seg[k].addr = m; shm_seg[k].size = sz; return k + 1; }
        munmap(m, sz); return -28;   /* ENOSPC */
    }
    case LX_shmat: { int k = I(0) - 1; if (k < 0 || k >= 64 || !shm_seg[k].addr) return -LX_EINVAL; return (int64_t)(uintptr_t)shm_seg[k].addr; }
    case LX_shmdt: return 0;
    case LX_shmctl: { int k = I(0) - 1; if (k < 0 || k >= 64 || !shm_seg[k].addr) return -LX_EINVAL; return 0; }   /* IPC_RMID: kept until exit */
    case LX_getdents64: {
        int fd = I(0); if (fd < 0 || fd >= 1024) return -LX_EBADF;
        if (!dirs[fd]) { int d = dup(fd); if (d < 0 || !(dirs[fd] = fdopendir(d))) { if (d >= 0) close(d); return -lx_errno(errno); } }
        uint8_t *o = P(1); size_t n = a[2], at = 0;
        for (;;) {
            long pos = telldir(dirs[fd]); errno = 0;
            struct dirent *e = readdir(dirs[fd]);
            if (!e) { if (errno) return -lx_errno(errno); break; }
            size_t nl = strlen(e->d_name), rl = (19 + nl + 1 + 7) & ~(size_t)7;
            if (at + rl > n) { seekdir(dirs[fd], pos); if (!at) return -LX_EINVAL; break; }
            memset(o + at, 0, rl); w64(o + at, e->d_ino); w64(o + at + 8, (uint64_t)telldir(dirs[fd]));
            uint16_t r16 = (uint16_t)rl; memcpy(o + at + 16, &r16, 2); o[at + 18] = e->d_type;   /* DT_* values are the same */
            memcpy(o + at + 19, e->d_name, nl); at += rl;
        }
        return (int64_t)at;
    }

    /* memory */
    case LX_mmap: {
        uint64_t lf = a[3]; int f = 0;
        if (lf & 1) f |= MAP_SHARED; if (lf & 2) f |= MAP_PRIVATE; if (lf & 0x10) f |= MAP_FIXED;
        if (lx_abi_ppc) lf = (lf & ~(uint64_t)0xc0) | ((lf & 0x40) ? 0x4000 : 0);   /* POWER's MAP_NORESERVE is 0x40 */
        if (lf & 0x20) f |= MAP_ANON; if (lf & 0x4000) f |= MAP_NORESERVE;
        int fd = (lf & 0x20) ? -1 : I(4);
        void *hint = P(0);
        /* LuaJIT asks for its code memory near its own code (a hint within its jump range, never MAP_FIXED) and stays in
           its interpreter when it gets none there: the hint is not honoured, so its JIT never starts (DAISY-1.3.md,
           run-time code generators). Other mappings keep their hint. */
        if (hint && !(lf & 0x10) && (lf & 0x20) && luajit_near(a[0])) hint = 0;
        void *p = mmap(hint, a[1], prot(a[2]), f, fd, (off_t)a[5]);
        if (p == MAP_FAILED) return -lx_errno(errno);
        if ((lf & 0x100000) && p != P(0)) { munmap(p, a[1]); return -LX_EEXIST; }   /* MAP_FIXED_NOREPLACE */
        if ((a[2] & 4) && !lx_mod_at((uint64_t)(uintptr_t)p, 1)) lxc_code_note((uint64_t)(uintptr_t)p, a[1], "mmap PROT_EXEC");
        return (int64_t)(uintptr_t)p;
    }
    case LX_munmap: {
        /* Linux pages are 4 KB, Apple silicon's 16 KB: unmap only whole host pages inside the range */
        uint64_t pg = (uint64_t)getpagesize(), lo = (a[0] + pg - 1) & ~(pg - 1), hi = (a[0] + a[1]) & ~(pg - 1);
        if (hi > lo && munmap((void *)(uintptr_t)lo, hi - lo) < 0) return -lx_errno(errno);
        return 0;
    }
    case LX_mprotect: {
        /* executable memory outside every library is run-time code: never executable here, noted so a jump into it is
           named (lx_rt.c no_code) */
        if ((a[2] & 4) && !lx_mod_at(a[0], 1)) lxc_code_note(a[0], a[1], "mprotect PROT_EXEC");
        /* the program's pages are 4 KB and the host's may be 16 KB. Granting write widens to whole host pages (a
           neighbour gains access, never loses it); anything without write takes access away and narrows to them (a
           guard page shrinks; glibc's read-only RELRO, which ends on a 4 KB boundary, stops short of the .data that
           shares its last host page instead of making it read-only) */
        uint64_t pg = (uint64_t)getpagesize(), lo, hi; int p = prot(a[2]);
        if (a[2] & 2) { lo = a[0] & ~(pg - 1); hi = (a[0] + a[1] + pg - 1) & ~(pg - 1); }
        else { lo = (a[0] + pg - 1) & ~(pg - 1); hi = (a[0] + a[1]) & ~(pg - 1); }
        if (hi > lo && mprotect((void *)(uintptr_t)lo, hi - lo, p) < 0) return -lx_errno(errno);
        return 0;
    }
    case LX_madvise: return 0;   /* advice only; MADV_DONTNEED's zero-fill guarantee is not given yet */
    case LX_brk: {
        uint64_t want = a[0];
        if (want >= lx_brk_lo && want <= lx_brk_hi) {
            if (want < lx_brk_cur) memset((void *)(uintptr_t)want, 0, lx_brk_cur - want);   /* grows back zeroed, as on Linux */
            lx_brk_cur = want;
        }
        return (int64_t)lx_brk_cur;
    }

    /* process and threads */
    case LX_exit_group: fflush(0); _exit((int)(a[0] & 0xff));
    case LX_getpid: return getpid();
    /* threads, processes and signals: linux/lx_sig.c */
    case LX_exit: case LX_gettid: case LX_set_tid_address: case LX_clone: case LX_clone3: case LX_fork: case LX_vfork:
    case LX_wait4: case LX_rt_sigaction: case LX_rt_sigprocmask: case LX_sigaltstack: case LX_rt_sigreturn:
    case LX_kill: case LX_tgkill: case LX_alarm: case LX_pause: case LX_rt_sigtimedwait:
        return lx_sig_call(id, a, c);
    case LX_getppid: return getppid();
    case LX_getuid: return getuid();
    case LX_geteuid: return geteuid();
    case LX_getgid: return getgid();
    case LX_getegid: return getegid();
    case LX_set_robust_list: return 0;
    case LX_rseq: return -LX_ENOSYS;   /* glibc runs without restartable sequences when the kernel has none */
    case LX_arch_prctl:
        switch (a[0]) {
        case 0x1002: c->fsbase = a[1]; return 0;                    /* ARCH_SET_FS: the thread pointer fs: reads */
        case 0x1003: memcpy(P(1), &c->fsbase, 8); return 0;          /* ARCH_GET_FS */
        default: return -LX_EINVAL;                                  /* gs: Linux programs do not use it */
        }
    case LX_prctl:
        if (a[0] == 15) { char nm[17] = {0}; strncpy(nm, S(1), 16); pthread_setname_np(nm); return 0; }   /* PR_SET_NAME */
        return -LX_EINVAL;
    case LX_sched_yield: sched_yield(); return 0;
    case LX_sched_getaffinity: {
        int ncpu = 1; size_t l = sizeof ncpu; sysctlbyname("hw.logicalcpu", &ncpu, &l, 0, 0);
        size_t n = a[1] < 128 ? a[1] : 128; if (n < 8) return -LX_EINVAL;
        memset(P(2), 0, n); for (int k = 0; k < ncpu && k < (int)(8 * n); k++) ((uint8_t *)P(2))[k / 8] |= (uint8_t)(1u << (k % 8));
        return (int64_t)n;
    }
    case LX_futex: return futex(a);

    /* sockets (linux/lx_common.c: addresses, options, flags and control messages converted) */
    case LX_socket: return lxc_socket(I(0), I(1), I(2));
    case LX_socketpair: { int sv[2]; int64_t r = lxc_socketpair(I(0), I(1), I(2), sv); if (!r) { w32(P(3), (uint32_t)sv[0]); w32((uint8_t *)P(3) + 4, (uint32_t)sv[1]); } return r; }
    case LX_bind: return lxc_bind(I(0), P(1), (uint32_t)a[2]);
    case LX_connect: return lxc_connect(I(0), P(1), (uint32_t)a[2]);
    case LX_listen: return lxc_listen(I(0), I(1));
    case LX_accept: case LX_accept4: return lxc_accept4(I(0), P(1), P(2), id == LX_accept4 ? I(3) : 0);
    case LX_getsockname: case LX_getpeername: return lxc_getname(I(0), id == LX_getpeername, P(1), P(2));
    case LX_sendto: return lxc_sendto(I(0), P(1), a[2], I(3), P(4), (uint32_t)a[5]);
    case LX_recvfrom: return lxc_recvfrom(I(0), P(1), a[2], I(3), P(4), P(5));
    case LX_sendmsg: case LX_recvmsg: return msg64(I(0), P(1), I(2), id == LX_sendmsg);
    case LX_shutdown: return lxc_shutdown(I(0), I(1));
    case LX_setsockopt: return lxc_setsockopt(I(0), I(1), ppc_sockopt(I(1), I(2)), P(3), (uint32_t)a[4], 0);
    case LX_getsockopt: return lxc_getsockopt(I(0), I(1), ppc_sockopt(I(1), I(2)), P(3), P(4), 0);

    /* another program: its converted twin or the Mac's own, never Linux code as it is (linux/lx_common.c) */
    case LX_execve: return lxc_execve(S(0), P(1), P(2), lx_exe);

    /* timers and timerfd: sigevent, 64-bit: sigval (8), signo, notify, tid */
    case LX_timer_create: {
        int sig = 14, notify = 0, tid = 0; uint64_t val = 0;
        if (a[1]) { const uint8_t *e = P(1); memcpy(&val, e, 8); memcpy(&sig, e + 8, 4); memcpy(&notify, e + 12, 4); memcpy(&tid, e + 16, 4); }
        int64_t k = lxc_timer_create(I(0), notify, sig, tid, val);
        if (k < 0) return k;
        if (!a[1]) { lxc_timer_delete((int)k); k = lxc_timer_create(I(0), 0, 14, 0, (uint64_t)k); }   /* no sigevent: SIGALRM, si_value = the id */
        w32(P(2), (uint32_t)k); return 0;
    }
    case LX_timer_settime: case LX_timerfd_settime: {
        struct timespec iv, v, oiv, ov; get_its(P(2), &iv, &v);
        int64_t r = id == LX_timerfd_settime ? lxc_timerfd_settime(I(0), I(1), &v, &iv, &ov, &oiv) : lxc_timer_settime(I(0), I(1), &v, &iv, &ov, &oiv);
        if (!r) put_its(P(3), &oiv, &ov);
        return r;
    }
    case LX_timer_gettime: case LX_timerfd_gettime: {
        struct timespec iv, v;
        int64_t r = id == LX_timerfd_gettime ? lxc_timerfd_gettime(I(0), &v, &iv) : lxc_timer_gettime(I(0), &v, &iv);
        if (!r) put_its(P(1), &iv, &v);
        return r;
    }
    case LX_timer_getoverrun: return lxc_timer_getoverrun(I(0));
    case LX_timer_delete: return lxc_timer_delete(I(0));
    case LX_timerfd_create: return lxc_timerfd_create(I(0), I(1));
    case LX_getrlimit: case LX_prlimit64: {
        int r = rlim_res(id == LX_getrlimit ? a[0] : a[1]); uint64_t *nw = id == LX_prlimit64 ? P(2) : 0, *old = id == LX_getrlimit ? P(1) : P(3);
        if (r < 0) return -LX_EINVAL;
        if (id == LX_prlimit64 && a[0] && a[0] != (uint64_t)getpid()) return -LX_EPERM;
        struct rlimit rl; if (getrlimit(r, &rl) < 0) return -lx_errno(errno);
        if (r == RLIMIT_STACK) rl.rlim_cur = rl.rlim_max = lx_stack_size;   /* the program's stack is ours, not the Mac thread's */
        if (old) { old[0] = lx_rlim(rl.rlim_cur); old[1] = lx_rlim(rl.rlim_max); }
        if (nw && r != RLIMIT_STACK) { struct rlimit n2 = {mac_rlim(nw[0]), mac_rlim(nw[1])}; if (setrlimit(r, &n2) < 0) return -lx_errno(errno); }
        return 0;
    }

    /* time */
    case LX_clock_gettime: case LX_clock_getres: {
        int k = clock_id(a[0]); if (k < 0) return -LX_EINVAL;
        struct timespec t; if ((id == LX_clock_gettime ? clock_gettime(k, &t) : clock_getres(k, &t)) < 0) return -lx_errno(errno);
        if (a[1]) { int64_t v[2] = {t.tv_sec, t.tv_nsec}; memcpy(P(1), v, 16); }
        return 0;
    }
    case LX_gettimeofday: { struct timeval t; gettimeofday(&t, 0); if (a[0]) { int64_t v[2] = {t.tv_sec, t.tv_usec}; memcpy(P(0), v, 16); } return 0; }
    case LX_time: { int64_t t = time(0); if (a[0]) memcpy(P(0), &t, 8); return t; }
    case LX_nanosleep: case LX_clock_nanosleep: {
        const int64_t *q = id == LX_nanosleep ? P(0) : P(2);
        struct timespec t = {q[0], q[1]}, rem;
        if (id == LX_clock_nanosleep && (a[1] & 1)) {   /* TIMER_ABSTIME */
            int k = clock_id(a[0]); struct timespec now; clock_gettime(k < 0 ? CLOCK_REALTIME : k, &now);
            int64_t ns = (t.tv_sec - now.tv_sec) * 1000000000ll + (t.tv_nsec - now.tv_nsec); if (ns <= 0) return 0;
            t.tv_sec = ns / 1000000000; t.tv_nsec = ns % 1000000000;
        }
        if (nanosleep(&t, &rem) < 0) { if (errno == EINTR && (id == LX_nanosleep ? a[1] : a[3])) { int64_t v[2] = {rem.tv_sec, rem.tv_nsec}; memcpy(id == LX_nanosleep ? P(1) : P(3), v, 16); } return -lx_errno(errno); }
        return 0;
    }

    /* the system */
    case LX_uname: {   /* six fields of 65 bytes; a Linux program asks which kernel it is on, so it is told Linux */
        char *o = P(0); memset(o, 0, 6 * 65);
        strcpy(o, "Linux"); gethostname(o + 65, 64); strcpy(o + 130, "6.8.0"); strcpy(o + 195, "#1 SMP"); strcpy(o + 260, lx_abi_a64 ? "aarch64" : lx_abi_rv ? "riscv64" : lx_abi_ppc ? "ppc64le" : lx_abi_mips ? "mips64" : "x86_64");
        return 0;
    }
    case LX_sysinfo: {
        uint8_t *o = P(0); memset(o, 0, 112);
        struct timeval bt; size_t l = sizeof bt; int mib[2] = {CTL_KERN, KERN_BOOTTIME};
        uint64_t up = sysctl(mib, 2, &bt, &l, 0, 0) == 0 ? (uint64_t)(time(0) - bt.tv_sec) : 0;
        uint64_t mem = 0; l = sizeof mem; sysctlbyname("hw.memsize", &mem, &l, 0, 0);
        w64(o, up); w64(o + 32, mem); w64(o + 40, mem / 2); w32(o + 104, 1); o[80] = 1;
        return 0;
    }
    case LX_getrandom: arc4random_buf(P(0), a[1]); return (int64_t)a[1];
    /* files: what GLib, GIO and GTK ask beyond the above (mousepad's closure, docs/LINUX.md 5b) */
    case LX_statx: return do_statx(dfd(a[0]), PK(1), a[2], P(4));
    case LX_statfs: { struct statfs s; if (statfs(PK(0), &s) < 0) return -lx_errno(errno); return put_statfs(P(1), &s); }
    case LX_fstatfs: { struct statfs s; if (fstatfs(I(0), &s) < 0) return -lx_errno(errno); return put_statfs(P(1), &s); }
    case LX_ftruncate: RET(ftruncate(I(0), (off_t)a[1]));
    case LX_truncate: RET(truncate(PK(0), (off_t)a[1]));
    case LX_fchmod: RET(fchmod(I(0), (mode_t)a[1]));
    case LX_chmod: RET(chmod(PK(0), (mode_t)a[1]));
    case LX_fchmodat: RET(fchmodat(dfd(a[0]), PK(1), (mode_t)a[2], 0));
    case LX_fchown: RET(fchown(I(0), (uid_t)a[1], (gid_t)a[2]));
    case LX_chown: RET(chown(PK(0), (uid_t)a[1], (gid_t)a[2]));
    case LX_lchown: RET(lchown(PK(0), (uid_t)a[1], (gid_t)a[2]));
    case LX_fchownat: RET(fchownat(dfd(a[0]), PK(1), (uid_t)a[2], (gid_t)a[3], at_flags(a[4])));
    case LX_fdatasync: RET(fsync(I(0)));
    case LX_sync: sync(); return 0;
    case LX_syncfs: sync(); return 0;
    case LX_link: RET(link(PK(0), S(1)));
    case LX_linkat: RET(linkat(dfd(a[0]), PK(1), dfd(a[2]), S(3), (a[4] & 0x400) ? AT_SYMLINK_FOLLOW : 0));
    case LX_symlink: RET(symlink(S(0), S(1)));                  /* the target is the link's text: never mapped */
    case LX_symlinkat: RET(symlinkat(S(0), dfd(a[1]), S(2)));
    case LX_utimensat: return do_utimensat(dfd(a[0]), a[1] ? PK(1) : 0, P(2), a[3]);
    case LX_renameat2: {   /* RENAME_NOREPLACE (1): renameatx_np's RENAME_EXCL; RENAME_EXCHANGE (2): RENAME_SWAP */
        if (a[4] & ~3ull) return -22;
        unsigned fl = (a[4] & 1 ? RENAME_EXCL : 0) | (a[4] & 2 ? RENAME_SWAP : 0);
        RET(renameatx_np(dfd(a[0]), PK(1), dfd(a[2]), S(3), fl));
    }
    case LX_flock: RET(flock(I(0), I(1)));
    case LX_fchdir: RET(fchdir(I(0)));
    case LX_sendfile: {   /* in to out by read and write (from *offset when given, which moves on; else from in's position) */
        int64_t *off = P(2); size_t left = a[3], done = 0; char b[65536];
        while (left) {
            size_t c = left < sizeof b ? left : sizeof b;
            ssize_t r = off ? pread(I(1), b, c, (off_t)*off) : read(I(1), b, c);
            if (r < 0) { if (done) break; return -lx_errno(errno); }
            if (!r) break;
            ssize_t w = write(I(0), b, (size_t)r);
            if (w < 0) { if (done) break; return -lx_errno(errno); }
            done += (size_t)w; left -= (size_t)w; if (off) *off += w;
            if (w < r) { if (!off) lseek(I(1), (off_t)(w - r), SEEK_CUR); break; }
        }
        return (int64_t)done;
    }                       /* LOCK_SH/EX/NB/UN are the same numbers */
    case LX_fadvise64: return 0;                                 /* advice only */
    case LX_fallocate: return -95;                               /* EOPNOTSUPP: glibc's posix_fallocate then writes the blocks itself */
    case LX_setxattr: return xr(setxattr(PK(0), S(1), P(2), a[3], 0, xattr_flags(a[4])));
    case LX_lsetxattr: return xr(setxattr(PK(0), S(1), P(2), a[3], 0, xattr_flags(a[4]) | XATTR_NOFOLLOW));
    case LX_fsetxattr: return xr(fsetxattr(I(0), S(1), P(2), a[3], 0, xattr_flags(a[4])));
    case LX_getxattr: return xr(getxattr(PK(0), S(1), P(2), a[3], 0, 0));
    case LX_lgetxattr: return xr(getxattr(PK(0), S(1), P(2), a[3], 0, XATTR_NOFOLLOW));
    case LX_fgetxattr: return xr(fgetxattr(I(0), S(1), P(2), a[3], 0, 0));
    case LX_listxattr: return xr(listxattr(PK(0), P(1), a[2], 0));   /* NUL-separated names, as Linux has them */
    case LX_llistxattr: return xr(listxattr(PK(0), P(1), a[2], XATTR_NOFOLLOW));
    case LX_flistxattr: return xr(flistxattr(I(0), P(1), a[2], 0));
    case LX_removexattr: return xr(removexattr(PK(0), S(1), 0));
    case LX_lremovexattr: return xr(removexattr(PK(0), S(1), XATTR_NOFOLLOW));
    case LX_fremovexattr: return xr(fremovexattr(I(0), S(1), 0));
    case LX_memfd_create: {   /* an unlinked file in the temporary folder: it truncates, maps and reads back as memfd does */
        char t[PATH_MAX]; const char *d = getenv("TMPDIR"); snprintf(t, sizeof t, "%s/lx-memfd.XXXXXX", d && *d ? d : "/tmp");
        int fd = mkstemp(t); if (fd < 0) return -lx_errno(errno);
        unlink(t); if (a[1] & 1) fcntl(fd, F_SETFD, FD_CLOEXEC);  /* MFD_CLOEXEC */
        return fd;
    }
    /* descriptors: eventfd, epoll */
    case LX_eventfd: return lxc_eventfd_create(a[0], 0);
    case LX_eventfd2: return lxc_eventfd_create(a[0], I(1));
    case LX_epoll_create: case LX_epoll_create1: {
        int k = kqueue(); if (k < 0) return -lx_errno(errno);
        if (id == LX_epoll_create1 && (a[0] & 0x80000)) fcntl(k, F_SETFD, FD_CLOEXEC);   /* EPOLL_CLOEXEC */
        return k;
    }
    case LX_epoll_ctl: return ep_ctl(I(0), I(1), I(2), P(3));
    case LX_epoll_wait: case LX_epoll_pwait: return ep_wait_ms(I(0), P(1), I(2), I(3));   /* pwait's signal mask: not applied */
    case LX_epoll_pwait2: {
        const int64_t *t = P(3); struct timespec ts; if (t) { ts.tv_sec = t[0]; ts.tv_nsec = t[1]; }
        return ep_wait(I(0), P(1), I(2), t ? &ts : 0);
    }
    /* identity, processes, scheduling */
    case LX_getresuid: { uint32_t *o0 = P(0), *o1 = P(1), *o2 = P(2); if (o0) *o0 = getuid(); if (o1) *o1 = geteuid(); if (o2) *o2 = geteuid(); return 0; }
    case LX_getresgid: { uint32_t *o0 = P(0), *o1 = P(1), *o2 = P(2); if (o0) *o0 = getgid(); if (o1) *o1 = getegid(); if (o2) *o2 = getegid(); return 0; }
    case LX_getgroups: RET(getgroups(I(0), P(1)));             /* gid_t is 32 bits on both */
    case LX_setsid: RET(setsid());
    case LX_getpgid: RET(getpgid(I(0)));
    case LX_setpgid: RET(setpgid(I(0), I(1)));
    case LX_getsid: RET(getsid(I(0)));
    case LX_getcpu: { uint32_t *cpu = P(0), *node = P(1); if (cpu) *cpu = 0; if (node) *node = 0; return 0; }
    case LX_getrusage: RET(getrusage(I(0) == 1 ? RUSAGE_SELF : I(0), P(1)));   /* struct rusage: the same layout; THREAD: the process */
    case LX_times: { struct tms *t = P(0); clock_t c = times(t); RET(c); }
    case LX_getpriority: { errno = 0; int v = getpriority(I(0), (id_t)a[1]); if (v == -1 && errno) return -lx_errno(errno); return 20 - v; }   /* the kernel's 20 - nice */
    case LX_setpriority: RET(setpriority(I(0), (id_t)a[1], I(2)));
    case LX_sched_getscheduler: return 0;                        /* SCHED_OTHER */
    case LX_sched_getparam: if (P(1)) *(int32_t *)P(1) = 0; return 0;
    case LX_sched_setscheduler: return a[1] == 0 ? 0 : -1;       /* SCHED_OTHER only (EPERM otherwise) */
    case LX_mlock: case LX_munlock: return 0;
    case LX_getitimer: RET(getitimer(I(0), P(1)));              /* struct itimerval: two timevals on both */
    case LX_setitimer: RET(setitimer(I(0), P(1), P(2)));
    /* not on a Mac, and each caller has a way without it: answered ENOSYS without the "not in the layer" line. GLib's
       file monitor falls back to polling without inotify (g_inotify_file_monitor_is_supported); GLib's spawn closes
       descriptors itself without close_range; its child watch takes waitpid without pidfd_open; GLib's file copy reads
       and writes without copy_file_range; GLib's unix signals use a pipe, not signalfd */
    case LX_inotify_init: case LX_inotify_init1: case LX_inotify_add_watch: case LX_inotify_rm_watch:
    case LX_close_range: case LX_copy_file_range: case LX_pidfd_open: case LX_signalfd: case LX_signalfd4: case LX_capget:
        return -LX_ENOSYS;
    case LX_splice: return -22;                                  /* EINVAL, as Linux says for a descriptor splice cannot take: GLib copies by read/write */
    default: return -LX_ENOSYS;
    }
}

/* calls answered ENOSYS on purpose (each caller has another way): no "not in the Linux layer" line for them */
int lx_quiet_enosys(int id) {
    switch (id) {
    case LX_rseq: case LX_inotify_init: case LX_inotify_init1: case LX_inotify_add_watch: case LX_inotify_rm_watch:
    case LX_close_range: case LX_copy_file_range: case LX_pidfd_open: case LX_signalfd: case LX_signalfd4: case LX_capget: return 1;
    default: return 0;
    }
}
/* the calls Linux restarts after a SA_RESTART handler when a signal cut them short (EINTR) */
static int restartable(int id) {
    switch (id) {
    case LX_read: case LX_write: case LX_readv: case LX_writev: case LX_pread64: case LX_pwrite64: case LX_open:
    case LX_openat: case LX_wait4: case LX_futex: case LX_ioctl: case LX_fcntl: return 1;
    default: return 0;
    }
}

int lx_syscall(cpu_t *c, uint64_t next) {
    uint64_t nr = c->r[0];
    if (nr - LX_BRIDGE_NR < 0x10000) {
        /* a bridged library's stub (mov eax, LX_BRIDGE_NR + id; syscall; ret): the Mac's own function; rcx and r11
           are caller-saved in the SysV ABI, so the instruction's clobbering them changes nothing for the caller */
        lx_self->sys_next = next;
        c->r[0] = (uint64_t)lx_bridge(c, (uint32_t)(nr - LX_BRIDGE_NR)); c->r[1] = next; c->r[11] = 0x246;
        return 0;
    }
    const uint64_t a[6] = {c->r[7], c->r[6], c->r[2], c->r[10], c->r[8], c->r[9]};
    int id = nr < LX_X64_COUNT ? lx_x64_ids[nr] : -1;
    lx_thread *t = lx_self;
    t->sys_next = next;
    int64_t r = id >= 0 ? lx_sys(id, a, c) : -LX_ENOSYS;
    if (id == LX_rt_sigreturn) {
        /* every register came back from the frame (rax, rcx and r11 too); go on where it says, unless a signal it
           unblocked is waiting */
        lx_deliver(c, t, c->eip, -1);
        return 1;
    }
    if (r == -LX_ENOSYS && !lx_quiet_enosys(id)) {
        static uint8_t told[1024];
        if (nr < 1024 && !told[nr]) {
            told[nr] = 1;
            fprintf(stderr, "linux: system call %s (%llu) is not in the Linux layer yet\n", id >= 0 ? lx_names[id] : "?", (unsigned long long)nr);
        }
    }
    c->r[0] = (uint64_t)r;
    c->r[1] = next;     /* rcx: the return address, as the instruction leaves it */
    c->r[11] = 0x246;   /* r11: the flags */
    /* a signal sent to this thread (kill or tgkill to itself, or one that arrived during the call) is taken now,
       before the program sees the result, as Linux does on the way back to user space */
    if (__atomic_load_n(&t->pending, __ATOMIC_SEQ_CST) & ~t->mask)
        return lx_deliver(c, t, next, r == -4 && restartable(id) ? (int64_t)nr : -1);
    return 0;
}
