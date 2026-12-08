/* Linux i386 system calls on macOS (linux/lx32.h, docs/LINUX.md 8b).

   The program calls with int 0x80: eax the number (linux/lx32_sysnr.h, generated from tools/elf2mac.py's
   I386_SYSCALLS), ebx ecx edx esi edi ebp the arguments, eax the result (a negative errno). Pointers are guest
   addresses in the 4 GB window; structures are the i386 layouts (32-bit longs and pointers, 64-bit file offsets split
   into two registers, stat64, the old 32-bit timespec beside the *_time64 calls glibc 2.34+ tries first). Each call is
   done with the macOS function of the same meaning. A call with no case answers -ENOSYS and is named once on stderr,
   so a program that needs it says so instead of failing somewhere later. Threads and signals: lx32_sig.c. */
#include "lx32.h"
#include "lx32_sysnr.h"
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
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <os/os_sync_wait_on_address.h>

enum { LX_EPERM = 1, LX_ENOENT = 2, LX_EBADF = 9, LX_EAGAIN = 11, LX_ENOMEM = 12, LX_EFAULT = 14, LX_EEXIST = 17,
       LX_EINVAL = 22, LX_ENOTTY = 25, LX_ERANGE = 34, LX_ENOSYS = 38, LX_EOPNOTSUPP = 95, LX_ETIMEDOUT = 110 };
#define LX_AT_FDCWD (-100)

/* ---------------------------------------------------------------- errno (the same table as linux/lx_sys.c) */
int lx32_errno(int e) {
    if (e > 0 && e <= 34) return e;   /* 1-34 are the same on both systems; past that they were numbered separately */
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
    default: return 22;
    }
}
#define RET(x) do { int64_t r_ = (int64_t)(x); return r_ < 0 ? -(int64_t)lx32_errno(errno) : r_; } while (0)
#define P(k) ((void *)G2H(a[k]))
#define PN(k) (a[k] ? (void *)G2H(a[k]) : (void *)0)   /* an optional pointer: guest 0 stays NULL */
#define S(k) ((const char *)G2H(a[k]))
#define I(k) ((int)a[k])
#define OFF64(lo, hi) ((int64_t)((uint64_t)(lo) | (uint64_t)(hi) << 32))
static inline void w16(uint8_t *o, uint16_t v) { memcpy(o, &v, 2); }
static inline void w32(uint8_t *o, uint32_t v) { memcpy(o, &v, 4); }
static inline void w64(uint8_t *o, uint64_t v) { memcpy(o, &v, 8); }
static inline uint32_t r32(const uint8_t *o) { uint32_t v; memcpy(&v, o, 4); return v; }
static inline int64_t r64(const uint8_t *o) { int64_t v; memcpy(&v, o, 8); return v; }

static int dfd(uint32_t v) { return (int)v == LX_AT_FDCWD ? AT_FDCWD : (int)v; }
static int open_flags(uint32_t l) {
    int f = (int)(l & 3);
    if (l & 0x40) f |= O_CREAT;      if (l & 0x80) f |= O_EXCL;      if (l & 0x100) f |= O_NOCTTY;
    if (l & 0x200) f |= O_TRUNC;     if (l & 0x400) f |= O_APPEND;   if (l & 0x800) f |= O_NONBLOCK;
    if (l & 0x1000) f |= O_DSYNC;    if (l & 0x10000) f |= O_DIRECTORY; if (l & 0x20000) f |= O_NOFOLLOW;
    if (l & 0x80000) f |= O_CLOEXEC; if (l & 0x101000) f |= O_SYNC;
    return f;   /* O_LARGEFILE (0x8000, which i386 glibc always sets) means nothing here: offsets are 64-bit already */
}
static uint32_t lx_open_flags(int f) {
    uint32_t l = (uint32_t)(f & 3) | 0x8000;
    if (f & O_APPEND) l |= 0x400; if (f & O_NONBLOCK) l |= 0x800; if (f & O_DSYNC) l |= 0x1000;
    return l;
}
static int at_flags(uint32_t l) {
    int f = 0;
    if (l & 0x100) f |= AT_SYMLINK_NOFOLLOW; if (l & 0x200) f |= AT_REMOVEDIR; if (l & 0x400) f |= AT_SYMLINK_FOLLOW;
    return f;
}

/* ---------------------------------------------------------------- structures */
/* struct stat64, i386: 96 bytes, 64-bit fields at 4-byte alignment (st_size at 44) */
static void put_stat64(uint8_t *o, const struct stat *s) {
    memset(o, 0, 96);
    w64(o + 0, (uint64_t)s->st_dev); w32(o + 12, (uint32_t)s->st_ino); w32(o + 16, s->st_mode); w32(o + 20, s->st_nlink);
    w32(o + 24, s->st_uid); w32(o + 28, s->st_gid); w64(o + 32, (uint64_t)s->st_rdev); w64(o + 44, (uint64_t)s->st_size);
    w32(o + 52, (uint32_t)s->st_blksize); w64(o + 56, (uint64_t)s->st_blocks);
    w32(o + 64, (uint32_t)s->st_atimespec.tv_sec); w32(o + 68, (uint32_t)s->st_atimespec.tv_nsec);
    w32(o + 72, (uint32_t)s->st_mtimespec.tv_sec); w32(o + 76, (uint32_t)s->st_mtimespec.tv_nsec);
    w32(o + 80, (uint32_t)s->st_ctimespec.tv_sec); w32(o + 84, (uint32_t)s->st_ctimespec.tv_nsec);
    w64(o + 88, s->st_ino);
}
/* struct statx: the same on every architecture, 256 bytes (glibc 2.33+ on i386 stats with it first) */
static void put_statx(uint8_t *o, const struct stat *s) {
    memset(o, 0, 256);
    w32(o + 0, 0x7ff); w32(o + 4, (uint32_t)s->st_blksize); w32(o + 16, s->st_nlink); w32(o + 20, s->st_uid);
    w32(o + 24, s->st_gid); w16(o + 28, (uint16_t)s->st_mode); w64(o + 32, s->st_ino); w64(o + 40, (uint64_t)s->st_size);
    w64(o + 48, (uint64_t)s->st_blocks);
    const struct timespec *t[4] = {&s->st_atimespec, &s->st_birthtimespec, &s->st_ctimespec, &s->st_mtimespec};
    for (int k = 0; k < 4; k++) { w64(o + 64 + 16 * k, (uint64_t)t[k]->tv_sec); w32(o + 72 + 16 * k, (uint32_t)t[k]->tv_nsec); }
    w32(o + 128, (uint32_t)major(s->st_rdev)); w32(o + 132, (uint32_t)minor(s->st_rdev));
    w32(o + 136, (uint32_t)major(s->st_dev)); w32(o + 140, (uint32_t)minor(s->st_dev));
}
static int64_t do_stat(int fd, const char *path, uint32_t lflags, uint8_t *out, int statx) {
    struct stat s; int r;
    if ((lflags & 0x1000) && (!path || !*path)) r = fstat(fd, &s);   /* AT_EMPTY_PATH: the descriptor itself */
    else r = fstatat(fd, path, &s, at_flags(lflags));
    if (r < 0) return -lx32_errno(errno);
    if (statx) put_statx(out, &s); else put_stat64(out, &s);
    return 0;
}
/* a timespec the program passed: the old 32-bit one, or a *_time64 call's 64-bit one */
static int get_ts(uint32_t ga, int t64, struct timespec *ts) {
    if (!ga) return 0;
    const uint8_t *p = G2H(ga);
    if (t64) { ts->tv_sec = (time_t)r64(p); ts->tv_nsec = (long)(int32_t)r32(p + 8); }
    else { ts->tv_sec = (int32_t)r32(p); ts->tv_nsec = (int32_t)r32(p + 4); }
    return 1;
}
static void put_ts(uint32_t ga, int t64, const struct timespec *ts) {
    if (!ga) return;
    uint8_t *p = G2H(ga);
    if (t64) { w64(p, (uint64_t)ts->tv_sec); w64(p + 8, (uint64_t)ts->tv_nsec); }
    else { w32(p, (uint32_t)ts->tv_sec); w32(p + 4, (uint32_t)ts->tv_nsec); }
}
static int clock_id(uint32_t l) {
    switch (l) {
    case 0: return CLOCK_REALTIME; case 1: case 4: case 7: return CLOCK_MONOTONIC;   /* MONOTONIC, _RAW, BOOTTIME */
    case 2: return CLOCK_PROCESS_CPUTIME_ID; case 3: return CLOCK_THREAD_CPUTIME_ID;
    case 5: return CLOCK_REALTIME; case 6: return CLOCK_MONOTONIC;                    /* the _COARSE twins */
    default: return -1;
    }
}
/* iovec, i386: {base, len} of 32 bits each */
static int iov(uint32_t ga, int n, struct iovec *v) {
    if (n < 0 || n > 1024) return -LX_EINVAL;
    const uint8_t *p = G2H(ga);
    for (int k = 0; k < n; k++) { v[k].iov_base = G2H(r32(p + 8 * k)); v[k].iov_len = r32(p + 8 * k + 4); }
    return n;
}
static int rlim_res(uint32_t l) {
    static const int m[] = {RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK, RLIMIT_CORE, RLIMIT_RSS, RLIMIT_NPROC, RLIMIT_NOFILE, RLIMIT_MEMLOCK, RLIMIT_AS};
    return l < sizeof m / sizeof *m ? m[l] : -1;
}

/* /proc files a program reads for facts about the machine (as linux/lx_sys.c), made fresh on each open */
static int special(const char *p) {
    char *s = NULL; size_t n = 0; FILE *f;
    int ncpu = 1; size_t l = sizeof ncpu; sysctlbyname("hw.logicalcpu", &ncpu, &l, 0, 0);
    uint64_t mem = 0; l = sizeof mem; sysctlbyname("hw.memsize", &mem, &l, 0, 0);
    if (!strcmp(p, "/proc/self/exe")) return open(lx32_exe, O_RDONLY | O_CLOEXEC);
    if (!strcmp(p, "/proc/cpuinfo")) {
        f = open_memstream(&s, &n);
        for (int k = 0; k < ncpu; k++)
            fprintf(f, "processor\t: %d\nvendor_id\t: GenuineIntel\nmodel name\t: i686 (lifted)\ncpu MHz\t\t: 3000.000\n"
                       "cpu cores\t: %d\nflags\t\t: fpu tsc cx8 cmov mmx fxsr sse sse2 pni ssse3 sse4_1 popcnt\n\n", k, ncpu);
    } else if (!strcmp(p, "/proc/meminfo")) {
        f = open_memstream(&s, &n);
        fprintf(f, "MemTotal:       %llu kB\nMemFree:        %llu kB\nMemAvailable:   %llu kB\n",
                (unsigned long long)(mem >> 10), (unsigned long long)(mem >> 11), (unsigned long long)(mem >> 11));
    } else if (!strcmp(p, "/sys/devices/system/cpu/online") || !strcmp(p, "/sys/devices/system/cpu/possible")) {
        f = open_memstream(&s, &n); fprintf(f, "0-%d\n", ncpu - 1);
    } else return -2;
    fclose(f);
    char tmp[1100]; const char *td = getenv("TMPDIR");
    snprintf(tmp, sizeof tmp, "%s/lxprocXXXXXX", td && *td ? td : "/tmp");
    int fd = mkstemp(tmp);
    if (fd >= 0) { unlink(tmp); if (write(fd, s, n) != (ssize_t)n) { close(fd); fd = -1; } else lseek(fd, 0, SEEK_SET); }
    free(s); return fd;
}
static DIR *dirs[1024];

/* ---------------------------------------------------------------- futex */
int64_t lx32_futex(uint32_t uaddr, int op, uint32_t val, int64_t ns, int absolute, uint32_t uaddr2, uint32_t val3) {
    uint32_t *addr = G2H(uaddr);
    int cmd = op & 127;   /* FUTEX_PRIVATE_FLAG (128) and FUTEX_CLOCK_REALTIME (256): every waiter here is in-process */
    if (cmd == 0 || cmd == 9) {   /* WAIT, WAIT_BITSET (an absolute time) */
        if (__atomic_load_n(addr, __ATOMIC_SEQ_CST) != val) return -LX_EAGAIN;
        int r;
        if (ns >= 0) {
            if (absolute || cmd == 9) {
                struct timespec now; clock_gettime((op & 256) ? CLOCK_REALTIME : CLOCK_MONOTONIC, &now);
                int64_t t = (int64_t)now.tv_sec * 1000000000ll + now.tv_nsec;
                ns = ns > t ? ns - t : 0;
                if (!ns) return -LX_ETIMEDOUT;
            }
            r = os_sync_wait_on_address_with_timeout(addr, val, 4, OS_SYNC_WAIT_ON_ADDRESS_NONE, OS_CLOCK_MACH_ABSOLUTE_TIME, (uint64_t)ns);
        } else r = os_sync_wait_on_address(addr, val, 4, OS_SYNC_WAIT_ON_ADDRESS_NONE);
        if (r < 0) return errno == ETIMEDOUT ? -LX_ETIMEDOUT : errno == EINTR ? -4 : 0;
        return 0;
    }
    if (cmd == 1 || cmd == 10) {   /* WAKE, WAKE_BITSET: how many were woken */
        int64_t k = 0;
        while (k < (int64_t)val && os_sync_wake_by_address_any(addr, 4, OS_SYNC_WAKE_BY_ADDRESS_NONE) == 0) k++;
        return k;
    }
    if (cmd == 3 || cmd == 4) {    /* REQUEUE, CMP_REQUEUE: waking every waiter is allowed (a waiter rechecks its condition) */
        if (cmd == 4 && __atomic_load_n(addr, __ATOMIC_SEQ_CST) != val3) return -LX_EAGAIN;
        os_sync_wake_by_address_all(addr, 4, OS_SYNC_WAKE_BY_ADDRESS_NONE);
        return 1;
    }
    if (cmd == 5) {                /* WAKE_OP: *uaddr2 = op(*uaddr2, arg); wake uaddr; wake uaddr2 if cmp(old, cmparg) */
        uint32_t *a2 = G2H(uaddr2), o = (val3 >> 28) & 7, c = (val3 >> 24) & 15, arg = (val3 >> 12) & 0xfff, ca = val3 & 0xfff;
        if (val3 >> 31) arg = 1u << (arg & 31);
        uint32_t old = __atomic_load_n(a2, __ATOMIC_SEQ_CST), nw;
        do {
            nw = o == 0 ? arg : o == 1 ? old + arg : o == 2 ? (old | arg) : o == 3 ? (old & ~arg) : (old ^ arg);
        } while (!__atomic_compare_exchange_n(a2, &old, nw, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST));
        int64_t k = lx32_futex(uaddr, 1, val, -1, 0, 0, 0);
        int yes = c == 0 ? old == ca : c == 1 ? old != ca : c == 2 ? (int32_t)old < (int32_t)ca : c == 3 ? (int32_t)old <= (int32_t)ca
                : c == 4 ? (int32_t)old > (int32_t)ca : (int32_t)old >= (int32_t)ca;
        if (yes) k += lx32_futex(uaddr2, 1, 0x7fffffff, -1, 0, 0, 0);
        return k;
    }
    return -LX_ENOSYS;
}

/* ---------------------------------------------------------------- a glibc set's libraries (as linux/lx_sys.c vcall) */
/* ld.so maps each library itself: open, read the ELF header, stat, mmap the whole span, mmap each later segment
   MAP_FIXED from the file, zero the bss, mprotect, close. Lifted code exists only at the address the build placed the
   library at, so the layer answers that protocol for the build set's libraries: the open gives a descriptor whose reads
   come from the file embedded in the program, the first mmap of it returns the placed address, file mappings copy the
   file's bytes into place, anonymous fixed ones zero, and mprotect/munmap inside a placed module change nothing. */
static const lx32_mod *vmod[1024];
static uint64_t vpos[1024];
static const lx32_mod *vpend;
static struct { uint32_t lo, hi; } vslack[64]; static int nvslack;
static const lx32_mod *mod_at(uint32_t a, uint32_t len) {
    for (uint32_t k = 0; k < lx32_img.nmod; k++)
        if (lx32_img.mods[k].bytes && a >= lx32_img.mods[k].lo && (uint64_t)a + len <= lx32_img.mods[k].hi) return &lx32_img.mods[k];
    return 0;
}
static int in_slack(uint32_t a, uint32_t len) {
    for (int k = 0; k < nvslack; k++) if (a >= vslack[k].lo && (uint64_t)a + len <= vslack[k].hi) return 1;
    return 0;
}
static int vfd(uint32_t fd) { return fd < 1024 && vmod[fd]; }
static int lib_path(const char *p) {
    const char *b = strrchr(p, '/'); b = b ? b + 1 : p;
    return strstr(b, ".so") && (!strncmp(p, "/lib", 4) || !strncmp(p, "/usr/lib", 8) || !strncmp(p, "/usr/local/lib", 14));
}
static int64_t vopen(const char *p) {
    const char *b = strrchr(p, '/'); b = b ? b + 1 : p;
    for (uint32_t k = 0; k < lx32_img.nmod; k++) {
        const lx32_mod *m = &lx32_img.mods[k];
        if (!m->bytes || (strcmp(b, m->soname) && strcmp(b, m->file))) continue;
        int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -lx32_errno(errno);
        if (fd >= 1024) { close(fd); return -24; }
        vmod[fd] = m; vpos[fd] = 0; vpend = m; return fd;
    }
    return lx32_img.ldso_base && lib_path(p) ? -LX_ENOENT : -2;   /* outside the build set: no lifted code, so missing */
}
static int64_t vread(int fd, void *buf, uint32_t n, uint64_t at) {
    const lx32_mod *m = vmod[fd];
    if (at >= m->size) return 0;
    if (n > m->size - at) n = (uint32_t)(m->size - at);
    memcpy(buf, m->bytes + at, n); return n;
}
static void vstat(const lx32_mod *m, struct stat *st) {
    memset(st, 0, sizeof *st);
    st->st_dev = 0x4c58; st->st_ino = (ino_t)(m - lx32_img.mods) + 1; st->st_nlink = 1;   /* ld.so tells files apart by these */
    st->st_mode = S_IFREG | 0644; st->st_size = m->size; st->st_blksize = 4096; st->st_blocks = (m->size + 511) / 512;
}
/* 1: the call was a build-set library's (r is its result) */
static int vcall(uint32_t nr, const uint32_t *a, int64_t *r) {
    int fd = (int)a[0];
    switch (nr) {
    case LX32_open: case LX32_openat: {
        int64_t v = vopen(nr == LX32_openat ? S(1) : S(0));
        if (v == -2) return 0;
        *r = v; return 1;
    }
    case LX32_read: if (!vfd(a[0])) return 0; *r = vread(fd, P(1), a[2], vpos[fd]); if (*r > 0) vpos[fd] += (uint64_t)*r; return 1;
    case LX32_pread64: if (!vfd(a[0])) return 0; *r = vread(fd, P(1), a[2], (uint64_t)OFF64(a[3], a[4])); return 1;
    case LX32_lseek: case LX32__llseek: {
        if (!vfd(a[0])) return 0;
        int64_t off = nr == LX32_lseek ? (int32_t)a[1] : OFF64(a[2], a[1]); uint32_t wh = nr == LX32_lseek ? a[2] : a[4];
        int64_t to = wh == 0 ? off : wh == 1 ? (int64_t)vpos[fd] + off : (int64_t)vmod[fd]->size + off;
        if (to < 0) { *r = -LX_EINVAL; return 1; }
        vpos[fd] = (uint64_t)to;
        if (nr == LX32__llseek) { w64(P(3), (uint64_t)to); *r = 0; } else *r = to;
        return 1;
    }
    case LX32_fstat64: case LX32_fstatat64: case LX32_statx: {
        if (nr == LX32_fstatat64 && !((a[3] & 0x1000) && !*S(1))) return 0;
        if (nr == LX32_statx && !((a[2] & 0x1000) && !*S(1))) return 0;
        if (!vfd(a[0])) return 0;
        struct stat st; vstat(vmod[fd], &st);
        if (nr == LX32_statx) put_statx(P(4), &st); else put_stat64(nr == LX32_fstat64 ? P(1) : P(2), &st);
        *r = 0; return 1;
    }
    case LX32_close: if (!vfd(a[0])) return 0; vmod[fd] = 0; *r = close(fd) < 0 ? -lx32_errno(errno) : 0; return 1;
    case LX32_mmap2: {
        uint32_t len = a[1], fl = a[3]; uint64_t off = (uint64_t)a[5] << 12;
        if (!(fl & 0x20) && vfd(a[4])) {
            const lx32_mod *m = vmod[a[4]];
            uint32_t at = (fl & 0x10) ? a[0] : m->lo;            /* the first mapping lands where the build placed it */
            vpend = 0;
            if (!(fl & 0x10) && (uint64_t)at + len > m->hi && len - (m->hi - m->lo) <= (64u << 20)) {
                if (nvslack < 64) { vslack[nvslack].lo = m->hi; vslack[nvslack].hi = at + len; nvslack++; }
                len = m->hi - m->lo;
            }
            if (at < m->lo || (uint64_t)at + len > m->hi) { *r = -LX_EINVAL; return 1; }
            uint64_t n = off < m->size ? m->size - off : 0; if (n > len) n = len;
            memcpy(G2H(at), m->bytes + off, n);
            memset((uint8_t *)G2H(at) + n, 0, len - n);
            *r = at; return 1;
        }
        if (!(fl & 0x10) && (fl & 0x20) && vpend && (uint64_t)len + 0x10000 >= vpend->hi - vpend->lo && len <= (vpend->hi - vpend->lo) + (64u << 20)) {
            const lx32_mod *m = vpend; vpend = 0;   /* the reservation for the library just opened: its placed span */
            if ((uint64_t)m->lo + len > m->hi && nvslack < 64) { vslack[nvslack].lo = m->hi; vslack[nvslack].hi = m->lo + len; nvslack++; }
            *r = m->lo; return 1;
        }
        if ((fl & 0x10) && (fl & 0x20) && mod_at(a[0], len)) { memset(G2H(a[0]), 0, len); *r = a[0]; return 1; }
        return 0;
    }
    case LX32_mprotect: case LX32_munmap: {
        if (mod_at(a[0], a[1]) || in_slack(a[0], a[1])) { *r = 0; return 1; }
        const lx32_mod *m = mod_at(a[0], 1);
        if (m && in_slack(m->hi, a[0] + a[1] - m->hi)) { *r = 0; return 1; }
        return 0;
    }
    }
    return 0;
}

/* ---------------------------------------------------------------- memory */
static int64_t do_mmap(uint32_t addr, uint32_t len, uint32_t prot, uint32_t fl, int fd, uint64_t off) {
    if (!len) return -LX_EINVAL;
    int fixed = (fl & 0x10) != 0, noreplace = (fl & 0x100000) != 0;
    uint32_t r = lx32_map(addr, len, fixed || noreplace, noreplace);
    if (!r) return noreplace && addr ? -LX_EEXIST : -LX_ENOMEM;
    if (!(fl & 0x20)) {
        /* a file mapping is the file's bytes copied in: what a private mapping sees. A shared writable one would need
           its writes to reach the file, which a copy does not do: named once */
        if ((fl & 1) && (prot & 2)) {
            static int told; if (!told) { told = 1; fprintf(stderr, "linux: a shared writable file mapping is a private copy here (its writes do not reach the file)\n"); }
        }
        uint8_t *p = G2H(r); uint64_t got = 0;
        while (got < len) {
            ssize_t k = pread(fd, p + got, len - got, (off_t)(off + got));
            if (k < 0) { if (errno == EINTR) continue; lx32_unmap(r, len); return -lx32_errno(errno); }
            if (!k) break;
            got += (uint64_t)k;
        }
    }
    return r;
}

/* ---------------------------------------------------------------- waiting */
static int64_t do_poll(struct pollfd *fds, int n, int64_t ms) {
    int r = poll(fds, (nfds_t)n, ms < 0 ? -1 : ms > 0x7fffffff ? 0x7fffffff : (int)ms);
    return r < 0 ? -lx32_errno(errno) : r;
}
static int64_t do_select(int n, uint32_t rd, uint32_t wr, uint32_t ex, int64_t ms) {
    uint8_t *sets[3] = {rd ? G2H(rd) : 0, wr ? G2H(wr) : 0, ex ? G2H(ex) : 0};
    if (n > 1024) n = 1024;
    static __thread struct pollfd pf[1024]; int m = 0;
    for (int fd = 0; fd < n; fd++) {
        short ev = 0;
        for (int s = 0; s < 3; s++) if (sets[s] && (sets[s][fd >> 3] >> (fd & 7) & 1)) ev |= s == 0 ? POLLIN : s == 1 ? POLLOUT : POLLPRI;
        if (ev) { pf[m].fd = fd; pf[m].events = ev; pf[m].revents = 0; m++; }
    }
    int64_t r = do_poll(pf, m, ms);
    if (r < 0) return r;
    for (int s = 0; s < 3; s++) if (sets[s]) memset(sets[s], 0, (size_t)(n + 7) / 8);
    int cnt = 0;
    for (int k = 0; k < m; k++) {
        int fd = pf[k].fd; short re = pf[k].revents;
        if (sets[0] && (re & (POLLIN | POLLHUP | POLLERR))) { sets[0][fd >> 3] |= (uint8_t)(1 << (fd & 7)); cnt++; }
        if (sets[1] && (re & POLLOUT)) { sets[1][fd >> 3] |= (uint8_t)(1 << (fd & 7)); cnt++; }
        if (sets[2] && (re & POLLPRI)) { sets[2][fd >> 3] |= (uint8_t)(1 << (fd & 7)); cnt++; }
    }
    return cnt;
}

/* ---------------------------------------------------------------- the calls */
static int64_t sys(uint32_t nr, const uint32_t *a, cpu_t *c) {
    int64_t vr;
    if (lx32_img.nmod && vcall(nr, a, &vr)) return vr;
    switch (nr) {
    /* files */
    case LX32_read: RET(read(I(0), P(1), a[2]));
    case LX32_write: RET(write(I(0), P(1), a[2]));
    case LX32_pread64: RET(pread(I(0), P(1), a[2], (off_t)OFF64(a[3], a[4])));
    case LX32_pwrite64: RET(pwrite(I(0), P(1), a[2], (off_t)OFF64(a[3], a[4])));
    case LX32_readv: case LX32_writev: {
        struct iovec v[1024]; int n = iov(a[1], I(2), v); if (n < 0) return n;
        RET(nr == LX32_readv ? readv(I(0), v, n) : writev(I(0), v, n));
    }
    case LX32_open: { int s = special(S(0)); if (s != -2) RET(s); RET(open(S(0), open_flags(a[1]), (int)a[2])); }
    case LX32_openat: { int s = special(S(1)); if (s != -2) RET(s); RET(openat(dfd(a[0]), S(1), open_flags(a[2]), (int)a[3])); }
    case LX32_creat: RET(open(S(0), O_CREAT | O_WRONLY | O_TRUNC, (int)a[1]));
    case LX32_close: if (I(0) >= 0 && I(0) < 1024 && dirs[I(0)]) { closedir(dirs[I(0)]); dirs[I(0)] = 0; } RET(close(I(0)));
    case LX32_close_range: {
        for (uint64_t fd = a[0]; fd <= a[1] && fd < 65536; fd++) close((int)fd);
        return 0;
    }
    case LX32_lseek: {
        if (I(0) >= 0 && I(0) < 1024 && dirs[I(0)] && a[1] == 0 && a[2] == 0) rewinddir(dirs[I(0)]);
        RET(lseek(I(0), (off_t)(int32_t)a[1], I(2)));
    }
    case LX32__llseek: {
        if (I(0) >= 0 && I(0) < 1024 && dirs[I(0)] && !a[1] && !a[2] && !a[4]) rewinddir(dirs[I(0)]);
        off_t r = lseek(I(0), (off_t)OFF64(a[2], a[1]), I(4));
        if (r < 0) return -lx32_errno(errno);
        w64(P(3), (uint64_t)r); return 0;
    }
    case LX32_stat64: return do_stat(AT_FDCWD, S(0), 0, P(1), 0);
    case LX32_lstat64: return do_stat(AT_FDCWD, S(0), 0x100, P(1), 0);
    case LX32_fstat64: return do_stat(I(0), "", 0x1000, P(1), 0);
    case LX32_fstatat64: return do_stat(dfd(a[0]), S(1), a[3], P(2), 0);
    case LX32_statx: return do_stat(dfd(a[0]), S(1), a[2], P(4), 1);
    case LX32_statfs64: case LX32_fstatfs64: {   /* struct statfs64, i386: 84 bytes */
        struct statfs s; int r = nr == LX32_statfs64 ? statfs(S(0), &s) : fstatfs(I(0), &s);
        if (r < 0) return -lx32_errno(errno);
        uint8_t *o = P(2); memset(o, 0, 84);
        w32(o, 0xef53); w32(o + 4, s.f_bsize); w64(o + 8, s.f_blocks); w64(o + 16, s.f_bfree); w64(o + 24, s.f_bavail);
        w64(o + 32, s.f_files); w64(o + 40, s.f_ffree); w32(o + 56, 255); w32(o + 60, s.f_bsize);
        return 0;
    }
    case LX32_access: RET(access(S(0), I(1)));
    case LX32_faccessat: case LX32_faccessat2:
        RET(faccessat(dfd(a[0]), S(1), I(2), nr == LX32_faccessat2 && (a[3] & 0x200) ? AT_EACCESS : 0));
    case LX32_readlink: case LX32_readlinkat: {
        const char *p = nr == LX32_readlink ? S(0) : S(1); char *buf = nr == LX32_readlink ? P(1) : P(2);
        size_t n = nr == LX32_readlink ? a[2] : a[3];
        if (!strcmp(p, "/proc/self/exe")) { size_t l = strlen(lx32_exe); if (l > n) l = n; memcpy(buf, lx32_exe, l); return (int64_t)l; }
        RET(nr == LX32_readlink ? readlink(p, buf, n) : readlinkat(dfd(a[0]), p, buf, n));
    }
    case LX32_getcwd: { if (!getcwd(P(0), a[1])) return -lx32_errno(errno); return (int64_t)strlen(S(0)) + 1; }
    case LX32_chdir: RET(chdir(S(0)));
    case LX32_fchdir: RET(fchdir(I(0)));
    case LX32_mkdir: RET(mkdir(S(0), (mode_t)a[1]));
    case LX32_mkdirat: RET(mkdirat(dfd(a[0]), S(1), (mode_t)a[2]));
    case LX32_rmdir: RET(rmdir(S(0)));
    case LX32_unlink: RET(unlink(S(0)));
    case LX32_unlinkat: RET(unlinkat(dfd(a[0]), S(1), at_flags(a[2])));
    case LX32_rename: RET(rename(S(0), S(1)));
    case LX32_renameat: RET(renameat(dfd(a[0]), S(1), dfd(a[2]), S(3)));
    case LX32_renameat2: if (a[4]) return -LX_EINVAL; RET(renameat(dfd(a[0]), S(1), dfd(a[2]), S(3)));
    case LX32_link: RET(link(S(0), S(1)));
    case LX32_linkat: RET(linkat(dfd(a[0]), S(1), dfd(a[2]), S(3), at_flags(a[4])));
    case LX32_symlink: RET(symlink(S(0), S(1)));
    case LX32_symlinkat: RET(symlinkat(S(0), dfd(a[1]), S(2)));
    case LX32_chmod: RET(chmod(S(0), (mode_t)a[1]));
    case LX32_fchmod: RET(fchmod(I(0), (mode_t)a[1]));
    case LX32_fchmodat: RET(fchmodat(dfd(a[0]), S(1), (mode_t)a[2], 0));
    case LX32_chown: case LX32_chown32: RET(chown(S(0), (uid_t)(int32_t)a[1], (gid_t)(int32_t)a[2]));
    case LX32_lchown32: RET(lchown(S(0), (uid_t)(int32_t)a[1], (gid_t)(int32_t)a[2]));
    case LX32_fchown32: RET(fchown(I(0), (uid_t)(int32_t)a[1], (gid_t)(int32_t)a[2]));
    case LX32_fchownat: RET(fchownat(dfd(a[0]), S(1), (uid_t)(int32_t)a[2], (gid_t)(int32_t)a[3], at_flags(a[4])));
    case LX32_truncate: RET(truncate(S(0), (off_t)(int32_t)a[1]));
    case LX32_ftruncate: RET(ftruncate(I(0), (off_t)(int32_t)a[1]));
    case LX32_truncate64: RET(truncate(S(0), (off_t)OFF64(a[1], a[2])));
    case LX32_ftruncate64: RET(ftruncate(I(0), (off_t)OFF64(a[1], a[2])));
    case LX32_fallocate: return -LX_EOPNOTSUPP;   /* glibc's posix_fallocate then writes the blocks itself */
    case LX32_fadvise64: case LX32_fadvise64_64: return 0;
    case LX32_umask: return umask((mode_t)a[0]);
    case LX32_fsync: RET(fsync(I(0)));
    case LX32_fdatasync: RET(fsync(I(0)));
    case LX32_flock: RET(flock(I(0), I(1)));      /* LOCK_SH/EX/NB/UN have the same values */
    case LX32_dup: RET(dup(I(0)));
    case LX32_dup2: RET(dup2(I(0), I(1)));
    case LX32_dup3: { int r = dup2(I(0), I(1)); if (r >= 0 && (a[2] & 0x80000)) fcntl(r, F_SETFD, FD_CLOEXEC); RET(r); }
    case LX32_pipe: case LX32_pipe2: {
        int fd[2]; if (pipe(fd) < 0) return -lx32_errno(errno);
        uint32_t fl = nr == LX32_pipe2 ? a[1] : 0;
        for (int k = 0; k < 2; k++) {
            if (fl & 0x80000) fcntl(fd[k], F_SETFD, FD_CLOEXEC);
            if (fl & 0x800) fcntl(fd[k], F_SETFL, fcntl(fd[k], F_GETFL) | O_NONBLOCK);
        }
        w32(P(0), (uint32_t)fd[0]); w32((uint8_t *)P(0) + 4, (uint32_t)fd[1]); return 0;
    }
    case LX32_fcntl: case LX32_fcntl64:
        switch (a[1]) {
        case 0: RET(fcntl(I(0), F_DUPFD, I(2)));
        case 1030: RET(fcntl(I(0), F_DUPFD_CLOEXEC, I(2)));
        case 1: RET(fcntl(I(0), F_GETFD));
        case 2: RET(fcntl(I(0), F_SETFD, I(2) & FD_CLOEXEC));
        case 3: { int f = fcntl(I(0), F_GETFL); if (f < 0) return -lx32_errno(errno); return lx_open_flags(f); }
        case 4: RET(fcntl(I(0), F_SETFL, open_flags(a[2] & (0x400 | 0x800))));
        case 5: case 12: {   /* F_GETLK, F_GETLK64: no other process here holds a lock this layer knows of */
            uint8_t *o = P(2); w16(o, 2); return 0;   /* l_type = F_UNLCK */
        }
        case 6: case 7: case 13: case 14: return 0;   /* F_SETLK(W)(64): granted (one process; advisory) */
        default: return -LX_EINVAL;
        }
    case LX32_ioctl:
        switch (a[1]) {
        case 0x5401: {   /* TCGETS (the kernel termios: the same on i386) */
            struct termios t; if (tcgetattr(I(0), &t) < 0) return -LX_ENOTTY;
            uint8_t *o = P(2); memset(o, 0, 36);
            uint32_t lf = (t.c_lflag & ISIG ? 1u : 0) | (t.c_lflag & ICANON ? 2u : 0) | (t.c_lflag & ECHO ? 8u : 0);
            w32(o + 12, lf); return 0;
        }
        case 0x5402: case 0x5403: case 0x5404: {
            struct termios t; if (tcgetattr(I(0), &t) < 0) return -LX_ENOTTY;
            uint32_t lf = r32((uint8_t *)P(2) + 12);
            t.c_lflag = (t.c_lflag & ~(tcflag_t)(ISIG | ICANON | ECHO)) | (lf & 1 ? ISIG : 0) | (lf & 2 ? ICANON : 0) | (lf & 8 ? ECHO : 0);
            RET(tcsetattr(I(0), a[1] == 0x5402 ? TCSANOW : a[1] == 0x5403 ? TCSADRAIN : TCSAFLUSH, &t));
        }
        case 0x5413: RET(ioctl(I(0), TIOCGWINSZ, P(2)));
        case 0x541B: RET(ioctl(I(0), FIONREAD, P(2)));
        case 0x5421: RET(ioctl(I(0), FIONBIO, P(2)));
        default: return -LX_ENOTTY;
        }
    case LX32_getdents64: {
        int fd = I(0); if (fd < 0 || fd >= 1024) return -LX_EBADF;
        if (!dirs[fd]) { int d = dup(fd); if (d < 0 || !(dirs[fd] = fdopendir(d))) { if (d >= 0) close(d); return -lx32_errno(errno); } }
        uint8_t *o = P(1); size_t n = a[2], at = 0;
        for (;;) {
            long pos = telldir(dirs[fd]); errno = 0;
            struct dirent *e = readdir(dirs[fd]);
            if (!e) { if (errno) return -lx32_errno(errno); break; }
            size_t nl = strlen(e->d_name), rl = (19 + nl + 1 + 7) & ~(size_t)7;
            if (at + rl > n) { seekdir(dirs[fd], pos); if (!at) return -LX_EINVAL; break; }
            memset(o + at, 0, rl); w64(o + at, e->d_ino); w64(o + at + 8, (uint64_t)telldir(dirs[fd]));
            w16(o + at + 16, (uint16_t)rl); o[at + 18] = e->d_type;
            memcpy(o + at + 19, e->d_name, nl); at += rl;
        }
        return (int64_t)at;
    }
    case LX32_utimensat: case LX32_utimensat_time64: {
        struct timespec t[2]; int t64 = nr == LX32_utimensat_time64;
        if (a[2]) { get_ts(a[2], t64, &t[0]); get_ts(a[2] + (t64 ? 16 : 8), t64, &t[1]);
                    for (int k = 0; k < 2; k++) if (t[k].tv_nsec == 0x3fffffff) t[k].tv_nsec = UTIME_NOW; else if (t[k].tv_nsec == 0x3ffffffe) t[k].tv_nsec = UTIME_OMIT; }
        if (!a[1]) RET(futimens(I(0), a[2] ? t : 0));
        RET(utimensat(dfd(a[0]), S(1), a[2] ? t : 0, at_flags(a[3])));
    }
    case LX32_utimes: {
        struct timeval t[2]; const uint8_t *p = PN(1);
        if (p) for (int k = 0; k < 2; k++) { t[k].tv_sec = (int32_t)r32(p + 8 * k); t[k].tv_usec = (int32_t)r32(p + 8 * k + 4); }
        RET(utimes(S(0), p ? t : 0));
    }

    /* memory */
    case LX32_mmap2: return do_mmap(a[0], a[1], a[2], a[3], I(4), (uint64_t)a[5] << 12);
    case LX32_mmap: {   /* old_mmap: the six arguments in a structure */
        const uint8_t *m = P(0);
        return do_mmap(r32(m), r32(m + 4), r32(m + 8), r32(m + 12), (int)r32(m + 16), r32(m + 20));
    }
    case LX32_munmap: lx32_unmap(a[0], a[1]); return 0;
    case LX32_mprotect: return 0;   /* the window stays read-write (lx32_rt.c): protection is not modelled */
    case LX32_madvise: if (a[2] == 4) lx32_zero(a[0], a[1]); return 0;   /* MADV_DONTNEED reads back zero on Linux */
    case LX32_msync: case LX32_mlock: case LX32_munlock: return 0;
    case LX32_mremap: {
        uint32_t old = a[0], osz = a[1], nsz = a[2], fl = a[3];
        if (nsz <= osz) { if (nsz < osz) lx32_unmap(old + nsz, osz - nsz); return old; }
        if (!lx32_mapped(old + osz, nsz - osz) && (uint64_t)old + nsz <= LX32_TOP && lx32_map(old + osz, nsz - osz, 1, 1)) return old;
        if (!(fl & 1)) return -LX_ENOMEM;                         /* MREMAP_MAYMOVE */
        uint32_t r = lx32_map(0, nsz, 0, 0); if (!r) return -LX_ENOMEM;
        memcpy(G2H(r), G2H(old), osz); lx32_unmap(old, osz); return r;
    }
    case LX32_brk: {
        uint32_t want = a[0];
        if (want >= lx32_brk_lo && want <= lx32_brk_hi) {
            if (want < lx32_brk_cur) memset(G2H(want), 0, lx32_brk_cur - want);   /* grows back zeroed, as on Linux */
            lx32_brk_cur = want;
        }
        return lx32_brk_cur;
    }

    /* process */
    case LX32_exit_group: fflush(0); _exit((int)(a[0] & 0xff));
    case LX32_getpid: return getpid();
    case LX32_getppid: return getppid();
    case LX32_getpgrp: return getpgrp();
    case LX32_getpgid: RET(getpgid(I(0)));
    case LX32_setpgid: RET(setpgid(I(0), I(1)));
    case LX32_getsid: RET(getsid(I(0)));
    case LX32_setsid: RET(setsid());
    case LX32_getuid: return getuid() & 0xffff;
    case LX32_getgid: return getgid() & 0xffff;
    case LX32_geteuid: return geteuid() & 0xffff;
    case LX32_getegid: return getegid() & 0xffff;
    case LX32_getuid32: return getuid();
    case LX32_getgid32: return getgid();
    case LX32_geteuid32: return geteuid();
    case LX32_getegid32: return getegid();
    case LX32_getresuid: case LX32_getresgid: {
        uint16_t v = (uint16_t)(nr == LX32_getresuid ? getuid() : getgid());
        for (int k = 0; k < 3; k++) if (a[k]) w16(P(k), v);
        return 0;
    }
    case LX32_getresuid32: case LX32_getresgid32: {
        uint32_t v = nr == LX32_getresuid32 ? getuid() : getgid();
        for (int k = 0; k < 3; k++) if (a[k]) w32(P(k), v);
        return 0;
    }
    case LX32_getgroups32: {
        gid_t g[64]; int n = getgroups(64, g); if (n < 0) return -lx32_errno(errno);
        if (!a[0]) return n;
        if ((int)a[0] < n) return -LX_EINVAL;
        for (int k = 0; k < n; k++) w32((uint8_t *)P(1) + 4 * k, g[k]);
        return n;
    }
    case LX32_personality: return 0;   /* PER_LINUX */
    case LX32_prctl:
        if (a[0] == 15) { char nm[17] = {0}; strncpy(nm, S(1), 16); pthread_setname_np(nm); return 0; }   /* PR_SET_NAME */
        if (a[0] == 16) { char nm[64] = {0}; pthread_getname_np(pthread_self(), nm, sizeof nm); memcpy(P(1), nm, 16); ((char *)P(1))[15] = 0; return 0; }
        return -LX_EINVAL;
    case LX32_arch_prctl: return -LX_EINVAL;   /* an x86-64 call; an i386 program sets its thread pointer with set_thread_area */
    case LX32_set_robust_list: return 0;
    case LX32_get_robust_list: return -LX_ENOSYS;
    case LX32_rseq: return -LX_ENOSYS;          /* glibc runs without restartable sequences when the kernel has none */
    case LX32_membarrier: return -LX_ENOSYS;
    case LX32_getcpu: if (a[0]) w32(P(0), 0); if (a[1]) w32(P(1), 0); return 0;
    case LX32_sched_yield: sched_yield(); return 0;
    case LX32_sched_getparam: w32(P(1), 0); return 0;
    case LX32_sched_getscheduler: return 0;    /* SCHED_OTHER */
    case LX32_sched_get_priority_max: case LX32_sched_get_priority_min: return 0;
    case LX32_sched_setaffinity: return 0;
    case LX32_sched_getaffinity: {
        int ncpu = 1; size_t l = sizeof ncpu; sysctlbyname("hw.logicalcpu", &ncpu, &l, 0, 0);
        size_t n = a[1] < 128 ? a[1] : 128; if (n < 4) return -LX_EINVAL;
        memset(P(2), 0, n); for (int k = 0; k < ncpu && k < (int)(8 * n); k++) ((uint8_t *)P(2))[k / 8] |= (uint8_t)(1u << (k % 8));
        return (int64_t)n;
    }
    case LX32_futex: case LX32_futex_time64: {
        int cmd = I(1) & 127; struct timespec ts; int64_t ns = -1;
        if ((cmd == 0 || cmd == 9) && get_ts(a[3], nr == LX32_futex_time64, &ts)) ns = (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
        return lx32_futex(a[0], I(1), a[2], ns, 0, a[4], a[5]);
    }
    case LX32_getrlimit: case LX32_ugetrlimit: case LX32_prlimit64: {
        int r = rlim_res(nr == LX32_prlimit64 ? a[1] : a[0]); if (r < 0) return -LX_EINVAL;
        if (nr == LX32_prlimit64 && a[0] && a[0] != (uint32_t)getpid()) return -LX_EPERM;
        struct rlimit rl; if (getrlimit(r, &rl) < 0) return -lx32_errno(errno);
        if (r == RLIMIT_STACK) rl.rlim_cur = rl.rlim_max = lx32_stack_size;
        if (nr == LX32_prlimit64) {
            if (a[3]) { uint8_t *o = P(3); w64(o, rl.rlim_cur == RLIM_INFINITY ? ~0ull : rl.rlim_cur); w64(o + 8, rl.rlim_max == RLIM_INFINITY ? ~0ull : rl.rlim_max); }
            if (a[2] && r != RLIMIT_STACK) {
                const uint8_t *nw = P(2); uint64_t c0 = (uint64_t)r64(nw), m0 = (uint64_t)r64(nw + 8);
                struct rlimit n2 = {c0 == ~0ull ? RLIM_INFINITY : c0, m0 == ~0ull ? RLIM_INFINITY : m0};
                if (setrlimit(r, &n2) < 0) return -lx32_errno(errno);
            }
            return 0;
        }
        /* the 32-bit structure: RLIM_INFINITY is 0xffffffff (ugetrlimit), and getrlimit's old one caps at 0x7fffffff */
        uint32_t inf = nr == LX32_ugetrlimit ? 0xffffffffu : 0x7fffffffu;
        uint8_t *o = P(1);
        w32(o, rl.rlim_cur == RLIM_INFINITY || rl.rlim_cur > inf ? inf : (uint32_t)rl.rlim_cur);
        w32(o + 4, rl.rlim_max == RLIM_INFINITY || rl.rlim_max > inf ? inf : (uint32_t)rl.rlim_max);
        return 0;
    }
    case LX32_getrusage: {   /* struct rusage, i386: two 32-bit timevals and 14 longs */
        struct rusage ru; if (getrusage(I(0) == -1 ? RUSAGE_CHILDREN : RUSAGE_SELF, &ru) < 0) return -lx32_errno(errno);
        uint8_t *o = P(1); memset(o, 0, 72);
        w32(o, (uint32_t)ru.ru_utime.tv_sec); w32(o + 4, (uint32_t)ru.ru_utime.tv_usec);
        w32(o + 8, (uint32_t)ru.ru_stime.tv_sec); w32(o + 12, (uint32_t)ru.ru_stime.tv_usec);
        w32(o + 16, (uint32_t)(ru.ru_maxrss >> 10));   /* Linux counts kilobytes, macOS bytes */
        return 0;
    }
    case LX32_times: {
        struct tms t; clock_t r = times(&t);
        long hz = sysconf(_SC_CLK_TCK); if (hz <= 0) hz = 100;
        if (a[0]) { uint8_t *o = P(0);
            w32(o, (uint32_t)(t.tms_utime * 100 / hz)); w32(o + 4, (uint32_t)(t.tms_stime * 100 / hz));
            w32(o + 8, (uint32_t)(t.tms_cutime * 100 / hz)); w32(o + 12, (uint32_t)(t.tms_cstime * 100 / hz)); }
        return (int64_t)(uint32_t)(r * 100 / hz);
    }

    /* time */
    case LX32_clock_gettime: case LX32_clock_gettime64: case LX32_clock_getres: case LX32_clock_getres_time64: {
        int k = clock_id(a[0]); if (k < 0) return -LX_EINVAL;
        int get = nr == LX32_clock_gettime || nr == LX32_clock_gettime64;
        struct timespec t; if ((get ? clock_gettime(k, &t) : clock_getres(k, &t)) < 0) return -lx32_errno(errno);
        put_ts(a[1], nr == LX32_clock_gettime64 || nr == LX32_clock_getres_time64, &t);
        return 0;
    }
    case LX32_gettimeofday: {
        struct timeval t; gettimeofday(&t, 0);
        if (a[0]) { w32(P(0), (uint32_t)t.tv_sec); w32((uint8_t *)P(0) + 4, (uint32_t)t.tv_usec); }
        if (a[1]) memset(P(1), 0, 8);
        return 0;
    }
    case LX32_time: { time_t t = time(0); if (a[0]) w32(P(0), (uint32_t)t); return (int64_t)(int32_t)t; }
    case LX32_nanosleep: case LX32_clock_nanosleep: case LX32_clock_nanosleep_time64: {
        int t64 = nr == LX32_clock_nanosleep_time64, cn = nr != LX32_nanosleep;
        struct timespec t, rem; get_ts(cn ? a[2] : a[0], t64, &t);
        if (cn && (a[1] & 1)) {   /* TIMER_ABSTIME */
            int k = clock_id(a[0]); struct timespec now; clock_gettime(k < 0 ? CLOCK_REALTIME : k, &now);
            int64_t ns = (int64_t)(t.tv_sec - now.tv_sec) * 1000000000ll + (t.tv_nsec - now.tv_nsec); if (ns <= 0) return 0;
            t.tv_sec = ns / 1000000000; t.tv_nsec = ns % 1000000000;
        }
        if (nanosleep(&t, &rem) < 0) {
            if (errno == EINTR) put_ts(cn ? a[3] : a[1], t64, &rem);
            return -lx32_errno(errno);
        }
        return 0;
    }

    /* waiting */
    case LX32_poll: return do_poll(P(0), I(1), I(2));
    case LX32_ppoll: case LX32_ppoll_time64: {
        struct timespec t; int64_t ms = get_ts(a[2], nr == LX32_ppoll_time64, &t) ? (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000 : -1;
        return do_poll(P(0), I(1), ms);
    }
    case LX32__newselect: {
        int64_t ms = -1; const uint8_t *tv = PN(4);
        if (tv) ms = (int64_t)(int32_t)r32(tv) * 1000 + (int32_t)r32(tv + 4) / 1000;
        int64_t r = do_select(I(0), a[1], a[2], a[3], ms);
        if (r >= 0 && tv && ms >= 0) memset(PN(4), 0, 8);
        return r;
    }
    case LX32_pselect6: case LX32_pselect6_time64: {
        struct timespec t; int64_t ms = get_ts(a[4], nr == LX32_pselect6_time64, &t) ? (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000 : -1;
        return do_select(I(0), a[1], a[2], a[3], ms);
    }

    /* the system */
    case LX32_uname: {
        char *o = P(0); memset(o, 0, 6 * 65);
        strcpy(o, "Linux"); gethostname(o + 65, 64); strcpy(o + 130, "6.8.0"); strcpy(o + 195, "#1 SMP"); strcpy(o + 260, "i686");
        return 0;
    }
    case LX32_sysinfo: {   /* struct sysinfo, i386: 32-bit longs, sizes in mem_unit (4 KB here) */
        uint8_t *o = P(0); memset(o, 0, 64);
        struct timeval bt; size_t l = sizeof bt; int mib[2] = {CTL_KERN, KERN_BOOTTIME};
        uint32_t up = sysctl(mib, 2, &bt, &l, 0, 0) == 0 ? (uint32_t)(time(0) - bt.tv_sec) : 0;
        uint64_t mem = 0; l = sizeof mem; sysctlbyname("hw.memsize", &mem, &l, 0, 0);
        w32(o, up); w32(o + 16, (uint32_t)(mem >> 12)); w32(o + 20, (uint32_t)(mem >> 13)); w16(o + 40, 1); w32(o + 52, 4096);
        return 0;
    }
    case LX32_getrandom: arc4random_buf(P(0), a[1]); return a[1];
    /* threads, processes and signals: lx32_sig.c (lx32_int80 asks it first) */
    default: (void)c; return -LX_ENOSYS;
    }
}

/* the calls Linux restarts after a SA_RESTART handler when a signal cut them short (EINTR) */
static int restartable(uint32_t nr) {
    switch (nr) {
    case LX32_read: case LX32_write: case LX32_readv: case LX32_writev: case LX32_pread64: case LX32_pwrite64:
    case LX32_open: case LX32_openat: case LX32_wait4: case LX32_waitpid: case LX32_futex: case LX32_futex_time64:
    case LX32_ioctl: case LX32_fcntl: case LX32_fcntl64: return 1;
    default: return 0;
    }
}
int lx32_restartable(uint32_t nr) { return restartable(nr); }

int lx32_int80(cpu_t *c, uint32_t next) {
    uint32_t nr = c->r[EAX];
    const uint32_t a[6] = {c->r[EBX], c->r[ECX], c->r[EDX], c->r[ESI], c->r[EDI], c->r[EBP]};
    int moved = 0;
    int64_t r = lx32_sig_call(nr, a, c, next, &moved);
    if (moved) return 1;                              /* sigreturn restored every register, or a handler was entered */
    if (r == -LX_ENOSYS) r = sys(nr, a, c);
    if (r == -LX_ENOSYS && nr != LX32_rseq && nr != LX32_clone3 && nr != LX32_get_robust_list && nr != LX32_membarrier) {
        static uint8_t told[LX32_NR_COUNT + 1];
        uint32_t k = nr < LX32_NR_COUNT ? nr : LX32_NR_COUNT;
        if (!told[k]) {
            told[k] = 1;
            fprintf(stderr, "linux: i386 system call %s (%u) is not in the Linux layer yet\n", nr < LX32_NR_COUNT && lx32_names[nr] ? lx32_names[nr] : "?", nr);
        }
    }
    c->r[EAX] = (uint32_t)r;
    /* a signal for this thread (sent to itself, or one that arrived during the call) is taken now, before the program
       sees the result, as Linux does on the way back to user space; a call it cut short with SA_RESTART runs again */
    lx32_thread *t = lx32_self;
    if (t && (__atomic_load_n(&t->pending, __ATOMIC_SEQ_CST) & ~t->mask))
        return lx32_deliver_restart(c, t, next, nr, r, next - 2);
    return 0;
}
