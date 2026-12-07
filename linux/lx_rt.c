/* Start-up and dispatch for a lifted Linux x86-64 program (see linux/lx.h, docs/LINUX.md).

   main() maps the program's image at the address the lift moved it to, builds the stack a Linux kernel builds for a
   new process (argc, argv, envp, the auxiliary vector), and runs the lifted entry block. Control then stays in
   lifted code: blocks chain with guaranteed tail calls, indirect branches come back through a64_go, and the process
   ends with the program's own exit_group system call. */
#include "lx.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/sysctl.h>
#include <mach/mach_time.h>
#include <mach-o/dyld.h>

char lx_exe[1024];
uint64_t lx_brk_lo, lx_brk_cur, lx_brk_hi;
uint64_t lx_stack_size = 8ull << 20;   /* Linux's default RLIMIT_STACK */

/* Linux's x86-64 auxiliary vector keys */
enum { AT_NULL = 0, AT_PHDR = 3, AT_PHENT = 4, AT_PHNUM = 5, AT_PAGESZ = 6, AT_BASE = 7, AT_FLAGS = 8, AT_ENTRY = 9,
       AT_UID = 11, AT_EUID = 12, AT_GID = 13, AT_EGID = 14, AT_PLATFORM = 15, AT_HWCAP = 16, AT_CLKTCK = 17,
       AT_SECURE = 23, AT_RANDOM = 25, AT_HWCAP2 = 26, AT_EXECFN = 31 };

/* ---------------------------------------------------------------- the dispatcher */
static __attribute__((noreturn)) void no_code(cpu_t *c, uint64_t a) {
    fprintf(stderr, "linux: no lifted code at %#llx (rsp %#llx, return address %#llx)\n", (unsigned long long)a,
            (unsigned long long)c->r[4], (unsigned long long)LD64(0, c->r[4]));
    fflush(0); _exit(73);
}
void a64_go(cpu_t *c) {
    /* the block map is sorted by guest address */
    const a64_entry64 *m = lxa_mod.map; uint32_t lo = 0, hi = lxa_mod.count; uint64_t a = c->eip;
    while (lo < hi) { uint32_t k = (lo + hi) / 2; if (m[k].orig < a) lo = k + 1; else hi = k; }
    if (lo < lxa_mod.count && m[lo].orig == a) MUSTTAIL return m[lo].fn(c);
    no_code(c, a);
}

/* ---------------------------------------------------------------- what lifted code calls */
void a64_unimpl(cpu_t *c, greg_t a, const char *what) {
    fprintf(stderr, "linux: instruction not lifted at %#llx: %s\n", (unsigned long long)a, what);
    (void)c; fflush(0); _exit(74);
}
void a64_trap(cpu_t *c, greg_t a, int kind) {
    /* kind 0: int3/ud2/hlt (a program's own abort); 1: a branch to code discovery never reached; 2: a far branch */
    static const char *what[] = {"trap instruction", "branch to code that was not lifted", "far branch"};
    fprintf(stderr, "linux: %s at %#llx\n", what[kind >= 0 && kind < 3 ? kind : 0], (unsigned long long)a);
    (void)c; fflush(0); _exit(kind == 0 ? 132 : 75);   /* 132 = 128 + SIGILL, what a shell shows for ud2 on Linux */
}
void a64_cpuid(cpu_t *c) {
    /* what the lifter implements, the same set the Windows 64-bit layer offers (w64/a64glue.c) minus AVX, which this
       first Linux slice leaves off: a glibc picks its SSE2 string functions */
    uint32_t leaf = (uint32_t)c->r[0], a = 0, b = 0, cx = 0, d = 0;
    if (leaf == 0) { a = 7; b = 0x756e6547; d = 0x49656e69; cx = 0x6c65746e; }
    else if (leaf == 1) { a = 0x000306a9; b = 0x00010800; cx = 1u << 0 | 1u << 9 | 1u << 13 | 1u << 19 | 1u << 23;
                          d = 0x00008111 | 1u << 24 | 1u << 25 | 1u << 26; }
    else if (leaf == 0x80000000) a = 0x80000001;
    else if (leaf == 0x80000001) { cx = 1u << 5; d = 1u << 20 | 1u << 29; }
    c->r[0] = a; c->r[3] = b; c->r[1] = cx; c->r[2] = d;
}
uint64_t a64_rdtsc(void) { return mach_absolute_time(); }
void a64_fx(cpu_t *c, int op) { (void)op; a64_unimpl(c, c->eip, "x87 operation"); }

/* ---------------------------------------------------------------- XDG folders onto ~/Library */
/* Linux programs keep settings in $XDG_CONFIG_HOME (~/.config), data in $XDG_DATA_HOME (~/.local/share), caches in
   $XDG_CACHE_HOME. On the Mac they belong in the program's own folders under ~/Library. Set only when the user has not
   set them: someone who keeps a real ~/.config on purpose keeps it. */
static void xdg(const char *name) {
    const char *home = getenv("HOME"); char p[1200];
    if (!home || !*home) return;
    struct { const char *var, *fmt; } v[] = {
        {"XDG_CONFIG_HOME", "%s/Library/Application Support/%s/config"},
        {"XDG_DATA_HOME", "%s/Library/Application Support/%s/data"},
        {"XDG_STATE_HOME", "%s/Library/Application Support/%s/state"},
        {"XDG_CACHE_HOME", "%s/Library/Caches/%s"},
    };
    for (unsigned k = 0; k < sizeof v / sizeof *v; k++)
        if (!getenv(v[k].var)) { snprintf(p, sizeof p, v[k].fmt, home, name); setenv(v[k].var, p, 0); }
    if (!getenv("XDG_RUNTIME_DIR") && getenv("TMPDIR")) setenv("XDG_RUNTIME_DIR", getenv("TMPDIR"), 0);
}

/* ---------------------------------------------------------------- the process */
extern char **environ;
static uint64_t push_bytes(uint64_t *sp, const void *p, size_t n) { *sp -= n; memcpy((void *)(uintptr_t)*sp, p, n); return *sp; }

int main(int argc, char **argv) {
    const lx_image *d = &lx_img_desc;
    uint32_t n = sizeof lx_exe; if (_NSGetExecutablePath(lx_exe, &n)) lx_exe[0] = 0;
    xdg(d->name);

    /* the image, then the brk heap right after it (Linux puts brk past the end of .bss). A hint, never MAP_FIXED:
       a fixed mapping would silently replace whatever is there already, so a refusal is reported instead */
    uint64_t pg = (uint64_t)getpagesize(), isz = (d->size + pg - 1) & ~(pg - 1), heap = 1ull << 30;
    void *p = mmap((void *)(uintptr_t)d->base, isz + heap, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_NORESERVE, -1, 0);
    if (p != (void *)(uintptr_t)d->base) {
        fprintf(stderr, "linux: cannot map the program at %#llx (got %p)\n", (unsigned long long)d->base, p);
        return 70;
    }
    memcpy(p, lx_img_bytes, d->size);
    lx_brk_lo = lx_brk_cur = d->base + isz; lx_brk_hi = lx_brk_lo + heap;

    /* the stack: strings at the top, then 16 random bytes, the auxiliary vector, envp, argv, argc (System V ABI 3.4.1) */
    uint8_t *st = mmap(0, lx_stack_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (st == MAP_FAILED) { perror("linux: stack"); return 70; }
    uint64_t sp = (uint64_t)(uintptr_t)st + lx_stack_size;
    int envc = 0; while (environ[envc]) envc++;
    uint64_t *av = calloc((size_t)argc + 1, 8), *ev = calloc((size_t)envc + 1, 8);
    for (int k = argc - 1; k >= 0; k--) av[k] = push_bytes(&sp, argv[k], strlen(argv[k]) + 1);
    for (int k = envc - 1; k >= 0; k--) ev[k] = push_bytes(&sp, environ[k], strlen(environ[k]) + 1);
    uint64_t plat = push_bytes(&sp, "x86_64", 7);
    uint8_t rnd[16]; arc4random_buf(rnd, sizeof rnd); uint64_t rp = push_bytes(&sp, rnd, 16);
    uint64_t aux[][2] = {
        {AT_PHDR, d->phdr}, {AT_PHENT, d->phent}, {AT_PHNUM, d->phnum}, {AT_PAGESZ, 4096}, {AT_BASE, 0}, {AT_FLAGS, 0},
        {AT_ENTRY, d->entry}, {AT_UID, getuid()}, {AT_EUID, geteuid()}, {AT_GID, getgid()}, {AT_EGID, getegid()},
        {AT_PLATFORM, plat}, {AT_HWCAP, 0x078bfbff}, {AT_CLKTCK, 100}, {AT_SECURE, 0}, {AT_RANDOM, rp},
        {AT_HWCAP2, 0}, {AT_EXECFN, av[0]}, {AT_NULL, 0}};
    size_t words = 1 + (size_t)argc + 1 + (size_t)envc + 1 + 2 * (sizeof aux / sizeof *aux);
    sp = (sp - 8 * words) & ~15ull;                 /* rsp is 16-byte aligned at the entry point, pointing at argc */
    uint64_t *w = (uint64_t *)(uintptr_t)sp;
    *w++ = (uint64_t)argc;
    for (int k = 0; k < argc; k++) *w++ = av[k];
    *w++ = 0;
    for (int k = 0; k < envc; k++) *w++ = ev[k];
    *w++ = 0;
    memcpy(w, aux, sizeof aux);

    cpu_t *c = aligned_alloc(64, (sizeof(cpu_t) + 63) & ~(size_t)63); memset(c, 0, sizeof *c);
    c->r[4] = sp; c->r[2] = 0;                      /* rdx: a function for atexit, 0 = none (no dynamic linker ran) */
    c->mxcsr = 0x1f80; c->fcw = 0x37f;              /* Linux's initial x87 control word: 64-bit precision */
    for (int k = 0; k < 8; k++) c->ftag[k] = 1;
    c->fop = FOP(F_RAW, 2); c->fres = 0x202 & FL_ARITH;
    c->eip = d->entry;
    a64_go(c);
    fprintf(stderr, "linux: the program returned from its entry point\n");
    return 76;
}
