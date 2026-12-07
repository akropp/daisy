/* Calls from a lifted Linux program into the Mac's own libraries (docs/LINUX.md section 6).

   A bridged library (tools/elf2mac.py BRIDGES: libSDL2-2.0.so.0 -> the Mac's SDL2) is a generated stub of the same
   soname: ld.so loads it like any library, the program binds to it, and each of its functions is
   `mov eax, LX_BRIDGE_NR + id; syscall; ret`. lx_syscall sends that here with every register in cpu_t. The function's
   argument classes (read from the C headers at build time) say where each SysV x86-64 argument is and how it becomes
   an Apple arm64 one:
     integers and pointers: rdi rsi rdx rcx r8 r9, then the stack above the return address -> x0..x7 (up to 8)
     float and double: xmm0..xmm7 -> v0..v7 (up to 8); a float rides in the low 32 bits either way
     narrow integers (B b H h i u) are extended: SysV leaves their upper bits undefined, Apple's ABI wants them extended
     callbacks (c): a guest function pointer becomes a host trampoline that runs it through lx_guest_call
   Pointers need no conversion: the program's memory is this process's memory at the same addresses. The C structures
   the libraries share (SDL_Rect, SDL_Event, ...) have the same layout in both 64-bit ABIs. What cannot be carried this
   way (variadic functions, structures by value) was named at build time and stops the program by name if called. */
#include "lx.h"
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef uint64_t (*gfn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                        double, double, double, double, double, double, double, double);
typedef double (*ffn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                      double, double, double, double, double, double, double, double);

/* the Mac library for a bridge name: $DAISY_<NAME> (a file), beside the program, the app's Frameworks folder, the
   FNA kit ($DAISY_FNALIBS/osx, tools/fnalibs.sh), then Homebrew and /usr/local */
static const struct { const char *lib, *env, *files[3]; } hosts[] = {
    {"sdl2", "DAISY_SDL2", {"libSDL2-2.0.0.dylib", "libSDL2.dylib", 0}},
};
static void *open_host(const char *lib) {
    static struct { const char *lib; void *h; } done[8]; static int ndone;
    for (int k = 0; k < ndone; k++) if (!strcmp(done[k].lib, lib)) return done[k].h;
    char dir[1024], p[2048]; void *h = 0;
    snprintf(dir, sizeof dir, "%s", lx_exe); char *sl = strrchr(dir, '/'); if (sl) *sl = 0;
    for (unsigned k = 0; k < sizeof hosts / sizeof *hosts && !h; k++) {
        if (strcmp(hosts[k].lib, lib)) continue;
        const char *e = getenv(hosts[k].env);
        if (e && *e) h = dlopen(e, RTLD_NOW | RTLD_LOCAL);
        for (int f = 0; !h && hosts[k].files[f]; f++) {
            const char *fl = getenv("DAISY_FNALIBS");
            const char *where[] = {dir, dir, fl, "/opt/homebrew/lib", "/usr/local/lib"};   /* [1]: ../Frameworks, [2]: the kit's osx */
            for (unsigned w = 0; !h && w < sizeof where / sizeof *where; w++) {
                if (!where[w]) continue;
                if (w == 1) snprintf(p, sizeof p, "%s/../Frameworks/%s", dir, hosts[k].files[f]);
                else if (w == 2) snprintf(p, sizeof p, "%s/osx/%s", where[w], hosts[k].files[f]);
                else snprintf(p, sizeof p, "%s/%s", where[w], hosts[k].files[f]);
                h = dlopen(p, RTLD_NOW | RTLD_LOCAL);
            }
        }
    }
    if (!h) { fprintf(stderr, "linux: the Mac's %s library was not found (beside the program, $DAISY_FNALIBS/osx, /opt/homebrew/lib)\n", lib); fflush(0); _exit(79); }
    if (ndone < 8) { done[ndone].lib = lib; done[ndone].h = h; ndone++; }
    return h;
}

/* ---------------------------------------------------------------- callbacks */
/* a fixed pool of host functions, each bound to one guest function pointer the first time it is passed: the Mac
   library calls the host function, which runs the guest one (integer and pointer arguments, an integer result) */
#define NTRAMP 64
static uint64_t tr_target[NTRAMP];
static int ntr;
static uint64_t tramp(int k, uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) {
    uint64_t v[6] = {a, b, c, d, e, f};
    return lx_guest_call(tr_target[k], v, 6);
}
#define T1(k) static uint64_t tr##k(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e, uint64_t f) { return tramp(k, a, b, c, d, e, f); }
#define T8(k) T1(k##0) T1(k##1) T1(k##2) T1(k##3) T1(k##4) T1(k##5) T1(k##6) T1(k##7)
T8(0) T8(1) T8(2) T8(3) T8(4) T8(5) T8(6) T8(7)
#define P8(k) tr##k##0, tr##k##1, tr##k##2, tr##k##3, tr##k##4, tr##k##5, tr##k##6, tr##k##7,
static uint64_t (*const trs[NTRAMP])(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t) = {
    P8(0) P8(1) P8(2) P8(3) P8(4) P8(5) P8(6) P8(7)
};
static uint64_t host_callback(uint64_t g, const char *fn) {
    if (!g) return 0;
    for (int k = 0; k < ntr; k++) if (tr_target[k] == g) return (uint64_t)(uintptr_t)trs[k];
    if (ntr == NTRAMP) { fprintf(stderr, "linux: %s: more than %d callbacks\n", fn, NTRAMP); fflush(0); _exit(79); }
    tr_target[ntr] = g;
    return (uint64_t)(uintptr_t)trs[ntr++];
}

/* ---------------------------------------------------------------- the call */
int64_t lx_bridge(cpu_t *c, uint32_t id) {
    const lx_link *L = lx_img_desc.link;
    if (!L || id >= L->nbridge) { fprintf(stderr, "linux: bridged call %u is not in this program\n", id); fflush(0); _exit(79); }
    const lx_bridge_fn *f = &L->bridge[id];
    if (*f->why) { fprintf(stderr, "linux: %s is not carried to the Mac's %s (%s)\n", f->name, f->lib, f->why); fflush(0); _exit(79); }
    static void **fns; if (!fns) fns = calloc(L->nbridge, sizeof *fns);
    if (!fns[id]) {
        fns[id] = dlsym(open_host(f->lib), f->name);
        if (!fns[id]) { fprintf(stderr, "linux: the Mac's %s has no %s\n", f->lib, f->name); fflush(0); _exit(79); }
    }
    static const int gpr[6] = {7, 6, 2, 1, 8, 9};               /* rdi rsi rdx rcx r8 r9 */
    uint64_t x[8] = {0}; double d[8] = {0}; int ng = 0, nx = 0, nd = 0;
    for (const char *s = f->sig + 1; *s; s++) {
        if (*s == 'f' || *s == 'd') { memcpy(&d[nd], &c->x[nd].q[0], 8); nd++; continue; }
        /* the seventh integer argument on is on the stack, above the return address the stub's caller pushed */
        uint64_t v = ng < 6 ? c->r[gpr[ng]] : *(const uint64_t *)(uintptr_t)(c->r[4] + 8 + 8 * (uint64_t)(ng - 6));
        ng++;
        switch (*s) {
        case 'b': v = (uint8_t)v; break;
        case 'B': v = (uint64_t)(int64_t)(int8_t)v; break;
        case 'h': v = (uint16_t)v; break;
        case 'H': v = (uint64_t)(int64_t)(int16_t)v; break;
        case 'u': v = (uint32_t)v; break;
        case 'i': v = (uint64_t)(int64_t)(int32_t)v; break;
        case 'c': v = host_callback(v, f->name); break;
        }
        x[nx++] = v;
    }
    if (f->sig[0] == 'f' || f->sig[0] == 'd') {
        double r = ((ffn)fns[id])(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
        memcpy(&c->x[0].q[0], &r, 8); c->x[0].q[1] = 0;      /* a float result is in the low 32 bits, as in s0 */
        return 0;
    }
    return (int64_t)((gfn)fns[id])(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
}
