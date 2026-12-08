/* Calls from a lifted Linux program into the Mac's own libraries (docs/LINUX.md section 6).

   A bridged library (tools/elf2mac.py BRIDGES: libSDL2-2.0.so.0, libGL.so.1, libEGL.so.1, libvulkan.so.1,
   libasound.so.2, libpulse-simple.so.0, libpulse.so.0) is a generated stub of the same soname: ld.so loads it like
   any library, the program binds to it, and each of its functions is `mov eax, LX_BRIDGE_NR + id; syscall; ret`.
   lx_syscall sends that here with every register in cpu_t. The function's argument classes (read from the C headers at
   build time) say where each SysV x86-64 argument is and how it becomes an Apple arm64 one:
     integers and pointers: rdi rsi rdx rcx r8 r9, then the stack above the return address -> x0..x7, and past the
       eighth onto the Mac's stack packed at each one's natural size and alignment (Apple's rule, not 8-byte slots)
     float and double: xmm0..xmm7 -> v0..v7; a float rides in the low 32 bits either way
     narrow integers (B b H h i u) are extended: SysV leaves their upper bits undefined, Apple's ABI wants them extended
     callbacks (c, C for a floating-point result): a guest function pointer becomes a host trampoline that runs it
       through lx_guest_call2, integer and floating-point arguments both carried
     a printf-like format and its ... (F.): formatted here by the program's own vsnprintf from the registers and stack
       the caller left, then passed to the Mac function as "%s" and the text
   Pointers need no conversion: the program's memory is this process's memory at the same addresses. The C structures
   these libraries share have the same layout in both 64-bit ABIs. The GetProcAddress calls (SDL_GL_GetProcAddress,
   glXGetProcAddress, eglGetProcAddress, vkGetInstanceProcAddr, vkGetDeviceProcAddr) answer with the stub of the name
   asked for, so the pointer the program gets is one it can call. What cannot be carried was named at build time and
   stops the program by name if called. */
#include "lx.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef uint64_t (*gfn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                        double, double, double, double, double, double, double, double,
                        uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef double (*ffn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                      double, double, double, double, double, double, double, double,
                      uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);

/* ---------------------------------------------------------------- the Mac library behind each bridge */
/* $<env> (a file), beside the program, the app's Frameworks folder, the FNA kit ($DAISY_FNALIBS/osx,
   tools/fnalibs.sh), Homebrew, /usr/local; an absolute name is tried as it is. "self": the layer's own (lx_audio.c).
   missing: what a function returning an integer answers when the Mac has no such library (0: stop the program) */
static const struct { const char *lib, *env, *files[3]; int64_t missing; } hosts[] = {
    {"sdl2", "DAISY_SDL2", {"libSDL2-2.0.0.dylib", "libSDL2.dylib", 0}, 0},
    {"gl", "DAISY_GL", {"/System/Library/Frameworks/OpenGL.framework/OpenGL", 0, 0}, 0},
    /* MoltenVK itself, first: through the Vulkan loader it is a portability driver the loader lists only to programs
       that ask for portability enumeration, which a Linux program never does (vkCreateInstance answered -9) */
    {"vulkan", "DAISY_VULKAN", {"libMoltenVK.dylib", "libvulkan.1.dylib", 0}, -3},   /* VK_ERROR_INITIALIZATION_FAILED */
    {"egl", "DAISY_EGL", {"libEGL.dylib", 0, 0}, 0},
    {"alsa", "", {"self", 0, 0}, 0},
    {"pulse", "", {"self", 0, 0}, 0},
    {"x11", "", {"self", 0, 0}, 0},     /* lx_x11.c: Xlib on AppKit */
    {"xext", "", {"self", 0, 0}, 0},
    {"absent", "", {"self", 0, 0}, 0},  /* RENDER, XInput2, RandR: every function answers 0 */
    {"xcb", "", {"self", 0, 0}, 0},
};
#define SELF ((void *)1)
static int host_ix(const char *lib) {
    for (unsigned k = 0; k < sizeof hosts / sizeof *hosts; k++) if (!strcmp(hosts[k].lib, lib)) return (int)k;
    return -1;
}
static void *open_host(const char *lib, int must) {
    static void *done[16]; static char tried[16];
    int k = host_ix(lib);
    if (k < 0) { fprintf(stderr, "linux: no Mac library is named for %s\n", lib); fflush(0); _exit(79); }
    if (!tried[k]) {
        tried[k] = 1;
        char dir[1024], p[2048]; void *h = 0;
        snprintf(dir, sizeof dir, "%s", lx_exe); char *sl = strrchr(dir, '/'); if (sl) *sl = 0;
        const char *e = *hosts[k].env ? getenv(hosts[k].env) : 0;
        if (e && *e) h = dlopen(e, RTLD_NOW | RTLD_LOCAL);
        for (int f = 0; !h && hosts[k].files[f]; f++) {
            const char *fn = hosts[k].files[f];
            if (!strcmp(fn, "self")) { h = SELF; break; }
            if (*fn == '/') { h = dlopen(fn, RTLD_NOW | RTLD_LOCAL); continue; }
            const char *fl = getenv("DAISY_FNALIBS");
            const char *fmt[] = {"%s/%s", "%s/../Frameworks/%s", "%s/osx/%s", "%s/%s", "%s/%s"};
            const char *base[] = {dir, dir, fl, "/opt/homebrew/lib", "/usr/local/lib"};
            for (unsigned w = 0; !h && w < 5; w++) if (base[w]) { snprintf(p, sizeof p, fmt[w], base[w], fn); h = dlopen(p, RTLD_NOW | RTLD_LOCAL); }
        }
        done[k] = h;
    }
    if (!done[k] && must) {
        fprintf(stderr, "linux: the Mac's %s library was not found (beside the program, $DAISY_FNALIBS/osx, /opt/homebrew/lib%s%s)\n",
                lib, *hosts[k].env ? ", $" : "", hosts[k].env);
        fflush(0); _exit(79);
    }
    return done[k];
}
void *lx_x11_sym(const char *lib, const char *name);
void *lx_gl_override(const char *name);
static void *host_sym(const char *lib, const char *name, int must) {
    if (!strcmp(lib, "gl")) {
        /* libGL.so.1's glX functions are the X11 layer's GLX; a few GL entry points are the layer's own (framebuffer
           0 is the GLX drawable's framebuffer object) */
        if (!strncmp(name, "glX", 3)) return lx_x11_sym("glx", name);
        void *o = lx_gl_override(name); if (o) return o;
    }
    void *h = open_host(lib, must);
    if (!h) return 0;
    if (h != SELF) return dlsym(h, name);
    return !strcmp(lib, "alsa") || !strcmp(lib, "pulse") ? lx_audio_sym(lib, name) : lx_x11_sym(lib, name);
}
/* a bridged function's guest address (the X11 layer fills XImage's function pointers with these) */
uint64_t lx_bridge_stub(const char *name);

/* ---------------------------------------------------------------- callbacks */
/* fixed pools of host functions, each bound to one guest function pointer the first time it is passed. Each takes six
   integer and eight floating-point arguments: on arm64 the two kinds sit in their own registers whatever their order,
   so this one shape receives any callback's arguments, which go to the guest function in rdi.. and xmm0... One pool
   returns rax (an integer callback), the other xmm0 (a float or double one). */
#define NTRAMP 64
typedef struct { uint64_t target[NTRAMP]; int n; } pool;
static pool pools[2];
static uint64_t tramp(int fp, int k, const uint64_t *a, const double *d) {
    uint64_t fa[8], fr = 0; memcpy(fa, d, sizeof fa);
    uint64_t r = lx_guest_call2(pools[fp].target[k], a, 6, fa, 8, &fr);
    return fp ? fr : r;
}
#define TA uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, double d0, double d1, double d2, \
           double d3, double d4, double d5, double d6, double d7
#define TB uint64_t a[6] = {a0, a1, a2, a3, a4, a5}; double d[8] = {d0, d1, d2, d3, d4, d5, d6, d7};
#define T1(k) static uint64_t tri##k(TA) { TB return tramp(0, k, a, d); } \
              static double trf##k(TA) { TB uint64_t r = tramp(1, k, a, d); double v; memcpy(&v, &r, 8); return v; }
#define T8(k) T1(k##0) T1(k##1) T1(k##2) T1(k##3) T1(k##4) T1(k##5) T1(k##6) T1(k##7)
T8(0) T8(1) T8(2) T8(3) T8(4) T8(5) T8(6) T8(7)
#define PI(k) tri##k##0, tri##k##1, tri##k##2, tri##k##3, tri##k##4, tri##k##5, tri##k##6, tri##k##7,
#define PF(k) trf##k##0, trf##k##1, trf##k##2, trf##k##3, trf##k##4, trf##k##5, trf##k##6, trf##k##7,
static uint64_t (*const tri[NTRAMP])(TA) = {PI(0) PI(1) PI(2) PI(3) PI(4) PI(5) PI(6) PI(7)};
static double (*const trf[NTRAMP])(TA) = {PF(0) PF(1) PF(2) PF(3) PF(4) PF(5) PF(6) PF(7)};
static pthread_mutex_t tr_mu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t host_callback(uint64_t g, int fp, const char *fn) {
    if (!g) return 0;
    pool *P = &pools[fp]; uint64_t r = 0;
    pthread_mutex_lock(&tr_mu);
    for (int k = 0; k < P->n && !r; k++) if (P->target[k] == g) r = fp ? (uint64_t)(uintptr_t)trf[k] : (uint64_t)(uintptr_t)tri[k];
    if (!r) {
        if (P->n == NTRAMP) { fprintf(stderr, "linux: %s: more than %d callbacks\n", fn, NTRAMP); fflush(0); _exit(79); }
        P->target[P->n] = g;
        r = fp ? (uint64_t)(uintptr_t)trf[P->n] : (uint64_t)(uintptr_t)tri[P->n];
        P->n++;
    }
    pthread_mutex_unlock(&tr_mu);
    return r;
}

/* ---------------------------------------------------------------- names handed out at run time */
static const lx_bridge_fn *by_name(const char *name) {
    const lx_link *L = lx_img_desc.link;
    if (!name) return 0;
    for (uint32_t k = 0; k < L->nbridge; k++) if (!strcmp(L->bridge[k].name, name)) return &L->bridge[k];
    return 0;
}
uint64_t lx_bridge_stub(const char *name) { const lx_bridge_fn *f = by_name(name); return f ? f->stub : 0; }
/* GetProcAddress: the stub of the name, when the Mac's library has the function (a program tests for NULL to learn
   whether an extension is there); 0 otherwise */
static uint64_t proc_address(const char *name, const char *want_lib) {
    const lx_bridge_fn *f = by_name(name);
    if (!f || !f->stub || *f->why || (want_lib && strcmp(f->lib, want_lib))) return 0;
    return host_sym(f->lib, f->name, 0) ? f->stub : 0;
}
uint64_t lx_guest_redirect(uint64_t fn, uint64_t *fret);
static int special(const lx_bridge_fn *f, cpu_t *c, int64_t *r) {
    const char *n = f->name;
    if (f->guest) {   /* the program's own C library function of the same meaning (elf2mac LIBC_SAME) */
        uint64_t fr = 0; *r = (int64_t)lx_guest_redirect(f->guest, &fr);
        if (f->sig[0] == 'f' || f->sig[0] == 'd') c->x[0].q[0] = fr;   /* a floating-point result (SDL_atof, SDL_strtod) */
        return 1;
    }
    if (!strcmp(n, "SDL_GL_GetProcAddress") || !strcmp(n, "glXGetProcAddress") || !strcmp(n, "glXGetProcAddressARB")) {
        *r = (int64_t)proc_address((const char *)(uintptr_t)c->r[7], "gl"); return 1;
    }
    if (!strcmp(n, "eglGetProcAddress")) {
        const char *q = (const char *)(uintptr_t)c->r[7];
        *r = (int64_t)proc_address(q, q && !strncmp(q, "egl", 3) ? "egl" : "gl"); return 1;
    }
    if (!strcmp(n, "vkGetInstanceProcAddr") || !strcmp(n, "vkGetDeviceProcAddr")) {
        const char *q = (const char *)(uintptr_t)c->r[6];
        void *gpa = host_sym("vulkan", n, 0);
        /* the Mac's loader decides whether the instance or device has it; the program gets the stub, which calls the
           Mac's exported function of that name */
        *r = gpa && ((void *(*)(uint64_t, const char *))gpa)(c->r[7], q) ? (int64_t)proc_address(q, "vulkan") : 0;
        return 1;
    }
    if (!strcmp(n, "SDL_Vulkan_GetVkGetInstanceProcAddr")) { *r = (int64_t)proc_address("vkGetInstanceProcAddr", "vulkan"); return 1; }
    return 0;
}

/* SDL_AudioSpec carries its callback inside the structure (offset 16, userdata at 24): the desired spec is copied
   with the callback swapped for a host trampoline (the audio thread is SDL's; lx_rt.c gives it a guest thread) */
typedef struct { uint8_t b[32]; } audiospec;
static audiospec spec_copy[4]; static int nspec;
static uint64_t audio_spec(uint64_t g, const char *fn) {
    if (!g) return 0;
    audiospec *s = &spec_copy[nspec++ & 3]; memcpy(s, (const void *)(uintptr_t)g, sizeof *s);
    uint64_t cb; memcpy(&cb, s->b + 16, 8); cb = host_callback(cb, 0, fn); memcpy(s->b + 16, &cb, 8);
    return (uint64_t)(uintptr_t)s;
}

/* ---------------------------------------------------------------- printf-like calls */
/* the guest's va_list (SysV x86-64: gp_offset, fp_offset, overflow area, register save area) built from the
   registers and stack the caller left, past the fixed arguments; the program's own vsnprintf formats it, so every
   conversion means what it means on Linux (%ld, %Lf, glibc's own extensions) */
static char *guest_format(cpu_t *c, uint64_t fmt, int ngp, int nfp) {
    const lx_link *L = lx_img_desc.link;
    if (!L->vsnprintf_fn) return 0;
    static __thread uint8_t save[176]; static __thread uint64_t va[3]; static __thread char buf[4096];
    static const int gpr[6] = {7, 6, 2, 1, 8, 9};
    for (int k = 0; k < 6; k++) memcpy(save + 8 * k, &c->r[gpr[k]], 8);
    for (int k = 0; k < 8; k++) memcpy(save + 48 + 16 * k, &c->x[k], 16);
    va[0] = (uint64_t)(8 * ngp) | (uint64_t)(48 + 16 * nfp) << 32;
    va[1] = c->r[4] + 8 + 8 * (uint64_t)(ngp > 6 ? ngp - 6 : 0);   /* above the return address and fixed stack args */
    va[2] = (uint64_t)(uintptr_t)save;
    uint64_t a[4] = {(uint64_t)(uintptr_t)buf, sizeof buf, fmt, (uint64_t)(uintptr_t)va};
    lx_guest_call(L->vsnprintf_fn, a, 4);
    return buf;
}

/* ---------------------------------------------------------------- the call */
static __attribute__((noreturn)) void stop(const char *what, const lx_bridge_fn *f) {
    fprintf(stderr, "linux: %s %s\n", f->name, what); fflush(0); _exit(79);
}
int64_t lx_bridge(cpu_t *c, uint32_t id) {
    const lx_link *L = lx_img_desc.link;
    if (!L || id >= L->nbridge) { fprintf(stderr, "linux: bridged call %u is not in this program\n", id); fflush(0); _exit(79); }
    const lx_bridge_fn *f = &L->bridge[id];
    int64_t sr;
    if (special(f, c, &sr)) return sr;
    if (*f->why) { fprintf(stderr, "linux: %s is not carried to the Mac's %s (%s)\n", f->name, f->lib, f->why); fflush(0); _exit(79); }
    static void **fns; if (!fns) fns = calloc(L->nbridge, sizeof *fns);
    if (!fns[id]) {
        fns[id] = host_sym(f->lib, f->name, 0);
        if (!fns[id]) {
            int h = host_ix(f->lib);
            if (h >= 0 && hosts[h].missing && !open_host(f->lib, 0) && f->sig[0] != 'f' && f->sig[0] != 'd') return hosts[h].missing;
            open_host(f->lib, 1);
            fprintf(stderr, "linux: the Mac's %s has no %s\n", f->lib, f->name); fflush(0); _exit(79);
        }
    }
    static const int gpr[6] = {7, 6, 2, 1, 8, 9};               /* rdi rsi rdx rcx r8 r9 */
    uint64_t x[8] = {0}; double d[8] = {0}; int ng = 0, nx = 0, nd = 0;
    uint8_t stk[64] = {0}; unsigned so = 0;                     /* integers past x7, packed as Apple's ABI puts them */
    char *text = 0;
    for (const char *s = f->sig + 1; *s; s++) {
        if (*s == '.') break;
        if (*s == 'f' || *s == 'd') { if (nd >= 8) stop("has more than 8 floating-point arguments", f); memcpy(&d[nd], &c->x[nd].q[0], 8); nd++; continue; }
        /* the seventh integer argument on is on the stack, above the return address the stub's caller pushed */
        uint64_t v = ng < 6 ? c->r[gpr[ng]] : *(const uint64_t *)(uintptr_t)(c->r[4] + 8 + 8 * (uint64_t)(ng - 6));
        ng++;
        unsigned sz = 8;
        switch (*s) {
        case 'b': v = (uint8_t)v; sz = 1; break;
        case 'B': v = (uint64_t)(int64_t)(int8_t)v; sz = 1; break;
        case 'h': v = (uint16_t)v; sz = 2; break;
        case 'H': v = (uint64_t)(int64_t)(int16_t)v; sz = 2; break;
        case 'u': v = (uint32_t)v; sz = 4; break;
        case 'i': v = (uint64_t)(int64_t)(int32_t)v; sz = 4; break;
        case 'c': case 'C': v = host_callback(v, *s == 'C', f->name); break;
        case 'F':
            /* the format: everything after it is formatted now, guest-side, and the Mac function gets "%s", text */
            text = guest_format(c, v, ng, nd);
            if (!text) stop("needs the program's vsnprintf (a glibc program) to be formatted", f);
            v = (uint64_t)(uintptr_t)"%s";
            break;
        }
        if (!strcmp(f->name, "SDL_OpenAudioDevice") && ng == 3) v = audio_spec(v, f->name);
        if (!strcmp(f->name, "SDL_OpenAudio") && ng == 1) v = audio_spec(v, f->name);
        if (nx < 8) { x[nx++] = v; continue; }
        so = (so + sz - 1) & ~(sz - 1);
        if (so + sz > sizeof stk) stop("has more integer arguments than the bridge carries", f);
        memcpy(stk + so, &v, sz); so += sz;
    }
    uint64_t sw[8]; memcpy(sw, stk, sizeof sw);
    if (text) {
        /* a variadic Mac function: Apple's arm64 ABI passes the variadic part on the stack, so the call is made through
           a variadic prototype with the fixed arguments it had (the format now "%s") */
        typedef uint64_t (*v1)(uint64_t, ...); typedef uint64_t (*v2)(uint64_t, uint64_t, ...);
        typedef uint64_t (*v3)(uint64_t, uint64_t, uint64_t, ...); typedef uint64_t (*v4)(uint64_t, uint64_t, uint64_t, uint64_t, ...);
        void *p = fns[id];
        switch (nx) {
        case 1: return (int64_t)((v1)p)(x[0], text);
        case 2: return (int64_t)((v2)p)(x[0], x[1], text);
        case 3: return (int64_t)((v3)p)(x[0], x[1], x[2], text);
        case 4: return (int64_t)((v4)p)(x[0], x[1], x[2], x[3], text);
        default: stop("has more fixed arguments before its format than the bridge carries", f);
        }
    }
    if (f->sig[0] == 'f' || f->sig[0] == 'd') {
        double r = ((ffn)fns[id])(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
                                  sw[0], sw[1], sw[2], sw[3], sw[4], sw[5], sw[6], sw[7]);
        memcpy(&c->x[0].q[0], &r, 8); c->x[0].q[1] = 0;      /* a float result is in the low 32 bits, as in s0 */
        return 0;
    }
    if (f->sig[0] == 'Q') {
        /* a 16-byte structure of integers (xcb's iterators): x0:x1 on the Mac, rax:rdx for the program */
        typedef struct { uint64_t a, b; } two;
        typedef two (*qfn)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
        two r = ((qfn)fns[id])(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]);
        c->r[2] = r.b;
        return (int64_t)r.a;
    }
    return (int64_t)((gfn)fns[id])(x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7], d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
                                   sw[0], sw[1], sw[2], sw[3], sw[4], sw[5], sw[6], sw[7]);
}
