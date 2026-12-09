/* tests/mac64/abi_test.m: the m64 runtime's conversions between the program's convention (SysV x86-64) and the Mac's
   (Apple arm64), with no lifter: "program functions" are written by hand as lifted blocks (C over cpu_t, as
   pe2mac/lift_a64.py writes them), and "program calls" set up cpu_t as an x86-64 caller would.

     clang++ -x objective-c++ -arch arm64 -c runtime/m64/m64exc.mm -I runtime/m64 -I runtime/arm64 -o m64exc.o
     clang -arch arm64 -fexceptions -I runtime/m64 -I runtime/arm64 tests/mac64/abi_test.m runtime/m64/m64glue.c runtime/m64/m64abi.c \
         m64exc.o -framework Foundation -lffi -lobjc -lc++ -o abi_test && ./abi_test

   Each arm names what it proves and prints the values it compared. */
#include "m64.h"
#import <Foundation/Foundation.h>
#include <objc/runtime.h>
#include <signal.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>

typedef struct { double x, y; } pt;
typedef struct { double x, y, w, h; } rect;
typedef struct { int a; float b; } mix;
typedef struct { char s[24]; long n; } big;

/* ---------------------------------------------------------------- the fake program image and its code */
static uint8_t fake[0x4000] __attribute__((aligned(0x4000)));
#define A(k) ((uint64_t)(uintptr_t)fake + 0x100 * (k))
static void ret(cpu_t *c) { c->eip = LD64(0, c->r[4]); c->r[4] += 8; }
static double xd(cpu_t *c, int k) { double v; memcpy(&v, &c->x[k].q[0], 8); return v; }
static void setxd(cpu_t *c, int k, double v) { memcpy(&c->x[k].q[0], &v, 8); c->x[k].q[1] = 0; }
/* G1: double f(id self, SEL _cmd, double a, int b, pt p) = a + b + p.x * p.y + (self != 0) */
static void G1(cpu_t *c) { setxd(c, 0, xd(c, 0) + (double)(int32_t)c->r[2] + xd(c, 1) * xd(c, 2) + (c->r[7] != 0)); ret(c); MUSTTAIL return a64_go(c); }
/* G2: int cmp(const void *a, const void *b) */
static void G2(cpu_t *c) { int a = *(int *)(uintptr_t)c->r[7], b = *(int *)(uintptr_t)c->r[6]; c->r[0] = (uint64_t)(int64_t)(a - b); ret(c); MUSTTAIL return a64_go(c); }
/* G3: rect f(double s) - SysV: the result in memory, its buffer in rdi, s in xmm0 */
static void G3(cpu_t *c) { double s = xd(c, 0); rect r = {s, 2 * s, 3 * s, 4 * s}; memcpy((void *)(uintptr_t)c->r[7], &r, sizeof r); c->r[0] = c->r[7]; ret(c); MUSTTAIL return a64_go(c); }
/* G4: pt f(int k) - SysV: xmm0, xmm1 */
static void G4(cpu_t *c) { setxd(c, 0, (double)(int32_t)c->r[7]); setxd(c, 1, -(double)(int32_t)c->r[7]); ret(c); MUSTTAIL return a64_go(c); }
/* G5: long f(long a1..a8) - the seventh and eighth on the stack */
static void G5(cpu_t *c) { int64_t s = (int64_t)(c->r[7] + c->r[6] + c->r[2] + c->r[1] + c->r[8] + c->r[9]) + (int64_t)LD64(0, c->r[4] + 8) * 100 + (int64_t)LD64(0, c->r[4] + 16) * 1000; c->r[0] = (uint64_t)s; ret(c); MUSTTAIL return a64_go(c); }
/* batch 2: an exception through a program frame, a signal at the next dispatch, a typed callback */
static uint64_t key_sigaction, landed_rax, landed_rdx, sig_rip; static int sig_seen; static char caught_class[64];
static void push_call(cpu_t *c, uint64_t ra, uint64_t to) { c->r[4] -= 8; ST64(0, c->r[4], ra); c->eip = to; }
/* batch 4: the C++ half (abi_cxx.cpp) */
void m64t_throw_range(void); const void *m64t_ti_exception(void); const void *m64t_ti_runtime(void); const char *m64t_what(void *);
void *__cxa_begin_catch(void *); void __cxa_end_catch(void);
static int throw_cxx; static char caught_what[64];
static void throw_it(void) { if (throw_cxx) m64t_throw_range(); [NSException raise:@"M64Test" format:@"thrown by the Mac"]; }
void objc_end_catch(void); id objc_begin_catch(void *);
/* G6: F calls throw_it (the Mac); its call site's return address is A(6) + 5 */
static void G6(cpu_t *c) { push_call(c, A(6) + 5, (uint64_t)(uintptr_t)throw_it); MUSTTAIL return a64_go(c); }
/* G7: F's landing pad: what the program's catch does (objc_begin_catch / end), then F returns */
static void G7(cpu_t *c) { landed_rax = c->r[0]; landed_rdx = c->r[2];
    if (throw_cxx) { void *o = __cxa_begin_catch((void *)(uintptr_t)c->r[0]); snprintf(caught_what, sizeof caught_what, "%s", m64t_what(o)); __cxa_end_catch(); }
    else { id o = objc_begin_catch((void *)(uintptr_t)c->r[0]); snprintf(caught_class, sizeof caught_class, "%s", object_getClassName(o)); objc_end_catch(); }
    ret(c); MUSTTAIL return a64_go(c); }
/* G13 (batch 5): a C++ override returning a class through memory (8 bytes, not trivially copyable): rdi = where,
   rsi = k; the class's one field = k * 3; rax = where */
static void G13(cpu_t *c) { ST64(0, c->r[7], c->r[6] * 3); c->r[0] = c->r[7]; ret(c); MUSTTAIL return a64_go(c); }
long m64t_call_nt(void *fp, long k);
/* a host function with long double: x86-64 passes x on the stack as 80 bits, *out is 80 bits in the program's memory */
static long double ldfun(long double x, int k, long double *out) { *out = x * k; return x + k; }
/* batch 4: a host function returning a 32-byte structure in memory, called untyped as a C++ import marked M64_SRET */
typedef struct { long a, b, c, d; } quad;
static quad mkquad(long x, long y) { quad q = {x, y, x + y, x * y}; return q; }
/* G8: a signal handler of the program's: (sig, siginfo, ucontext) */
static void G8(cpu_t *c) { sig_seen = (int)c->r[7]; uint64_t mc = LD64(0, c->r[2] + 48); sig_rip = LD64(0, mc + 16 + 128); ret(c); MUSTTAIL return a64_go(c); }
static uint8_t sigact[16];
static void G9(cpu_t *c) { c->r[7] = SIGUSR2; c->r[6] = (uint64_t)(uintptr_t)sigact; c->r[2] = 0; push_call(c, A(10), key_sigaction); MUSTTAIL return a64_go(c); }
static void G10(cpu_t *c) { c->r[7] = SIGUSR2; push_call(c, A(11), (uint64_t)(uintptr_t)raise); MUSTTAIL return a64_go(c); }
static void G11(cpu_t *c) { ret(c); MUSTTAIL return a64_go(c); }
/* G12: double f(rect r): SysV passes the 32-byte rect in memory, above the return address */
static void G12(cpu_t *c) { rect r; memcpy(&r, (void *)(uintptr_t)(c->r[4] + 8), sizeof r); setxd(c, 0, r.x + 2 * r.y + 3 * r.w + 4 * r.h); ret(c); MUSTTAIL return a64_go(c); }
static const a64_entry64 map[] = {{0, G1}, {0, G2}, {0, G3}, {0, G4}, {0, G5}, {0, G6}, {0, G7}, {0, G8}, {0, G9}, {0, G10}, {0, G11}, {0, G12}, {0, G13}};
#define NMAP (sizeof map / sizeof *map)
static a64_entry64 mapw[NMAP];
static a64_mod64 mod = {0, NMAP, 0, mapw, 0, 0};
static m64_urule urule[1];
static const m64_sig sigs[1];

/* the runtime's m64_prog with one image, writable here (it is filled at start: the fake image's address is known only
   then); a const object written through a cast would have its stores dropped by the compiler. m64load.c (which has
   m64_image_of) is not linked: the test is its own loader */
static m64_image img_w;
static const m64_image *imgs_w[1] = {&img_w};
m64_program m64_prog_w __asm__("_m64_prog");
const m64_image *m64_image_of(uint64_t a) { return a - img_w.base < img_w.size ? &img_w : 0; }

/* ---------------------------------------------------------------- host functions the "program" calls */
static rect mkrect(double a, double b, double c, double d) { rect r = {a, b, c, d}; return r; }
static double usept(pt p, int k) { return p.x * 10 + p.y + k * 1000; }
static int usemix(mix m) { return m.a * 100 + (int)(m.b * 10); }
static long usebig(big b, int k) { return (long)strlen(b.s) * 100 + b.n + k; }
static pt mkpt(double a) { pt p = {a, a / 2}; return p; }
static double apply_rect(double (*f)(rect)) { rect r = {1, 2, 3, 4}; return f(r); }
static double many(double a, double b, double c, double d, double e, double f, double g, double h, double i, double j) { return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8 + i * 9 + j * 10; }

static int fails, oks;
static void arm(const char *name, int ok, const char *fmt, ...) {
    char b[300]; va_list ap; va_start(ap, fmt); vsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    printf("%s %s: %s\n", ok ? "ok  " : "FAIL", name, b); if (ok) oks++; else fails++;
}

/* a "program call": cpu_t as an x86-64 caller leaves it (registers set by the caller of this helper), a return address
   pushed, then the adapter; stack words above the return address in stk */
static uint64_t gstack[4096];
static cpu_t *prep(const uint64_t *stk, int ns) {
    cpu_t *c = m64_cpu();
    uint64_t sp = ((uint64_t)(uintptr_t)&gstack[2048]) & ~15ull;
    for (int k = 0; k < ns; k++) ST64(0, sp + 8 + 8ull * (uint64_t)k, stk[k]);
    ST64(0, sp, 0x1234);
    c->r[4] = sp;
    return c;
}
static void setd(cpu_t *c, int k, double v) { setxd(c, k, v); }

int main(void) {
    /* the fake image: its code addresses, sorted, and the image record */
    for (unsigned k = 0; k < NMAP; k++) { mapw[k].orig = A(k + 1); mapw[k].fn = map[k].fn; }
    mod.base = (uint64_t)(uintptr_t)fake;
    m64_image *I = &img_w; m64_program *P = &m64_prog_w;
    I->name = "abi_test"; I->base = (uint64_t)(uintptr_t)fake; I->size = sizeof fake; I->code = &mod;
    P->images = imgs_w; P->nimage = 1; P->sigs = sigs; P->nsig = 0;
    setvbuf(stdout, 0, _IONBF, 0);
    m64_fault_init();
    m64_jmp_init();
    m64_exc_init();
    m64_sig_init();
    key_sigaction = m64_raw_key("sigaction");
    /* F (A(6)): frameless at its call site (CFA = rsp after the return + 8), its LSDA at fake + 0x2000: one call site
       covering the whole function, landing pad A(7), one action: type filter 1 = @catch (NSException *) */
    {
        uint8_t *l = fake + 0x2000; int k = 0;
        l[k++] = 0xff; l[k++] = 0x00; int tto = k++; l[k++] = 0x01; int csl = k++;
        int cs0 = k; l[k++] = 0x00; l[k++] = 0x40; l[k++] = 0x80; l[k++] = 0x02; l[k++] = 0x01;   /* start 0, len 64, lp 0x100 (uleb: A(7)), action 1 */
        l[csl] = (uint8_t)(k - cs0);
        l[k++] = 0x01; l[k++] = 0x00;                                     /* filter 1, no next */
        void *eh = dlsym(RTLD_DEFAULT, "OBJC_EHTYPE_$_NSException");    /* type 1: @catch (NSException *) */
        memcpy(l + k, &eh, 8); k += 8;
        l[tto] = (uint8_t)(k - (tto + 1));
        urule[0].ra = A(6) + 5; urule[0].start = A(6); urule[0].lsda = (uint64_t)(uintptr_t)l; urule[0].cfa_off = 8; urule[0].cfa_rbp = 0;
        for (int j = 0; j < 6; j++) urule[0].saved[j] = 0x7fff;
        P->urules = urule; P->nurule = 1;
    }
    { uint64_t h = A(8); memcpy(sigact, &h, 8); }
    uint8_t *ttype_slot = fake + 0x2000 + 12;   /* the LSDA's one type entry (filter 1), after the 12 header/call-site/action bytes */

    /* 1. a printf-like call: integers, a double and a string after the format, al = 1 */
    {
        char buf[64]; static const char *const enc[] = {"i", "*", "Q", "r*"};
        cpu_t *c = prep(0, 0);
        c->r[7] = (uint64_t)(uintptr_t)buf; c->r[6] = sizeof buf; c->r[2] = (uint64_t)(uintptr_t)"%d %.2f %s|%ld"; c->r[1] = 5;
        setd(c, 0, 2.5); c->r[8] = (uint64_t)(uintptr_t)"x"; c->r[9] = 7; c->r[0] = 1;
        m64_call_host(c, (void *)snprintf, enc, 4, 1, 2, 1, 0);
        arm("snprintf: integers, a double and a string from SysV registers become Apple's variadic stack", !strcmp(buf, "5 2.50 x|7") && c->r[0] == 10, "\"%s\" -> %lld", buf, (long long)c->r[0]);
    }
    /* 2. ten doubles to a printf-like function: eight in xmm, two on the stack */
    {
        char buf[200]; static const char *const enc[] = {"i", "*", "Q", "r*"};
        double s1 = 9.5, s2 = 10.5; uint64_t stk[2]; memcpy(&stk[0], &s1, 8); memcpy(&stk[1], &s2, 8);
        cpu_t *c = prep(stk, 2);
        c->r[7] = (uint64_t)(uintptr_t)buf; c->r[6] = sizeof buf; c->r[2] = (uint64_t)(uintptr_t)"%g %g %g %g %g %g %g %g %g %g";
        for (int k = 0; k < 8; k++) setd(c, k, k + 1.5);
        c->r[0] = 8;
        m64_call_host(c, (void *)snprintf, enc, 4, 1, 2, 1, 0);
        arm("snprintf: the ninth and tenth doubles come from the program's stack", !strcmp(buf, "1.5 2.5 3.5 4.5 5.5 6.5 7.5 8.5 9.5 10.5"), "\"%s\"", buf);
    }
    /* 3. a structure result in memory (SysV) from an Apple HFA of four doubles */
    {
        static const char *const enc[] = {"{rect=dddd}", "d", "d", "d", "d"};
        rect out = {0}; cpu_t *c = prep(0, 0);
        c->r[7] = (uint64_t)(uintptr_t)&out; for (int k = 0; k < 4; k++) setd(c, k, k + 1);
        m64_call_host(c, (void *)mkrect, enc, 5, 0, -1, 0, 0);
        arm("a 32-byte rect result: Apple returns it in d0-d3, the program gets it in its buffer (rdi) and rax names it",
            out.x == 1 && out.y == 2 && out.w == 3 && out.h == 4 && c->r[0] == (uint64_t)(uintptr_t)&out, "%g %g %g %g rax ok %d", out.x, out.y, out.w, out.h, c->r[0] == (uint64_t)(uintptr_t)&out);
    }
    /* 4. a two-double structure by value (SysV: two SSE eightbytes) and an int */
    {
        static const char *const enc[] = {"d", "{pt=dd}", "i"};
        cpu_t *c = prep(0, 0); setd(c, 0, 3); setd(c, 1, 4); c->r[7] = 0xffffffff00000002ull;   /* upper half: garbage */
        m64_call_host(c, (void *)usept, enc, 3, 0, -1, 0, 0);
        double r = xd(c, 0);
        arm("a pt argument from xmm0/xmm1 and an int whose upper half is garbage", r == 2034, "%g", r);
    }
    /* 5. {int, float}: one INTEGER eightbyte in SysV */
    {
        static const char *const enc[] = {"i", "{mix=if}"};
        mix m = {7, 0.5f}; uint64_t w; memcpy(&w, &m, 8);
        cpu_t *c = prep(0, 0); c->r[7] = w;
        m64_call_host(c, (void *)usemix, enc, 2, 0, -1, 0, 0);
        arm("an {int, float} structure travels in one general register (SysV INTEGER)", (int)c->r[0] == 705, "%d", (int)c->r[0]);
    }
    /* 6. a 32-byte structure by value: on the program's stack, by reference on Apple arm64 */
    {
        static const char *const enc[] = {"q", "{big=[24c]q}", "i"};
        big b; memset(&b, 0, sizeof b); strcpy(b.s, "abcd"); b.n = 50;
        uint64_t stk[4]; memcpy(stk, &b, 32);
        cpu_t *c = prep(stk, 4); c->r[7] = 3;
        m64_call_host(c, (void *)usebig, enc, 3, 0, -1, 0, 0);
        arm("a 32-byte structure argument read from the program's stack", (long)c->r[0] == 453, "%ld", (long)c->r[0]);
    }
    /* 7. a pt result: Apple HFA d0/d1 -> xmm0/xmm1 */
    {
        static const char *const enc[] = {"{pt=dd}", "d"};
        cpu_t *c = prep(0, 0); setd(c, 0, 8);
        m64_call_host(c, (void *)mkpt, enc, 2, 0, -1, 0, 0);
        arm("a pt result lands in xmm0 and xmm1", xd(c, 0) == 8 && xd(c, 1) == 4, "%g %g", xd(c, 0), xd(c, 1));
    }
    /* 8. ten double arguments to a non-variadic function: eight registers, two stack words */
    {
        static const char *const enc[] = {"d", "d", "d", "d", "d", "d", "d", "d", "d", "d", "d"};
        double s1 = 9, s2 = 10; uint64_t stk[2]; memcpy(&stk[0], &s1, 8); memcpy(&stk[1], &s2, 8);
        cpu_t *c = prep(stk, 2); for (int k = 0; k < 8; k++) setd(c, k, k + 1);
        m64_call_host(c, (void *)many, enc, 11, 0, -1, 0, 0);
        arm("ten doubles: the last two from the program's stack", xd(c, 0) == 385, "%g", xd(c, 0));
    }
    /* 9. a typed entry: the Mac calls a method of the program (double, int, pt) */
    {
        double (*f)(void *, void *, double, int, pt) = (double (*)(void *, void *, double, int, pt))m64_typed_entry(A(1), "d48@0:8d16i24{pt=dd}28");
        pt p = {3, 5};
        double r = f((void *)1, 0, 1.5, 4, p);
        arm("a typed entry: Apple's d0, w2 and the pt in d1/d2 become xmm0, edx (third integer: self, _cmd, b) and xmm1/xmm2", r == 1.5 + 4 + 15 + 1, "%g", r);
    }
    /* 10. a typed entry returning a 32-byte structure: the program writes the buffer the entry gives it */
    {
        rect (*f)(double) = (rect (*)(double))m64_typed_entry(A(3), "{rect=dddd}8d0");
        rect r = f(2);
        arm("a typed entry whose result the program returns in memory: Apple's caller gets it back in d0-d3", r.x == 2 && r.y == 4 && r.w == 6 && r.h == 8, "%g %g %g %g", r.x, r.y, r.w, r.h);
    }
    /* 11. a typed entry returning a pt: xmm0/xmm1 -> d0/d1 */
    {
        pt (*f)(int) = (pt (*)(int))m64_typed_entry(A(4), "{pt=dd}4i0");
        pt p = f(6);
        arm("a typed entry returning pt", p.x == 6 && p.y == -6, "%g %g", p.x, p.y);
    }
    /* 12. a callback through the pool: qsort calls the program's comparison */
    {
        int v[] = {5, 1, 4, 2, 3};
        int (*cmp)(const void *, const void *) = (int (*)(const void *, const void *))(uintptr_t)m64_callback(A(2));
        qsort(v, 5, sizeof *v, cmp);
        arm("qsort calls the program's comparison through a pool entry", v[0] == 1 && v[1] == 2 && v[2] == 3 && v[3] == 4 && v[4] == 5, "%d %d %d %d %d", v[0], v[1], v[2], v[3], v[4]);
    }
    /* 13. the fault path: the Mac jumps straight to the program's address (not executable) */
    {
        int v[] = {9, 7, 8};
        qsort(v, 3, sizeof *v, (int (*)(const void *, const void *))(uintptr_t)A(2));
        arm("a jump straight to the program's code faults and runs it as a call", v[0] == 7 && v[1] == 8 && v[2] == 9, "%d %d %d", v[0], v[1], v[2]);
    }
    /* 14. eight integer arguments through an entry: x6, x7 become the program's stack arguments */
    {
        long (*f)(long, long, long, long, long, long, long, long) = (long (*)(long, long, long, long, long, long, long, long))(uintptr_t)m64_callback(A(5));
        long r = f(1, 2, 3, 4, 5, 6, 7, 8);
        arm("an untyped entry: the seventh and eighth integers reach the program's stack", r == 21 + 700 + 8000, "%ld", r);
    }
    /* 15. a pool entry handed back to the program lands in its own code */
    arm("m64_guest_of maps a pool entry back to the program's function", m64_guest_of(m64_callback(A(2))) == A(2) && m64_guest_of(12345) == 12345, "");
    /* 16. vsnprintf with the program's x86-64 va_list (two integers in the save area, a double past it) */
    {
        char buf[64]; static const char *const enc[] = {"i", "*", "Q", "r*", "*"};
        uint8_t save[176] = {0}; uint64_t a1 = 11, a2 = 22; memcpy(save + 0, &a1, 8); memcpy(save + 8, &a2, 8);
        double dv = 0.75; uint64_t ov[2]; memcpy(&ov[0], &dv, 8);
        struct { uint32_t gp, fp; uint64_t ov, save; } va = {0, 176, (uint64_t)(uintptr_t)ov, (uint64_t)(uintptr_t)save};
        cpu_t *c = prep(0, 0);
        c->r[7] = (uint64_t)(uintptr_t)buf; c->r[6] = sizeof buf; c->r[2] = (uint64_t)(uintptr_t)"%d-%d-%.2f"; c->r[1] = (uint64_t)(uintptr_t)&va;
        m64_call_host(c, (void *)vsnprintf, enc, 5, 0, 2, 4, 0);
        arm("vsnprintf: the program's x86-64 va_list rebuilt as Apple's", !strcmp(buf, "11-22-0.75"), "\"%s\"", buf);
    }
    /* 17. an exception the Mac throws inside a program call lands in the program's catch (...) */
    {
        uint64_t r = m64_call(A(6), 0, 0, 0, 0, 0, 0, 0, 0, 0); (void)r;
        arm("an NSException thrown by the Mac lands in the program's landing pad: rax = the exception, rdx = the selector, objc_begin_catch gives the object",
            landed_rax != 0 && landed_rdx == 1 && !strcmp(caught_class, "NSException"), "rax %#llx rdx %llu class %s", (unsigned long long)landed_rax, (unsigned long long)landed_rdx, caught_class);
    }
    /* 18. no handler in the program's frames: the Mac's caller gets the exception */
    {
        /* F without an LSDA lets it pass to the level's top */
        int got = 0;
        uint64_t lsda0 = urule[0].lsda; urule[0].lsda = 0;
        @try { m64_call(A(6), 0, 0, 0, 0, 0, 0, 0, 0, 0); } @catch (NSException *e) { got = !strcmp(e.name.UTF8String, "M64Test"); }
        urule[0].lsda = lsda0;
        cpu_t *c = m64_cpu();
        arm("an exception no program frame handles goes on to the Mac's caller, and the call level is undone", got && c->depth == 0, "caught %d depth %u", got, c->depth);
    }
    /* 19. a signal raised inside a program call runs the program's handler at the next dispatch */
    {
        m64_call(A(9), 0, 0, 0, 0, 0, 0, 0, 0, 0);
        arm("sigaction with the program's handler; raise() inside a program call runs it at the next dispatch, with rip = where it goes on",
            sig_seen == SIGUSR2 && sig_rip == A(11), "sig %d rip %#llx (want %#llx)", sig_seen, (unsigned long long)sig_rip, (unsigned long long)A(11));
    }
    /* 20/21. a callback taking a 32-byte structure: typed from its prototype it is right; untyped it is not */
    {
        static const char *const enc[] = {"d", "^?"}; static const char *const cb1[] = {"d", "{rect=dddd}", 0}; static const char *const *const cb[] = {0, cb1};
        cpu_t *c = prep(0, 0); c->r[7] = A(12);
        m64_call_host(c, (void *)apply_rect, enc, 2, 0, -1, 0, cb);
        arm("a callback with a rect argument, typed from its prototype: Apple's d0-d3 become the program's stack", xd(c, 0) == 30, "%g", xd(c, 0));
        c = prep(0, 0); c->r[7] = A(12);
        static const char *const enc2[] = {"d", "^?"};   /* another key: a fresh parse with no prototype */
        m64_call_host(c, (void *)apply_rect, enc2, 2, 0, -1, 0, 0);
        arm("negative control: the same callback untyped does not see the rect", xd(c, 0) != 30, "%g", xd(c, 0));
    }
    /* 22. batch 4: a function returning in memory, untyped (a C++ import): the result's address from rdi into x8,
       the arguments from rsi on, rax = the address */
    {
        quad q = {0}; cpu_t *c = prep(0, 0);
        c->r[7] = (uint64_t)(uintptr_t)&q; c->r[6] = 6; c->r[2] = 7;
        m64_call_generic_sret(c, (void *)mkquad);
        arm("an untyped call returning in memory: x8 = the program's buffer (rdi), x0/x1 = rsi/rdx, rax = the buffer",
            q.a == 6 && q.b == 7 && q.c == 13 && q.d == 42 && c->r[0] == (uint64_t)(uintptr_t)&q, "%ld %ld %ld %ld", q.a, q.b, q.c, q.d);
    }
    /* 23-24. batch 4: a C++ exception the Mac throws (std::out_of_range), caught by the program's catch of a public base */
    {
        const void *ti = m64t_ti_exception(); memcpy(ttype_slot, &ti, 8); throw_cxx = 1; caught_what[0] = 0; landed_rdx = 0;
        m64_call(A(6), 0, 0, 0, 0, 0, 0, 0, 0, 0);
        arm("std::out_of_range from the Mac lands in the program's catch (std::exception &): selector 1, what() through the base",
            landed_rdx == 1 && !strcmp(caught_what, "index 9 of 3"), "rdx %llu what \"%s\"", (unsigned long long)landed_rdx, caught_what);
        int got = 0;
        ti = m64t_ti_runtime(); memcpy(ttype_slot, &ti, 8);
        @try { m64_call(A(6), 0, 0, 0, 0, 0, 0, 0, 0, 0); } @catch (id e) { got = 1; } @catch (...) { got = 2; }
        arm("negative control: a catch of std::runtime_error (not a base of out_of_range) does not take it; it reaches the Mac's caller",
            got == 2 && m64_cpu()->depth == 0, "got %d depth %u", got, m64_cpu()->depth);
        throw_cxx = 0;
    }
    /* 25. batch 5: long double through a typed call: x from the program's stack (80 bits), *out converted back to 80 bits
       for the program, the result in st0 */
    {
        uint8_t x80[16] __attribute__((aligned(16))), out80[16] __attribute__((aligned(16))) = {0}; f80_store(x80, 2.5);
        /* prep's stack words start 16-aligned + 8; a long double argument sits at the next 16-byte boundary */
        uint64_t stk[3] = {0}; memcpy(&stk[1], x80, 16);
        static const char *const enc[] = {"D", "D", "i", "^D"};
        cpu_t *c = prep(stk, 3); c->r[7] = 4; c->r[6] = (uint64_t)(uintptr_t)out80;
        m64_call_host(c, (void *)ldfun, enc, 4, 0, -1, 0, 0);
        double res = c->ftag[c->top] ? -1 : c->st[c->top], o = f80_load(out80);
        arm("long double: x from the stack's 80 bits, *out back to 80 bits, the result in st0", res == 6.5 && o == 10.0, "result %g out %g", res, o);
    }
    /* 26. batch 5: a typed entry returning a C++ class through memory ("!"): the caller's x8 buffer is the program's rdi */
    {
        void *e = m64_typed_entry(A(13), "!{nt=q}16q8");
        long v = m64t_call_nt(e, 7);
        arm("a C++ override returning a class through memory: Apple's x8 becomes the program's rdi, built in place", v == 21, "%ld", v);
    }
    printf("abi_test: %d ok, %d failed\n", oks, fails);
    return fails != 0;
}
