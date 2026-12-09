/* tests/mac64/abi_test.c: the m64 runtime's conversions between the program's convention (SysV x86-64) and the Mac's
   (Apple arm64), with no lifter: "program functions" are written by hand as lifted blocks (C over cpu_t, as
   pe2mac/lift_a64.py writes them), and "program calls" set up cpu_t as an x86-64 caller would.

     clang -arch arm64 -I runtime/m64 -I runtime/arm64 tests/mac64/abi_test.c runtime/m64/m64glue.c runtime/m64/m64abi.c \
         -lffi -lobjc -o abi_test && ./abi_test

   Each arm names what it proves and prints the values it compared. */
#include "m64.h"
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
static const a64_entry64 map[] = {{0, G1}, {0, G2}, {0, G3}, {0, G4}, {0, G5}};
static a64_entry64 mapw[5];
static a64_mod64 mod = {0, 5, 0, mapw, 0, 0};
static const m64_sig sigs[1];

/* the runtime's m64_img, writable here (it is filled at start: the fake image's address is known only then); a const
   object written through a cast would have its stores dropped by the compiler */
m64_image m64_img_w __asm__("_m64_img");

/* ---------------------------------------------------------------- host functions the "program" calls */
static rect mkrect(double a, double b, double c, double d) { rect r = {a, b, c, d}; return r; }
static double usept(pt p, int k) { return p.x * 10 + p.y + k * 1000; }
static int usemix(mix m) { return m.a * 100 + (int)(m.b * 10); }
static long usebig(big b, int k) { return (long)strlen(b.s) * 100 + b.n + k; }
static pt mkpt(double a) { pt p = {a, a / 2}; return p; }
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
    for (int k = 0; k < 5; k++) { mapw[k].orig = A(k + 1); mapw[k].fn = map[k].fn; }
    mod.base = (uint64_t)(uintptr_t)fake;
    m64_image *I = &m64_img_w;
    I->name = "abi_test"; I->base = (uint64_t)(uintptr_t)fake; I->size = sizeof fake; I->code = &mod; I->sigs = sigs; I->nsig = 0;
    setvbuf(stdout, 0, _IONBF, 0);
    m64_fault_init();
    m64_jmp_init();

    /* 1. a printf-like call: integers, a double and a string after the format, al = 1 */
    {
        char buf[64]; static const char *const enc[] = {"i", "*", "Q", "r*"};
        cpu_t *c = prep(0, 0);
        c->r[7] = (uint64_t)(uintptr_t)buf; c->r[6] = sizeof buf; c->r[2] = (uint64_t)(uintptr_t)"%d %.2f %s|%ld"; c->r[1] = 5;
        setd(c, 0, 2.5); c->r[8] = (uint64_t)(uintptr_t)"x"; c->r[9] = 7; c->r[0] = 1;
        m64_call_host(c, (void *)snprintf, enc, 4, 1, 2, 1);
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
        m64_call_host(c, (void *)snprintf, enc, 4, 1, 2, 1);
        arm("snprintf: the ninth and tenth doubles come from the program's stack", !strcmp(buf, "1.5 2.5 3.5 4.5 5.5 6.5 7.5 8.5 9.5 10.5"), "\"%s\"", buf);
    }
    /* 3. a structure result in memory (SysV) from an Apple HFA of four doubles */
    {
        static const char *const enc[] = {"{rect=dddd}", "d", "d", "d", "d"};
        rect out = {0}; cpu_t *c = prep(0, 0);
        c->r[7] = (uint64_t)(uintptr_t)&out; for (int k = 0; k < 4; k++) setd(c, k, k + 1);
        m64_call_host(c, (void *)mkrect, enc, 5, 0, -1, 0);
        arm("a 32-byte rect result: Apple returns it in d0-d3, the program gets it in its buffer (rdi) and rax names it",
            out.x == 1 && out.y == 2 && out.w == 3 && out.h == 4 && c->r[0] == (uint64_t)(uintptr_t)&out, "%g %g %g %g rax ok %d", out.x, out.y, out.w, out.h, c->r[0] == (uint64_t)(uintptr_t)&out);
    }
    /* 4. a two-double structure by value (SysV: two SSE eightbytes) and an int */
    {
        static const char *const enc[] = {"d", "{pt=dd}", "i"};
        cpu_t *c = prep(0, 0); setd(c, 0, 3); setd(c, 1, 4); c->r[7] = 0xffffffff00000002ull;   /* upper half: garbage */
        m64_call_host(c, (void *)usept, enc, 3, 0, -1, 0);
        double r = xd(c, 0);
        arm("a pt argument from xmm0/xmm1 and an int whose upper half is garbage", r == 2034, "%g", r);
    }
    /* 5. {int, float}: one INTEGER eightbyte in SysV */
    {
        static const char *const enc[] = {"i", "{mix=if}"};
        mix m = {7, 0.5f}; uint64_t w; memcpy(&w, &m, 8);
        cpu_t *c = prep(0, 0); c->r[7] = w;
        m64_call_host(c, (void *)usemix, enc, 2, 0, -1, 0);
        arm("an {int, float} structure travels in one general register (SysV INTEGER)", (int)c->r[0] == 705, "%d", (int)c->r[0]);
    }
    /* 6. a 32-byte structure by value: on the program's stack, by reference on Apple arm64 */
    {
        static const char *const enc[] = {"q", "{big=[24c]q}", "i"};
        big b; memset(&b, 0, sizeof b); strcpy(b.s, "abcd"); b.n = 50;
        uint64_t stk[4]; memcpy(stk, &b, 32);
        cpu_t *c = prep(stk, 4); c->r[7] = 3;
        m64_call_host(c, (void *)usebig, enc, 3, 0, -1, 0);
        arm("a 32-byte structure argument read from the program's stack", (long)c->r[0] == 453, "%ld", (long)c->r[0]);
    }
    /* 7. a pt result: Apple HFA d0/d1 -> xmm0/xmm1 */
    {
        static const char *const enc[] = {"{pt=dd}", "d"};
        cpu_t *c = prep(0, 0); setd(c, 0, 8);
        m64_call_host(c, (void *)mkpt, enc, 2, 0, -1, 0);
        arm("a pt result lands in xmm0 and xmm1", xd(c, 0) == 8 && xd(c, 1) == 4, "%g %g", xd(c, 0), xd(c, 1));
    }
    /* 8. ten double arguments to a non-variadic function: eight registers, two stack words */
    {
        static const char *const enc[] = {"d", "d", "d", "d", "d", "d", "d", "d", "d", "d", "d"};
        double s1 = 9, s2 = 10; uint64_t stk[2]; memcpy(&stk[0], &s1, 8); memcpy(&stk[1], &s2, 8);
        cpu_t *c = prep(stk, 2); for (int k = 0; k < 8; k++) setd(c, k, k + 1);
        m64_call_host(c, (void *)many, enc, 11, 0, -1, 0);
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
        m64_call_host(c, (void *)vsnprintf, enc, 5, 0, 2, 4);
        arm("vsnprintf: the program's x86-64 va_list rebuilt as Apple's", !strcmp(buf, "11-22-0.75"), "\"%s\"", buf);
    }
    printf("abi_test: %d ok, %d failed\n", oks, fails);
    return fails != 0;
}
