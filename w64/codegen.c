/* Run-time code generators (DAISY-1.3.md "Run-time code generators", tools/codegen.py): a program that asks for memory
   it can write machine code into and then run. DAISY runs only code it rewrote ahead of time, so such a request is
   answered here, by the library that made it:
   - a generator that falls back to an interpreter when it gets no code memory (LuaJIT, PCRE2's JIT, SLJIT): the
     request fails, as on a system that refuses executable memory, and the library goes on without its JIT;
   - any other: the program stops at once, naming the library and the generator, on screen and in its log, instead of
     failing later on a jump into memory nothing rewrote.
   Memory inside a library's own image is not run-time code (a program that makes its import table or a hook in its own
   pages writable and executable again): it passes as before. The table below is tools/codegen.py's GENERATORS (its
   selftest holds the two to each other). */
#include "w64.h"
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
extern char **environ;
const w64_mod *w64_mod_at(uint64_t);

static const struct { const char *name; const char *pat[3]; int fallback; } GEN[] = {
    {"LuaJIT", {"LuaJIT 2."}, 1},
    {"PCRE2 JIT", {"pcre2_jit_compile", "PCRE2 JIT"}, 1},
    {"SLJIT", {"SLJIT", "sljit_generate_code"}, 1},
    {"V8 (Chromium, Node.js)", {"v8::internal", "V8 is running", "--jitless"}, 0},
    {"Chromium Embedded Framework", {"cef_initialize", "libcef"}, 0},
    {"SpiderMonkey", {"js::jit::", "SpiderMonkey"}, 0},
    {"JavaScriptCore", {"JavaScriptCore"}, 0},
    {"asmjit", {"asmjit::", "AsmJit"}, 0},
    {"Xbyak", {"xbyak", "Xbyak"}, 0},
    {"LLVM", {"LLVM ERROR", "llvm::"}, 0},
    {"Mono JIT", {"mono_jit_init", "Mono JIT compiler"}, 0},
    {"CoreCLR JIT", {"clrjit.dll", "coreclr_initialize"}, 0},
    {"Java HotSpot", {"Java HotSpot", "JVM_CreateJavaVM"}, 0},
    {"emulator dynarec", {"dynarec", "Dynarec", "recompiler"}, 0},
    {"function hooking (MinHook, Detours)", {"MH_CreateHook", "DetourAttach", "DetourTransactionBegin"}, 0},
};
#define NGEN (sizeof GEN / sizeof *GEN)

/* the generator a module's bytes name (by its own strings), or -1 */
static int gen_of(const w64_mod *m) {
    if (!m) return -1;
    for (unsigned k = 0; k < NGEN; k++)
        for (int j = 0; j < 3 && GEN[k].pat[j]; j++)
            if (memmem((const void *)(uintptr_t)m->base, m->size, GEN[k].pat[j], strlen(GEN[k].pat[j]))) return (int)k;
    return -1;
}

/* the program's return address for the Windows function being answered: on arm64 the lifted call left it on the
   program's stack (the thunk runs before the return); on x86-64 it is the native's own */
uint64_t w64_guest_ret(uint64_t host_ret) {
#if W64_LIFTED
    (void)host_ret; cpu_t *c = a64_cpu(); return c ? *(const uint64_t *)(uintptr_t)c->r[4] : 0;
#else
    return host_ret;
#endif
}

static void alert(const char *what) {
    if (getenv("W64_NOALERT")) return;
    char m[600]; size_t k = 0;
    for (const char *q = what; *q && k < 500; q++) m[k++] = (*q == '"' || *q == '\\' || *q == '\n') ? '\'' : *q;
    m[k] = 0;
    char sc[900]; snprintf(sc, sizeof sc, "display alert \"This program stopped\" message \"%s\" as critical", m);
    char *argv[] = {"/usr/bin/osascript", "-e", sc, 0}; pid_t pid; posix_spawn(&pid, argv[0], 0, 0, argv, environ);
}

/* addr, n: the memory; prot: the Windows protection asked for; call: VirtualAlloc or VirtualProtect; ret: the
   program's return address. 0: not run-time code (no execute bit, or inside a library's image); 1: refuse it (a
   generator with an interpreter to fall back to). Stops the program otherwise. */
int w64_codegen(uint64_t addr, uint64_t n, uint32_t prot, const char *call, uint64_t ret) {
    if (!(prot & 0xf0)) return 0;                                      /* PAGE_EXECUTE* only */
    if (addr && w64_mod_at(addr) && w64_mod_at(addr + (n ? n - 1 : 0)) == w64_mod_at(addr)) return 0;
    const w64_mod *m = w64_mod_at(ret);
    int g = gen_of(m);
    if (g >= 0 && GEN[g].fallback) {
        static int told; if (!told++) fprintf(stderr, "w64: %s (%s) gets no code memory: it runs without its JIT\n", GEN[g].name, m ? m->name : "?");
        return 1;
    }
    char b[500];
    snprintf(b, sizeof b, "%s makes machine code while it runs (%s, %s with an execute protection %#x on memory outside every "
             "library). DAISY runs only code it rewrote ahead of time, and this generator has no route yet (DAISY-1.3.md, "
             "run-time code generators).", m ? m->name : "a part of the program", g >= 0 ? GEN[g].name : "a generator DAISY does not name",
             call, prot);
    fprintf(stderr, "w64: %s\n", b); fflush(0);
    alert(b);
    _exit(77);
}
