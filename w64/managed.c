/* The start of a .NET program compiled ahead of time (tools/daisynet.py). Built only with DAISY_MANAGED. */
#ifdef DAISY_MANAGED
#include "w64.h"
#include <string.h>
/* the program has no Windows image in memory: GetModuleHandle(NULL) answers with this stand-in, whose headers say
   PE, 64-bit, no sections, so code that reads the instance handle's headers finds a well-formed one */
static uint8_t g_image[4096] __attribute__((aligned(4096)));
static struct { w64_mod m; char name[260]; } g_mod;
extern const char *daisy_net_exe;          /* the program's Windows file name, written by daisynet.py */
int __managed__Main(int argc, char **argv);
#if defined(__aarch64__)
/* Structured exception handling and the missing-import table serve a Windows program's own machine code (seh.s on
   x86-64, a64glue.c for lifted arm64). A .NET program has none: these only satisfy the link, and say so if reached. */
#include <stdio.h>
#include <stdlib.h>
uint8_t w64_missing_tab[16 * 4096];
static void never(const char *n) { fprintf(stderr, "w64: %s runs a Windows program's own code; a .NET program does not reach it\n", n); abort(); }
void w64_RtlCaptureContext(void) { never("RtlCaptureContext"); } void w64_RaiseException(void) { never("RaiseException"); }
void w64_RtlUnwindEx(void) { never("RtlUnwindEx"); } void w64_restore(void) { never("SEH restore"); } void w64_call_handler(void) { never("SEH handler call"); }
void w64_tramp_ret(void) { never("SEH trampoline"); } int w64_setjmp(void) { never("setjmp"); return 0; } void w64_longjmp(void) { never("longjmp"); }
void w64_fault_entry(void) { never("fault entry"); }
#endif
int main(int argc, char **argv) {
    g_image[0] = 'M'; g_image[1] = 'Z'; *(uint32_t *)(g_image + 0x3c) = 0x80; memcpy(g_image + 0x80, "PE\0\0", 4);
    *(uint16_t *)(g_image + 0x84) = 0x8664; *(uint16_t *)(g_image + 0x94) = 0xf0; *(uint16_t *)(g_image + 0x98) = 0x20b;
    g_mod.m.base = (uint64_t)g_image; g_mod.m.size = sizeof g_image;
    strncpy(g_mod.name, daisy_net_exe, sizeof g_mod.name - 1);
    w64_init(); w64_prepare(&g_mod.m, argc, argv);
    return __managed__Main(argc, argv);
}
#endif
