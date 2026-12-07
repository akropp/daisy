/* The Linux layer: what a Linux x86-64 program, lifted to arm64 by pe2mac/lift_a64.py (tools/elf2mac.py), runs on.

   The program's code is lifted ahead of time; its image (data, read-only data, the bytes of its code, which some
   programs read) is mapped at the base the lift chose, and every Linux system call the program makes lands in
   lx_syscall with the program's registers in a cpu_t. Numbers are Linux's, results are Linux's (a negative errno);
   the work is done with the macOS call of the same meaning. See docs/LINUX.md. */
#pragma once
#define GUEST64 1
#include "x86cpu.h"
#include <stdint.h>

/* the program's image as tools/elf2mac.py wrote it (lx_image.c, generated) */
typedef struct {
    uint64_t base, size, entry;      /* where it is mapped, its length, the entry point (all after the move) */
    uint64_t phdr;                   /* address of its program headers in the image (AT_PHDR), or 0 */
    uint32_t phnum, phent;
    const char *name;                /* the program's name: the per-program folders under ~/Library */
} lx_image;
extern const lx_image lx_img_desc;
extern const uint8_t lx_img_bytes[];
extern const a64_mod64 lxa_mod;      /* the lifter's block map (prefix "lxa") */

/* the system call instruction: c->r[0] is the number, the arguments are rdi rsi rdx r10 r8 r9; next is the address
   after the instruction (Linux leaves it in rcx, and the flags in r11) */
void lx_syscall(cpu_t *c, uint64_t next);

/* one system call by its name (linux/lx_sysnr.h), for any Linux ABI: the x86-64 entry above and, later, the arm64
   one map their own numbers to the same names */
int64_t lx_sys(int id, const uint64_t *a, cpu_t *c);

/* process facts the system calls answer with */
extern char lx_exe[1024];            /* the Mac program's own path: what /proc/self/exe names */
extern uint64_t lx_brk_lo, lx_brk_cur, lx_brk_hi;
extern uint64_t lx_stack_size;
int lx_errno(int mac_errno);         /* a macOS errno as the Linux number */
