/* m64: start-up of a lifted 64-bit Intel Mac program (runtime/m64/m64.h).

   1. The image: one file beside the executable (<program>.img, or Contents/Resources/m64.img in an app) holding every
      segment at its offset from the image's base, its pointers already final (pe2mac/macho64.py applied the
      rebases, which a program at its own address does not move). It is mapped at the program's own addresses, readable
      and writable, never executable.
   2. Imports: each pointer the program's dyld information binds is written with the Mac's own symbol (dlsym), or with
      a raw handler's address for the few this runtime takes itself (setjmp, the message senders, thread-local
      variables). A function the SDK declares gets its typed adapter (m64_native_add); a weak import the Mac does not
      have is 0; any other missing one stops the program by name when it is called.
   3. Thread-local variables (__thread): each descriptor's thunk becomes this runtime's, which answers the variable's
      address in the calling thread's copy of the image's template.
   4. Objective-C (m64objc.m), then the static initializers in order, then main(argc, argv, envp, apple). */
#include "m64.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------------------------------------------------------- missing imports */
static const char **g_missn; static uint8_t *g_missk; static uint32_t g_nmiss;
static void raw_missing(cpu_t *c, uint64_t fn) {
    for (uint32_t i = 0; i < g_nmiss; i++)
        if ((uint64_t)(uintptr_t)&g_missk[i] == fn)
            m64_die("the program called %s, which this Mac's libraries do not have (called from %#llx)", g_missn[i], (unsigned long long)LD64(0, c->r[4]));
    m64_die("the program called a missing function");
}

/* ---------------------------------------------------------------- thread-local variables */
static pthread_key_t g_tlvk; static pthread_once_t g_tlvo = PTHREAD_ONCE_INIT;
static void tlv_key(void) { pthread_key_create(&g_tlvk, free); }
static uint64_t tlv_base(void) {
    pthread_once(&g_tlvo, tlv_key);
    uint8_t *b = pthread_getspecific(g_tlvk);
    if (!b) {
        const m64_image *I = &m64_img;
        b = calloc(1, I->tlv_size ? I->tlv_size : 1);
        if (I->tlv_init_size) memcpy(b, (const void *)(uintptr_t)I->tlv_init, I->tlv_init_size);
        pthread_setspecific(g_tlvk, b);
    }
    return (uint64_t)(uintptr_t)b;
}
/* the descriptor's thunk: rdi = the descriptor {thunk, key, offset}; rax = the variable's address; every other
   register kept (dyld's tlv_get_addr contract) */
static void raw_tlv(cpu_t *c, uint64_t fn) {
    (void)fn;
    c->r[0] = tlv_base() + LD64(0, c->r[7] + 16);
    c->eip = LD64(0, c->r[4]); c->r[4] += 8;
}

/* ---------------------------------------------------------------- the image */
static void map_image(void) {
    const m64_image *I = &m64_img;
    char exe[2048], p[2200]; uint32_t n = sizeof exe;
    if (_NSGetExecutablePath(exe, &n)) m64_die("the executable's path is too long");
    const char *ov = getenv("M64_IMAGE");
    int fd = -1;
    if (ov) fd = open(ov, O_RDONLY);
    if (fd < 0) { snprintf(p, sizeof p, "%s.img", exe); fd = open(p, O_RDONLY); }
    if (fd < 0) { char *s = strrchr(exe, '/'); if (s) *s = 0; snprintf(p, sizeof p, "%s/../Resources/m64.img", exe); fd = open(p, O_RDONLY); }
    if (fd < 0) m64_die("the program's image (%s.img or Contents/Resources/m64.img) is missing", I->name);
    struct stat st; fstat(fd, &st);
    if ((uint64_t)st.st_size < I->size) m64_die("the program's image is %lld bytes, not %llu", (long long)st.st_size, (unsigned long long)I->size);
    void *want = (void *)(uintptr_t)I->base;
    void *a = mmap(want, I->size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (a != want) m64_die("the program's address range %#llx-%#llx is taken in this process (mapped at %p)",
                           (unsigned long long)I->base, (unsigned long long)(I->base + I->size), a);
    close(fd);
}

static void bind_all(void) {
    const m64_image *I = &m64_img;
    g_missn = calloc(I->nbind + 1, sizeof *g_missn); g_missk = calloc(I->nbind + 1, 1);
    for (uint32_t i = 0; i < I->nbind; i++) {
        const m64_bind *b = &I->binds[i];
        const char *nm = b->sym;   /* the C name (build_m64.py took the Mach-O underscore off) */
        uint64_t v = m64_raw_key(nm);
        if (!v) v = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, nm);
        if (!v && strchr(nm, '$')) {
            /* x86-64's variants (stat$INODE64, fopen$DARWIN_EXTSN, write$UNIX2003): arm64 has only the one function */
            char bn[256]; size_t l = (size_t)(strchr(nm, '$') - nm); if (l >= sizeof bn) l = sizeof bn - 1;
            memcpy(bn, nm, l); bn[l] = 0;
            v = m64_raw_key(bn); if (!v) v = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, bn);
        }
        if (!v && !(b->flags & M64_WEAK)) {
            if (b->flags & M64_CODE) {
                uint32_t k = g_nmiss++; g_missn[k] = nm; v = (uint64_t)(uintptr_t)&g_missk[k]; m64_raw_add(v, raw_missing);
            } else fprintf(stderr, "m64: the Mac has no %s (a data symbol the program uses; it reads 0)\n", nm);
        }
        if (v && (b->flags & M64_CODE) && b->sig >= 0) m64_native_add(v, b->sig);
        ST64(0, b->addr, v ? v + (uint64_t)b->addend : 0);
    }
}

static void tlv_init(void) {
    const m64_image *I = &m64_img;
    if (!I->ntlv) return;
    uint64_t k = m64_raw_name("__daisy_tlv_get_addr", raw_tlv);
    for (uint64_t i = 0; i < I->ntlv; i++) ST64(0, I->tlv + 24 * i, k);
}

int main(int argc, char **argv, char **envp, char **apple) {
    m64_trace = getenv("M64_TRACE") != 0;
    map_image();
    m64_fault_init();
    m64_jmp_init();
    m64_exc_init();
    m64_sig_init();
    m64_objc_init();
    bind_all();
    tlv_init();
    m64_objc_load();
    const m64_image *I = &m64_img;
    uint64_t a[4] = {(uint64_t)argc, (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)envp, (uint64_t)(uintptr_t)apple};
    for (uint32_t i = 0; i < I->ninit; i++) m64_call(I->inits[i], 4, a, 0, 0, 0, 0, 0, 0, 0);
    if (!I->main_fn) m64_die("the program has no main (LC_MAIN)");
    uint64_t r = m64_call(I->main_fn, 4, a, 0, 0, 0, 0, 0, 0, 0);
    exit((int)r);
}
