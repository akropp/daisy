# DAISY for Linux programs: ELF onto Intel and Apple-silicon Macs

DAISY-1.3.md section D. A Linux program (ELF x86-64 or arm64, loose or inside an AppImage, .deb, .rpm, tarball, snap
or Flatpak) becomes a native Mac program. As with Windows programs: the code is rewritten ahead of time, never
emulated, never translated while it runs. This note is the design and the state of what is built.

## State

| piece | file | state |
|---|---|---|
| identify ELF and packages, JSON like intake | `tools/elf2mac.py identify` | works: ELF class/machine/OS ABI/type (static, static-pie, PIE, shared library), interpreter, DT_NEEDED, soname, run paths, newest GLIBC_/GLIBCXX_ version asked for, libc (glibc, musl, bionic), Go/Rust, what the libraries say it needs (sdl2, x11, gl, vulkan, alsa, ...); AppImage type 1/2 (squashfs offset and compression), .deb (control fields, data.tar.* listed), .rpm (header tags, cpio payload listed), tar (gz/xz/bz2/zst), snap, Flatpak (by name), makeself `.run`, folders. Programs ranked over libraries |
| unpack every package kind to a folder, rank the program to run | `tools/elf2mac.py unpack` / `rank` | works (selftest): AppImage type 2 (squashfs from its offset, 7zz) and type 1 (ISO 9660, 7zz), snap (squashfs), .deb (data.tar.*), .rpm (cpio, gzip/xz/zstd), tar.gz/xz/bz2/zst, makeself `.run` (archive after the script's line count), a loose ELF, a folder. Flatpak refused by name (needs ostree). Members cannot leave the folder; absolute links are re-aimed inside it (the folder is the package's "/"); links out are removed and listed; case collisions named. Ranking: .desktop `Exec=` (through `env`, field codes, links and start scripts), AppRun (script), start scripts, then the ELF files (named like the package, in a bin folder, size last; helpers, crash reporters, sandboxes, updaters, uninstallers, the ELF AppRun launcher and library folders pushed down). JSON `candidates: [{path, score, why, machine, type}]` best first, `program` = the first |
| system call table (x86-64 and arm64 numbers, one list) | `tools/elf2mac.py` `SYSCALLS` -> `linux/lx_sysnr.h` | 96 calls, 85 implemented |
| the Linux layer: start-up, dispatcher, system calls | `linux/lx.h`, `linux/lx_rt.c`, `linux/lx_sys.c` | works |
| threads, fork, signals | `linux/lx_sig.c` (+ `LinuxLifter` in `tools/elf2mac.py`) | works (`tests/linux/thread.c`, `tests/linux/sig.c`) |
| lift: static x86-64 ELF -> native arm64 Mac program | `tools/elf2mac.py build` | works end to end, fixed-address and static-pie |
| build-time dynamic linker: program + DT_NEEDED libraries as one lifted image | `tools/elf2mac.py` `Link`, `build --root` | works for libraries in the package (`tests/linux/dyn`); glibc itself needs the userland kit (section 9) |
| libraries onto native Mac ones, display, sound | - | designed below, not built |

Proof (`tests/linux/build.sh <work>`, Apple silicon, all PASS 2026-12-07), Linux programs with no C library built by
clang + ld.lld:
- `hello.c` as a fixed-address ELF and as a static-pie: prints its argv, reads a pointer table, grows brk, maps and
  unmaps memory, reads `fs:` after `arch_prctl`, calls uname and clock_gettime, does SSE double arithmetic, opens a
  file with Linux's AT_FDCWD, gets -ENOENT back as -2, sees its XDG folders under ~/Library, exits 42.
- `thread.c`: two threads (clone, and clone3 as glibc 2.34+ calls it first) with their own stacks and thread
  pointers, 100000 `lock xadd` each on a shared counter (200000 after), joined through the CLEARTID futex; gettid is
  not the pid in a thread, set_tid_address gives the pid on the main thread; then fork, the child's exit 7 read back
  by wait4. Five runs in a row, same result.
- `sig.c`: SIGSEGV from a load through 0xdead0000: the handler sees si_addr, SEGV_MAPERR and the exact rip, points
  rbx at good memory, returns, the load runs again and reads 1234 (retry); SIGFPE from `div` by zero: the handler
  moves rip past it and sets rax (skip); kill and tgkill to itself (SI_USER with the pid, SI_TKILL) taken before the
  call returns; r8, r9 and xmm0 the handler clears are back after rt_sigreturn; the signal is blocked in its own
  handler and unblocked after; SA_ONSTACK runs on the sigaltstack; a blocked signal waits and is taken when
  unblocked; alarm(1) brings SIGALRM from the Mac kernel. Negative control: the same fault with no handler kills the
  program (exit 139).
- `dyn/`: a PIE with PT_INTERP and DT_NEEDED liba.so, libb.so in a package folder. Start-up order is the program's
  preinit array, then libb's constructor, then liba's (it needs libb); b_func@LIBB_1 and b_func@@LIBB_2 bind by
  version; a data pointer in liba to b_func binds by name; an ifunc's resolver runs at start-up; the program's own
  TLS (local-exec), libb's TLS through __tls_get_addr, the same word through liba's initial-exec TPOFF64, liba's own
  general-dynamic TLS; libb's data and its RELATIVE pointer table. Negative control: without libb.so the link stops
  and names it.

## 1. The route by machine

| program | Apple silicon | Intel Mac |
|---|---|---|
| x86-64 ELF | lifted to arm64 by `pe2mac/lift_a64.py`, the same lifter as Windows 64-bit (B1) | the same lifted C compiled for x86_64 (one lift, `lipo` both); later the code kept as is with system call sites redirected (below) |
| arm64 ELF | the code kept as is, re-linked into a Mach-O (same CPU, other OS) | lifted arm64 -> x86-64 is not in DAISY; refused by name until it is |
| i386 ELF | the 1.2 32-bit lifter with the Linux ABI | the same |

**The lift (x86-64).** `ElfImage` lays an ELF out the way `Disc64` reads a PE (image by address, base, entry,
sections, empty PE directories), so the 64-bit discovery and emission run unchanged. `DiscElf` seeds discovery from
the entry point, function symbols, and every pointer into code that relocations or data hold, then runs `Disc64`'s
recursive descent and jump-table reading. `LinuxLifter` changes exactly two ABI facts: `syscall` becomes
`lx_syscall(c, next)` (registers synced to `cpu_t` and reloaded, as `cpuid` is), and `fs:` (Linux's thread pointer)
reads `c->fsbase` where Windows reads `gs:`. Everything else (flags, SSE, x87, locked instructions, block chaining,
original guest addresses) is the shared lifter's, certified by `tests/arm64/certify.py`.

**Moving the image.** Apple silicon reserves the first 4 GB, so a Linux program's addresses move to 1 TB
(`LX_BASE`, the arm64 base `tools/daisy64.py` uses). Static-pie and PIE programs move exactly by their relocations
(RELA is written as base + addend, so a static-pie glibc that applies them again gets the same values). A
fixed-address program (ET_EXEC, how `gcc -static` links) has no relocations left; it moves the way `Disc64.rebase`
moves a MinGW program without relocations: aligned quadwords in its data that hold image addresses move (except
string tails), and so do its code's absolute operands (`Lifter.ea`/`rd` via `moved`, plus `mov r32, imm32` and
`push imm32` in `LinuxLifter`). That is a heuristic; a program linked with `--emit-relocs` or as static-pie is exact.

**Intel, kept as is (later, a speed step).** The x86-64 code would run in place, as Windows x86-64 programs do on
Intel today. A `syscall` site is 2 bytes and cannot hold a jump; with Linux numbers in rax the Mac kernel sees an
invalid call class. Whether that arrives as a catchable SIGSYS with the registers in the signal context (then the
handler runs the Linux call and resumes at rip+2) must be measured on an Intel Mac before it is relied on.

**arm64, re-linked.** The ELF's code bytes go into a Mach-O signed with the app (Apple silicon runs no unsigned
pages). Four things are rewritten, each a known instruction: `svc #0` (4 bytes) becomes `bl` to a veneer that calls
`lx_sys` through `lx_a64_ids`; reads of `tpidr_el0` (Linux's thread pointer) become `bl` to a veneer if macOS does not
keep the register per thread (to measure); code that uses x18 (free on Linux, reserved and cleared by macOS) is lifted
arm64 -> arm64 function by function; and 4 KB-aligned segments are re-spaced to 16 KB pages with every `adrp` pair
across a moved boundary fixed. ELF relocations against libraries become Mach-O binds.

## 2. Loading (lx_rt.c, then the build-time linker)

- **Static (works).** The image is mapped at its base (a hint, never MAP_FIXED; a refusal is reported), brk follows
  it (1 GB reserved), and the stack is the one a Linux kernel builds: argc, argv, envp, then the auxiliary vector
  (AT_PHDR/PHENT/PHNUM, AT_PAGESZ 4096, AT_ENTRY, AT_RANDOM, AT_PLATFORM "x86_64", AT_HWCAP, ids, AT_EXECFN), rsp
  16-byte aligned on argc, rdx 0. All image pages are read-write: code is never run from them, so there is no W^X.
- **Dynamic (works for libraries in the package).** DAISY is the dynamic linker, at build time (`Link` in
  `tools/elf2mac.py`, `build <program> <out> --root <unpacked package>`):
  - the DT_NEEDED closure is found breadth first (ld.so's global scope order) through DT_RUNPATH/DT_RPATH with
    `$ORIGIN`, the program's and the needing library's folder, the usual library folders, then anywhere in the
    package by name; a missing library stops the build by name (glibc's own are said to come from the userland kit);
  - the program lands at LX_BASE (it must be PIE; a fixed-address dynamic program is refused for now), each library
    after it on a 2 MB boundary, all in one image lifted as one program (one block map, calls between libraries are
    ordinary lifted calls through their GOTs);
  - relocations are applied at build time: RELATIVE (and packed DT_RELR), 64, GLOB_DAT, JUMP_SLOT (eagerly, no lazy
    binding), COPY, PC32/32/32S, DTPMOD64, DTPOFF64, TPOFF64; a symbol binds to the first definition in scope order
    with the version the reference names (`.gnu.version_r`), an unversioned reference to the default (non-hidden)
    version; an undefined weak symbol stays 0; anything unresolved is listed as a PROBLEM at build time;
  - what must happen at run time is left as tables (`lx_link` in `linux/lx.h`): IRELATIVE relocations and references
    to ifunc symbols (resolver run at start-up, its result stored), the start-up list (the program's
    DT_PREINIT_ARRAY, then every library's DT_INIT and DT_INIT_ARRAY, dependencies first, as `_dl_init`; the
    program's own init array is its libc's to run, as with glibc 2.34+), and the static TLS layout (variant II: the
    program's block right below tp, then each library's; the thread control block at tp: fs:0 and fs:0x10 point at
    itself, fs:0x28 stack guard and fs:0x30 pointer guard random);
  - the runtime (`lx_rt.c`) runs that list as a chain of guest calls with no host recursion (each step returns to a
    stub address, `LX_STUB_*`, that a64_go answers), then enters the program with rdx 0. `__tls_get_addr` is such a
    stub: module and offset -> fs base + the module's fixed offset.
  Not yet: `dlopen`/`dlsym` from the built set (and libraries named in the program's strings), DT_FINI/DT_FINI_ARRAY
  at exit, `dl_iterate_phdr`, TLS for threads a libc creates (glibc allocates it with ld.so's
  `_dl_allocate_tls`), and ld.so's private interface that glibc's libc.so.6 calls (`_rtld_global`, `_rtld_global_ro`,
  `__libc_stack_end`, `_dl_find_object`, `__tls_get_addr`'s dtv): with the userland kit either ld-linux-x86-64.so.2 is
  linked in as one more lifted library with its relocation pass done here, or these are answered by stubs.

## 3. The two boundaries: the kernel and libc

**Kernel boundary: system calls (works).** Every Linux system call lands in `lx_sys(id, args, cpu)` by name; the
x86-64 and arm64 numberings are two arrays onto the same names (`lx_sysnr.h`, generated). This alone runs static
programs, Go programs (Go makes its own system calls, no libc) and a static glibc. What differs and is converted:

| Linux | macOS | rule |
|---|---|---|
| errno 35+ (EAGAIN 11, ENOSYS 38, ETIMEDOUT 110, ...) | EAGAIN 35, ENOSYS 78, ETIMEDOUT 60 | `lx_errno`: 1-34 equal, the rest by name; result = -errno |
| open flags O_CREAT 0x40, O_TRUNC 0x200, O_APPEND 0x400, O_NONBLOCK 0x800, O_DIRECTORY 0x10000, O_CLOEXEC 0x80000 | 0x200, 0x400, 0x8, 0x4, 0x100000, 0x1000000 | `open_flags`, both ways for F_GETFL |
| AT_FDCWD -100, AT_SYMLINK_NOFOLLOW 0x100, AT_REMOVEDIR 0x200, AT_EMPTY_PATH 0x1000 | -2, 0x20, 0x80, (fstat) | `dfd`, `at_flags` |
| mmap MAP_ANONYMOUS 0x20, MAP_FIXED_NOREPLACE 0x100000, PROT_EXEC | MAP_ANON 0x1000, (hint + check), dropped | `LX_mmap` |
| 4 KB pages | 16 KB on Apple silicon | munmap: whole host pages inside; mprotect: widen to grant, narrow to revoke |
| struct stat (144 bytes, x86-64) | struct stat | `put_stat` (arm64 Linux's 128-byte layout when arm64 is wired) |
| clock ids 0-9 | REALTIME, UPTIME_RAW (MONOTONIC: no sleep), MONOTONIC (BOOTTIME) | `clock_id` |
| RLIMIT_NOFILE 7, NPROC 6, MEMLOCK 8, AS 9; RLIM_INFINITY ~0 | 8, 7, 6, 5; 2^63-1 | `rlim_res`, `lx_rlim` |
| futex WAIT/WAKE/WAIT_BITSET | `os_sync_wait_on_address` (macOS 14.4) | `futex` |
| arch_prctl ARCH_SET_FS | `c->fsbase` | per thread `cpu_t` |
| uname, sysinfo, getdents64, termios (TCGETS/TCSETS), TIOCGWINSZ | sysctl, readdir, tcgetattr | built field by field |
| signal numbers (SIGBUS 7, SIGUSR1 10, SIGCHLD 17, ...) | 10, 30, 20 | `l2m` in `lx_sig.c`; 16, 30 and 32-64 exist only inside the program |
| wait4 status, struct rusage (8-byte microseconds) | same encoding; 4-byte tv_usec | killing signal's number converted; rusage field by field |

Not yet (named once on stderr, -ENOSYS): execve, sockets, select/ppoll/epoll (kqueue), eventfd, timerfd, inotify
(kqueue/FSEvents), statx, mremap, msync, memfd_create, setitimer, tkill.

**libc boundary (D2).** Two ways, chosen per library:
1. **Lift glibc with the program** (first): then glibc speaks only system calls and everything above it (struct
   layouts, `__errno_location`, stdio, locale, `pthread_mutex_t` sizes, symbol versions) is exactly glibc's. The cost is
   speed in memcpy/malloc-heavy code and the LGPL: glibc is shipped as the source-built Linux userland kit, downloaded
   once like the .NET kit, with its source offer.
2. **Native glibc functions on libSystem** (speed step, by measurement): a function that needs no glibc-private
   state (`memcpy`, `strlen`, `sin`, `qsort`) is bound to the Mac's own, called through the SysV bridge below. Never
   for anything whose layout differs (FILE, pthread types, `struct stat`, locale, `jmp_buf`).
   Symbol versions: the layer exports name@version; a program asking for a newer GLIBC_x.y than the kit has is named
   at intake (`glibc_min`). errno is Linux's numbering in the glibc TLS slot; TLS is the program's own (PT_TLS,
   fs-relative), set up as glibc does.

**libstdc++ / libgcc_s are always lifted with the program.** std::string, exceptions and type_info layouts are
libstdc++'s; mixing them with the Mac's libc++ misreads every string (the arm2x86 lesson). The unwinder reads
`.eh_frame` and walks the guest stack, which works because return addresses stay the original guest addresses.

**The SysV native bridge (D2).** Where a native Mac library stands in (SDL2, GL, audio), the lifted call lands in the
dispatcher like a Windows import does today, and a thunk made at build time from the C prototype (the SysV twin of
`tools/a64thunks.py`: rdi, rsi, rdx, rcx, r8, r9, xmm0-7, then the stack; al = vector registers used for varargs; the
SysV va_list is gp_offset/fp_offset/overflow/save area) calls the arm64 function. Callbacks go the other way through a
nested `a64_go` (as `a64_call64`).

## 4. Threads, futex, signals

- **Threads (works).** `clone(CLONE_VM|CLONE_THREAD|...)` and `clone3` -> a Mac pthread (4 MB host stack, for
  runtime calls only) with its own register file: the parent's registers, rax 0, rsp the new stack, fs base the new
  TLS (CLONE_SETTLS), rcx/r11 as the syscall leaves them, entering the lifted code at the instruction after the
  syscall, which the lifter makes a block start. PARENT_SETTID/CHILD_SETTID write the tid; at exit (the `exit`
  call ends one thread) the CHILD_CLEARTID word is zeroed and its futex woken (pthread_join and Go depend on it); the
  last thread out ends the process with its status. gettid is a per-thread id (the main thread's is the pid);
  set_tid_address records the CLEARTID word.
- **fork (works):** `fork`, `vfork` and `clone` without CLONE_VM are the Mac fork (the image and the lifted code are
  copied with the process; only the calling thread exists in the child, as on Linux); `wait4` converts the status
  and rusage. `execve` of another Linux program (its lifted Mac twin, or a `#!` script with the Mac shell): not yet.
- **futex (works for one process).** WAIT/WAKE/BITSET on `os_sync_wait_on_address`.
- **Signals (works, `linux/lx_sig.c`).** `rt_sigaction` keeps the kernel's struct (handler, flags, restorer, mask)
  and sets the Mac twin's disposition (SIG_IGN, SIG_DFL, or a handler that only marks the signal pending).
  `rt_sigprocmask` keeps the per-thread blocked set; `sigaltstack` a per-thread alternate stack. Delivery builds the
  Linux `rt_sigframe` on the guest stack (or the alternate stack with SA_ONSTACK, below the 128-byte red zone, the
  frame aligned as after a call): return address = sa_restorer (no SA_RESTORER is refused, as x86-64 Linux does),
  ucontext with the x86-64 mcontext (gregs, eflags from the lazy flags, trapno, err, cr2, fpstate pointer), the
  blocked set, siginfo, and the 512-byte FXSAVE area (x87 converted to 80-bit, mxcsr, xmm0-15). The handler runs as
  lifted code with rdi/rsi/rdx = signal, siginfo, ucontext; its sa_mask and the signal itself (unless SA_NODEFER)
  are blocked meanwhile; SA_RESETHAND honoured. `rt_sigreturn` loads every register, the flags, the FPU state and
  the mask back from the frame, and the syscall tells the lifted code to dispatch on the restored rip.
  - Where a signal is taken: at the return of any system call (a kill/tgkill to itself, a signal that cut a blocking
    call short with EINTR; with SA_RESTART the restartable calls run again: rip goes back to the syscall instruction,
    a block start) and at a64_go (any indirect branch) behind one global flag, since mid-block the registers live in
    host locals. A loop with neither waits.
  - Faults: the lifter's precise mode (on by default now) stores the changed registers and the instruction's address
    in cpu_t before each access that can fault, so a Mac SIGSEGV/SIGBUS inside the lifted code (between the
    `lx_lift_begin`/`lx_lift_end` markers) becomes a Linux SIGSEGV with the exact context (below 4 GB SEGV_MAPERR,
    else ACCERR as the Mac says). Division by zero (#DE), int3, ud2 and hlt come through `a64_trap` with the
    registers synced and become SIGFPE (FPE_INTDIV), SIGTRAP (rip after the int3), SIGILL, SIGSEGV. The frame is
    built after leaving the Mac handler and dispatch restarts from the thread's base (`_longjmp`), so faults never
    pile up host stack.
  - Returning into the middle of a block: each block has a resume table (`LinuxLifter.block`): every instruction that
    can fault, every division, and the instruction after each. a64_go hands an address that is not a block start to
    the block before it; the block jumps to the label with all registers loaded from cpu_t, or stops the program
    naming the address. A normal entry costs one load and a branch not taken.
  - Signals with no Mac twin (16, 30, real-time 32-64, glibc's 32/33) work between threads of the program (tgkill)
    and to itself; sent to another process they are refused (EINVAL). A queued signal for another thread also sends
    it SIGINFO (unused by the mapping) to break it out of a blocking call.
  - Not yet: synchronous SIGBUS (a mapped file past its end), the kernel's restart_syscall for nanosleep without a
    handler, siginfo for SIGCHLD, rt_sigqueueinfo, signalfd, real-time signal queuing (one pending per number).

## 5. /proc, /sys, /dev, paths

- Made on open (works): `/proc/self/exe` (the Mac program; the program's files sit beside it in Contents/MacOS, as for
  .NET programs), `/proc/cpuinfo` (the cpuid features the lifter offers), `/proc/meminfo`,
  `/sys/devices/system/cpu/online|possible`. Next: `/proc/self/maps` (mach_vm_region), `/proc/self/fd/N` (F_GETPATH),
  `/proc/self/stat`, `/proc/stat`, `/etc/os-release`. `/dev/null`, `/dev/urandom`, `/dev/tty` exist on the Mac;
  `/dev/shm` -> shm_open; `/dev/input`, `/dev/dri`, `/dev/snd` are reached only through libraries (below).
- **XDG (works):** XDG_CONFIG_HOME, XDG_DATA_HOME, XDG_STATE_HOME -> `~/Library/Application Support/<program>/...`,
  XDG_CACHE_HOME -> `~/Library/Caches/<program>`, XDG_RUNTIME_DIR -> $TMPDIR; set only when the user has not.
  Programs that ignore XDG and write `~/.game` keep doing so (same home).
- **Package prefixes (D2):** a package's files go into the app (`Contents/Resources/root`), and the layer's path map
  sends `/usr/share/<pkg>`, `/usr/lib/<triplet>/<pkg>`, `/opt/<pkg>` there; everything else is the Mac's own path.

## 6. Display, graphics, sound, input, fonts

| Linux | onto | reuse in DAISY |
|---|---|---|
| **SDL2 / SDL3 / SDL 1.2** (most Linux games) | a native arm64+x86_64 Mac SDL2 (zlib licence) in the app, through the SysV bridge; SDL 1.2 via sdl12-compat; the program's own libSDL2.so is not lifted | SDL structs are the same on every platform for one version (SDL_SysWMinfo excepted); SDL_RWops and audio/thread callbacks bridge both ways |
| GLFW, GLUT | native Mac builds, same way | |
| OpenGL through GLX | contexts drawing into IOSurfaces shown on a layer | `w64/glcore.h` (shared by wgl.m and gl32.m); glXGetProcAddress -> the same generated table (`gl_gen64.h`) |
| EGL / GLES | ANGLE on Metal (BSD) | |
| Vulkan | MoltenVK or KosmicKrisp on Metal; SPIR-V -> MSL by SPIRV-Cross harvested at build time (B4 rule) | |
| X11 (Xlib/xcb) | an in-process X client library on AppKit: windows = NSWindow, events from NSEvent, XImage/XPutImage -> CGImage, keysyms from key codes; no X server, no XQuartz | `win.h` window creation off the main thread (mkns) |
| Wayland | wl_surface -> NSWindow with a CAMetalLayer, xdg-shell -> window management, wl_seat -> input | |
| ALSA, PulseAudio, PipeWire | AudioQueue output (and input) | the WASAPI device in `w64/game.m` |
| OpenAL | OpenAL Soft (LGPL) built for the Mac | `runtime/openal32.c` |
| evdev/udev gamepads | GameController.framework, through SDL's own Mac backend | |
| fontconfig + FreeType | lifted with the program, with a generated fonts.conf listing /System/Library/Fonts, /Library/Fonts, ~/Library/Fonts | |
| GTK 3/4, Qt 5/6 | lifted with the program onto the X11 layer first; native Mac Qt (same version) later | |

## 7. Walls, named

- **Code made while running** (JIT: LuaJIT's JIT mode, Java, Mono/.NET JIT, browsers, emulators with dynarecs) is
  refused by name; programs with an interpreter mode run in it (same rule as Windows, DAISY-1.3.md A and B5).
- **x86-64-v2/v3 builds** (RHEL 9 glibc needs SSE4.2; v3 needs AVX2): the lifter's cpuid offers neither yet.
- **Case-insensitive Mac disks:** two package files differing only in case collide; intake must find and refuse them.
- **16 KB pages:** MAP_FIXED at a 4 KB-only boundary cannot be honoured; partial-page mprotect/munmap are rounded.
- **Linux-only kernel features:** io_uring, ptrace, namespaces/containers (Steam's pressure-vessel: take the game,
  not its runtime), kernel modules, /dev/dri direct GPU access, anti-cheat. Refused by name.
- **x18 and tpidr_el0** for the arm64 re-link, and the Intel SIGSYS route: to measure before building.
- **Licences:** glibc and OpenAL Soft are LGPL (shipped as a kit with source); SDL, ANGLE, MoltenVK, SPIRV-Cross are
  permissive.

## 8. Hook into intake (to wire when intake.py's owner takes it)

In `tools/intake.py`, before the Windows program search (`exes(...)`): run `elf2mac.identify(src)`. Any kind other
than `unknown` (or a `tar`/`folder` whose `candidates` is not empty) calls `elf2mac.unpack(src, <work>/root)`, which
returns the folder and `candidates` best first (`{path, score, why, machine, type}`, the shape of intake's own
`{exe, score, why}`), and prints intake's JSON line with `"route": "linux"`, the package kind and `program`;
`app/convert.sh` then calls `tools/elf2mac.py build <root>/<program> <out> --root <root>`. Unpacking uses Python's
own tar/xz/bz2/gzip/zstd readers and a cpio/ar reader here; squashfs and ISO 9660 go through 7-Zip (`7zz`, already
used by intake), the squashfs of an AppImage copied out from its `fs_offset` first.

## 9. What remains, in order

Done this round (proven above): D1 unpack and ranking; D2 threads, fork/wait4, signals; the first step of the
build-time dynamic linker.

D1 intake: (1) the hook above (intake.py's owner); (2) DAISY.app lists Linux candidates (C2); (3) a real AppImage,
snap and .rpm through `unpack` (so far a real .deb: a 50 MB static Go program, ranked first by name; the AppImage,
snap, ISO and makeself cases are proven on images made by the selftest).
D2 the Linux layer: (1) the userland kit (glibc, libstdc++, libgcc_s for x86-64, built from source) and what glibc
needs from ld.so (section 2, "Not yet"), then a real gcc program linked against it through `build --root`;
(2) the rest of the linker: dlopen/dlsym from the built set, DT_FINI_ARRAY at exit, dl_iterate_phdr, a
fixed-address (non-PIE) dynamic program; (3) execve (the lifted twin, `#!` scripts); (4) the SysV bridge and native
SDL2; (5) GLX on glcore.h, ALSA/Pulse on AudioQueue, X11 subset, fontconfig; (6) the remaining system calls
(sockets with sockaddr conversion, epoll/eventfd/timerfd/inotify on kqueue, statx, mremap, memfd, setitimer).
Lifter (pe2mac, its owner): a load whose result is never read is dropped by the C compiler, fault and all, so a
program that probes memory with a dead load (to touch a guard page, or to fault on purpose) does not fault; the
signal test's control had to use the value. A volatile read for loads in precise mode would keep them.
D3 code: (1) a real gcc `-static` glibc program and a Go program through `build` (no Linux toolchain on the laptop:
build them on the PC or take distro binaries); (2) jump tables of absolute 8-byte entries in fixed-address code;
(3) Intel: guard the arm-only builtins in `runtime/arm64/x86cpu.h` (`__builtin_arm_yield`, crc32c) and build
universal from one lift; (4) the arm64 re-link (svc, tpidr_el0, x18, 16 KB re-spacing).
D4: corpus of Linux-only programs (static busybox, a Go tool, SDL2 games' Linux builds, AppImages, .debs), one round
on the PC (x86_64) and the M4 (arm64), results in DAISY-1.3.md.
