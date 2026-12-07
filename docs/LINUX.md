# DAISY for Linux programs: ELF onto Intel and Apple-silicon Macs

DAISY-1.3.md section D. A Linux program (ELF x86-64 or arm64, loose or inside an AppImage, .deb, .rpm, tarball, snap
or Flatpak) becomes a native Mac program. As with Windows programs: the code is rewritten ahead of time, never
emulated, never translated while it runs. This note is the design and the state of the first slice.

## State (first slice)

| piece | file | state |
|---|---|---|
| identify ELF and packages, JSON like intake | `tools/elf2mac.py identify` | works: ELF class/machine/OS ABI/type (static, static-pie, PIE, shared library), interpreter, DT_NEEDED, soname, run paths, newest GLIBC_/GLIBCXX_ version asked for, libc (glibc, musl, bionic), Go/Rust, what the libraries say it needs (sdl2, x11, gl, vulkan, alsa, ...); AppImage type 1/2 (squashfs offset and compression), .deb (control fields, data.tar.* listed), .rpm (header tags, cpio payload listed), tar (gz/xz/bz2/zst), snap, Flatpak (by name), makeself `.run`, folders. Programs ranked over libraries |
| system call table (x86-64 and arm64 numbers, one list) | `tools/elf2mac.py` `SYSCALLS` -> `linux/lx_sysnr.h` | 94 calls, 75 implemented |
| the Linux layer: start-up, dispatcher, system calls | `linux/lx.h`, `linux/lx_rt.c`, `linux/lx_sys.c` | works for single-threaded programs |
| lift: static x86-64 ELF -> native arm64 Mac program | `tools/elf2mac.py build` | works end to end, fixed-address and static-pie (`tests/linux/build.sh`) |
| dynamic ELF, threads, signals, libraries, display, sound | - | designed below, not built |

Proof (`tests/linux/build.sh <work>`, Apple silicon): `tests/linux/hello.c`, a Linux program with no C library, built
by clang + ld.lld as a fixed-address ELF and as a static-pie, each lifted to a 126 KB arm64 Mach-O that prints its
argv, reads a pointer table, grows brk, maps and unmaps memory, reads `fs:` after `arch_prctl`, calls uname and
clock_gettime, does SSE double arithmetic, opens a file with Linux's AT_FDCWD, gets -ENOENT back as -2, sees its XDG
folders under ~/Library, and exits 42 through exit_group.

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
- **Dynamic (D2).** DAISY is the dynamic linker, at build time, as w64/loader.c is for DLLs: the DT_NEEDED closure
  (plus libraries named in the program's strings, for dlopen) is found beside the program, in the package, or in the
  Linux userland kit; each is lifted; symbols are bound by name and version (`printf@GLIBC_2.2.5`); the runtime maps
  the images, fills GOTs, builds the static TLS block and the thread control block (fs:0 self pointer, fs:0x28 stack
  guard), and runs `DT_PREINIT_ARRAY`/`DT_INIT`/`DT_INIT_ARRAY` in Linux's order. `dlopen`/`dlsym` answer from the
  built set. A library that cannot be lifted (JIT, see walls) is left out by name.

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
| signal numbers (SIGBUS 7, SIGUSR1 10, SIGCHLD 17, ...) | 10, 30, 20 | table, with delivery (D2) |

Not yet (named once on stderr, -ENOSYS): clone/clone3, fork/execve/wait4, kill/tgkill, rt_sigreturn, sockets,
select/ppoll/epoll (kqueue), eventfd, timerfd, inotify (kqueue/FSEvents), statx, mremap, msync, memfd_create.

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

- **Threads (D2).** `clone(CLONE_VM|CLONE_THREAD|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID)` -> a Mac
  pthread with its own `cpu_t` (the parent's registers, rax 0, rsp the child stack, fsbase the new TLS) entering
  `a64_go`; at exit the CLEARTID word is zeroed and its futex woken (pthread_join and Go depend on it). gettid becomes
  a per-thread id. `fork` = Mac fork (lifted code and image are copied with the process); `execve` of another Linux
  program runs its lifted Mac twin when the app has one, a `#!` script runs with the Mac shell.
- **futex (works for one process).** WAIT/WAKE/BITSET on `os_sync_wait_on_address`.
- **Signals (D2).** `rt_sigaction` is recorded now. Delivery: a Mac signal handler converts the number, builds a Linux
  `rt_sigframe` (siginfo + ucontext with an x86-64 mcontext from `cpu_t`) on the guest stack and runs the guest handler
  through a nested `a64_go`; `rt_sigreturn` loads `cpu_t` from the frame. Asynchronous signals (SIGINT, SIGALRM, Go's
  SIGURG preemption) are taken at the next block boundary (a pending flag checked in `a64_go`), since mid-block the
  registers are in host locals. Faults (SIGSEGV/SIGBUS) need the lifter's precise mode, which already gives Windows
  exceptions an exact context; it is off in this slice.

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
than `unknown` (or a `tar`/`folder` whose `candidates` is not empty) prints intake's JSON line with
`"route": "linux"`, the package kind, the best candidate and its `route` field; `app/convert.sh` then calls
`tools/elf2mac.py build <program> <out>` (and for dynamic programs, later, with the unpacked package root). Unpacking:
7-Zip (already used by intake) opens squashfs (AppImage after `fs_offset`, snap), .deb, .rpm/cpio and tar.

## 9. What remains, in order

D1 intake: (1) unpack every package kind to a folder (7zz; AppImage from `fs_offset`); (2) rank candidates from
.desktop `Exec=`, AppRun, start scripts; (3) the hook above; (4) DAISY.app lists Linux candidates (C2).
D2 the Linux layer: (1) threads (clone, CLEARTID, per-thread cpu_t) and signals (frames, rt_sigreturn, precise
faults); (2) the build-time dynamic linker (lift the DT_NEEDED closure, bind by version, TLS, init order,
dlopen/dlsym); (3) the userland kit (glibc, libstdc++, libgcc_s for x86-64, built from source); (4) the SysV bridge
and native SDL2; (5) GLX on glcore.h, ALSA/Pulse on AudioQueue, X11 subset, fontconfig; (6) the remaining system
calls (sockets with sockaddr conversion, epoll/eventfd/timerfd/inotify on kqueue, statx, mremap, memfd).
D3 code: (1) a real gcc `-static` glibc program and a Go program through `build` (no Linux toolchain on the laptop:
build them on the PC or take distro binaries); (2) jump tables of absolute 8-byte entries in fixed-address code;
(3) Intel: guard the arm-only builtins in `runtime/arm64/x86cpu.h` (`__builtin_arm_yield`, crc32c) and build
universal from one lift; (4) the arm64 re-link (svc, tpidr_el0, x18, 16 KB re-spacing).
D4: corpus of Linux-only programs (static busybox, a Go tool, SDL2 games' Linux builds, AppImages, .debs), one round
on the PC (x86_64) and the M4 (arm64), results in DAISY-1.3.md.
