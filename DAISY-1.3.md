# DAISY 1.3: every route, and where each one stands

DAISY 1.3 rewrites programs into native Mac apps for both kinds of Mac: Windows programs (32-bit, 64-bit, .NET,
Unity), Java programs and games, Linux programs of eight processor families, 32-bit and Intel-only Mac apps, and audio
plug-ins. Nothing is translated, interpreted or compiled while a converted program runs: every route rewrites the
program ahead of time, and a program that writes machine code while it runs is swapped, refused that memory, or
stopped by name (section 3).

The design of each route is in docs/; this file is the state. **State at the end of 2026-12-08**, on `cleanup-s2`:
- **DONE**: proven on a real run, on the kind of Mac named.
- **WRITTEN**: in the code with its selftests; not yet run on a real program (or its last run predates its fix).
- **OPEN**: known not to work yet, or not started. Each says what is missing.

The release check is `tests/regress13/run.sh --final` on an Apple-silicon Mac and on an Intel Mac, merged by
`tests/regress13/table.sh` (section 4).

## 1. Routes

### Windows programs

| route | state | proven on | proof, or what is open | doc |
|---|---|---|---|---|
| 32-bit (x86) programs | DONE | both | 1.2's route; 1.3 adds MMX on the Windows route, 3DNow! stopped by name, exception records in the program's memory on arm64, the collector's thread stop (SuspendThread, GetThreadContext) on both; `tests/m32smoke` checks each slice | ARM64.md |
| 64-bit (x86-64) programs | DONE | both | Intel runs the program's own code; Apple silicon gets it lifted to arm64 (a Unity engine and a 64-bit VST 3 run so) | ARM64.md |
| persistent registry (A and W, old forms, SH*) | DONE | Apple silicon | a Unity game's PlayerPrefs kept between runs | |
| Winsock loopback, select/WSAPoll, crypt32 chains and SSL policy | DONE | both | a Unity game's networking starts with no error (curl's socket pair, TLS table bridged) | UNITY.md |
| microphone (waveIn, WASAPI capture) | WRITTEN | - | the entitlement only for programs that call capture, the usage text in every app | |
| installers and launch data (Inno, MSI tables, GOG `.sh`, launch arguments from GOG and Epic, installers converted themselves) | DONE | Apple silicon | a quarantined 7-Zip MSI through DAISY.app; Greenshot's Inno installer | |
| packed programs | DONE (UPX) | - | UPX unpacked before the rewrite; every other packer and protector is named and stopped | |
| run-time code generators: LuaJIT 2.1 swapped for the Mac's, Chromium Embedded Framework bridged to the Mac's of the same major | WRITTEN | - | selftests only; not yet on a game | section 3 |
| Steam games protected by SteamStub | OPEN | - | parked; DAISY names the protection | |

### .NET programs and games (ahead of time with NativeAOT: no JIT, no IL interpreter)

| route | state | proven on | proof, or what is open | doc |
|---|---|---|---|---|
| .NET Framework and .NET Core programs, WinForms, single-file bundles | DONE | both | KeePass: database, tree, rich entry panel, COM, identity, built for x86_64 and arm64 | MANAGED.md |
| Greenshot (244 assemblies, WinForms with WPF parts) | WRITTEN | - | every plug-in loads; settings, global hot keys, the Mac pasteboard, other apps' windows, notifications in code; its end-to-end run (`tests/net/greenshot_e2e.sh`): the first pass on Apple silicon had 10 FAIL before the first-run and culture fixes; the rerun is in progress. Office export is left out (it drives Office through COM, which has no Mac server) | |
| WPF | WRITTEN | - | a minimal window (`tests/wpf/hello`), the renderer on CoreGraphics, text on CoreText, Line Services and PTS from wine-mono's PresentationNative (MIT); not yet a real WPF program | WPF.md |
| XNA 4.0 and 3.x onto FNA; MonoGame (DesktopGL, WindowsDX, WindowsGL, before 3.7) | WRITTEN | - | the routes and swaps with selftests; not yet a real game | MANAGED.md |

### Unity games

| route | state | proven on | proof, or what is open | doc |
|---|---|---|---|---|
| IL2CPP games | DONE | both | 1.2: the game's code is already machine code, rewritten as a 64-bit program | UNITY.md |
| Mono games, Unity 2020.2 and later (MonoBleedingEdge, full AOT, no interpreter) | DONE | both | Jenga (Unity 2021.3): 140 of 140 images, Direct3D 11, no JIT, no exception, saves kept; 40-second runs on each chip | UNITY.md 9 |
| Mono games, Unity 2017.1 to 2020.1 | WRITTEN | - | Intel from the same fork; Apple silicon has no port before 2020.2 | UNITY.md 9 |
| legacy Mono games, Unity 5 to 2018, on the MonoBleedingEdge runtime | WRITTEN | - | bridge, class library and layouts in code; not yet built or run | UNITY.md 7 |
| 32-bit Unity engines | WRITTEN | - | the fork as a 32-bit Windows runtime (pinned llvm-mingw kit), rewritten with the engine by the 32-bit route; not yet built or run | UNITY.md 7 |

### Java programs and games (ahead of time with Native Image)

| route | state | proven on | proof, or what is open | doc |
|---|---|---|---|---|
| games on LWJGL 3 (Windows/Linux natives swapped for the Mac's) | DONE | Apple silicon | Mindustry; on Intel its run was cut short and is to run again | JAVA.md |
| AWT and Swing programs (Liberica Native Image Kit Full) | WRITTEN | - | SwingPad through DAISY.app on Apple silicon, sandboxed and with full access: window, menus, typing, fonts, clipboard, saves, the system file panels shown and answered; the last round (save and open paths after the panel) and Intel not yet run. On macOS 27 the save panel takes a name only from a person: that check is reported UNKNOWN | JAVA.md |
| libGDX games | WRITTEN | - | GdxProbe (window, GL pixel, keys, OpenAL, saves, quit), shipped with Windows and Linux natives only; not yet run | JAVA.md |
| a sandboxed Java app starts (the program is the bundle's executable) and writes beside its files (its DAISY folder) | DONE / WRITTEN | Apple silicon | the launch proven with SwingPad; the writable working folder is new, run with GdxProbe | JAVA.md |

### Linux programs (lifted ahead of time; their own glibc, ld.so included, lifted with them)

| route | state | proven on | proof, or what is open | doc |
|---|---|---|---|---|
| x86-64, static | DONE | both | `tests/linux` suite | LINUX.md 1 |
| x86-64, dynamic glibc programs from packages | OPEN | - | Blob Wars (.deb) picks the right program and builds without a linker on the Mac; it fails in the lifted ld.so (a library's map not found) | LINUX.md 1 |
| i386, glibc | DONE | Apple silicon | `tests/linux/dyn32/proof.sh`: libc, libm, pthreads, TLS; Intel not yet run | LINUX.md 8b |
| arm64, static and glibc | DONE | Apple silicon | `tests/linux-a64/glibc/proof.sh`: libm, a dlopen'd library, signals | LINUX.md 1 |
| riscv64, ppc64le, mips64el, glibc static and dynamic | DONE | Apple silicon | `tests/linux-glift/glibc/proof.sh`; Intel not yet run; no real app yet | LINUX.md 1b, 1c |
| mipsel, glibc | DONE (static) / WRITTEN (dynamic) | Apple silicon | the dynamic proof failed in ld.so's lazy resolver and was fixed after; its rerun is queued | LINUX.md 1c |
| 32-bit ARM (armhf, armel) | DONE (static) / OPEN (glibc) | both (static) | the static probe matches the Mac's own output; the glibc run fails until code reached only through data tables is found | LINUX.md 8d |
| SDL2, OpenGL, EGL, Vulkan (MoltenVK), X11, audio, threads, signals | DONE | Apple silicon | the `tests/linux` suite; Intel static suite | LINUX.md 3-6 |
| packages: AppImage, .deb, .rpm, .tar, snap, makeself, GOG `.sh` | DONE (unpack and pick) | - | selftests; a package app end to end waits on the x86-64 dynamic row above | LINUX.md |
| Flatpak (installed, `.flatpak`, `.flatpakref`; signatures and objects checked) | WRITTEN | - | not yet a real Flathub app | LINUX.md |

### Mac apps

| route | state | proven on | proof, or what is open | doc |
|---|---|---|---|---|
| 32-bit (i386) Mac apps current macOS will not open | DONE | Intel (1.2); Apple silicon for plug-ins | on Apple silicon an i386 VST and an i386 Audio Unit run; an app not yet | |
| Intel-only 64-bit Mac programs on Apple silicon, batch 1 (C and Objective-C programs) | DONE | Apple silicon | `tests/mac64/run.sh`: the ABI, C and Objective-C programs PASS; the Cocoa app not yet run | MAC64.md |
| Intel-only 64-bit Mac apps, batches 2-3 (exceptions, signals, callbacks, their own libraries, plug-ins and helper programs) | WRITTEN | - | unit tests; their runs are in progress; not yet a real app. AVX, Metal and OpenGL apps are the next batches | MAC64.md |

### Audio plug-ins (each becomes VST 3, VST 2, Audio Unit and CLAP)

| input | state | proven on | proof, or what is open |
|---|---|---|---|
| Windows VST 2, 32- and 64-bit | DONE | both | GClip: the VST 3 validator 47 of 47, auval SUCCEEDED on each chip; clap-validator 0 failed on Apple silicon |
| Windows VST 3 | DONE | Apple silicon | Airwindows Consolidated: validator 47 of 47, auval SUCCEEDED, audio processed; the Intel matrix was cut short, to run again |
| Linux VST 2 (`.so`) | DONE | Apple silicon | an Airwindows plug-in; JUCE 8 editors draw (software renderer) |
| old 32-bit Mac VST and Audio Unit | DONE | Apple silicon | an i386 VST and an i386 Audio Unit |

### The converter itself

| part | state | proven on | proof |
|---|---|---|---|
| malware check before converting, quarantine carried, App Sandbox by default, Full access per game | DONE | Apple silicon | a known test file stops the conversion by file and rule; a quarantined MSI converts sandboxed without network |
| the right program picked, and the user may choose | DONE | Apple silicon | picker selftests; the chooser in DAISY.app |
| the app named after the program | WRITTEN | - | a folder name ("Build") or an installer name no longer names the app; not yet seen in a run |
| output for the Mac's own chip (universal on request); Rosetta never the route | DONE | both | every route above |

## 2. Rules every route keeps

- Ahead of time only: no JIT (DAISY's `--jit` is gone), no IL or bytecode interpreter (the Unity runtime is checked
  for interpreter code and refused if it has any), no run-time translation.
- A program's own script interpreters stay (Lua, QML, a game's VM): they are the program, not DAISY translating it.
- Nothing is refused for being hard: each former refusal is a route, built or being built. What stays a named stop is
  what has no Mac side at all (kernel anti-cheat) or must not be bypassed (DRM).

## 3. Run-time code generators

| generator | what the program gets |
|---|---|
| LuaJIT 2.1 | the Mac's LuaJIT 2.1 (pinned, JIT disabled) in its place |
| LuaJIT 2.0, bytecode the Mac build cannot load, FFI to Windows functions | its own LuaJIT lifted; the JIT is refused code memory and LuaJIT runs its interpreter, as on a CPU without JIT |
| Chromium Embedded Framework | the Mac's CEF of the same major, bridged |
| PCRE2 JIT, SLJIT, MinHook, Detours | refused code memory: they fall back as they do on a system that refuses it |
| V8, SpiderMonkey, JavaScriptCore, asmjit, Xbyak, LLVM, Mono or CoreCLR JIT, HotSpot, emulator dynarecs | stopped by name when they ask for writable code |

## 4. Before the release

1. `tests/regress13/run.sh --final <corpus> <DAISY.app>` on an Apple-silicon Mac and an Intel Mac, then
   `tests/regress13/table.sh` over both: every app in `tests/regress13/final.list`, every glibc proof, the 32-bit
   smoke, the Swing app and the libGDX game; no FAIL and no UNKNOWN left unexplained.
2. The Intel runs still owed: Mindustry, the plug-in matrix (four formats), the Linux glibc proofs, Greenshot.
3. The OPEN rows above, in this order: x86-64 dynamic glibc programs (Blob Wars), 32-bit ARM glibc, the mipsel rerun.
4. The identity scan of every file that ships, DAISY.app rebuilt from the release commit, and the release notes
   (`RELEASE-NOTES-1.3.md`, a draft).
