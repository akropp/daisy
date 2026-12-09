# DAISY 1.3 — every program rewritten into a native Mac app, managed code included

Owner 2026-12-06: ".NET and Mono for 1.3, full coverage, as many apps as we can get" and "I don't want translation,
that's the entire point: rewrite it for Mac, recompile it for Mac, and strip translation from DAISY entirely."
Build/install machine for this: one Intel Mac ONLY (Owner's pick 12-06). Nothing else gets installs.

## Scope (Owner 2026-12-06, later the same day)
"Every single 32-bit and 64-bit Windows app works for both Intel and arm natively, plus every 32/64-bit Mac app working
for arm. Ideally DAISY can rewrite every single software for both Intel and arm Macs from anything. Once we get that we
do the same with Linux: every Linux app rewritten for Intel and arm Macs."
| source | Intel Mac | Apple silicon |
|---|---|---|
| Windows 32-bit native (x86) | rewritten (1.2) | rewritten arm64 (1.2, lifted) |
| Windows 64-bit native (x86-64) | today: code kept as-is (x86-64) | rewritten arm64 (lifted); Rosetta never the route (B.1) |
| Windows .NET / Mono / Unity Mono / XNA / WPF | compiled ahead of time (A) | the same, arm64 |
| Mac 32-bit (i386) | rewritten (1.2) | rewritten arm64 |
| Mac 64-bit Intel-only (x86-64) | runs as is | rewritten arm64 (lifted, no Rosetta) |
| Linux (ELF x86-64 / arm64) | after all of the above | after all of the above |

 IL is compiled ahead of time into the app. No JIT, no IL interpreter at run time.
| family | how it becomes native | open source used |
|---|---|---|
| .NET Core / 5-9, single-file bundles | unpack the bundle; NativeAOT (ilc) over every assembly, nothing trimmed (reflection keeps working) | dotnet/runtime (MIT) |
| .NET Framework 2-4.8 | same NativeAOT pass; mscorlib/System facades map Framework names onto .NET 8 | dotnet/runtime (MIT) |
| WinForms | real System.Windows.Forms (dotnet/winforms, MIT) compiled in; its user32/gdi32/comctl32 P/Invokes bind to DAISY's own Win32 layer (w64) | dotnet/winforms |
| XNA 4.0 games | Microsoft.Xna.* swapped for FNA (same API), then NativeAOT | FNA (MS-PL) |
| MonoGame games | MonoGame's DesktopGL build, then NativeAOT | MonoGame (MS-PL) |
| Unity Mono games | UnityPlayer.dll rewritten as today; Unity's mono fork built for macOS with full AOT (JIT compiled out) | Unity-Technologies/mono (MIT) |
| WPF | managed WPF (dotnet/wpf, MIT) compiled in; its native parts (wpfgfx, PresentationNative) rewritten by DAISY like any DLL | dotnet/wpf |
Wall named up front: System.Reflection.Emit makes code while running. Under NativeAOT, IsDynamicCodeSupported = false and
most libraries take their non-Emit path. A program that only Emits is refused by name, never run through an interpreter.

## B. Strip translation from DAISY (measured 12-06, grep of the tree)
1. 64-bit x86_64 output keeps the program's code byte for byte and runs it in place (tools/daisy64.py:9) —
   Rosetta on Apple silicon. Default becomes universal: arm64 lifted + x86_64; Rosetta is never the route.
2. app/convert.sh defaults DAISY_ARCH to x86_64 "through Rosetta on Apple silicon" — default follows the Mac's chip.
3. Shader tools (tools/msc12) run through Rosetta on Apple chips — build them arm64 too.
4. Direct3D shaders convert the first time the program creates them (045d732) — harvest at build time; runtime
   conversion only for shaders the program compiles from HLSL source text, and counted.
5. `--jit` / W64_JIT (Unity Mono writes code at run time) — removed; replaced by A.
Not translation, stays: a program's own script interpreters (LuaJIT interpreter mode, Qt QML, id Tech 3 VM).

## Order (one piece finished entirely before the next, Owner 12-05)
1. .NET 8 SDK on an Intel Mac (user folder, no sudo). Proof: an IL console exe → NativeAOT → Mac binary, x86_64 + arm64.
2. intake.py: .NET detection → managed route instead of refusal (Framework / Core / bundle / XNA / Unity Mono / WPF).
3. WinForms on w64. 4. XNA→FNA, MonoGame. 5. Unity Mono full AOT. 6. WPF. 7. Section B items 1-5.
Each step: corpus of real Windows-only programs, one test round, results in this file.

## Results
- 12-06 step 1 DONE: .NET 8.0.428 SDK in an Intel Mac's ~/.dotnet (dotnet-install.sh, no sudo). A real .NET Framework 4.8 exe
  (net48 reference assemblies: generics, LINQ, Dictionary, reflection, exceptions) compiled by NativeAOT into Mach-O
  x86_64 AND arm64 (cross-compiled on an Intel Mac). Both run with the exe removed; IsDynamicCodeSupported = False (no JIT).
  arm64 run on an Apple-silicon Mac natively; x86_64 on an Intel Mac. Rig: ~/daisy13/p1 (fw = the IL exe, host = AOT project
  that roots fw and calls its entry point). 2.6 MB binary.
- 12-06 tools/daisynet.py: DAISY drives ilc DIRECTLY on the program's own exe (no SDK, no MSBuild, no stand-in project):
  every program assembly rooted whole, framework copies win over a program's old System.*, mixed-mode C++/CLI named and
  left out, clang link, lipo. fw.exe -> universal Mach-O; runs on an Intel Mac (x86_64, de_DE prints 31,5753) and an Apple-silicon Mac
  (arm64, 31.5753). Kit = 4 NuGet packages (ilcompiler host + per-target ilcompiler + netcore runtime pack), 8.0.34.
  NEXT: intake.py managed route; WinForms (P/Invokes to user32/gdi32 -> DAISY's Win32 layer, built with the Mac ABI).
- 12-06 WinForms on DAISY's own Windows layer, x86_64 (an Intel Mac): tools/clrmeta.py reads P/Invokes and references from
  ECMA-335 metadata in Python (matches a C# reader 1021/1021, all 60 WindowsDesktop assemblies parse). w64 builds with
  -DDAISY_MANAGED (w64.h: no ms_abi, weak global natives, native va_list; loader.c: lazy TEB per thread, no SEH - the
  .NET runtime owns faults; w64/managed.c: main -> w64_init -> __managed__Main with a stand-in PE image for
  GetModuleHandle(NULL)). daisynet links every import the program and its Windows framework parts make to DAISY's
  function by a one-jump forwarder (--directpinvokelist), renames 9 Win32-named NativeAOT runtime symbols
  (CloseHandle, SetEvent, ...) in a private same-length copy of libRuntime + ranlib, takes only the Windows framework
  parts in the program's reference closure (WPF's C++/CLI DirectWriteForwarder otherwise starts on load), and tells
  C++/CLI from ReadyToRun by CRT imports (both clear ILONLY). Gap for WinForms: user32 182/196, gdi32 72/83,
  kernel32 34/34, GDI+ 65/563.
  RESULT: wf.exe (net48 WinForms: Form, Label, TextBox, Button, OnPaint) -> 60 MB x86_64 Mach-O; runs, WinForms
  constructs its controls, then stops: GdiplusStartup = 18 (64-bit DAISY has no GDI+; font.m's is the 32-bit one).
  NEXT: GDI+ for 64-bit and managed programs on CoreGraphics + CoreText (one file), then arm64 managed build.
- 12-06 WinForms RUNS END TO END on an Intel Mac (x86_64): form shown, OnPaint through the new GDI+, Button click reads the
  TextBox, Close -> FormClosing/FormClosed -> HandleDestroyed -> Application.Run returns -> exit 0.
  * w64/gdip.m (new): GDI+ on CoreGraphics + CoreText for 64-bit and .NET programs - Graphics (HDC via per-call layers
    blended with w64_argb, image graphics on its own pixels), half-pixel offset rule, clip regions as path trees with
    exact coverage, brushes (solid, hatch, texture, linear tiled/flipped with blends, path gradient as radial), pens
    (dash, caps, joins, brush pens), paths (arcs by true angle, cardinal splines, widen/flatten/string glyphs),
    matrices, images (ImageIO decode incl. GIF frames + delays, LockBits all common formats, scan0-backed bitmaps,
    encoders/decoders, save), image attributes, fonts/families/collections/LOGFONT, text layout (wrap, line limit,
    ellipsis, alignment, hotkey prefix, measure, character ranges). 493 of the 563 imports WinForms+Drawing make.
    font.m's GDI+ is 32-bit only now; pro.c's "not initialized" stub is gone.
  * win.h: a hidden top-level window made off the main thread gets its NSWindow when first shown (mkns): .NET
    SystemEvents makes one on its own thread while the main thread waits for it = deadlock before.
  * daisynet: framework methods that call P/Invokes needing built-in COM (UI Automation, drag helper) are stubbed to
    return 0 through an ILLink substitution file (found by signature + IL call scan in clrmeta.py); WM_DESTROY's
    UiaReturnRawElementProvider threw MarshalDirectiveException and HandleDestroyed never ran. -no_deduplicate keeps
    method names in samples.
  NEXT: arm64 managed build of w64; real Windows-only WinForms apps (corpus); then XNA/FNA, Unity Mono, WPF, strip.
- 12-06 arm64 managed: the same wf.exe -> native arm64 Mach-O (cross-built on an Intel Mac), runs END TO END on an Apple-silicon Mac (exit 0, no Rosetta, no JIT). w64.h W64_LIFTED (= arm64 and not managed) marks code for lifted programs only;
  crt.c keeps a per-thread SSE status on managed arm64; gap.c gets an arm64 host fiber switch (x19-x30, d8-d15, sp);
  managed.c names the SEH entry points a .NET program never reaches (abort with a message if it does).
- 12-06 intake + DAISY.app route: intake.py no longer refuses .NET. An IL-only exe (Framework), a .NET Core apphost
  beside its IL dll, or a single-file bundle -> "managed" in intake's JSON; a mixed C++/CLI exe (Moonbase Alpha, UE3)
  keeps the native route it took on 11-28 (the old refusal had broken it). convert.sh: managed -> program files beside
  the Mac program in Contents/MacOS, daisynet --fetch builds it. The compiler kit is NOT in DAISY.app (~800 MB): daisynet
  downloads Microsoft's NuGet packages once into ~/Library/Application Support/DAISY/net, each checked against a pinned
  SHA-512. Unity Mono still refused (step 5), by name (routed since 12-08: docs/UNITY.md 9).
- 12-06 first real Windows-only app, KeePass 2.57 (net 2/4 WinForms): ilc stops, "Failed to load type ContextMenu".
  daisynet --gap (clrmeta typerefs/memberrefs/forwarders, followed through .NET 8's facades and base types) lists 15:
  WinForms Menu/MenuItem/ContextMenu/Control.ContextMenu (dropped after Framework), MutexSecurity/FileIOPermission/
  CodeAccessPermission (moved out of mscorlib), ProtectedMemory (gone), File.Get/SetAccessControl (now extensions).
  Positive control: wf.exe 0. Answer = the Framework compatibility layer, two parts in net/:
  * net/fix (netfix, Mono.Cecil, NativeAOT universal Mac tool): an unresolvable type ref -> the framework assembly that
    defines it now; a call to a missing member -> DAISY.Compat's [Redirect] replacement; Always redirects for members
    wrong in a compiled program (Assembly.Location is "" under NativeAOT -> the IL file beside the Mac program).
  * net/compat (DAISY.Compat.dll, own code): Framework menus on real HMENUs (SetMenu -> Mac menu bar, TrackPopupMenuEx
    TPM_RETURNCMD, WM_INITMENUPOPUP Popup + refill, shortcuts by message filter), Form.Menu, Control/NotifyIcon
    .ContextMenu, ProtectedMemory (per-process AES key), File/Directory access control.
  Still to add the same way: StatusBar, ToolBar, DataGrid (Framework-only controls); Windows builds of Registry and the
  other Windows-only framework parts (the osx ones throw PlatformNotSupported; the win ones call advapi32 -> w64);
  BinaryFormatter feature switch; backslash paths.
- 12-06 KeePass, SEEN on an Intel Mac: database open (Windows paths through the drive mapping: C:\daisy = the program's folder,
  C:\<path> = the Mac's /<path>), tree, list, selection, and the entry panel with bold labels and word wrap. RichEdit
  keeps its formatted text in a TextKit store that follows the edit buffer (EM_SETCHARFORMAT, RTF in and out, caret and
  clicks on the laid-out lines). The panel was blank because RichTextBox's OnHandleCreated threw in its OLE callback
  (Marshal.GetIUnknownForObject) before applying its text.
- 12-06 COM for .NET programs, written at build time (net/fix/Com.cs): for every [ComImport] interface an assembly
  declares or uses, a caller half (IDynamicInterfaceCastable implementation calling the vtable) and a callee half
  (UnmanagedCallersOnly vtable calling the managed object); `new ComClass()`, Activator.CreateInstance(COM type),
  Marshal's COM members and P/Invokes taking COM interfaces go through them. Conversions with no rule (VARIANT,
  SAFEARRAY) throw NotSupportedException by name. netfix re-reads what it writes the way ilc does (net/fix/Verify.cs).
  w64: TaskbarList (progress on the Dock icon). KeePass's taskbar object now comes from DAISY instead of failing.
- 12-06 Apple silicon: KeePass built arm64 on an Intel Mac runs NATIVELY on an Apple-silicon Mac: database, selection, rich
  entry panel (picture from the window's own pixels: W64_TEST_KEYS "#path"). The arm64 link needed one-jump entries
  for the C functions .NET calls directly (every kept method is reflection-invokable; the table holds offsets to them).
- 12-06 identity: WindowsIdentity/NTAccount/LSA answer for MAC\Player (Users; Administrators deny-only, not elevated).
- 12-06 single-file .NET programs: daisynet unpacks the bundle (manifest v1-6, deflated entries).
- Open: native DLLs a .NET program carries (KeePassLibC64.dll: PE loader + ms_abi bridge on Intel; arm64 needs B's
  lifting), XNA/FNA, MonoGame, Unity Mono, WPF, Section B.

## Everything left for 1.3 (mapped 12-07; Owner: every Windows and Linux program onto Intel and Apple-silicon Macs)
Status key: DONE seen on screen · WIP · OPEN.
**A. Managed (.NET)**
- A1 DONE KeePass (WinForms, COM, RichEdit, identity) x86_64 + arm64; .NET 8 single-file bundle.
- A2 WIP Greenshot 1.3.304 (41 + 203 assemblies, WinForms + WPF parts): every plug-in loads; settings read and written
  (runtime directives for settings collections, their enumerators, other settings types and their [TypeConverter]s);
  global hotkeys (Carbon hot keys; Print Screen/Scroll Lock/Pause = F13/F14/F15, Ctrl = Command); copied images reach
  the Mac pasteboard as PNG and TIFF and pasted ones come back (clipboard capture, editor paste); other Mac programs'
  windows are in the window-capture list and captured by PrintWindow (CGWindowList handles, ScreenCaptureKit one-window
  capture; Screen Recording permission); tray balloons are Mac notifications (click = NIN_BALLOONUSERCLICK); private-use
  language tags (de-x-franconia) answer as on Windows 10; GetPackageFullName = APPMODEL_ERROR_NO_PACKAGE; FindMimeFromData
  sniffs. Automated check: tests/net/greenshot_e2e.sh. Office export stays out on purpose: it drives Word, Excel,
  PowerPoint and Outlook through COM, and there is no Office COM server on a Mac to drive.
- A3 OPEN reflection gaps from the compiler's own list (aotwarn.<arch>.txt): batch per app, not per crash.
- A4 OPEN arm64 for every managed app (KeePass done) + universal default.
- A5 OPEN XNA 4.0 -> FNA; MonoGame (DesktopGL) -> NativeAOT. A6 DONE 12-08 Unity Mono full AOT, no interpreter,
  W64_JIT gone (docs/UNITY.md 9; the run on the interpreter-free runtime is next).
- A7 OPEN WPF: wpfgfx_cor3 / PresentationNative_cor3 rewritten (241 imports with no function today), DirectWriteForwarder.
- A8 OPEN startup/link cost of big programs: 570 MB binary, ~11 min link; .NET 10 ILC (compact unwind, smaller
  eh_frame, GetCallingAssembly) is the candidate shortcut.
**B. No translation anywhere**
- B1 OPEN Windows 64-bit native -> lifted arm64 (today x86_64 kept and run through Rosetta). B2 OPEN convert.sh default
  arch = the Mac's chip, universal output. B3 OPEN shader tools arm64. B4 OPEN D3D shaders harvested at build time.
  B5 DONE 12-08 --jit / W64_JIT removed (daisy64.py refuses it). B6 OPEN Intel-only 64-bit Mac apps -> arm64.
**C. Picking the right program (Owner 12-07: some 1.2 conversions picked the wrong .exe)**
- C1 OPEN intake ranks from the game's own launch data first: GOG goggame-*.info playTasks, Steam/Epic manifests,
  installer shortcuts (.lnk), Unity *_Data, Unreal *-Shipping, version-info names; launchers/updaters/crash tools last.
- C2 OPEN the user chooses: DAISY.app lists the candidates (best first, with why) and "Choose the program…" in the
  game's folder; convert.sh honours the choice (DAISY_EXE).
**D. Linux programs (ELF x86-64 / arm64) -> Intel + Apple-silicon Macs**
- D1 DONE intake: ELF, AppImage, .deb/.rpm/.tar, snap, makeself, Flatpak (installed, bundles, .flatpakref). D2 OPEN the Linux layer: glibc/libstdc++ calls onto
  libSystem, X11/Wayland onto AppKit, ALSA/Pulse onto CoreAudio, GL/Vulkan onto Metal, /proc and /sys facts.
  D3 DONE x86-64, i386, arm64 ELF lifted (both slices); armhf written. D4 OPEN corpus + one round.
**E. Release**: corpus round on an Intel Mac (x86_64) and an Apple-silicon Mac (arm64), DAISY.app rebuilt, notes, identity scan — Owner's go.

## Review and research, 12-07 (code review of the whole app, prior-art research)
Fixed the same day: picker helper-word overrides, import signal, 64-bit pairs, helper-only folders, nested installers,
unpackable installers refused, Inno marker read bounded, Linux choice in a mixed folder, the app's chooser order and
Linux programs in Choose (da38d09); a missing Windows function in a .NET program answers an error code (4e18e9f);
threads report COM apartments so WPF makes its window (2f3f97c). C1 and C2 are done (picker, chooser).

Open, from the review (file:line in the review notes):
- R1 convert.sh copies only the program's own folder for 32-bit and .NET (Unreal 1/2 System/*.exe, bin/ layouts).
- R2 MSI through 7-Zip gives internal key names: read the File/Directory/Component tables (pymsi, MIT) and the
  Shortcut table as a launch signal.
- R3 GOG Linux .sh: the appended game zip is skipped (mojosetup is picked).
- R4 GOG playTasks arguments and working folder are dropped (DOSBox -conf).
- R5 Unity Mono: intake ignores unity.detect() and convert.sh never passes --unity-aot.
- R6 daisynet/netfix: same-named assemblies collide; an unreadable assembly is skipped silently.
- R7 w64/gap.c timer queue use-after-free race.
- R8 elf2mac: Exec=java -jar picks the bundled java (refuse or route to Java); test/update/debug words penalise real
  programs; no 64-bit preference; a 7-Zip warning (rc 1) wipes the extraction.
- R9 packer checks only on the 64-bit route; plug-in DLLs silently not built at 400+.
Open, from the research (licences checked; links in the research notes):
- P1 engine runtime swap: Godot .pck into the official macOS template of the same version (MIT); NW.js/RPG Maker;
  LOVE; Java with Temurin + LWJGL natives. Closes Godot, RPG Maker, LOVE and Java with no lifting.
- P2 WPF PresentationNative: wine-mono's open rewrite (Line Services, PTS, classification; MIT except wine/debug.*,
  LGPL, replaced) compiled for the Mac in place of DAISY's own wpfpara layout gaps.
- P3 Steam appinfo.vdf launch configs (executable, oslist, type) read locally as a picker signal.
- P4 Detect It Easy (MIT, macOS builds) for DRM, packers, installers and engines in one pass.
- P5 Linux GTK3/GTK4 swapped for the Mac's quartz builds (LGPL, separate dylibs); box64's signature tables (MIT)
  for the wrapped libraries; Qt stays lifted.
- P6 innoextract master (Inno 6.4+), pymsi, WiX burn section reader (own code from the format, not MS-RL source).
- P7 Electron: the app.asar into the macOS Electron of the same version, with macOS prebuilt .node modules.
- P8 IL2CPP: Il2CppDumper/Cpp2IL metadata (MIT) as exact function starts for the lifter.
- P9 offline shaders: dxil-spirv (MIT) + SPIRV-Cross (Apache-2.0); metal-shaderconverter only if the user has it.
- P10 PyInstaller: unpack (pyinstxtractor as a separate program, GPL-3), python-build-standalone runtime, macOS wheels.

## No refusals (Owner 12-07): every program is rewritten and works fully
Each stop that was left in the code is a route to build. State at the end of 12-08 (DONE = proved on a real run;
WRITTEN = built with its selftests, the run on a build Mac pending; BLOCKED = the reason named):
| was refused | state |
|---|---|
| Java (java -jar) | WRITTEN: tools/java2mac.py, the jar compiled ahead of time (GraalVM native-image), LWJGL natives swapped for the Mac's; AWT/Swing programs get main on a second thread (called by reflection) with the first parked in a CFRunLoop, as the java launcher does, and the kit's java.desktop classes registered. Mindustry's run was cut by a reboot and is to run again; tests/java/build.sh (Swing window, button, Java2D) not yet run on a build Mac |
| SteamStub (.bind) | BLOCKED: parked by the owner until "resume steam" (plan: strip the stub statically, the unpacked .text is in the file, then lift the result) |
| Unity Mono, legacy runtime (Unity 5 to 2018) | WRITTEN (docs/UNITY.md 7, 9): Unity's Mono 2.6 fork full AOT, its own path patch; convert.sh routes it on Intel and refuses it by name on Apple silicon (Mono 2.6 has no arm64 code generator). BLOCKED: its first build needs an Intel build Mac's Mono 2.6 toolchain, not yet okayed by the owner |
| Unity Mono, 32-bit engines | WRITTEN: the fork built as a 32-bit Windows runtime and every image as a 32-bit DLL, rewritten with the engine by the 32-bit route. The 32-bit layer's part is DONE in code with selftests: the collector's SuspendThread/GetThreadContext by handshake with exact registers on both arches (runtime/tstate.h selftest PASS as arm64 and x86_64), safepoints in lifted code, SEH records in the program's memory on arm64, MMX on the Windows route (tests/arm64/mmxdiff.py: 167 forms equal to the processor). BLOCKED: the runtime's first build needs the mingw cross compiler on an Intel build Mac, not yet okayed. A 32-bit game on the legacy runtime is refused by name (Mono 2.6 cannot cross-compile to 32-bit x86) |
| programs that write machine code at run time (--jit) | WRITTEN: --jit / W64_JIT removed (daisy64.py refuses it); tools/codegen.py decides per library ("Run-time code generators" below): LuaJIT 2.1 swapped for the Mac's LuaJIT without its JIT, CEF bridged to the Mac's Chromium Embedded Framework, PCRE2/SLJIT/hooking libraries refused code memory, V8/LLVM/Mono/HotSpot/dynarecs stopped by name; selftests pass (codegen 20 arms, cefgen 22); not yet run on a game |
| ELF of other machines | 32-bit ARM (armhf/armel, A32 + Thumb-2 + VFPv3): WRITTEN, tools/a32lift/la32.py, route lift-arm, docs/LINUX.md 8d; the static probe runs on both slices with the Mac's own output; the glibc set lifts and its run waits for a build Mac; NEON stops by name. riscv64 and ppc64le: in progress. mips: next |
| installers no reader unpacks | DONE 12-07: converted themselves, then the installed folder converted in the same run |
| MonoGame before 3.7, WindowsGL, WindowsDX + SharpDX, XNA 3.x | DONE 12-07: nearest DesktopGL swap; SharpDX kept onto DAISY's Direct3D 11; XNA 3 onto FNA with netfix listing removed members (XNA 3 shims next) |
| Linux: arm64 ELF with glibc, i386 ELF | DONE 12-08: i386 glibc program (libc, libm, pthreads, TLS) lifted and run, PASS on an Apple-silicon Mac; arm64 glibc program (libm, a dlopen'd library) lifted and run, PASS on an Apple-silicon Mac |
| Linux programs on Intel Macs | DONE 12-07: the lifted C compiled for x86-64; tests/linux static suite PASS on an Intel Mac (the dynamic/glibc suite on Intel next) |
| packed programs | UPX DONE 12-07 (upx -d in a clone). Every other packer and protector is named and stopped before the rewrite (pe2mac/packers.py: MPRESS, ASPack, PECompact, Petite, NsPack, FSG...; Themida, VMProtect, SteamStub, SecuROM, SafeDisc... never unpacked). BLOCKED: a static unpacker for each packer needs real samples to prove it on; none are in the corpus yet |
| Flatpak bundles | WRITTEN 12-08: installed apps, .flatpak bundles and .flatpakref repositories read in Python (tools/ostree.py: no ostree tool); every object checked against its SHA-256; signatures checked (tools/openpgp.py: exact RSA PKCS#1 v1.5 and Ed25519, subkey back-signatures, revocation and expiry), summaries checked against replay and expiry, every download size-capped; selftests and GLib's own reading of the test data pass. A real Flathub app not yet converted |
| anti-cheat kernels | stays a named stop: the anti-cheat's kernel half has no Mac side to talk to (no Mac driver exists for it), and its servers refuse the user-mode half alone |
Done = the converted app runs fully on a real Mac (window, input, sound, saves), proved on a real run.

## Run-time code generators (written 12-08, tools/codegen.py; not yet run on a game)
DAISY runs only code it rewrote ahead of time. A program whose libraries write machine code while it runs is decided
by the library (`codegen.py scan <folder>` prints it; tools/daisy64.py applies it at build):
| generator | found by | route | what the program gets |
|---|---|---|---|
| LuaJIT 2.1 (lua51.dll and its other names) | exports luaJIT_setmode/luaopen_jit, "LuaJIT 2.1..." | **swap**: the DLL is not built; the Mac build of LuaJIT 2.1 (pinned commit, tools/luajit.pin) with LUAJIT_DISABLE_JIT and internal unwinding goes into Frameworks; tools/luajit_bridge.c answers every export | Lua in LuaJIT's own interpreter, compiled native. C functions cross both ways through a 4096-entry stand-in pool; a Lua error raised in the game's C code lands in the stand-in's protected call, the lifted call levels are dropped (a64_level_restore), and it goes on from a Mac frame; lua_yield from C, readers/writers/allocators/hooks, Lua's own %-formats from Windows variadic lists; io/os/require file names through DAISY's Windows path layer; require of a C module loads the game's own rewritten DLL; luaL_Buffer is the Windows size (512). os.execute/io.popen stop by name |
| LuaJIT 2.0, or 2.1 with bytecode the Mac 2.1 cannot load (2.0 bytecode, no FR2, big-endian), or FFI calls to Windows functions (ffi.C, ffi.load) | the same, plus the game's `ESC L J` files and its Lua sources | **lift** (as before): lua51.dll rewritten with the game; its JIT gets no code memory (VirtualAlloc refused) | the game's own LuaJIT interpreter, lifted |
| LuaJIT in a Linux package (libluajit, or linked into the program) | its soname or "LuaJIT 2." in the module | **lift**: its code-memory hint (within its jump range) is never honoured (linux/lx_sys.c luajit_near), so its JIT cannot allocate and it stays in its interpreter | LuaJIT's interpreter, lifted. i386 LuaJIT has no range to deny: a trace it compiles is named at the jump (below) |
| CEF / Chromium (libcef.dll, chrome_elf.dll) | file name; version "N.M.P+gHASH+chromium-A.B.C.D" from its strings or UTF-16 version resource | **bridge** (written 12-08, tools/cefgen.py) when tools/cef.pin has the major (69 majors, 87-158, the newest stable macOS minimal distribution per major, by CEF's own SHA-1 and size; SHA-256 recorded at the first fetch): libcef.dll answered by the Mac Chromium Embedded Framework through a bridge generated from that version's own C headers - every refcounted type gets a proxy (a Mac object to the program, Windows-convention functions) and a wrapper (a program object to CEF, Mac functions calling the program's), one face per object per side, reference counts passed through; arrays of objects with their counts, structures by value by the Windows x64 rules, floating point by position, cef_window_info_t between the Windows and the Mac layout (the parent HWND becomes its NSView), strings' destructors on their own side; start-up: argc/argv, no sandbox, the app's framework and bundle paths, an external message pump on the main run loop when the program asked for CEF's own loop thread, NSApp given CefAppProtocol; subprocesses through "<App> Helper*.app" bundles that run the converted program (tools/cef_helper.c); the program's Windows API hash read from its binaries; chrome_elf.dll answers 0. Otherwise (no pin for the major, a universal build, DAISY_CEF=off, the download refused) **left out by name** as before | its browser views on the Mac's Chromium (V8 runs its own JIT there, as in Safari); a window handle CEF returns is not an HWND (the program gets 0; the view follows its parent's size); cef_string_wide_* stops by name |
| PCRE2 JIT, SLJIT | their strings in a module that asks for code memory | **lift**: refused code memory | the library's interpreter (as on a CPU without JIT support) |
| MinHook/Detours (function hooking: crash reporters, overlays, frame or input limiters, mod loaders) | their strings | **lift**: refused code memory (review 12-08: these were stopped; they report the failed hook and go on, and a hook could not take effect in lifted code anyway) | the program without that hook |
| V8, SpiderMonkey, JavaScriptCore, asmjit, Xbyak, LLVM, Mono/CoreCLR JIT, Java HotSpot, emulator dynarecs | their strings | **stop by name** (w64/codegen.c, exit 77; on screen too) when they ask for writable code (VirtualAlloc PAGE_EXECUTE_READWRITE/WRITECOPY) or make memory outside every library executable (VirtualProtect PAGE_EXECUTE_*) | a message naming the library and the generator, not a crash later |
| any other library doing the same | no string known | refused, named in the log (review 12-08: it was a stop; a request no generator explains - a hooking library built into the program, a thunk allocator, memory never run - is what the code did before the check, and programs handle the refusal) | the program goes on; if it then jumps where nothing was rewritten, the stop names the address |
| Linux: mmap/mprotect PROT_EXEC outside every module | the layers (x86-64, arm64, i386) | the memory is never executable; noted (linux/lx_common.c lxc_code_note) and, when the program jumps into it, the stop names the library that jumped there and its generator (exit 77) | a named stop at the jump |
Memory inside a library's own image made executable (an import table or a hook in its own pages) is not run-time
code and passes as before. DAISY_LUAJIT=lift keeps a 2.1 game on its own lifted LuaJIT; DAISY_LUAJIT=off skips the scan.
Selftests: `python3 tools/codegen.py --selftest` (20 arms: detection both ways, the decision, the bridge compiled for
x86-64 and arm64, the pinned source refused when it differs, the three generator tables equal) and lx_common.c's.
Not yet run: a game through the swap (needs a build Mac: `tools/codegen.py build-luajit arm64 <dir>` builds the Mac
LuaJIT; then the game through tools/daisy64.py), a CEF program through the bridge (`tools/cefgen.py --selftest`: 22 arms on
headers made in its own image; the pinned distribution is fetched on first use), Linux LuaJIT's interpreter fallback.

## Closed 12-07 evening (each with its proof)
- Linux on Intel Macs: lifted C compiled for x86-64, fault handler on x86-64 state; static suite PASS on an Intel Mac.
- Linux bridge: variadic/va_list calls with a libc meaning go to the program's own libc (SDL_sscanf...); structures by
  value from clang's layouts (integer, up to 16 bytes; SDL2: none refused now); Vulkan through MoltenVK directly;
  converted Linux apps carry SDL 2.32.10 and MoltenVK 1.4.2 (were Homebrew-only). Full suite on an Apple-silicon Mac: all PASS but
  Vulkan (fixed after, rerun pending).
- GOG Linux .sh (appended zip), MSI tables (pymsi), UPX (upx -d), launch arguments (GOG/Epic/MSI shortcuts) on
  both 32- and 64-bit routes, plug-ins whatever their number, .NET and 32-bit programs in a sub-folder of their game.
- WPF Line Services and PTS (wine-mono PresentationNative, MIT): 31 exports built into managed programs.
Still open at the end of 12-07 (state now: "No refusals" above): legacy and 32-bit Unity Mono; Linux i386 and arm64
ELF (closed 12-08); Flatpak; SteamStub; programs that generate code at run time; float or >16-byte structures by value
in the Linux bridge (x86-64 bridges take every SysV case since 12-08, 396570a); Java AWT; real-game proof of each route.

## Closed 12-08 (each with its proof)
- No interpreter anywhere: the Unity Mono runtime is built --enable-minimal=jit,interpreter, images --aot=full, the
  bridge sets MONO_AOT_MODE_FULL, and the build refuses a runtime holding interpreter code (checked: only the stub
  table that aborts remains). Patch 07 lets it link without the IL generator.
- Unity Mono on Intel: x86_64 runtime and compiler from Unity's fork, Jenga 140 of 140 images on an Intel Mac.
- Unity paths: Mono's file layer maps C:\daisy and other drives (patch 06), and <cwd>/C:/... from GetFullPath (08);
  module names and argv[0] keep their real case (Mono loaded one assembly twice under two cases).
- Unity network and TLS: curl's loopback socket pair (Winsock completes loopback as Windows does: 0 of 300 failed),
  crypt32 chains and the SSL policy on the Security framework, unitytls table bridged; Marshal function pointers
  both ways (patches 09, 10).
- Linux i386 ELF (lift-i386): dynamic glibc program with libc, libm, pthreads and TLS lifted and run (PASS, Apple silicon).
- Linux arm64 ELF (lift-arm64, -dynamic): glibc program with libm and a dlopen'd library lifted and run (PASS, Apple silicon),
  thread-directed signals, precise fault frames, sigaltstack, signals in loops and blocking calls.
- Microphone: waveIn and WASAPI capture on Core Audio; apps that call capture get the entitlement, every app the
  usage text. Greenshot: every plug-in loads (WebRequestHandler, Newtonsoft without dynamic code, LoadFrom, GetType
  ignoring case, WinRT ApiInformation and OCR answered no, assemblies rooted by their real name).
- Host chip from the CPU (hw.optional.arm64), not uname -m (an older Intel Mac on a newer macOS answers its model name there).
- Code review of every 12-08 commit by a second reader: 11 bugs found and fixed (see git log 12-08).

## Malware guard (Owner 12-07): built
Scan before converting (tools/malscan.py), quarantine carried, App Sandbox by default with a Full access checkbox,
forbidden cross-process/driver calls checked (tools/security_check.py). docs/SECURITY.md. Proof in a rebuilt DAISY.app pending.

Proved end to end 12-07 in a DAISY.app built on an Apple-silicon Mac (55029df): EICAR in a real PE stops with file and rule; 7-Zip MSI
(quarantined) converts in 40 s, sandboxed without network, quarantine kept, 7zFM draws its window inside the sandbox.
All bundled selftests pass with the app's own Python 3.12 (zstd through the shipped zstd program).

## Plug-ins (Owner 12-07: better VST and AU on Intel and arm)
Every converted plug-in is now VST 3 + VST 2 + AU (m32/shim/vst3shim.c, Steinberg VST 3 C API). GClip (Windows VST 2)
converted end to end: VST 3 validator 47/47 and auval SUCCEEDED on an Apple-silicon Mac (arm64 helper) and on an Intel Mac
(x86_64 helper). Fixed on the way: 32-bit Windows plug-ins on arm64 (plughost addresses), three post-1.2
regressions in the 32-bit window layer (W64_LINK, menu.h err -> libc err(3) exit, w64_test_list).
Windows VST 3 as input (tests/w64/vst3host.h): Airwindows Consolidated (64-bit) converts to VST 3 + VST 2 + AU on the
M4: validator 47/47, auval SUCCEEDED, audio processed (its reverb). Fixed on the way: a 64-bit plug-in DLL's
default base 0x180000000 is in Apple silicon's shared-cache range (daisy64 moves it), plug-in names with spaces.
CLAP output too (clapshim.c): clap-validator 0 failed on an Apple-silicon Mac. Open: the Intel run of all four formats (running);
old Mac .component (i386 AU) input; editors of VST 3 inputs seen on screen.
