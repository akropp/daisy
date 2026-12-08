# DAISY map (2026-11-24)

This is the map DAISY started from, kept as it was written (Battlefield 2, the first 32-bit route). Where things stand
now: DAISY-1.3.md (every route and what is still open) and README.md (what DAISY converts, for users).

Goal: a Mac app. The user points it at a Windows program they legally own; DAISY reads it, rewrites it and builds a
native .app on their own machine. Nothing of the program is ever redistributed.
Out of scope: kernel anti-cheat, defeating copy protection or licence checks, guaranteed online play.

RULE (the user, 2026-11-24): DAISY REWRITES programs for macOS. No translation layer: no Wine, DXVK, DXMT, D3DMetal, MoltenVK,
Rosetta, emulator or JIT in a built app, and no shader conversion while the game runs. Everything is rewritten once, on the
user's Mac, at build time:
- CPU code: a native Mach-O in the .app.
- Shaders: read from the user's game files at build time, rewritten to Metal, shipped as one compiled metallib. A shader
  missing from the library is a build defect to report, never something to convert during play.
- System and graphics calls: linked to our own native Mac code (Cocoa, Metal, Core Audio).
Outside projects in section 6 are reading material only. d3dcompiler_47.dll is a test tool that makes sample shaders; it
never ships.

Status words: PROVEN (ran) / OPEN (known gap) / TODO (not started).
"Auto" = the code handles it for a new program unchanged. "By hand" = a person did it for BF2.

## 1. What was done for Battlefield 2 (demo, 32-bit, D3D9, 2005)
First commit 11-23 20:32, 3D world 11-24 ~02:00, playable bundle 03:24: about 7 hours.

| # | Step | Tool / file | How |
|---|---|---|---|
| 1 | Get files out of the installer (InstallShield overlay -> cab, DirectX cabs for d3dx9) | tools/isx_stream.py, unshield, install_layout.py | By hand |
| 2 | Check the exe: bits, sections, relocations, packed or not | tools/pe_info.py, pe_imports.py | Auto, verdict by hand |
| 3 | Find every module needed + every OS function (client: 12 binaries + d3dx9_25, 561 functions) | tools/closure.py, osimports.py | Auto; LoadLibrary DLLs added by hand (final list: 16 modules) |
| 4 | Census of instruction types (1.51M in BF2.exe; x87 is the hard part) | one-off census (done) | Auto |
| 5 | Find all code: entries, relocation targets, candidates judged on their own bodies, repeated to a fixed point | pe2mac/rewrite.py | Auto |
| 6 | Rewrite x86-32 to x86-64 ahead of time; ~95% of instructions emitted unchanged | pe2mac/rewrite.py | Auto |
| 7 | Assemble + link all modules and the runtime into one Mach-O, cached per module (~90 s cold) | tools/build.py (clang, lld) | Auto; module list by hand |
| 8 | Map images below 4 GB, imports, DllMain, FreeLibrary reload | runtime/loader.c, lowheap.c, glue.s | Auto |
| 9 | Windows functions on native macOS | k32_*.c, user32.m, win_misc.c, support.c, com.c, client_misc.c | Reusable; missing ones added per program |
| 10 | Direct3D 9 on Metal, shaders 1-3 + fixed function -> MSL | runtime/d3d9_* | Reusable |
| 11 | Sound on Core Audio, input on Cocoa | dsound.c, client_misc.c, input.h | Reusable |
| 12 | Harvest shaders, compile to one metallib (749; none of those built at run time) | build_shaderlib.py, shtool.c | Needs one run of the game first |
| 13 | Bundle and sign the .app | tools/mkapp.sh | Auto; game data sits beside the app, not inside |
| 14 | Test: frames from the back buffer, synthetic clicks, input log, crash addresses -> original addresses | PE2_SHOT_*, PE2_AUTOCLICK*, PE2_INPUTLOG, PE2_TRACE* | By hand |

Milestone order that worked: one small DLL checked against a known answer (zlib, 48/48) -> the headless server ->
client to CreateDevice -> first frame -> sound -> precompiled shaders -> 3D world -> fullscreen and mouse.

### What cost the time (general lessons, check these first next time)
- Looked like networking, was rendering: nested BeginStateBlock accepted when D3D9 refuses it, so a screen was invisible.
- A wrong stdcall argument count corrupts the stack silently. Generate counts, never type them.
- Code discovery too strict drops real code (18k starts down to 10 dropped after fixes).
- Same import ordinal, different function per DLL (wsock32 against ws2_32).
- Screen points against the game's display mode: test input through real NSEvents, never past them.
- Vertex inputs need fixed slots and a (0,0,0,1) default; a missing slot drew black.

### BF2 left open
JOIN GAME click on the briefing page not proven with synthetic clicks; list text invisible; one ps1.x instruction
(texm3x2tex); fixed-function shaders still built at run time; online needs a dead service.

## 2. What is still tied to BF2 or to our machines
| Item | Where | Fix |
|---|---|---|
| "C:\BF2" and the /BF2 folder | loader.c, k32_files.c, win_misc.c | Read from a per-program manifest |
| Window title and exe name fallbacks | user32.m, win_misc.c | Manifest |
| Module list typed by hand | tools/daisy.sh | Closure + scan for DLL names + learn from a trace run |
| Installer unpacking | isx_stream.py | Ask for an installed folder first; add installer readers later |
| clang, lld, python, capstone | build.py, rewrite.py | Ship an assembler + linker in the app, or emit Mach-O directly |
| Metal compiler (Xcode only) | build_shaderlib.py | OPEN: needs a build-time compiler on user Macs, finished before first launch |
| Intel only | rewrite.py | arm64 back end; Apple Silicon is most Macs |
| Data beside the app | mkapp.sh | Container folder per program |

## 3. The DAISY app pipeline
Pick folder -> Inspect -> Verdict -> Rewrite -> Graphics -> Bundle -> Run -> Learn
- Inspect: 32/64-bit, graphics API, imports, packer, .NET/JIT. Verdict: will run / missing N functions (named) / refused, why.
- Rewrite is hash-keyed per module, so an update only rebuilds what changed.
- Learn: modules, code entries and shaders seen at run time go back into the next build.
- One manifest per program holds everything program-specific; the runtime holds none. Every new program must add
  to the general runtime, never a per-program hack.

## 4. What carries over to a 64-bit program
Carries: loader design, file/registry/thread/sync/socket code, window and input, sound, bundling, test tools.
New work:
1. PE32+ reader. Easier discovery: .pdata lists nearly every non-leaf function.
2. Pointers are 64-bit, so structs and handles in the runtime need 64-bit layouts. Biggest porting cost.
3. Win64 calls: clang ms_abi covers the boundary.
4. Thread block is gs:, which macOS uses itself, and r8-r15 are no longer free. Those accesses must be rewritten.
5. C++/SEH exceptions unwound from .pdata instead of the fs: chain.
6. Our own native graphics code on Metal for the D3D11 + DXGI calls; shader models 4-5 rewritten to Metal at build time; compute. Largest new piece; D3D12/DXIL comes after.
7. XAudio2/WASAPI, XInput, raw input, Media Foundation.
8. Programs that make code at run time need a run-time rewriter (required for browsers: V8).

## 5. Order of targets
1. Remove section 2's BF2 ties (manifest), so BF2 builds from one command given only its folder.
2. 64-bit base: one small 64-bit DLL checked against a known answer, then a console program, then a D3D11 sample.
3. The next game (the user to confirm which). Census first, no building.
4. Pro apps: first ones with no licence service; then COM, OLE, GDI text, printing, .NET.
5. Browsers last: run-time rewriter, sandbox and multi-process.

## 6. Outside work worth using (researched 2026-11-24; licences read from the repos or GitHub's licence field)
| Project | Licence | Use for DAISY |
|---|---|---|
| adrbn/bo2-mac | GPL-3.0 | Closest match: Black Ops II 32-bit -> arm64 Mac, user's own Steam copy, no Wine, D3D11 on Metal. Read its findings; copying code makes DAISY GPL |
| 3Shain/dxmt (translation layer: NOT used) | LGPL-2.1+ (older code MIT) | D3D11/10 on Metal; src/airconv turns DXBC (and DXIL) into Metal code and writes metallibs. README says it runs under Wine; `dxmt_native` option is marked deprecated. Intel Mac support not confirmed |
| HLSLcc (inside bo2-mac) | check | DXBC -> Metal source; bo2-mac had to fix constant packing in 31 of 2,664 shaders |
| KhronosGroup/SPIRV-Cross | Apache-2.0 | Shader route via SPIR-V |
| FAudio | custom, check | XAudio2 |
| lifting-bits/remill | Apache-2.0 | Lifter to LLVM: route to the arm64 back end |
| evmar/theseus | Apache-2.0 | Static win32 translator with native APIs, 32-bit |
| Wine | LGPL-2.1 | Reference for gs: handling on macOS (MR 6866: swap GSBASE through private _thread_set_tsd_base) |
| Elevator, arXiv 2605.08419 | paper | Whole-program static x86-64 -> arm64, no heuristics |
Copy-protection lesson: bo2-mac needs already-decrypted executables and ships no way to remove SteamStub.

## 7. 64-bit base (2026-11-24) PROVEN on the test Mac
`tests/w64/run.sh`: a real 64-bit zlib1.dll (msys2, zlib 1.4) and a probe DLL run natively: 11/11, crc/adler 48/48 and
compress/uncompress 36/36 against macOS zlib; control (gs rewrite off) crashes.
- pe2mac/pe64.py: code bytes kept as they are at fixed addresses, relocations applied at build, gs: reads rewritten to a
  jump to a flag-safe thunk (a pthread key read through gs:[key*8], public API only). No code discovery is needed.
- `pe64.py inspect <exe>`: bits, APIs, gs forms, protection found (reported and refused, never removed).
- w64/: loader (imports, exports, TLS, DllMain, threads) + 30-odd functions. A missing function exits with its name.
- Done since: C++/SEH exceptions (§8, 15/15); forwarded exports (w64_export resolves NAME.func to a loaded module or
  native); TLS callbacks + DllMain on a new thread (DLL_THREAD_ATTACH, w64_thread_notify; tests/w64 proves it 11-25).
- Done 11-25: delay-load imports (data directory 13 resolved at load; tests/w64 probe delay-loads zlib1).
- Not done: gs forms other than mov reg,gs:[const] (build stops). x64 EXE start-up works (zstd, lua, Unity and Unreal 5 games).
- gs: sites are found by decoding; data mixed into code could hide one. Cross-check with a byte scan before a big program.
- The linker needs -no_compact_unwind with far segments.

## 8. 64-bit, second step (2026-11-24) PROVEN on the test Mac
- Exceptions 15/15 through Microsoft's vcruntime140.dll (SEH, C++, faults), uncaught throw reported. tests/w64/run2.sh
- Whole programs: zstd.exe (1 and 4 threads, output decoded by macOS's side to identical bytes), lua.exe 9/9.
- d3dcompiler_47.dll (9,962 functions) runs: 13 of 14 sample shaders compiled; ps_flow was refused for a mistake in our
  sample source (its switch falls through), not a DAISY fault. Bad-source control fires. tests/d3d11/compile.sh
- Data tables inside code sections are handled: gs forms count only in listed functions or as the exact encoding.

## 9. Purity audit (2026-11-24)
`tools/pure.sh <app>` must print ok for every built app: no shader converter, no run-time Metal compiler, no foreign layer,
only Apple's own libraries linked. Control: the build before this audit fails it (3 hits).
- Was wrong, removed: the BF2 app could convert and compile shaders while running. That code is now in the build tool only
  (DAISY_BUILDER). BF2 run to the level briefing: 750 shaders from the library, 0 missing, 0 recipes; control without the
  library reports missing shaders. Levels and states not visited may still lack a shader: they are reported, not converted.
- Removed: 64-bit code stubs written at run time (now part of the binary).
- 32-bit address map and load-written import stubs: REMOVED. Every code pointer (immediates, vtables, switch tables) is
  rewritten to the address of the new code: 123,971 in BF2.exe alone. Indirect calls are direct jumps. BF2 to the spawn
  screen, 150 s, no crash, 0 missing shaders. Export and entry lookups happen only while binding imports at load.

## 10. D3D11 (2026-11-24) PROVEN on an Intel Mac
- pe2mac/dxbc.py (build tool): DXBC shader models 4-5 to Metal. 14/14 samples decode to exactly the reference disassembly and compile.
- w64/d3d11.m: our own D3D11 calls on Metal, method tables generated from the public headers (gen_vtbl.py).
- tests/d3d11/run.sh: a 64-bit Windows D3D11 program, pixels and words read back and compared. Shaders only from the library.
- Not done: geometry, hull, domain shaders; deferred contexts; predication; UAVs in pixel shaders; append/consume counters;
  typed-image atomics; dual-source blend outputs; speed (state is rebound every draw).
- Shaders of a real game are collected by a learn run (W64_LEARN_DIR) as the game creates them; nothing in its archives is opened.

## 11. 64-bit test totals on the test Mac (2026-11-24, after the last change)
zlib/base 11, exceptions 15, lua.exe 9, zstd.exe same bytes (1 and 4 threads run), D3D11 28, window/input/threads/swap chain 20; 0 failed.
Shader decode 14/14. tools/pure.sh ok on all five binaries; control: a missing file fails (it used to pass: fixed).
Window test notes: events are real NSEvents posted inside the app, not a physical mouse. Activation is announced on first show
even when macOS gives no focus. GTA V itself: not tested, the exe is not here yet.
Before GTA V can start: whatever its exe needs (inspect), its Steam/launcher checks answered by the real services or it is
refused, XAudio2/WASAPI sound, the missing D3D11 parts above, many more kernel32/user32/ws2_32 functions.

## 12. First real 64-bit game (2026-11-24): DevilutionX 1.5.5, Windows x86_64 build, on the test Mac
Licence (Sustainable Use 1.0) read: personal use and modification allowed, a notice travels with the copy (MODIFIED-NOTICE.txt).
Game data: the project's free shareware spawn.mpq. discord_game_sdk.dll is not rewritten: our stand-in answers "not running".
`tools/daisy64.py <folder> <exe> <name>` inspects, rewrites and bundles; `tools/run64.sh` runs; a learn run collected its 12
shaders, the next build had all of them. Result: menus, new hero, town, character sheet, save file, sound at 22050 Hz, 118-120 fps
(display limit). Keyboard and clicks were posted inside the app. Not there: network, gamepads, clipboard, GDI drawing.

## 13. Test farm (2026-11-24, paused at the usage limit)
tests/farm.json + tools/farm.py; downloads in ~/Work/pe2mac-data/farm. W64_SOFT=1 = discovery only (missing functions answer 0), never a pass.
RUNS: DevilutionX, Chocolate Doom, Crispy Doom (35 fps; last two ran in a W64_SOFT run with no missing call logged; pictures not viewed).
Farm 11-26: 18 of 18 (jq rg 7za sqlite curl ffmpeg magick hb python PASS; chocdoom heretic crispy nx rnd openttd scummvm
supertux dbb RUNS) + traffic12 34 fps. ScummVM fixed: malloc/HeapAlloc now return zeroed memory like a fresh Windows heap;
its graphics manager read a recycled dirty-rect count and drew before its window existed (1 start in 3). Left: 1 start in
~60 sits in ScummVM's menu loop with no window (seen once since the fix). Debug aids: W64_CALLS (imports + COM methods,
4M records, tools/calls.py), W64_HOOKS=<file of "absolute-address prologue-bytes"> logs into W64_CALLS,
W64_DUMP=<prog.exe+0xRVA>:<bytes> dumps the first argument at a hooked function's first call.
Known missing kinds: OpenGL, networking, dialogs/GDI text, Win64 older tests not rerun after this batch. No 32-bit farm program yet.
the user: delete farm downloads/builds once done (only farm ones; keep BF2, Diablo). Nothing deleted yet.

## 14. Farm result (2026-11-24 evening, normal runs, no W64_SOFT)
PROVEN: jq, ripgrep, 7-Zip, SQLite, curl (local file) pass their text checks. Chocolate Doom 35 fps, Crispy Doom 35, Chocolate
Heretic (Blasphemer), Cave Story NXEngine 48.5, Rocks'n'Diamonds 50, OpenTTD 36.8 (GDI), ScummVM (surface mode, no game loaded),
SuperTux 66.6 (SDL renderer), DevilutionX 119.5 run; pictures viewed for all but Crispy, DevilutionX (this pass). Nobody has played them; sound not heard.
By hand: NXEngine uses a newer SDL2.dll because its own only has D3D9/OpenGL. Launch options are in tests/farm.json.
Packed: tools/pack64.sh -> Desktop/DAISY Games on the 256.
Design, stated plainly: 64-bit programs keep their own machine code; Windows and Direct3D calls land in our Mac code while it
runs (w64/). Shaders are done at build. OpenGL was written and REMOVED: it would compile game shaders during play.
Networking is real sockets but untested against a remote host. Fake answers found and fixed: file listing, socket calls, localeconv.
Review findings above were fixed on 2026-11-26 (g_err, TLS for earlier threads, function-table lock, DLL names as bytes).

## 15. Windows features, measured from the code (2026-11-26)
64-bit has: Direct3D 9 (below), 11 and 12, DXGI, XInput (GameController), XAudio2 2.7-2.9, WASAPI, X3DAudio, DirectSound
(below), DirectInput 8, waveOut, dialogs, file pickers, MessageBox, GDI text and fonts.
- Direct3D 9, 64-bit: PROVEN, tests/d3d9 8 of 8 on the test Mac (clear and readback, pre-transformed and vertex-buffer
  triangles, a ps_2_0 shader, Present); 5 of 8 without the build-time shader library. The runtime's D3D9 sources build a
  second time with DAISY_W64 (w64/d9compat.h); typed entry points come from d3d9.h through tools/gen_d3d9_w64.py.
- DirectSound, 64-bit: PROVEN, tests/dsound 7 of 7 (buffer, lock, play cursor, notify event, status).
- Fixed for both builds: default viewport cleared at CreateDevice; untextured fixed-function stage reads white;
  ps1.x texm3x2tex / texm3x3 / texm3x3tex / texm3x3spec / texm3x3vspec / texdp3 / texdp3tex (all 750 BF2 shaders compile).
TODO: Vulkan for Windows programs (needs a Vulkan-on-Metal layer and build-time SPIR-V conversion), 16-bit. (.NET: done in 1.3, compiled ahead of time; DAISY-1.3.md A.)

## Geometry shaders and tessellation (Direct3D 12)
`tools/stagemerge.py` joins vertex + geometry, or vertex + hull + domain, into one vertex shader at build; it reads its own vertices.
Test: `tests/gstess` (Windows program; want geometry 768, tessellation 564 pixels, the same on Apple silicon and on an Intel Mac).
Limits: tessellation uses a fixed grid of 16 per edge with edges snapped to whole factors (no smooth fractional steps, no isolines); quad patches assemble
but are untested; not handled: tessellation + geometry together, indirect draws into these, strips with adjacency, stream output, Direct3D 11.
