# 64-bit Intel Mac programs on Apple silicon (m64)

An x86_64-only Mac app is rewritten ahead of time into a native arm64 program: no Rosetta, nothing translated while it
runs. `app/convert.sh` takes this route for an `.app` whose main program has x86_64 code and no arm64 code, on an Apple
silicon Mac (an app with arm64 code already runs natively; on an Intel Mac an x86_64 app runs as it is).

```
tools/build_m64.py <x86_64 program> <out>     -> <out>/program (arm64) + <out>/program.img
tests/mac64/run.sh [work dir]                 the end-to-end test (an Apple silicon Mac, Xcode, Python's capstone)
python3 pe2mac/macho64.py <program>           what the front end reads from a program
```

## 1. How it works

- **Front end** (`pe2mac/macho64.py`): a thin x86_64 file or that slice of a universal one. Segments laid out from the
  image's base; classic dyld opcodes (rebases, binds, lazy binds) or chained fixups (macOS 12 and later: rebases
  resolved, binds recorded); LC_MAIN; static initializers; thread-local variables; the Objective-C sections; the libraries
  it links. The program is position-independent (MH_PIE), so it is moved to `0x500000000000`: the arm64 executable
  is itself position-independent and dyld puts it just above the 4 GB page zero, which is where an x86-64 program
  lives (0x100000000). Every pointer in its data is in its rebase information, and its code reaches its data
  RIP-relative, so the move is exact.
- **Code**: found from LC_MAIN, LC_FUNCTION_STARTS (a sweep from each start to the next), the symbol table, the
  initializers, every Objective-C method implementation and every data pointer into code; lifted to C by
  `pe2mac/lift_a64.py` (the same 64-bit lifter Windows programs use) and compiled for arm64.
- **Runtime** (`runtime/m64`): the image is mapped at its address, readable and writable, never executable. Imports
  are bound with `dlsym` (x86-64-only variants such as `stat$INODE64` fall back to the plain name).
  - **The program calling the Mac**: by the callee's type. C functions use the SDK prototype, written at build time
    as type encodings (`tools/m64sigs.py`, clang's AST of `__auto_type v = &name`). Messages use the method's own
    encoding, asked of the runtime per class and selector. These go through libffi to Apple's arm64 rules.
  - **Variadic calls**: printf's, NSString's `%@` and scanf's arguments come from their format. A program-built
    `va_list` is rebuilt as Apple's. Nil-terminated object lists are read up to the nil.
  - **The Mac calling the program**:
    - methods of the program's classes go through typed entries (libffi closures for their encodings);
    - callbacks go through a fixed pool of entries; this is exact for scalar arguments because both conventions
      number integer and floating-point arguments separately;
    - a jump straight to a program address faults (not executable), and the fault handler makes it the same entry.
  - **Objective-C**: classes are read by the Mac's runtime from the program's own metadata (`objc_readClassPair`),
    after their method lists' implementations become typed entries and selectors are registered. Categories go
    through `class_replaceMethod`, protocols are registered by name, and +load runs last.
  - **The rest**:
    - `setjmp`/`longjmp` work on the program's registers;
    - `__thread` variables get a per-thread copy of the image's template;
    - `%gs` is the thread's TSD, which on arm64 is `tpidrro_el0`.

## 2. Batches

| batch | what | state |
|---|---|---|
| 1 | a command-line C/ObjC program and a simple Cocoa app (window, view subclass, delegate, timer); `tests/mac64` | `tests/mac64/run.sh` on Apple silicon: the ABI check, the C programs and the Objective-C program PASS; the Cocoa app not yet run; the unit test passes (16 arms) |
| 2 | exceptions through the program's frames; signals delivered at the next dispatch or loop back-edge with an x86-64 ucontext; typed callbacks (function pointers whose prototype the SDK spells, blocks with a signature) | written; the unit test passes 21 arms (an NSException landing in the program's @catch, one passing to the Mac's caller, a signal raised mid-call, a rect-taking callback typed vs untyped); its run is in progress |
| 3 | the app's own libraries and frameworks (x86_64 dylibs in the bundle: lifted with the program, one image each), plug-ins and bundles loaded at run time (`dlopen` of an x86_64 Mach-O), helper programs in the app | written; `tests/mac64/l1` (a library by `@rpath`, a plug-in bundle by `dlopen` and `NSBundle`); its run is in progress; not yet a real app |
| 4 | C++ programs: the x86-64 libc++ ABI differs from arm64's (std::string's layout, type_info comparison), so the program's libc++ imports go to LLVM's libc++ built for arm64 with x86-64's choices (`tools/cxx_kit.py`) | written; `tests/mac64/cx1`, abi_test arms 22-24 |
| 5 | AVX (the lifter's VEX forms are there; `a64_cpuid` offers SSE4.2 until then), Metal and OpenGL apps, JIT-using apps (refused by name: they write code while running) | |

## 3. Exceptions and signals (batch 2)

- **Exceptions**: every call the program makes to the Mac is guarded (`runtime/m64/m64exc.mm`); an exception from it
  (the Mac's, or the program's own `@throw`/`throw`, which go through the Mac's `objc_exception_throw`/`__cxa_throw`) is
  kept and the program's frames are unwound by phase 2 from the call site, with one rule per call site made at build
  time from the program's compact unwind and DWARF CFI (`pe2mac/macho64.py unwind_rules`: CFA, saved rbx rbp r12-r15)
  and each function's LSDA. Objective-C clauses match by class (and superclass), `id` and `...` catch anything, C++
  clauses match the thrown type by name (exactly: a base-class clause is not matched yet). A cleanup (`@finally`, a
  destructor) runs and its `_Unwind_Resume` continues the unwind. No handler below a level's top: the exception goes on
  to the Mac's caller (a block Foundation runs, a method the Mac called) and on into the next program frames above.
- **Signals**: the program's handlers (`signal`, `sigaction`) run on the thread at its next dispatch or loop back-edge
  (lifted loops poll), with an x86-64 siginfo and ucontext on the program's stack; registers the handler changes in
  the mcontext are taken. A fault in the program's code goes to its SIGSEGV/SIGBUS handler, if it has one. A blocking
  call with SA_RESTART restarts before the handler runs (on an Intel Mac the handler runs during the call).

## 4. The app's own libraries, plug-ins and helpers (batch 3)

- `tools/build_m64.py` follows the program's load commands (`@rpath` with every `LC_RPATH` on the chain,
  `@executable_path`, `@loader_path`, absolute paths outside the system): every x86-64 library it finds is lifted
  with the program as an image of its own, at its own span (the program at 0x500000000000, each next one on a 16 MB
  boundary after the last). `--with <file>` adds a library or bundle the program only loads while it runs;
  `app/convert.sh` passes every x86-64 bundle and library in the app that way.
- Binds between the program's own images are written at build time from the images' export tries (two-level
  namespace: the library ordinal names the image; flat and weak lookups search them all); only the Mac's symbols are
  bound when it starts. Each image is initialized after the ones it links: Objective-C (a class may subclass one of
  another image), then its initializers. Thread-local variables are per image.
- `dlopen` of one of them (by its path, its `@rpath` name, or its file name) maps, binds and initializes it and the
  images it links, and answers a handle `dlsym` looks up in the image's exports; `dlsym(RTLD_DEFAULT)` looks in the
  program's loaded images first. `-[NSBundle load]`, `loadAndReturnError:`, `isLoaded`, `principalClass` and
  `classNamed:` answer for a bundle whose executable is one of them. Any other path goes to the Mac.
- Other programs in the app (a helper in `Contents/MacOS`, an XPC service, a login item) are rewritten one by one,
  each with its image in the `Resources` beside it (`<name>.m64.img`).

## 5. C++ programs (batch 4)

- The program's own code holds libc++'s templates expanded with x86-64's layouts. Apple's arm64 libc++ lays a
  std::string out differently (its "alternate" layout) and compares type_info differently, so the program's libc++
  imports are bound to `libdaisycxx.dylib`: LLVM's libc++ (pinned source, Apache 2.0 with LLVM's exception) built for
  arm64 by `tools/cxx_kit.py` with the classic string layout and address comparison of type_info, Apple's libc++abi
  under it (re-exported). It goes beside the program (`Contents/Frameworks` in an app). Measured: a std::string made
  through it has x86-64's bytes ("abc": first byte 6; a long one: capacity with bit 0 set).
- Its inline namespace is `std::__d`; the program's `std::__1` names are renamed to it when bound. libc++'s template
  instantiations are weak definitions that dyld merges across images by name: under `std::__1` the Mac's own libc++
  (which the system frameworks load) took them over.
- A function that returns a class in memory (std::to_string's std::string) takes the result's address in rdi on
  x86-64 and in x8 on arm64; the kit lists those functions from its own debug information, and such calls are made
  with the address moved (`m64_call_generic_sret`).
- Exceptions: a C++ catch matches the thrown type or any public base (the Itanium type_info chain), by name.

## 6. Known limits

- A virtual function of the program's that the library calls and that returns a class in memory (an
  `error_category::message` override) gets its result address in x8, not rdi: not converted yet.
- `long double` (80-bit on x86-64, 64-bit on arm64) in libc++ calls is not converted.
- `typeid(...).name()` of a libc++ type reads `std::__d` where the Intel Mac said `std::__1`.
- A program's own replacement of `operator new`/`delete` is not merged into the library's allocations.
- Struct arguments to untyped callbacks (function pointers stored in structures and called by the Mac) are not
  converted.
