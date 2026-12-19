# gosofix

[![Go Version](https://img.shields.io/badge/Go-1.25+-00ADD8?style=flat&logo=go)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Android-FCC624?style=flat&logo=linux)](https://linux.org/)
[![Architecture](https://img.shields.io/badge/Target-ARM64%2FAArch64-red?style=flat)](https://en.wikipedia.org/wiki/AArch64)

**A tool to repair Android ARM64 shared object memory dumps into ELF64-compliant `.so` files for static analysis without discarding live runtime data.**

gosofix takes linear memory dumps of Android `ET_DYN` AArch64 shared libraries, normalizes in-module runtime pointers back to base-independent offsets, reconstructs standard ELF64 section headers (`.plt`, `.eh_frame`, `.got`, `.got.plt`, notes, versioning, and `PT_LOAD` coverage), and preserves RAM-dumped `.bss` and runtime values so tools like Ghidra, IDA Pro, Binary Ninja, `llvm-objdump`, `readelf`, and `radare2` analyze them cleanly.

## Key Features

- **ELF64 / AArch64 ABI Compliance**: Produces System V gABI and ARM IHI 0056F compliant `ET_DYN` outputs (all-zero `SHT_NULL` section `[0]`, valid `sh_addralign`/`sh_entsize`/`sh_link`/`SHF_INFO_LINK`, non-overlapping `SHF_ALLOC` sections, `p_offset % p_align == p_vaddr % p_align`, and `PT_DYNAMIC`/`.dynamic` parity).
- **Preserved RAM-Dumped State**: Keeps `.bss` file-backed as `SHT_PROGBITS` (`PT_LOAD.Filesz == PT_LOAD.Memsz`) and preserves external/runtime slots (`GLOB_DAT`, `JUMP_SLOT`, `ABS64`, `IRELATIVE`, `COPY`, `PREL64`, `TLS_*`, and ARMv8.3-A `PAuth`) rather than zeroing them—normalizing only in-module `base+offset` pointers.
- **Authoritative Section Reconstruction**:
  - **`.plt`**: Recovers AArch64 PLT stubs (standard 16B, BTI 16B/24B, PAC/BTI+PAC, with/without 32B PLT0) across both LLD and BFD/Gold layouts so disassemblers resolve `@plt` import labels.
  - **`.eh_frame`**: Parses `.eh_frame_hdr` (`DW_EH_PE_*`) and validates DWARF CIE/FDE chains for both zero-terminated (LLD) and non-zero-terminated (Gold/BFD) unwind tables.
  - **`.got` & `.got.plt`**: Derives non-overlapping bounds from `DT_PLTGOT`, `JUMP_SLOT`, `GLOB_DAT`, `TLSDESC`/`TLS_*`, and contiguous `RELATIVE`/`RELR` GOT slots.
  - **Metadata & Notes**: Recovers multiple `PT_NOTE` / `PT_GNU_PROPERTY` segments (preserving 4B/8B alignment and naming `.note.gnu.build-id`, `.note.gnu.property`, `.note.android.ident`), `.gnu.version_r` / `.gnu.version_d` (both GNU ld and LLD layouts), `.interp`, and `PT_TLS` (`.tdata`/`.tbss`).
- **Complete Relocation Decoding**: Supports `DT_RELA`, `DT_REL`, `DT_JMPREL`, Android packed `DT_ANDROID_REL`/`DT_ANDROID_RELA` (`APS2`, `APA1`, `APR1`), and `DT_RELR`/`DT_ANDROID_RELR` bitmaps.
- **Accurate Symbol Remapping**: Remaps `.dynsym` `st_shndx` into reconstructed sections, including end-of-section boundary symbols (`_end`, `__bss_end__`, `_etext`), `STT_TLS` symbols, and unmatched defined symbols (`SHN_ABS`).
- **Built-in Post-Fix Verifier (`CheckFixedElf`)**: Validates ELF64 headers, `shdr[0]`, `PT_LOAD` bounds and alignment congruence, section overlaps, `sh_link`/`SHF_INFO_LINK`, symbol `st_shndx` bounds, `PT_DYNAMIC`/`.dynamic` size parity, and scans writable segments for un-normalized in-module residual pointers.
- **Dual Interface**: Ships as a CLI executable and a `c-shared` library (`FixElf` / `FixElfV`) for `dlopen` integration on Linux and Android ARM64.

## Installation

### Prerequisites

- [Go 1.25+](https://go.dev/dl/)
- [xmake](https://xmake.io/) (optional; plain `go build` also works)
- Android NDK (optional, for Android ARM64 cross-builds)

### Build from Source

```bash
git clone https://github.com/Arsylk/gosofix.git
cd gosofix

# Host build via xmake
xmake build gosofix
xmake build libgosofix

# Or directly with Go
go build -trimpath -ldflags="-s -w" -o dist/gosofix cmd/main.go
go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o dist/libgosofix.so cmd/main.go
```

### Cross-Build for Android ARM64

```bash
CC=/opt/android-ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang
GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC="$CC" \
  go build -trimpath -ldflags="-s -w" -o dist/gosofix-android-arm64 cmd/main.go
GOOS=android GOARCH=arm64 CGO_ENABLED=1 CC="$CC" \
  go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o dist/libgosofix-android-arm64.so cmd/main.go
```

## Usage

### CLI

```bash
# Auto-detect base address from filename basename and auto-generate <input>_fix<ext>
./gosofix libexample.so_dump_0x7abc123000.so

# Auto-detect base address from filename with explicit output path
./gosofix libexample.so_dump_0x7abc123000.so output_fixed.so

# Explicit flags
./gosofix -i input.so -m 0x7abc123000 -o output_fixed.so

# Verbose logging (0=warn, 1=info, 2=debug)
./gosofix -v 1 -i input.so -m 0x7abc123000
```

| Flag | Description |
|------|-------------|
| `-i` | Input file path |
| `-m` | Memory base address (hex, e.g. `0x7abc123000`) |
| `-o` | Output file path (default: `<input>_fix<ext>`) |
| `-v` | Verbosity level: `0`=warn (default), `1`=info, `2`=debug |
| `--version` | Show version |

Positional forms:
```bash
./gosofix <input>                          # auto-parse base from basename, auto-name output
./gosofix <input> <output>                 # auto-parse base from basename, explicit output
./gosofix <input> <0xbase> [output]        # explicit base, optional output
```

### Shared Library (`libgosofix.so`)

Exports `FixElf` (quiet/warn verbosity) and `FixElfV` (explicit verbosity `0..2`). Pass `0` for `memAddr` to auto-parse from the filename basename, and `NULL` for `outputPath` to auto-generate `<input>_fix<ext>`. The returned string must be freed with `free()`.

```c
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>

void* lib = dlopen("./libgosofix.so", RTLD_NOW);
typedef char* (*FixElfFunc)(const char*, uint64_t, const char*);
FixElfFunc fix = (FixElfFunc)dlsym(lib, "FixElf");

char* result = fix("/path/to/libfoo_0x7abc123000.so", 0, NULL);
// result is "elf fin output_path=..." or "error: ..."
free(result);
```

## How It Works

When Android's dynamic linker loads a shared library, it maps segments at an ASLR base address, applies relocations, and initializes `.bss` and constructors. Memory dumps capture this post-relocation image. gosofix reverses the in-module base rebasing while preserving runtime data:

| Component | Handling |
|-----------|----------|
| ELF Header (`e_entry`, `e_shoff`, `e_shnum`, `e_shstrndx`) | Validates ELF64/AArch64 header, normalizes `e_entry` against `PT_LOAD`, updates section table pointers |
| Program Headers (`Elf64_Phdr`) | Aligns `p_offset` with `p_vaddr` (`p_offset % p_align == p_vaddr % p_align`), keeps `PT_LOAD.Filesz = Memsz` to retain `.bss`, preserves `PT_GNU_STACK` at zero |
| Dynamic Section (`.dynamic`) | Normalizes address tags (`DT_STRTAB`, `DT_SYMTAB`, `DT_RELA`, `DT_JMPREL`, `DT_VERDEF`, etc.) and zero-pads trailing `DT_NULL` slots to match `PT_DYNAMIC.Memsz` |
| Symbol Table (`.dynsym`) | Normalizes section-defined non-TLS `st_value`, preserves absolute values and remaps every `st_shndx` (including boundary symbols and `STT_TLS`) |
| Relocations (`RELA`, `REL`, `JMPREL`, `APS2`/`APA1`/`APR1`, `RELR`) | Reverses matching `RELATIVE` fixups and normalizes in-module pointers. Cleared slots stay zero. Runtime redirections and relocation addends are handled independently. |
| Init/Fini/Preinit Arrays | Normalizes in-module function pointers |
| Residual Writable Scan | Scans 8-byte aligned words in writable `PT_LOAD` segments (including `.bss`) and rebases leftover in-module pointers without touching external values |
| Section Headers | Reconstructs `.plt`, `.eh_frame`, `.eh_frame_hdr`, `.got`, `.got.plt`, `.note.*`, `.gnu.version*`, `.tdata`/`.tbss`, `.interp`, and `PT_LOAD` coverage sections |

## Package Layout

```text
cmd/main.go          CLI argument parser and CGo FixElf/FixElfV exports
pkg/types.go         ELF64/AArch64 structs, ABI constants, stringers, AlignUp, DemangleSymbol
pkg/sofixer.go       FixELFHeaders pipeline, logger, readArray fast paths, shared bounds helpers
pkg/reader.go        ElfReader: header, PHDR, DT_DYNAMIC, symbols, hash tables, version chains, .dynstr cache
pkg/packed_reloc.go  Android APS2/APA1/APR1 packed relocation decoders, SLEB128/ULEB128, shared walkRelr
pkg/sections.go      Authoritative section recovery: .plt scanner, .eh_frame walker, .got/.got.plt, PT_NOTE naming
pkg/rebuilder.go     ElfRebuilder: layout relayout, section synthesis/filtering/linking, symbol st_shndx remapping
pkg/relocs.go        Buffered segCache, relocation/init-array patching, residual pointer normalization
pkg/checker.go       Post-fix ELF64 spec verifier (CheckFixedElf)
```

## Testing

```bash
go vet ./...
go test -race -count=1 ./...
# Or full build + test workflow
xmake test
```

The test suite (`cmd/`, `pkg/`, `test/`) covers unit tests for header validation, packed/RELR relocations, PLT/version/layout recovery, ELF64 checker rules, CLI argument parsing, and end-to-end regression tests across 13 committed dumps validated with `readelf` and `llvm-objdump`. Generated inputs exercise packed relocations, TLS and version definitions. The suite also checks two optional local dumps of `libc` and `libz` when present.

## Limitations

- **ARM64 / AArch64 only** (`EM_AARCH64`, 64-bit little-endian).
- **Shared objects only** (`ET_DYN`).
- **Packed relocation re-encoding**: `DT_ANDROID_REL`/`DT_ANDROID_RELA` streams with mutated in-place absolute offsets are rejected rather than re-encoded.

## License

MIT License — See [LICENSE](LICENSE) for details.

## Acknowledgments

- [charmbracelet/log](https://github.com/charmbracelet/log) — Styled logging
- [ianlancetaylor/demangle](https://github.com/ianlancetaylor/demangle) — C++ symbol demangling
