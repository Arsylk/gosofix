package sofixer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"

	"github.com/charmbracelet/log"
)

// ElfReader parses an AArch64 ELF memory dump and holds the extracted headers,
// dynamic metadata, symbols, and relocation tables (with dump addresses
// normalized to module-relative offsets).
type ElfReader struct {
	File        *os.File
	ElfHeader   *Elf64_Ehdr
	Phdrs       []Elf64_Phdr
	Dyns        []Elf64_Dyn
	Rel         []Elf64_Rel
	Rela        []Elf64_Rela
	Relr        []uint64
	AndroidRel  []Elf64_Rel
	AndroidRela []Elf64_Rela
	JmpRel      []Elf64_Rel
	JmpRela     []Elf64_Rela
	Symbols     []Elf64_Sym

	logger *log.Logger

	strtabVaddr      uint64
	symtabVaddr      uint64
	relVaddr         uint64
	relSize          uint64
	relEntrySize     uint64
	relaVaddr        uint64
	relaSize         uint64
	relaEntrySize    uint64
	relrVaddr        uint64
	relrSize         uint64
	relrEntrySize    uint64
	relrSectionType  SHT_Type
	androidRelVaddr  uint64
	androidRelSize   uint64
	androidRelDirty  bool
	androidRelaVaddr uint64
	androidRelaSize  uint64
	androidRelaDirty bool
	jmprelVaddr      uint64
	jmprelSize       uint64
	jmprelEntrySize  uint64
	symCount         uint64

	// .init_array, .fini_array
	initArrayVaddr uint64
	initArraySize  uint64
	finiArrayVaddr uint64
	finiArraySize  uint64

	// .preinit_array
	preinitArrayVaddr uint64
	preinitArraySize  uint64

	// .hash and .gnu.hash
	hashVaddr    uint64
	hashSize     uint64
	gnuHashVaddr uint64
	gnuHashSize  uint64

	// .dynamic section
	dynamicVaddr uint64
	dynamicSize  uint64

	// PT_GNU_EH_FRAME (.eh_frame_hdr) and recovered .eh_frame
	ehFrameHdrVaddr uint64
	ehFrameHdrSize  uint64
	ehFrameVaddr    uint64
	ehFrameSize     uint64

	// PT_NOTE / PT_GNU_PROPERTY segments
	notes []noteRegion

	// PT_INTERP and PT_TLS
	interpVaddr uint64
	interpSize  uint64
	tlsVaddr    uint64
	tlsFilesz   uint64
	tlsMemsz    uint64
	tlsAlign    uint64

	// Versioning information
	verneedVaddr uint64
	verneedNum   uint32
	verneedSize  uint64
	verdefVaddr  uint64
	verdefNum    uint32
	verdefSize   uint64
	versymVaddr  uint64

	// Dependencies
	neededLibs []string
	soname     string
	runpath    string

	// GOT and PLT information
	gotVaddr    uint64
	gotSize     uint64
	pltGotVaddr uint64 // from DT_PLTGOT
	pltGotSize  uint64 // calculated from JUMP_SLOTS
	pltVaddr    uint64
	pltSize     uint64
	pltEntSize  uint64
	hasBtiPlt   bool
	hasPacPlt   bool

	// .dynstr size and cached contents
	strtabSize   uint64
	strtabData   []byte
	strtabLoaded bool

	BaseAddr uint64
}

// Read parses the ELF header, program headers, dynamic section, relocations,
// and metadata in order. It is the reader entry point.
func (r *ElfReader) Read() error {
	// 1. Read and validate ELF header
	if err := r.ReadElfHeader(); err != nil {
		return fmt.Errorf("failed to read elf header: %w", err)
	}

	// 2. Read Program Header Table (PHT)
	if err := r.ReadPhdrs(); err != nil {
		return fmt.Errorf("failed to read program headers: %w", err)
	}

	// 3. Read Dynamic Section (DT)
	if err := r.ReadDyns(); err != nil {
		return fmt.Errorf("failed to read dynamic section: %w", r.withTruncationHint(err))
	}

	// 4. Read Relocations (REL/RELA)
	if err := r.ReadRelocs(); err != nil {
		return fmt.Errorf("failed to read relocations: %w", r.withTruncationHint(err))
	}

	// 5. Resolve metadata
	r.ResolveMetadata()

	return nil
}

// ReadElfHeader reads and validates the ELF header and normalizes the entry point.
func (r *ElfReader) ReadElfHeader() error {
	r.logger.Debug("ehdr read")
	if err := binary.Read(r.File, binary.LittleEndian, r.ElfHeader); err != nil {
		return fmt.Errorf("failed to read ELF header: %w", err)
	}

	if r.ElfHeader.Magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		return fmt.Errorf("invalid ELF magic number: %x (expected 0x7f454c46)", r.ElfHeader.Magic)
	}
	if r.ElfHeader.Class != ELFCLASS64 {
		return fmt.Errorf("unsupported ELF class: %d (expected 64-bit/2)", r.ElfHeader.Class)
	}
	if r.ElfHeader.Data != ELFDATA2LSB {
		return fmt.Errorf("unsupported ELF data encoding: %d (expected little-endian/1)", r.ElfHeader.Data)
	}
	if r.ElfHeader.Machine != EM_AARCH64 {
		return fmt.Errorf("unsupported architecture: %d (expected AArch64/183)", r.ElfHeader.Machine)
	}
	if r.ElfHeader.IdentVersion != 1 || r.ElfHeader.Version != 1 {
		return fmt.Errorf("invalid ELF version: e_ident[EI_VERSION]=%d e_version=%d (expected 1)",
			r.ElfHeader.IdentVersion, r.ElfHeader.Version)
	}
	if r.ElfHeader.Ehsize != sizeofEhdr {
		return fmt.Errorf("invalid ELF header size: %d (expected %d)", r.ElfHeader.Ehsize, sizeofEhdr)
	}
	if r.ElfHeader.Phentsize != sizeofPhdr {
		return fmt.Errorf("invalid program header entry size: %d (expected %d)", r.ElfHeader.Phentsize, sizeofPhdr)
	}
	if r.ElfHeader.Type != ET_DYN {
		return fmt.Errorf("unsupported ELF type: %d (expected shared object/3)", r.ElfHeader.Type)
	}

	// Entry normalization is deferred until ReadPhdrs completes so rebaseInLoad
	// can validate it against PT_LOAD ranges.
	r.logger.Info("ehdr valid", "class", "64-bit", "arch", "aarch64", "type", "shared object", "entry_size", r.ElfHeader.Phentsize)

	return nil
}

// ReadPhdrs reads the program header table and normalizes segment addresses.
func (r *ElfReader) ReadPhdrs() error {
	phtSize := uint64(r.ElfHeader.Phnum) * uint64(r.ElfHeader.Phentsize)
	if phtSize == 0 {
		return fmt.Errorf("phdr read: no program headers found")
	}
	if r.ElfHeader.PhdrOffset < sizeofEhdr {
		return fmt.Errorf("phdr read: invalid phdr offset 0x%x (overlaps ELF header)", r.ElfHeader.PhdrOffset)
	}
	if r.ElfHeader.Phnum > 1024 {
		return fmt.Errorf("phdr read: too many headers: %d (max 1024)", r.ElfHeader.Phnum)
	}

	r.logger.Info("phdr read", "offset", r.ElfHeader.PhdrOffset, "count", r.ElfHeader.Phnum)

	var err error
	if r.Phdrs, err = readArray[Elf64_Phdr](r.File, r.ElfHeader.PhdrOffset, uint64(r.ElfHeader.Phnum), "PT_PHDR"); err != nil {
		return err
	}

	// Pass 1: normalize Vaddrs relative to BaseAddr and find minVaddr across PT_LOADs.
	minLoadVaddr := ^uint64(0)
	for i := range r.Phdrs {
		phdr := &r.Phdrs[i]
		if r.BaseAddr != 0 && phdr.Type != PT_GNU_STACK && phdr.Vaddr >= r.BaseAddr {
			phdr.Vaddr -= r.BaseAddr
		}
		if phdr.Type == PT_LOAD && phdr.Memsz > 0 && phdr.Vaddr < minLoadVaddr {
			minLoadVaddr = phdr.Vaddr
		}
	}
	if minLoadVaddr == ^uint64(0) {
		minLoadVaddr = 0
	}

	// Pass 2: set linear-dump file offsets and extract segment metadata.
	r.notes = nil
	addNote := func(vaddr, size, align uint64) {
		if size == 0 {
			return
		}
		for _, existing := range r.notes {
			if existing.vaddr == vaddr && existing.size == size {
				return
			}
		}
		if align != 8 {
			align = 4
		}
		r.notes = append(r.notes, noteRegion{vaddr: vaddr, size: size, align: align})
	}

	for i := range r.Phdrs {
		phdr := &r.Phdrs[i]

		// For linear memory dumps, file offsets match (p_vaddr - minLoadVaddr).
		// PT_GNU_STACK and zero-sized zero-vaddr headers keep Offset = 0.
		if r.BaseAddr != 0 {
			if phdr.Type == PT_GNU_STACK || (phdr.Vaddr == 0 && phdr.Memsz == 0 && phdr.Filesz == 0) {
				phdr.Offset = 0
			} else if phdr.Vaddr >= minLoadVaddr {
				phdr.Offset = phdr.Vaddr - minLoadVaddr
			} else {
				phdr.Offset = phdr.Vaddr
			}
		}

		// Extract metadata from program headers
		switch phdr.Type {
		case PT_GNU_EH_FRAME:
			r.ehFrameHdrVaddr = phdr.Vaddr
			r.ehFrameHdrSize = phdr.Memsz
		case PT_NOTE, PT_GNU_PROPERTY:
			addNote(phdr.Vaddr, phdr.Memsz, phdr.Align)
		case PT_INTERP:
			r.interpVaddr = phdr.Vaddr
			r.interpSize = phdr.Memsz
		case PT_TLS:
			r.tlsVaddr = phdr.Vaddr
			r.tlsFilesz = phdr.Filesz
			r.tlsMemsz = phdr.Memsz
			r.tlsAlign = phdr.Align
		}

		// Per ELF spec, p_align must be 0, 1, or a power of two. Bad values
		// usually mean the PHT itself is corrupt — warn but proceed.
		if a := phdr.Align; a > 1 && !isPowerOfTwo(a) {
			r.logger.Warn("phdr align", "reason", "not power of two", "index", i, "align", a)
		}

		// Log all program headers with consistent format - Level 3
		if r.logger.GetLevel() == log.DebugLevel {
			r.logger.Debug("phdr entry",
				"index", i,
				"type", phdr.Type.String(),
				"vaddr", phdr.Vaddr,
				"file_size", phdr.Filesz,
				"memory_size", phdr.Memsz,
				"flags", phdr.Flags.String(),
			)
		}
	}

	// Normalize e_entry against the now-populated PT_LOAD ranges.
	if r.ElfHeader != nil && r.ElfHeader.Entry != 0 {
		r.ElfHeader.Entry = r.normalizeLoadedAddressValue(r.ElfHeader.Entry)
	}

	return nil
}

// rebaseInLoad accepts one-past-the-end addresses only for section-defined
// symbols such as _end. Data pointers must fall strictly inside the load.
func rebaseInLoad(phdrs []Elf64_Phdr, base, val uint64, includeEnd bool) (uint64, bool) {
	if base == 0 || val < base {
		return 0, false
	}
	addr := val - base
	for _, p := range phdrs {
		if p.Type != PT_LOAD || p.Memsz == 0 || addr < p.Vaddr {
			continue
		}
		offset := addr - p.Vaddr
		if offset < p.Memsz || (includeEnd && offset == p.Memsz) {
			return addr, true
		}
	}
	return 0, false
}

// vaddrToFileOffset maps a virtual address into a file offset using PT_LOAD
// ranges, returning (offset, true) on a hit and (0, false) on a miss.
func (r *ElfReader) vaddrToFileOffset(vaddr uint64) (uint64, bool) {
	if phdr, ok := findLoadSegment(r.Phdrs, vaddr, 0); ok {
		return phdr.Offset + (vaddr - phdr.Vaddr), true
	}
	return 0, false
}

// vaddrToOffset is the linear-dump variant of vaddrToFileOffset: on a miss it
// returns the vaddr unchanged (corrupt dumps are read linearly). Logged at Debug
// so misses are visible.
func (r *ElfReader) vaddrToOffset(vaddr uint64) uint64 {
	if off, ok := r.vaddrToFileOffset(vaddr); ok {
		return off
	}
	r.logger.Debug("vaddr fallback", "reason", "no PT_LOAD match", "vaddr", vaddr)
	return vaddr
}

func (r *ElfReader) normalizeLoadedAddress(val uint64) (uint64, bool) {
	return rebaseInLoad(r.Phdrs, r.BaseAddr, val, false)
}

func (r *ElfReader) normalizeLoadedAddressValue(val uint64) uint64 {
	if normalized, ok := r.normalizeLoadedAddress(val); ok {
		return normalized
	}
	return val
}

// ReadDyns reads the PT_DYNAMIC section and extracts the dynamic tags.
func (r *ElfReader) ReadDyns() error {
	var dynamicPhdr *Elf64_Phdr
	for i := range r.Phdrs {
		if r.Phdrs[i].Type == PT_DYNAMIC {
			dynamicPhdr = &r.Phdrs[i]
			break
		}
	}

	if dynamicPhdr == nil {
		// No PT_DYNAMIC means a stripped/unusual dump; we can't recover
		// relocation/symbol metadata, so continue with what we have.
		r.logger.Warn("dyn missing", "detail", "missing pt_dynamic")
		return nil
	}

	// Ensure dynamic section data is sizable
	if dynamicPhdr.Memsz == 0 {
		// Some dumps have PT_DYNAMIC with zero size — use p_filesz if available
		if dynamicPhdr.Filesz > 0 {
			dynamicPhdr.Memsz = dynamicPhdr.Filesz
		} else {
			return fmt.Errorf("empty dynamic section missing DT_NULL terminator")
		}
	}

	entryCount := dynamicPhdr.Memsz / uint64(sizeofDyn)
	if entryCount == 0 {
		return fmt.Errorf("dynamic section has zero entries")
	}
	if dynamicPhdr.Memsz%uint64(sizeofDyn) != 0 {
		return fmt.Errorf("dynamic section size %d is not a multiple of entry size %d", dynamicPhdr.Memsz, sizeofDyn)
	}

	r.logger.Info("dyn read", "vaddr", dynamicPhdr.Vaddr, "count", entryCount)

	// Store dynamic section info for rebuilder. The address is kept as a vaddr;
	// the read uses p_offset so normal ET_DYN files and linear dumps both work.
	r.dynamicVaddr = dynamicPhdr.Vaddr
	r.dynamicSize = dynamicPhdr.Memsz

	// Read the dynamic section content
	var err error
	if r.Dyns, err = readArray[Elf64_Dyn](r.File, dynamicPhdr.Offset, entryCount, "DT_DYNAMIC"); err != nil {
		return err
	}

	for i := range r.Dyns {
		entry := &r.Dyns[i]
		// Keep the valid prefix through DT_NULL in r.Dyns so later metadata
		// resolution ignores stale runtime entries, while preserving
		// r.dynamicSize = dynamicPhdr.Memsz so .dynamic matches PT_DYNAMIC
		// (writeDynamicSection zero-pads any trailing DT_NULL slots).
		if entry.Tag == DT_NULL {
			r.Dyns = r.Dyns[:i+1]
			return nil
		}
		val := entry.Val

		// Normalize address-valued dynamic entries relative to the dump base.
		// Android linear dumps can contain either original relative d_ptr values
		// or runtime-absolute d_ptr values; this conditional handles both forms.
		switch entry.Tag {
		case DT_STRTAB, DT_SYMTAB, DT_REL, DT_RELA, DT_JMPREL,
			DT_HASH, DT_GNU_HASH, DT_INIT_ARRAY, DT_FINI_ARRAY,
			DT_PREINIT_ARRAY, DT_VERNEED, DT_VERDEF, DT_VERSYM, DT_INIT, DT_FINI,
			DT_PLTGOT, DT_ANDROID_REL, DT_ANDROID_RELA, DT_RELR,
			DT_ANDROID_RELR:
			val = r.normalizeLoadedAddressValue(val)
		}

		// Write back normalized value to Dyns for later serialization
		entry.Val = val

		// Only extract fields actually used by the rebuilder
		switch entry.Tag {
		case DT_STRTAB:
			r.strtabVaddr = val
		case DT_SYMTAB:
			r.symtabVaddr = val
		case DT_HASH:
			r.hashVaddr = val
		case DT_GNU_HASH:
			r.gnuHashVaddr = val
		case DT_REL:
			r.relVaddr = val
		case DT_RELSZ:
			r.relSize = val
		case DT_RELENT:
			r.relEntrySize = val
		case DT_PLTGOT:
			r.pltGotVaddr = val
		case DT_RELA:
			r.relaVaddr = val
		case DT_RELASZ:
			r.relaSize = val
		case DT_RELAENT:
			r.relaEntrySize = val
		case DT_ANDROID_RELA:
			r.androidRelaVaddr = val
		case DT_ANDROID_RELASZ:
			r.androidRelaSize = val
		case DT_ANDROID_REL:
			r.androidRelVaddr = val
		case DT_ANDROID_RELSZ:
			r.androidRelSize = val
		case DT_RELR:
			r.relrVaddr = val
			r.relrSectionType = SHT_RELR
		case DT_ANDROID_RELR:
			r.relrVaddr = val
			r.relrSectionType = SHT_ANDROID_RELR
		case DT_RELRSZ, DT_ANDROID_RELRSZ:
			r.relrSize = val
		case DT_RELRENT, DT_ANDROID_RELRENT:
			r.relrEntrySize = val
		case DT_JMPREL:
			r.jmprelVaddr = val
		case DT_PLTREL:
			switch DT_Tag(val) {
			case DT_REL:
				r.jmprelEntrySize = uint64(sizeofRel)
			case DT_RELA:
				r.jmprelEntrySize = uint64(sizeofRela)
			default:
				return fmt.Errorf("jmprel:unsupported DT_PLTREL tag=%d", val)
			}
		case DT_PLTRELSZ:
			r.jmprelSize = val
		case DT_INIT_ARRAY:
			r.initArrayVaddr = val
		case DT_INIT_ARRAYSZ:
			r.initArraySize = val
		case DT_FINI_ARRAY:
			r.finiArrayVaddr = val
		case DT_FINI_ARRAYSZ:
			r.finiArraySize = val
		case DT_PREINIT_ARRAY:
			r.preinitArrayVaddr = val
		case DT_PREINIT_ARRAYSZ:
			r.preinitArraySize = val
		case DT_STRSZ:
			r.strtabSize = val
		case DT_VERNEED:
			r.verneedVaddr = val
		case DT_VERNEEDNUM:
			const maxVerneedCount = 65_536
			if val > maxVerneedCount {
				return fmt.Errorf("DT_VERNEEDNUM:count_overflow count=%d max=%d", val, maxVerneedCount)
			}
			r.verneedNum = uint32(val)
		case DT_VERDEF:
			r.verdefVaddr = val
		case DT_VERDEFNUM:
			const maxVerdefCount = 65_536
			if val > maxVerdefCount {
				return fmt.Errorf("DT_VERDEFNUM:count_overflow count=%d max=%d", val, maxVerdefCount)
			}
			r.verdefNum = uint32(val)
		case DT_VERSYM:
			r.versymVaddr = val
		case DT_AARCH64_BTI_PLT:
			r.hasBtiPlt = true
		case DT_AARCH64_PAC_PLT:
			r.hasPacPlt = true
		}

		r.logger.Debug("dyn entry", "tag", entry.Tag.String(), "value", val)
	}

	return fmt.Errorf("dynamic section missing DT_NULL terminator")
}

// walkVersionChain walks a GNU symbol version table (.gnu.version_r or
// .gnu.version_d) following primary next, aux offset, and aux next links to
// compute the exact byte span across both GNU ld and LLD layouts.
func (r *ElfReader) walkVersionChain(
	name string,
	vaddr uint64,
	count uint32,
	entrySize, auxSize uint64,
	parseEntry func([]byte) (cnt uint16, aux, next uint32),
	parseAuxNext func([]byte) uint32,
) uint64 {
	fileInfo, err := r.File.Stat()
	if err != nil {
		return 0
	}
	fileSize := uint64(fileInfo.Size())

	baseFileOff, ok := r.vaddrToFileOffset(vaddr)
	if !ok || baseFileOff >= fileSize {
		return 0
	}

	entryBuf := make([]byte, entrySize)
	auxBuf := make([]byte, auxSize)
	visited := make(map[uint64]struct{}, count)
	var maxEnd, relOff uint64

	for range count {
		if _, seen := visited[relOff]; seen {
			break
		}
		visited[relOff] = struct{}{}

		fileOff := baseFileOff + relOff
		if fileOff < baseFileOff || !rangeInFile(fileOff, entrySize, fileSize) {
			r.logger.Warn(name+" bounds", "offset", fileOff, "file_size", fileSize)
			break
		}
		if _, err := r.File.ReadAt(entryBuf, int64(fileOff)); err != nil {
			break
		}
		cnt, aux, next := parseEntry(entryBuf)
		maxEnd = max(maxEnd, relOff+entrySize)

		if cnt > 0 && aux != 0 {
			auxRel := relOff + uint64(aux)
			auxVisited := make(map[uint64]struct{}, cnt)
			for range cnt {
				if _, seen := auxVisited[auxRel]; seen {
					break
				}
				auxVisited[auxRel] = struct{}{}

				auxFileOff := baseFileOff + auxRel
				if auxFileOff < baseFileOff || !rangeInFile(auxFileOff, auxSize, fileSize) {
					r.logger.Warn(name+" aux_bounds", "offset", auxFileOff, "file_size", fileSize)
					break
				}
				if _, err := r.File.ReadAt(auxBuf, int64(auxFileOff)); err != nil {
					break
				}
				auxNext := parseAuxNext(auxBuf)
				maxEnd = max(maxEnd, auxRel+auxSize)
				if auxNext == 0 {
					break
				}
				auxRel += uint64(auxNext)
			}
		}

		if next == 0 {
			break
		}
		relOff += uint64(next)
	}

	r.logger.Debug(name+" calc", "entries", count, "total_size", maxEnd)
	return maxEnd
}

func (r *ElfReader) calculateVerneedSize() uint64 {
	return r.walkVersionChain(
		"verneed", r.verneedVaddr, r.verneedNum, sizeofVerneed, sizeofVernaux,
		func(b []byte) (uint16, uint32, uint32) {
			return binary.LittleEndian.Uint16(b[2:4]), binary.LittleEndian.Uint32(b[8:12]), binary.LittleEndian.Uint32(b[12:16])
		},
		func(b []byte) uint32 { return binary.LittleEndian.Uint32(b[12:16]) },
	)
}

func (r *ElfReader) calculateVerdefSize() uint64 {
	return r.walkVersionChain(
		"verdef", r.verdefVaddr, r.verdefNum, sizeofVerdef, sizeofVerdaux,
		func(b []byte) (uint16, uint32, uint32) {
			return binary.LittleEndian.Uint16(b[6:8]), binary.LittleEndian.Uint32(b[12:16]), binary.LittleEndian.Uint32(b[16:20])
		},
		func(b []byte) uint32 { return binary.LittleEndian.Uint32(b[4:8]) },
	)
}

// ReadRelocs reads the symbol table and all relocation tables.
func (r *ElfReader) ReadRelocs() error {
	if err := r.readSymbols(); err != nil {
		return err
	}

	return r.readRelocationTables()
}

func fixedRelocationEntrySize(name string, got uint64, expected uint64) (uint64, error) {
	if got == 0 {
		return expected, nil
	}
	if got != expected {
		return 0, fmt.Errorf("%s:bad_entry_size got=%d expected=%d", name, got, expected)
	}
	return got, nil
}

func relocationEntryCount(name string, tableSize uint64, entrySize uint64) (uint64, error) {
	if entrySize == 0 {
		return 0, fmt.Errorf("%s:missing_entry_size", name)
	}
	if tableSize%entrySize != 0 {
		return 0, fmt.Errorf("%s:bad_size size=%d entry_size=%d", name, tableSize, entrySize)
	}
	return tableSize / entrySize, nil
}

// readSymbols reads the symbol table
func (r *ElfReader) readSymbols() error {
	var err error
	if r.symCount, err = r.calculateSymbolCount(); err != nil {
		// A missing or corrupt hash table is not fatal for a memory dump.
		// We can still rebuild the ELF structure (segments, sections, dynamic)
		// even when symbols can't be recovered.
		r.logger.Warn("sym count", "reason", err.Error())
		r.symCount = 0
	}

	if r.symCount == 0 {
		r.logger.Warn("sym missing", "detail", "none found")
		return nil
	}

	r.logger.Info("sym read", "vaddr", r.symtabVaddr, "count", r.symCount)
	fileOffset := r.vaddrToOffset(r.symtabVaddr)
	if r.Symbols, err = readArray[Elf64_Sym](r.File, fileOffset, r.symCount, "DT_SYMTAB"); err != nil {
		return fmt.Errorf("failed to read symbols: %w", err)
	}

	// Normalize symbol values. Undefined, reserved (including ABS and COMMON),
	// and TLS symbols do not hold load-segment vaddrs.
	for i := range r.Symbols {
		sym := &r.Symbols[i]
		if sym.Shndx == SHN_UNDEF || sym.Shndx >= SHN_LORESERVE || sym.StType() == STT_TLS {
			continue
		}
		if addr, ok := rebaseInLoad(r.Phdrs, r.BaseAddr, sym.Value, true); ok {
			sym.Value = addr
		}
	}

	return nil
}

func (r *ElfReader) normalizeRelOffsets(list []Elf64_Rel) {
	for i := range list {
		list[i].Offset = r.normalizeLoadedAddressValue(list[i].Offset)
	}
}

func (r *ElfReader) normalizeRelaOffsets(list []Elf64_Rela) {
	for i := range list {
		list[i].Offset = r.normalizeLoadedAddressValue(list[i].Offset)
		switch list[i].Type() {
		case R_AARCH64_RELATIVE, R_AARCH64_IRELATIVE:
			if list[i].Addend > 0 {
				if norm, ok := r.normalizeLoadedAddress(uint64(list[i].Addend)); ok {
					list[i].Addend = int64(norm)
				}
			}
		}
	}
}

// readRelocationTables reads all relocation tables (REL, RELA, JMPREL)
func (r *ElfReader) readRelocationTables() error {
	if r.relVaddr != 0 {
		entrySize, err := fixedRelocationEntrySize("DT_REL", r.relEntrySize, uint64(sizeofRel))
		if err != nil {
			return err
		}
		relCount, err := relocationEntryCount("DT_REL", r.relSize, entrySize)
		if err != nil {
			return err
		}
		fileOffset := r.vaddrToOffset(r.relVaddr)
		r.logger.Info("rel read", "vaddr", r.relVaddr, "count", relCount)
		if r.Rel, err = readArray[Elf64_Rel](r.File, fileOffset, relCount, "DT_REL"); err != nil {
			return err
		}
		r.normalizeRelOffsets(r.Rel)
	}

	if r.relaVaddr != 0 {
		entrySize, err := fixedRelocationEntrySize("DT_RELA", r.relaEntrySize, uint64(sizeofRela))
		if err != nil {
			return err
		}
		relaCount, err := relocationEntryCount("DT_RELA", r.relaSize, entrySize)
		if err != nil {
			return err
		}
		fileOffset := r.vaddrToOffset(r.relaVaddr)
		r.logger.Info("rela read", "vaddr", r.relaVaddr, "count", relaCount)
		if r.Rela, err = readArray[Elf64_Rela](r.File, fileOffset, relaCount, "DT_RELA"); err != nil {
			return err
		}
		r.normalizeRelaOffsets(r.Rela)
	}

	if r.androidRelVaddr != 0 && r.androidRelSize > 0 {
		fileOffset := r.vaddrToOffset(r.androidRelVaddr)
		r.androidRelDirty = false
		androidRel, err := r.decodePackedRel(fileOffset, r.androidRelSize)
		if err != nil {
			return fmt.Errorf("android_rel decode: %w", err)
		}
		r.AndroidRel = androidRel
		if r.androidRelDirty {
			return fmt.Errorf("android_rel:dirty_offsets unsupported without packed relocation re-encode")
		}
		r.logger.Info("android_rel read", "vaddr", r.androidRelVaddr, "decoded_count", len(r.AndroidRel))
	}

	if r.androidRelaVaddr != 0 && r.androidRelaSize > 0 {
		fileOffset := r.vaddrToOffset(r.androidRelaVaddr)
		r.androidRelaDirty = false
		androidRela, err := r.decodePackedRela(fileOffset, r.androidRelaSize)
		if err != nil {
			return fmt.Errorf("android_rela decode: %w", err)
		}
		r.AndroidRela = androidRela
		if r.androidRelaDirty {
			return fmt.Errorf("android_rela:dirty_offsets unsupported without packed relocation re-encode")
		}
		r.logger.Info("android_rela read", "vaddr", r.androidRelaVaddr, "decoded_count", len(r.AndroidRela))
	}

	if r.relrVaddr != 0 {
		if r.relrSize == 0 {
			r.logger.Warn("relr missing size", "detail", "DT_RELR present without DT_RELRSZ")
		} else {
			entrySize, err := fixedRelocationEntrySize("DT_RELR", r.relrEntrySize, sizeofPtr)
			if err != nil {
				return err
			}
			count, err := relocationEntryCount("DT_RELR", r.relrSize, entrySize)
			if err != nil {
				return err
			}
			fileOffset := r.vaddrToOffset(r.relrVaddr)
			r.logger.Info("relr read", "vaddr", r.relrVaddr, "count", count)
			if r.Relr, err = readArray[uint64](r.File, fileOffset, count, "DT_RELR"); err != nil {
				return err
			}
		}
	}

	if r.jmprelVaddr != 0 {
		if r.jmprelEntrySize == 0 {
			return fmt.Errorf("DT_JMPREL:missing_DT_PLTREL")
		}
		fileOffset := r.vaddrToOffset(r.jmprelVaddr)
		switch r.jmprelEntrySize {
		case uint64(sizeofRel):
			jmprelCount, err := relocationEntryCount("DT_JMPREL", r.jmprelSize, uint64(sizeofRel))
			if err != nil {
				return err
			}
			r.logger.Info("jmprel read", "vaddr", r.jmprelVaddr, "count", jmprelCount, "type", "rel")
			if r.JmpRel, err = readArray[Elf64_Rel](r.File, fileOffset, jmprelCount, "DT_JMPREL"); err != nil {
				return err
			}
			r.normalizeRelOffsets(r.JmpRel)
		case uint64(sizeofRela):
			jmprelCount, err := relocationEntryCount("DT_JMPREL", r.jmprelSize, uint64(sizeofRela))
			if err != nil {
				return err
			}
			r.logger.Info("jmprel read", "vaddr", r.jmprelVaddr, "count", jmprelCount, "type", "rela")
			if r.JmpRela, err = readArray[Elf64_Rela](r.File, fileOffset, jmprelCount, "DT_JMPRELA"); err != nil {
				return err
			}
			r.normalizeRelaOffsets(r.JmpRela)
		default:
			return fmt.Errorf("DT_JMPREL:bad_entry_size entry_size=%d", r.jmprelEntrySize)
		}
	}

	return nil
}

// Symbol-table recovery is bounded independently from the file-size check so
// corrupt hash metadata cannot drive excessive work or allocations.
const (
	maxSymbolChainWalk = 1_000_000
	maxSymbolCount     = 1_000_000
)

// calculateSymbolCount determines the total number of symbols using hash tables.
// Tries DT_HASH first, falling back to DT_GNU_HASH if DT_HASH is absent, corrupt, or empty.
func (r *ElfReader) calculateSymbolCount() (uint64, error) {
	var hashErr error
	// Try standard .hash table first
	if r.hashVaddr != 0 {
		fileOffset := r.vaddrToOffset(r.hashVaddr)
		var buf [sizeofHashHdr]byte
		if _, err := r.File.ReadAt(buf[:], int64(fileOffset)); err != nil {
			hashErr = fmt.Errorf("hash:read: %w", err)
		} else {
			nchain := binary.LittleEndian.Uint32(buf[4:8])
			if nchain == 0 {
				hashErr = fmt.Errorf("hash:empty_nchain")
			} else if nchain > maxSymbolCount {
				hashErr = fmt.Errorf("hash:symcount_overflow count=%d max=%d", nchain, maxSymbolCount)
			} else {
				return uint64(nchain), nil
			}
		}
		if r.gnuHashVaddr == 0 {
			return 0, hashErr
		}
		r.logger.Warn("hash fallback", "reason", hashErr.Error())
	}

	// Fall back to .gnu.hash table
	if r.gnuHashVaddr != 0 {
		fileOffset := r.vaddrToOffset(r.gnuHashVaddr)
		r.logger.Debug("gnuhash read", "vaddr", r.gnuHashVaddr, "offset", fileOffset)

		var hdrBuf [sizeofGNUHash]byte
		if _, err := r.File.ReadAt(hdrBuf[:], int64(fileOffset)); err != nil {
			return 0, fmt.Errorf("gnu_hash:read: %w", err)
		}
		header := GNUHashHeader{
			Nbuckets:  binary.LittleEndian.Uint32(hdrBuf[0:4]),
			Symndx:    binary.LittleEndian.Uint32(hdrBuf[4:8]),
			Maskwords: binary.LittleEndian.Uint32(hdrBuf[8:12]),
			Shift2:    binary.LittleEndian.Uint32(hdrBuf[12:16]),
		}

		// Guard against corrupt headers that would allocate excessive memory.
		if header.Nbuckets > maxSymbolCount || header.Maskwords > maxSymbolCount || !isPowerOfTwo(uint64(header.Maskwords)) {
			return 0, fmt.Errorf("gnu_hash:corrupt nbuckets=%d maskwords=%d", header.Nbuckets, header.Maskwords)
		}

		var fileSize uint64
		if info, err := r.File.Stat(); err == nil {
			fileSize = uint64(info.Size())
		}

		// Calculate bloom filter, buckets, and chains addresses.
		bloomSize := uint64(header.Maskwords) * 8
		bucketsAddr := r.gnuHashVaddr + sizeofGNUHash + bloomSize
		chainsAddr := bucketsAddr + uint64(header.Nbuckets)*4
		bucketsOff := r.vaddrToOffset(bucketsAddr)
		bucketsBytes := uint64(header.Nbuckets) * 4
		if fileSize != 0 && (bucketsOff > fileSize || bucketsBytes > fileSize-bucketsOff) {
			return 0, fmt.Errorf("gnu_hash:buckets_oob offset=0x%x size=%d file_size=%d", bucketsOff, bucketsBytes, fileSize)
		}

		rawBuckets := make([]byte, bucketsBytes)
		if _, err := r.File.ReadAt(rawBuckets, int64(bucketsOff)); err != nil {
			return 0, fmt.Errorf("gnu_hash:buckets_read: %w", err)
		}
		buckets := make([]uint32, header.Nbuckets)
		for i := range buckets {
			buckets[i] = binary.LittleEndian.Uint32(rawBuckets[i*4:])
		}

		// Read the chain array once (bounded by remaining file size and maxSymbolChainWalk)
		// to avoid per-symbol syscalls while still scanning every non-zero bucket defensively.
		chainsOff := r.vaddrToOffset(chainsAddr)
		var chainsBuf []byte
		if fileSize != 0 && chainsOff < fileSize {
			avail := min(fileSize-chainsOff, uint64(maxSymbolChainWalk)*4)
			chainsBuf = make([]byte, avail)
			n, err := r.File.ReadAt(chainsBuf, int64(chainsOff))
			if err != nil && err != io.EOF {
				return 0, fmt.Errorf("gnu_hash:chains_read: %w", err)
			}
			chainsBuf = chainsBuf[:n]
		}

		maxSymIdx := uint64(header.Symndx)
		seenBuckets := make(map[uint32]bool)
		seenChain := false

		for _, startSymIdx := range buckets {
			if startSymIdx == 0 || seenBuckets[startSymIdx] {
				continue
			}
			if startSymIdx < header.Symndx {
				return 0, fmt.Errorf("gnu_hash:bad_bucket bucket=%d symndx=%d", startSymIdx, header.Symndx)
			}
			seenBuckets[startSymIdx] = true

			currentSymIndex := uint64(startSymIdx)
			for currentSymIndex < maxSymbolChainWalk {
				chainIndex := currentSymIndex - uint64(header.Symndx)
				byteOff := chainIndex * 4
				if byteOff+4 > uint64(len(chainsBuf)) {
					break
				}
				chainVal := binary.LittleEndian.Uint32(chainsBuf[byteOff:])
				seenChain = true
				if currentSymIndex > maxSymIdx {
					maxSymIdx = currentSymIndex
				}
				if (chainVal & 1) != 0 {
					break
				}
				currentSymIndex++
			}
		}

		if !seenChain {
			if header.Symndx > maxSymbolCount {
				return 0, fmt.Errorf("gnu_hash:symcount_overflow count=%d max=%d", header.Symndx, maxSymbolCount)
			}
			return uint64(header.Symndx), nil
		}
		count := maxSymIdx + 1
		if count > maxSymbolCount {
			return 0, fmt.Errorf("gnu_hash:symcount_overflow count=%d max=%d", count, maxSymbolCount)
		}
		return count, nil
	}

	return 0, fmt.Errorf("sym:count | missing DT_HASH or DT_GNU_HASH")
}

// calculateHashSizes determines the exact size of .hash and .gnu.hash sections
func (r *ElfReader) calculateHashSizes() {
	if r.hashVaddr != 0 {
		fileOffset := r.vaddrToOffset(r.hashVaddr)
		var buf [sizeofHashHdr]byte
		if _, err := r.File.ReadAt(buf[:], int64(fileOffset)); err == nil {
			nbucket := binary.LittleEndian.Uint32(buf[0:4])
			nchain := binary.LittleEndian.Uint32(buf[4:8])
			r.hashSize = sizeofHashHdr + uint64(nbucket)*4 + uint64(nchain)*4
			r.logger.Debug("hash calc", "size", r.hashSize)
		}
	}

	if r.gnuHashVaddr != 0 {
		fileOffset := r.vaddrToOffset(r.gnuHashVaddr)
		var buf [sizeofGNUHash]byte
		if _, err := r.File.ReadAt(buf[:], int64(fileOffset)); err == nil {
			nbuckets := binary.LittleEndian.Uint32(buf[0:4])
			symndx := binary.LittleEndian.Uint32(buf[4:8])
			maskwords := binary.LittleEndian.Uint32(buf[8:12])
			bloomSize := uint64(maskwords) * 8
			bucketsSize := uint64(nbuckets) * 4
			if r.symCount >= uint64(symndx) {
				chainsSize := (r.symCount - uint64(symndx)) * 4
				r.gnuHashSize = sizeofGNUHash + bloomSize + bucketsSize + chainsSize
				r.logger.Debug("gnuhash calc", "size", r.gnuHashSize)
			}
		}
	}
}

// ResolveMetadata resolves offsets for strings like soname, needed libs, and runpath
func (r *ElfReader) ResolveMetadata() {
	// Calculate hash sizes
	r.calculateHashSizes()

	// Resolve metadata. DT_RPATH is the older spelling of DT_RUNPATH; we treat
	// it equivalently — some legacy / Android-packer binaries still emit it.
	for _, entry := range r.Dyns {
		switch entry.Tag {
		case DT_NEEDED:
			lib := r.readStrtabString(uint32(entry.Val))
			if lib != "" {
				r.neededLibs = append(r.neededLibs, lib)
				r.logger.Info("lib needed", "name", lib)
			}
		case DT_SONAME:
			r.soname = r.readStrtabString(uint32(entry.Val))
			r.logger.Info("soname read", "name", r.soname)
		case DT_RUNPATH, DT_RPATH:
			r.runpath = r.readStrtabString(uint32(entry.Val))
			r.logger.Info("runpath read", "tag", entry.Tag.String(), "path", r.runpath)
		}
	}

	// Calculate verneed / verdef sizes if present
	if r.verneedVaddr != 0 && r.verneedNum > 0 {
		r.verneedSize = r.calculateVerneedSize()
	}
	if r.verdefVaddr != 0 && r.verdefNum > 0 {
		r.verdefSize = r.calculateVerdefSize()
	}

	// Calculate GOT / .got.plt bounds from relocations
	r.calculateGotBounds()

	// Recover authoritative .plt and .eh_frame sections
	r.detectPltSection()
	r.detectEhFrameSection()

	// Resolve unambiguous note section names
	for i := range r.notes {
		r.notes[i].name = r.resolveNoteName(r.notes[i].vaddr, r.notes[i].size, r.notes[i].align)
	}
}

func (r *ElfReader) ensureStrtabLoaded() {
	if r.strtabLoaded {
		return
	}
	r.strtabLoaded = true
	if r.strtabVaddr == 0 || r.File == nil {
		return
	}
	fileOffset := r.vaddrToOffset(r.strtabVaddr)
	fileInfo, err := r.File.Stat()
	if err != nil {
		r.logger.Warn("strtab read", "reason", "stat failed", "error", err)
		return
	}
	fileSize := uint64(fileInfo.Size())
	if fileOffset >= fileSize {
		r.logger.Warn("strtab read", "reason", "offset out of bounds", "offset", fileOffset, "file_size", fileSize)
		return
	}
	size := r.strtabSize
	if size == 0 {
		size = min(fileSize-fileOffset, 1<<20)
	} else if size > fileSize-fileOffset {
		size = fileSize - fileOffset
	}
	buf := make([]byte, size)
	n, err := r.File.ReadAt(buf, int64(fileOffset))
	if err != nil && err != io.EOF {
		r.logger.Warn("strtab read", "reason", "read failed", "offset", fileOffset, "error", err)
		return
	}
	r.strtabData = buf[:n]
}

// readStrtabString reads a null-terminated string from the cached .dynstr
// table at nameOffset.
func (r *ElfReader) readStrtabString(nameOffset uint32) string {
	if nameOffset == 0 || r.strtabVaddr == 0 {
		return ""
	}
	r.ensureStrtabLoaded()
	if uint64(nameOffset) >= uint64(len(r.strtabData)) {
		return ""
	}
	tail := r.strtabData[nameOffset:]
	if i := bytes.IndexByte(tail, 0); i >= 0 {
		tail = tail[:i]
	}
	return string(tail)
}
