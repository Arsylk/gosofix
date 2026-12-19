package sofixer

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"
)

// ElfRebuilder writes a normalized ELF from a parsed ElfReader, applying inverse
// relocations and reconstructing section headers.
type ElfRebuilder struct {
	*ElfReader
	OutFile   *os.File
	TotalSize uint64

	sections          []Elf64_Shdr
	shstrtab          []byte
	sectionNameMap    map[string]uint32
	sectionNameLookup map[uint32]string
}

// NewElfRebuilder creates a rebuilder for reader that writes to outputPath.
func NewElfRebuilder(reader *ElfReader, outputPath string) (*ElfRebuilder, error) {
	rebuilder := ElfRebuilder{
		ElfReader:         reader,
		sections:          make([]Elf64_Shdr, 0),
		shstrtab:          []byte{0},
		sectionNameMap:    make(map[string]uint32),
		sectionNameLookup: make(map[uint32]string),
	}

	var err error
	rebuilder.OutFile, err = os.OpenFile(outputPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return nil, err
	}

	return &rebuilder, nil
}

// WriteFixedElf rebuilds the ELF layout, normalizes relocations and headers,
// synthesizes section headers, and patches residual in-module pointers.
func (r *ElfRebuilder) WriteFixedElf() error {
	totalSize, err := r.rebuildFileLayout()
	if err != nil {
		return fmt.Errorf("failed to rebuild file layout: %w", r.withTruncationHint(err))
	}
	r.TotalSize = totalSize

	if err := r.writeAtOffset(ehOffEntry, r.ElfHeader.Entry); err != nil {
		return fmt.Errorf("failed to write ehdr entry: %w", err)
	}

	if err := r.writeProgramHeaders(); err != nil {
		return err
	}
	if err := r.writeFixedInitsFinis(); err != nil {
		return fmt.Errorf("failed to write init/fini arrays: %w", err)
	}
	if err := r.writeFixedRelocs(); err != nil {
		return fmt.Errorf("failed to write relocs: %w", err)
	}
	if err := r.writeRelocationTables(); err != nil {
		return fmt.Errorf("failed to patch relocation tables: %w", err)
	}
	if err := r.writeDynamicSection(); err != nil {
		return fmt.Errorf("failed to patch dynamic section: %w", err)
	}
	if err := r.writeSectionHeaders(); err != nil {
		return fmt.Errorf("failed to write section headers: %w", err)
	}

	r.fixSymbolSectionIndices()
	if err := r.writeSymbolTable(); err != nil {
		return fmt.Errorf("failed to patch symbols: %w", err)
	}
	if err := r.patchResidualBasePointers(); err != nil {
		return fmt.Errorf("failed to patch residual pointers: %w", err)
	}

	return nil
}

func (r *ElfRebuilder) writeProgramHeaders() error {
	phdrOffset := r.ElfHeader.PhdrOffset
	for i := range r.Phdrs {
		phdr := r.Phdrs[i]
		if phdr.Type == PT_GNU_STACK {
			phdr.Paddr = 0
		} else {
			phdr.Paddr = phdr.Vaddr
		}
		offset := phdrOffset + uint64(i)*uint64(r.ElfHeader.Phentsize)
		if err := r.writeAtOffset(offset, phdr); err != nil {
			return fmt.Errorf("failed to write phdr %d: %w", i, err)
		}
		r.logger.Debug("phdr write", "index", i, "type", phdr.Type.String(), "vaddr", phdr.Vaddr, "paddr", phdr.Paddr, "offset", phdr.Offset, "file_size", phdr.Filesz, "memory_size", phdr.Memsz)
	}
	r.logger.Info("phdrs write", "count", len(r.Phdrs))
	return nil
}

func (r *ElfRebuilder) addSection(name string, shType SHT_Type, flags uint64, addr uint64, size uint64, link uint32, info uint32, entsize uint64, align uint64) int {
	if shType == SHT_NULL {
		idx := len(r.sections)
		r.sections = append(r.sections, Elf64_Shdr{})
		return idx
	}

	nameOffset := r.addSectionName(name)
	var fileOffset uint64
	if addr != 0 || (flags&SHF_ALLOC) != 0 {
		fileOffset = r.vaddrToOffset(addr)
	}

	// Ensure alignment is a power of 2 and divides addr (when addr != 0).
	if align == 0 {
		switch shType {
		case SHT_STRTAB:
			align = 1
		case SHT_NOTE:
			align = 4
		default:
			align = 8
		}
	}
	if align > 1 && !isPowerOfTwo(align) {
		p := uint64(1)
		for p<<1 <= align {
			p <<= 1
		}
		align = p
	}
	if addr != 0 {
		for align > 1 && addr%align != 0 {
			align >>= 1
		}
	}

	idx := len(r.sections)
	r.sections = append(r.sections, Elf64_Shdr{
		Name:      nameOffset,
		Type:      shType,
		Flags:     flags,
		Addr:      addr,
		Offset:    fileOffset,
		Size:      size,
		Link:      link,
		Info:      info,
		Addralign: align,
		Entsize:   entsize,
	})
	return idx
}

func (r *ElfRebuilder) addSectionName(name string) uint32 {
	if name == "" {
		return 0
	}
	if offset, ok := r.sectionNameMap[name]; ok {
		return offset
	}
	offset := uint32(len(r.shstrtab))
	r.shstrtab = append(r.shstrtab, []byte(name)...)
	r.shstrtab = append(r.shstrtab, 0)
	r.sectionNameMap[name] = offset
	r.sectionNameLookup[offset] = name
	return offset
}

func (r *ElfRebuilder) readSectionName(nameOffset uint32) string {
	return r.sectionNameLookup[nameOffset]
}

// sectionInfo is a pending section-header description gathered during rebuild,
// before it is turned into an Elf64_Shdr.
type sectionInfo struct {
	name     string
	shType   SHT_Type
	flags    uint64
	addr     uint64
	size     uint64
	link     uint32
	info     uint32
	entsize  uint64
	align    uint64
	inferred bool // true for inferred sections (.got/.plt/.eh_frame); lower priority on overlap
}

// interval is a half-open [start, end) address range used for gap analysis.
type interval struct {
	start, end uint64
}

// pltRelocSection returns the section name and type for DT_JMPREL, keyed on its
// entry size (REL vs RELA). Returns ("", SHT_NULL) when there is no PLT reloc.
func (r *ElfRebuilder) pltRelocSection() (string, SHT_Type) {
	if r.jmprelVaddr == 0 {
		return "", SHT_NULL
	}
	if r.jmprelEntrySize == uint64(sizeofRel) {
		return ".rel.plt", SHT_REL
	}
	return ".rela.plt", SHT_RELA
}

// collectKnownSections gathers all metadata sections known from dynamic tags,
// program headers, and authoritative section recovery (.plt, .eh_frame, .got).
func (r *ElfRebuilder) collectKnownSections() []sectionInfo {
	var known []sectionInfo
	add := func(s sectionInfo) {
		if s.size != 0 && (s.addr != 0 || (s.flags&SHF_ALLOC) != 0) {
			known = append(known, s)
		}
	}

	if r.strtabVaddr != 0 {
		add(sectionInfo{name: ".dynstr", shType: SHT_STRTAB, flags: SHF_ALLOC, addr: r.strtabVaddr, size: r.strtabSize, align: 1})
	}
	if r.symtabVaddr != 0 && r.symCount > 0 {
		// gABI: sh_info for SHT_DYNSYM is one greater than the index of the last
		// local symbol (minimum 1 for STN_UNDEF).
		firstGlobalIdx := uint32(1)
		for i, sym := range r.Symbols {
			if sym.StBind() == STB_LOCAL && uint32(i+1) > firstGlobalIdx {
				firstGlobalIdx = uint32(i + 1)
			}
		}
		if uint64(firstGlobalIdx) > r.symCount {
			firstGlobalIdx = uint32(r.symCount)
		}
		add(sectionInfo{name: ".dynsym", shType: SHT_DYNSYM, flags: SHF_ALLOC, addr: r.symtabVaddr, size: r.symCount * sizeofSym, info: firstGlobalIdx, entsize: sizeofSym, align: 8})
	}
	if r.hashVaddr != 0 {
		add(sectionInfo{name: ".hash", shType: SHT_HASH, flags: SHF_ALLOC, addr: r.hashVaddr, size: r.hashSize, entsize: 4, align: 4})
	}
	if r.gnuHashVaddr != 0 {
		add(sectionInfo{name: ".gnu.hash", shType: SHT_GNU_HASH, flags: SHF_ALLOC, addr: r.gnuHashVaddr, size: r.gnuHashSize, align: 8})
	}
	if r.versymVaddr != 0 && r.symCount > 0 {
		add(sectionInfo{name: ".gnu.version", shType: SHT_GNU_VERSYM, flags: SHF_ALLOC, addr: r.versymVaddr, size: r.symCount * 2, entsize: 2, align: 2})
	}
	if r.verneedVaddr != 0 {
		add(sectionInfo{name: ".gnu.version_r", shType: SHT_GNU_VERNEED, flags: SHF_ALLOC, addr: r.verneedVaddr, size: r.verneedSize, info: r.verneedNum, align: 4})
	}
	if r.verdefVaddr != 0 {
		add(sectionInfo{name: ".gnu.version_d", shType: SHT_GNU_VERDEF, flags: SHF_ALLOC, addr: r.verdefVaddr, size: r.verdefSize, info: r.verdefNum, align: 4})
	}
	if r.relaVaddr != 0 {
		add(sectionInfo{name: ".rela.dyn", shType: SHT_RELA, flags: SHF_ALLOC, addr: r.relaVaddr, size: r.relaSize, entsize: sizeofRela, align: 8})
	}
	if r.relVaddr != 0 {
		add(sectionInfo{name: ".rel.dyn", shType: SHT_REL, flags: SHF_ALLOC, addr: r.relVaddr, size: r.relSize, entsize: sizeofRel, align: 8})
	}
	if r.relrVaddr != 0 {
		relrType := r.relrSectionType
		if relrType == SHT_NULL {
			relrType = SHT_RELR
		}
		add(sectionInfo{name: ".relr.dyn", shType: relrType, flags: SHF_ALLOC, addr: r.relrVaddr, size: r.relrSize, entsize: sizeofPtr, align: 8})
	}
	if r.androidRelVaddr != 0 {
		add(sectionInfo{name: ".android.rel.dyn", shType: SHT_ANDROID_REL, flags: SHF_ALLOC, addr: r.androidRelVaddr, size: r.androidRelSize, align: 8})
	}
	if r.androidRelaVaddr != 0 {
		add(sectionInfo{name: ".android.rela.dyn", shType: SHT_ANDROID_RELA, flags: SHF_ALLOC, addr: r.androidRelaVaddr, size: r.androidRelaSize, align: 8})
	}
	if r.jmprelVaddr != 0 {
		name, shType := r.pltRelocSection()
		// SHF_INFO_LINK is attached in linkSectionHeaders only when sh_info != 0.
		add(sectionInfo{name: name, shType: shType, flags: SHF_ALLOC, addr: r.jmprelVaddr, size: r.jmprelSize, entsize: r.jmprelEntrySize, align: 8})
	}
	if r.pltVaddr != 0 {
		// Per gABI, sh_entsize must divide sh_size (when PLT0 is 32B and BTI
		// stubs are 24B, sh_size is not a multiple of 24, so LLD emits es=0).
		pltEntSize := r.pltEntSize
		if pltEntSize != 0 && r.pltSize%pltEntSize != 0 {
			pltEntSize = 0
		}
		add(sectionInfo{name: ".plt", shType: SHT_PROGBITS, flags: SHF_ALLOC | SHF_EXECINSTR, addr: r.pltVaddr, size: r.pltSize, entsize: pltEntSize, align: 16, inferred: true})
	}
	if r.dynamicVaddr != 0 {
		add(sectionInfo{name: ".dynamic", shType: SHT_DYNAMIC, flags: SHF_ALLOC | SHF_WRITE, addr: r.dynamicVaddr, size: r.dynamicSize, entsize: sizeofDyn, align: 8})
	}
	if r.gotVaddr != 0 {
		add(sectionInfo{name: ".got", shType: SHT_PROGBITS, flags: SHF_ALLOC | SHF_WRITE, addr: r.gotVaddr, size: r.gotSize, entsize: sizeofPtr, align: 8, inferred: true})
	}
	if r.pltGotVaddr != 0 {
		add(sectionInfo{name: ".got.plt", shType: SHT_PROGBITS, flags: SHF_ALLOC | SHF_WRITE, addr: r.pltGotVaddr, size: r.pltGotSize, entsize: sizeofPtr, align: 8})
	}
	if r.initArrayVaddr != 0 {
		add(sectionInfo{name: ".init_array", shType: SHT_INIT_ARRAY, flags: SHF_ALLOC | SHF_WRITE, addr: r.initArrayVaddr, size: r.initArraySize, entsize: sizeofPtr, align: 8})
	}
	if r.finiArrayVaddr != 0 {
		add(sectionInfo{name: ".fini_array", shType: SHT_FINI_ARRAY, flags: SHF_ALLOC | SHF_WRITE, addr: r.finiArrayVaddr, size: r.finiArraySize, entsize: sizeofPtr, align: 8})
	}
	if r.preinitArrayVaddr != 0 {
		add(sectionInfo{name: ".preinit_array", shType: SHT_PREINIT_ARRAY, flags: SHF_ALLOC | SHF_WRITE, addr: r.preinitArrayVaddr, size: r.preinitArraySize, entsize: sizeofPtr, align: 8})
	}
	if r.ehFrameHdrVaddr != 0 {
		add(sectionInfo{name: ".eh_frame_hdr", shType: SHT_PROGBITS, flags: SHF_ALLOC, addr: r.ehFrameHdrVaddr, size: r.ehFrameHdrSize, align: 4})
	}
	if r.ehFrameVaddr != 0 {
		add(sectionInfo{name: ".eh_frame", shType: SHT_PROGBITS, flags: SHF_ALLOC, addr: r.ehFrameVaddr, size: r.ehFrameSize, align: 8, inferred: true})
	}
	if r.interpVaddr != 0 {
		add(sectionInfo{name: ".interp", shType: SHT_PROGBITS, flags: SHF_ALLOC, addr: r.interpVaddr, size: r.interpSize, align: 1})
	}

	noteNameCount := map[string]int{}
	for _, note := range r.notes {
		if note.size == 0 {
			continue
		}
		baseName := note.name
		if baseName == "" {
			baseName = ".note"
		}
		name := baseName
		if c := noteNameCount[baseName]; c > 0 {
			name = fmt.Sprintf("%s.%d", baseName, c)
		}
		noteNameCount[baseName]++
		add(sectionInfo{name: name, shType: SHT_NOTE, flags: SHF_ALLOC, addr: note.vaddr, size: note.size, align: note.align})
	}

	if r.tlsVaddr != 0 && r.tlsMemsz != 0 {
		tlsAlign := max(r.tlsAlign, 1)
		if r.tlsFilesz > 0 {
			add(sectionInfo{name: ".tdata", shType: SHT_PROGBITS, flags: SHF_ALLOC | SHF_WRITE | SHF_TLS, addr: r.tlsVaddr, size: r.tlsFilesz, align: tlsAlign})
		}
		if r.tlsMemsz > r.tlsFilesz {
			add(sectionInfo{name: ".tbss", shType: SHT_NOBITS, flags: SHF_ALLOC | SHF_WRITE | SHF_TLS, addr: r.tlsVaddr + r.tlsFilesz, size: r.tlsMemsz - r.tlsFilesz, align: tlsAlign})
		}
	}
	return known
}

// filterKnownSections validates known metadata sections against PT_LOAD bounds
// and resolves overlaps deterministically (authoritative PHDR/DT sections take
// precedence over inferred sections like .got/.plt/.eh_frame).
func (r *ElfRebuilder) filterKnownSections(known []sectionInfo) []sectionInfo {
	ordered := append([]sectionInfo(nil), known...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].inferred != ordered[j].inferred {
			return !ordered[i].inferred
		}
		if ordered[i].addr != ordered[j].addr {
			return ordered[i].addr < ordered[j].addr
		}
		if ordered[i].size != ordered[j].size {
			return ordered[i].size < ordered[j].size
		}
		return ordered[i].name < ordered[j].name
	})

	var accepted []sectionInfo
	var acceptedRanges []interval
	for _, s := range ordered {
		if s.size == 0 {
			continue
		}
		if s.shType == SHT_NOBITS && (s.flags&SHF_TLS) != 0 {
			accepted = append(accepted, s)
			continue
		}
		if _, ok := findLoadSegment(r.Phdrs, s.addr, s.size); !ok {
			r.logger.Warn("shdr skip", "name", s.name, "addr", s.addr, "size", s.size, "reason", "outside pt_load")
			continue
		}
		overlaps := false
		for _, rng := range acceptedRanges {
			if s.addr < rng.end && s.addr+s.size > rng.start {
				overlaps = true
				break
			}
		}
		if overlaps {
			r.logger.Warn("shdr skip", "name", s.name, "addr", s.addr, "size", s.size, "reason", "overlap")
			continue
		}
		accepted = append(accepted, s)
		acceptedRanges = append(acceptedRanges, interval{s.addr, s.addr + s.size})
	}
	return accepted
}

// synthesizeLoadGapSections emits PROGBITS coverage sections (.text/.rw/.ro) for
// every part of each PT_LOAD segment not already claimed by known metadata,
// keeping RAM-dumped .bss ranges file-backed as PROGBITS.
func (r *ElfRebuilder) synthesizeLoadGapSections(knownSections []sectionInfo) []sectionInfo {
	loadSectionName := func(phdr Elf64_Phdr) string {
		if (phdr.Flags & PF_X) != 0 {
			return ".text"
		}
		if (phdr.Flags & PF_W) != 0 {
			return ".rw"
		}
		return ".ro"
	}

	loadSectionFlags := func(phdr Elf64_Phdr, start, size uint64) uint64 {
		flags := uint64(SHF_ALLOC)
		// Sub-4-byte or unaligned gaps inside an executable segment are alignment
		// padding rather than AArch64 instructions, so omit SHF_EXECINSTR on them.
		if (phdr.Flags&PF_X) != 0 && size >= 4 && start%4 == 0 {
			flags |= SHF_EXECINSTR
		}
		if (phdr.Flags & PF_W) != 0 {
			flags |= SHF_WRITE
		}
		return flags
	}

	nameOccurrence := map[string]int{}
	var out []sectionInfo
	for _, phdr := range r.Phdrs {
		if phdr.Type != PT_LOAD || phdr.Memsz == 0 {
			continue
		}

		var occupied []interval
		if phdr.Offset == 0 && r.ElfHeader != nil {
			phtEnd := r.ElfHeader.PhdrOffset + uint64(r.ElfHeader.Phnum)*uint64(r.ElfHeader.Phentsize)
			if r.ElfHeader.PhdrOffset != 0 || r.ElfHeader.Phnum != 0 {
				occupied = append(occupied, interval{phdr.Vaddr, phdr.Vaddr + max(uint64(sizeofEhdr), phtEnd)})
			}
		}

		segStart := phdr.Vaddr
		segEnd := phdr.Vaddr + phdr.Memsz
		for _, ks := range knownSections {
			if ks.shType == SHT_NOBITS || ks.size == 0 {
				continue
			}
			ksEnd := ks.addr + ks.size
			if ksEnd <= segStart || ks.addr >= segEnd {
				continue
			}
			occupied = append(occupied, interval{max(ks.addr, segStart), min(ksEnd, segEnd)})
		}

		sort.Slice(occupied, func(i, j int) bool { return occupied[i].start < occupied[j].start })
		var merged []interval
		for _, occ := range occupied {
			if len(merged) == 0 || occ.start > merged[len(merged)-1].end {
				merged = append(merged, occ)
			} else if occ.end > merged[len(merged)-1].end {
				merged[len(merged)-1].end = occ.end
			}
		}

		curr := phdr.Vaddr
		var gaps []interval
		for _, m := range merged {
			if m.start > curr {
				gaps = append(gaps, interval{curr, m.start})
			}
			curr = max(curr, m.end)
		}
		if curr < segEnd {
			gaps = append(gaps, interval{curr, segEnd})
		}

		base := loadSectionName(phdr)
		segIdx := nameOccurrence[base]
		nameOccurrence[base]++
		segSuffix := ""
		if segIdx > 0 {
			segSuffix = fmt.Sprintf("%d", segIdx)
		}

		for i, gap := range gaps {
			size := gap.end - gap.start
			if size == 0 {
				continue
			}
			name := base + segSuffix
			if i > 0 {
				name = fmt.Sprintf("%s.%d", name, i)
			}
			out = append(out, sectionInfo{
				name:   name,
				shType: SHT_PROGBITS,
				flags:  loadSectionFlags(phdr, gap.start, size),
				addr:   gap.start,
				size:   size,
			})
		}
	}
	return out
}

func (r *ElfRebuilder) linkSectionHeaders(dynstrIdx, dynsymIdx, pltGotIdx, pltIdx int, pltRelocName string) {
	for i := 1; i < len(r.sections); i++ {
		sec := &r.sections[i]
		secName := r.readSectionName(sec.Name)
		switch sec.Type {
		case SHT_DYNSYM:
			sec.Link = uint32(dynstrIdx)
		case SHT_HASH, SHT_GNU_HASH, SHT_GNU_VERSYM, SHT_REL, SHT_RELA, SHT_ANDROID_REL, SHT_ANDROID_RELA:
			sec.Link = uint32(dynsymIdx)
			if pltRelocName != "" && secName == pltRelocName {
				target := pltGotIdx
				if target == 0 {
					target = pltIdx
				}
				if target != 0 {
					sec.Info = uint32(target)
					sec.Flags |= SHF_INFO_LINK
				}
			}
		case SHT_DYNAMIC, SHT_GNU_VERNEED, SHT_GNU_VERDEF:
			sec.Link = uint32(dynstrIdx)
		}
	}
}

func (r *ElfRebuilder) writeShstrtabAndShdrs(shstrtabIdx int) error {
	if len(r.sections) >= int(SHN_LORESERVE) {
		return fmt.Errorf("section count %d exceeds ELF limit %d", len(r.sections), SHN_LORESERVE)
	}

	fileInfo, err := r.OutFile.Stat()
	if err != nil {
		return err
	}
	shstrtabOffset := AlignUp(uint64(fileInfo.Size()), 8)
	shdrOffset := AlignUp(shstrtabOffset+uint64(len(r.shstrtab)), 8)

	ss := &r.sections[shstrtabIdx]
	ss.Addr = 0
	ss.Offset = shstrtabOffset

	if _, err := r.OutFile.Seek(int64(shstrtabOffset), io.SeekStart); err != nil {
		return fmt.Errorf("failed to seek to shstrtab: %w", err)
	}
	if _, err := r.OutFile.Write(r.shstrtab); err != nil {
		return fmt.Errorf("failed to write shstrtab: %w", err)
	}

	for i, section := range r.sections {
		offset := shdrOffset + uint64(i)*uint64(sizeofShdr)
		if err := r.writeAtOffset(offset, &section); err != nil {
			return err
		}
		r.logger.Info("shdr write", "index", i, "addr", section.Addr, "size", section.Size, "name", r.readSectionName(section.Name))
	}

	if err := r.writeAtOffset(ehOffShoff, shdrOffset); err != nil {
		return err
	}
	if err := r.writeAtOffset(ehOffShentsize, uint16(sizeofShdr)); err != nil {
		return err
	}
	if err := r.writeAtOffset(ehOffShnum, uint16(len(r.sections))); err != nil {
		return err
	}
	if err := r.writeAtOffset(ehOffShstrndx, uint16(shstrtabIdx)); err != nil {
		return err
	}
	r.logger.Info("ehdr write", "section_header_offset", shdrOffset, "section_count", len(r.sections), "shstr_index", shstrtabIdx)
	return nil
}

func (r *ElfRebuilder) writeSectionHeaders() error {
	// Mandatory null section at index 0 (all fields strictly 0 per gABI).
	_ = r.addSection("", SHT_NULL, 0, 0, 0, 0, 0, 0, 0)

	knownSections := r.filterKnownSections(r.collectKnownSections())
	finalSections := append([]sectionInfo{}, knownSections...)
	finalSections = append(finalSections, r.synthesizeLoadGapSections(knownSections)...)

	sort.SliceStable(finalSections, func(i, j int) bool {
		if finalSections[i].addr != finalSections[j].addr {
			return finalSections[i].addr < finalSections[j].addr
		}
		if finalSections[i].size != finalSections[j].size {
			return finalSections[i].size < finalSections[j].size
		}
		if finalSections[i].name != finalSections[j].name {
			return finalSections[i].name < finalSections[j].name
		}
		return finalSections[i].shType < finalSections[j].shType
	})

	var dynstrIdx, dynsymIdx, pltGotIdx, pltIdx int
	seen := make(map[string]struct{}, len(finalSections))
	for _, s := range finalSections {
		if s.size == 0 {
			continue
		}
		key := fmt.Sprintf("%s:%d:%d:%d", s.name, s.addr, s.size, s.shType)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		idx := r.addSection(s.name, s.shType, s.flags, s.addr, s.size, s.link, s.info, s.entsize, s.align)
		switch s.name {
		case ".dynstr":
			dynstrIdx = idx
		case ".dynsym":
			dynsymIdx = idx
		case ".got.plt":
			pltGotIdx = idx
		case ".plt":
			pltIdx = idx
		}
	}

	pltRelocName, _ := r.pltRelocSection()
	r.linkSectionHeaders(dynstrIdx, dynsymIdx, pltGotIdx, pltIdx, pltRelocName)

	r.addSectionName(".shstrtab")
	shstrtabIdx := r.addSection(".shstrtab", SHT_STRTAB, 0, 0, uint64(len(r.shstrtab)), 0, 0, 0, 1)
	return r.writeShstrtabAndShdrs(shstrtabIdx)
}

// fixSymbolSectionIndices remaps every defined symbol's st_shndx into the
// reconstructed section table so no stale or out-of-bounds indices remain.
func (r *ElfRebuilder) fixSymbolSectionIndices() {
	var tdataIdx, tbssIdx uint16
	for i, sec := range r.sections {
		if (sec.Flags & SHF_TLS) == 0 {
			continue
		}
		if sec.Type == SHT_NOBITS {
			tbssIdx = uint16(i)
		} else {
			tdataIdx = uint16(i)
		}
	}

	for i := range r.Symbols {
		sym := &r.Symbols[i]
		if sym.Shndx == SHN_UNDEF || sym.Shndx >= SHN_LORESERVE {
			continue
		}

		if sym.StType() == STT_TLS {
			if sym.Value < r.tlsFilesz && tdataIdx != 0 {
				sym.Shndx = tdataIdx
			} else if tbssIdx != 0 {
				sym.Shndx = tbssIdx
			} else if tdataIdx != 0 {
				sym.Shndx = tdataIdx
			} else {
				sym.Shndx = SHN_ABS
			}
			continue
		}

		if newShndx := r.findAuthoritativeSectionForAddr(sym.Value); newShndx != 0 {
			sym.Shndx = newShndx
		} else {
			sym.Shndx = SHN_ABS
		}
	}
}

func (r *ElfRebuilder) findAuthoritativeSectionForAddr(addr uint64) uint16 {
	var bestIdx uint16
	var bestSize uint64 = ^uint64(0)
	for i, sec := range r.sections {
		if i == 0 || sec.Type == SHT_NULL || sec.Type == SHT_NOBITS || (sec.Flags&SHF_ALLOC) == 0 || (sec.Flags&SHF_TLS) != 0 || sec.Size == 0 {
			continue
		}
		if addr < sec.Addr || addr >= sec.Addr+sec.Size {
			continue
		}
		if sec.Size < bestSize {
			bestSize = sec.Size
			bestIdx = uint16(i)
		}
	}
	if bestIdx != 0 {
		return bestIdx
	}

	// Fallback for boundary linker symbols (_end, __bss_end__, _etext, _edata)
	// whose st_value sits at the exact end (Addr + Size) of a section.
	var endIdx uint16
	for i, sec := range r.sections {
		if i == 0 || sec.Type == SHT_NULL || (sec.Flags&SHF_ALLOC) == 0 || (sec.Flags&SHF_TLS) != 0 || sec.Size == 0 {
			continue
		}
		if sec.Addr+sec.Size == addr {
			endIdx = uint16(i)
		}
	}
	return endIdx
}

// writeSymbolTable patches the existing symbol table in the file.
func (r *ElfRebuilder) writeSymbolTable() error {
	if r.symtabVaddr == 0 || len(r.Symbols) == 0 {
		return nil
	}
	symtabFileOffset, ok := r.vaddrToFileOffset(r.symtabVaddr)
	if !ok {
		return fmt.Errorf("symtab vaddr 0x%x not in any PT_LOAD", r.symtabVaddr)
	}
	if err := r.writeAtOffset(symtabFileOffset, r.Symbols); err != nil {
		return fmt.Errorf("failed to write symbol table: %w", err)
	}
	r.logger.Info("syms write", "count", len(r.Symbols))
	return nil
}

// writeDynamicSection patches the existing dynamic section in the file and
// zero-pads any trailing slots past the terminating DT_NULL up to r.dynamicSize.
func (r *ElfRebuilder) writeDynamicSection() error {
	if r.dynamicVaddr == 0 || len(r.Dyns) == 0 {
		return nil
	}
	dynamicFileOffset, ok := r.vaddrToFileOffset(r.dynamicVaddr)
	if !ok {
		return fmt.Errorf("dynamic vaddr 0x%x not in any PT_LOAD", r.dynamicVaddr)
	}
	if err := r.writeAtOffset(dynamicFileOffset, r.Dyns); err != nil {
		return fmt.Errorf("failed to write dynamic section: %w", err)
	}
	writtenBytes := uint64(len(r.Dyns)) * sizeofDyn
	if r.dynamicSize > writtenBytes {
		pad := make([]byte, r.dynamicSize-writtenBytes)
		if _, err := r.OutFile.WriteAt(pad, int64(dynamicFileOffset+writtenBytes)); err != nil {
			return fmt.Errorf("failed to pad dynamic section: %w", err)
		}
	}
	r.logger.Info("dyns write", "count", len(r.Dyns))
	return nil
}

func (r *ElfRebuilder) writeAtOffset(offset uint64, value any) error {
	if _, err := r.OutFile.Seek(int64(offset), io.SeekStart); err != nil {
		return err
	}
	return binary.Write(r.OutFile, binary.LittleEndian, value)
}

func (r *ElfRebuilder) readUint64OutAt(offset uint64) uint64 {
	var buf [8]byte
	n, err := r.OutFile.ReadAt(buf[:], int64(offset))
	if err != nil || n != len(buf) {
		r.logger.Warn("uint64 read_out", "offset", offset, "read_count", n, "error", err)
		return 0
	}
	return binary.LittleEndian.Uint64(buf[:])
}

// rebuildFileLayout validates and copies PT_LOAD segments to normalized offsets,
// preserving all RAM-dumped .bss bytes present in the input file.
func (r *ElfRebuilder) rebuildFileLayout() (uint64, error) {
	info, err := r.File.Stat()
	if err != nil {
		return 0, fmt.Errorf("failed to stat input: %w", err)
	}
	fileSize := uint64(info.Size())
	minVaddr := ^uint64(0)
	var maxVaddr uint64
	var maxAlign uint64 = 1
	for i, phdr := range r.Phdrs {
		if phdr.Type != PT_LOAD || phdr.Memsz == 0 {
			continue
		}
		end := phdr.Vaddr + phdr.Memsz
		if end < phdr.Vaddr {
			return 0, fmt.Errorf("phdr %d virtual range overflows", i)
		}
		minNeed := min(phdr.Filesz, phdr.Memsz)
		if phdr.Offset > fileSize || minNeed > fileSize-phdr.Offset {
			return 0, &truncatedInputError{fmt.Sprintf("phdr %d source range exceeds dump: offset=%d filesz=%d file_size=%d", i, phdr.Offset, minNeed, fileSize)}
		}
		minVaddr = min(minVaddr, phdr.Vaddr)
		maxVaddr = max(maxVaddr, end)
		if phdr.Align > maxAlign && isPowerOfTwo(phdr.Align) {
			maxAlign = phdr.Align
		}
	}
	if minVaddr == ^uint64(0) {
		return 0, fmt.Errorf("no loadable segments")
	}

	// Align baseVaddr down to maxAlign so every PT_LOAD satisfies
	// p_offset % p_align == p_vaddr % p_align per gABI.
	baseVaddr := minVaddr &^ (maxAlign - 1)
	totalSize := maxVaddr - baseVaddr

	coversHeader := false
	for i := range r.Phdrs {
		p := &r.Phdrs[i]
		if p.Type != PT_LOAD || p.Memsz == 0 {
			continue
		}

		segmentData := make([]byte, p.Memsz)
		var toRead uint64
		if r.BaseAddr != 0 {
			// Linear memory dump: preserve every RAM-dumped byte up to Memsz
			// (including live .bss values), zero-padding only bytes past EOF.
			toRead = min(p.Memsz, fileSize-p.Offset)
		} else {
			toRead = min(p.Filesz, p.Memsz)
		}
		if toRead > 0 {
			readN, err := r.File.ReadAt(segmentData[:toRead], int64(p.Offset))
			if (err != nil && err != io.EOF) || uint64(readN) != toRead {
				return 0, fmt.Errorf("segment %d truncated at 0x%x: read=%d expected=%d: %w", i, p.Offset, readN, toRead, err)
			}
		}

		outOffset := p.Vaddr - baseVaddr
		if outOffset < sizeofEhdr {
			coversHeader = true
		}
		if _, err := r.OutFile.WriteAt(segmentData, int64(outOffset)); err != nil {
			return 0, fmt.Errorf("failed to write segment %d data: %w", i, err)
		}
		r.logger.Debug("segment relayout", "index", i, "vaddr", p.Vaddr, "size", p.Memsz, "offset", p.Offset)
	}

	if !coversHeader && r.ElfHeader != nil {
		if err := r.writeAtOffset(0, r.ElfHeader); err != nil {
			return 0, fmt.Errorf("failed to write elf header: %w", err)
		}
	}

	// Pass 1: update PT_LOAD offsets and bump Filesz = Memsz so RAM-dumped .bss
	// stays file-backed and visible to analysis tools and residual scans.
	for i := range r.Phdrs {
		if r.Phdrs[i].Type == PT_LOAD {
			r.Phdrs[i].Offset = r.Phdrs[i].Vaddr - baseVaddr
			r.Phdrs[i].Filesz = r.Phdrs[i].Memsz
			r.logger.Debug("segment relayout", "index", i, "vaddr", r.Phdrs[i].Vaddr, "new_offset", r.Phdrs[i].Offset)
		}
	}

	// Pass 2: update non-PT_LOAD PHDR offsets safely (never underflow PT_GNU_STACK).
	for i := range r.Phdrs {
		p := &r.Phdrs[i]
		if p.Type == PT_LOAD {
			continue
		}
		if p.Type == PT_GNU_STACK || (p.Vaddr == 0 && p.Memsz == 0 && p.Filesz == 0) {
			p.Offset = 0
			p.Vaddr = 0
			continue
		}
		if off, ok := r.vaddrToFileOffset(p.Vaddr); ok {
			p.Offset = off
		} else if p.Vaddr >= baseVaddr {
			p.Offset = p.Vaddr - baseVaddr
		}
		if p.Type == PT_DYNAMIC && p.Memsz > 0 {
			p.Filesz = p.Memsz
		}
		r.logger.Debug("segment relayout", "index", i, "vaddr", p.Vaddr, "new_offset", p.Offset)
	}

	return totalSize, nil
}
