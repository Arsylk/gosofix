package sofixer

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/charmbracelet/log"
)

// elfMetadata holds parsed ELF structures for granular address resolution.
type elfMetadata struct {
	fileSize uint64
	ehdr     Elf64_Ehdr
	phdrs    []Elf64_Phdr
	shdrs    []Elf64_Shdr
	shstrtab []byte
	symbols  []resolvedSymbol
}

type resolvedSymbol struct {
	name  string // raw (un-demangled); demangled lazily in resolveAddress
	value uint64
	size  uint64
	info  uint8
	shndx uint16
}

// CheckFixedElf opens the output ELF and runs post-fix sanity checks.
// Logs diagnostics using the supplied logger. Returns issues found.
func CheckFixedElf(lg *log.Logger, path string, baseAddr uint64) []string {
	return checkFixedElfWithLabel(lg, path, path, baseAddr)
}

func checkFixedElfWithLabel(lg *log.Logger, path string, displayPath string, baseAddr uint64) []string {
	file, err := os.Open(path)
	if err != nil {
		lg.Error("check:open", "path", displayPath, "error", err)
		return []string{fmt.Sprintf("failed to open: %v", err)}
	}
	defer file.Close()

	var issues []string

	// 1. ELF header, section/symbol metadata sanity
	meta, ehdrIssues := readElfMetadata(lg, file)
	issues = append(issues, ehdrIssues...)
	if meta == nil {
		return issues
	}

	// 2. Program header consistency
	issues = append(issues, checkProgramHeadersConsistency(meta.phdrs, meta.fileSize)...)

	// 3. Section header & PT_DYNAMIC consistency
	issues = append(issues, checkSectionHeadersConsistency(meta)...)

	// Re-read the emitted dynamic table independently, including its
	// terminator. The output already has normalized virtual addresses.
	reader := ElfReader{File: file, Phdrs: meta.phdrs, logger: log.New(io.Discard)}
	if err := reader.ReadDyns(); err != nil {
		issues = append(issues, "dynamic:"+err.Error())
	} else if baseAddr != 0 {
		if err := reader.ReadRelocs(); err != nil {
			issues = append(issues, "relocations:"+err.Error())
		} else {
			issues = append(issues, scanResidualAddresses(lg, file, meta, baseAddr, reader.residualExclusions())...)
		}
	}

	if len(issues) == 0 {
		lg.Info("check:pass", "path", displayPath)
	} else {
		lg.Warn("check:issues", "path", displayPath, "count", len(issues))
	}

	return issues
}

func validateEhdr(ehdr *Elf64_Ehdr) []string {
	var issues []string
	if ehdr.Magic != [4]byte{0x7f, 'E', 'L', 'F'} {
		issues = append(issues, "ehdr:bad_magic")
	}
	if ehdr.Class != ELFCLASS64 {
		issues = append(issues, "ehdr:bad_class")
	}
	if ehdr.Data != ELFDATA2LSB {
		issues = append(issues, "ehdr:bad_data")
	}
	if ehdr.IdentVersion != 1 || ehdr.Version != 1 {
		issues = append(issues, "ehdr:bad_version")
	}
	if ehdr.Type != ET_DYN {
		issues = append(issues, fmt.Sprintf("ehdr:bad_type got=%d", ehdr.Type))
	}
	if ehdr.Machine != EM_AARCH64 {
		issues = append(issues, fmt.Sprintf("ehdr:bad_machine got=%d", ehdr.Machine))
	}
	if ehdr.Ehsize != sizeofEhdr {
		issues = append(issues, fmt.Sprintf("ehdr:bad_ehsize got=%d", ehdr.Ehsize))
	}
	if ehdr.Phnum > 0 && ehdr.Phentsize != sizeofPhdr {
		issues = append(issues, fmt.Sprintf("ehdr:bad_phentsize got=%d", ehdr.Phentsize))
	}
	if ehdr.Shnum > 0 && ehdr.Shentsize != sizeofShdr {
		issues = append(issues, fmt.Sprintf("ehdr:bad_shentsize got=%d", ehdr.Shentsize))
	}
	return issues
}

// readElfMetadata reads Ehdr, Phdrs, Shdrs, and Symbols for resolution.
func readElfMetadata(lg *log.Logger, file *os.File) (*elfMetadata, []string) {
	info, err := file.Stat()
	if err != nil {
		return nil, []string{fmt.Sprintf("ehdr:stat failed: %v", err)}
	}
	meta := &elfMetadata{fileSize: uint64(info.Size())}

	if err := binary.Read(file, binary.LittleEndian, &meta.ehdr); err != nil {
		return nil, []string{fmt.Sprintf("ehdr:read failed: %v", err)}
	}
	issues := validateEhdr(&meta.ehdr)

	// Phdrs
	if meta.ehdr.Phnum > 0 {
		phtSize := uint64(meta.ehdr.Phnum) * uint64(sizeofPhdr)
		if !rangeInFile(meta.ehdr.PhdrOffset, phtSize, meta.fileSize) {
			issues = append(issues, fmt.Sprintf("phdr:out_of_bounds offset=0x%x size=%d file_size=%d", meta.ehdr.PhdrOffset, phtSize, meta.fileSize))
			return meta, issues
		}
		meta.phdrs = make([]Elf64_Phdr, meta.ehdr.Phnum)
		if _, err := file.Seek(int64(meta.ehdr.PhdrOffset), io.SeekStart); err != nil {
			issues = append(issues, fmt.Sprintf("phdr:seek failed: %v", err))
			return meta, issues
		}
		if err := binary.Read(file, binary.LittleEndian, meta.phdrs); err != nil {
			issues = append(issues, fmt.Sprintf("phdr:read failed: %v", err))
			return meta, issues
		}
	}

	// Shdrs
	if meta.ehdr.Shnum > 0 {
		shtSize := uint64(meta.ehdr.Shnum) * uint64(sizeofShdr)
		if !rangeInFile(meta.ehdr.ShdrOffset, shtSize, meta.fileSize) {
			issues = append(issues, fmt.Sprintf("shdr:out_of_bounds offset=0x%x size=%d file_size=%d", meta.ehdr.ShdrOffset, shtSize, meta.fileSize))
			return meta, issues
		}
		meta.shdrs = make([]Elf64_Shdr, meta.ehdr.Shnum)
		if _, err := file.Seek(int64(meta.ehdr.ShdrOffset), io.SeekStart); err != nil {
			issues = append(issues, fmt.Sprintf("shdr:seek failed: %v", err))
			return meta, issues
		}
		if err := binary.Read(file, binary.LittleEndian, meta.shdrs); err != nil {
			issues = append(issues, fmt.Sprintf("shdr:read failed: %v", err))
			return meta, issues
		}

		// Shstrtab
		if meta.ehdr.Shstrndx >= meta.ehdr.Shnum {
			issues = append(issues, fmt.Sprintf("shstrtab:bad_index shstrndx=%d shnum=%d", meta.ehdr.Shstrndx, meta.ehdr.Shnum))
		} else if meta.ehdr.Shstrndx != 0 {
			shstr := meta.shdrs[meta.ehdr.Shstrndx]
			if !rangeInFile(shstr.Offset, shstr.Size, meta.fileSize) {
				issues = append(issues, fmt.Sprintf("shstrtab:out_of_bounds offset=0x%x size=%d file_size=%d", shstr.Offset, shstr.Size, meta.fileSize))
			} else {
				meta.shstrtab = make([]byte, shstr.Size)
				n, err := file.ReadAt(meta.shstrtab, int64(shstr.Offset))
				if (err != nil && err != io.EOF) || uint64(n) != shstr.Size {
					issues = append(issues, fmt.Sprintf("shstrtab:read failed: read=%d size=%d err=%v", n, shstr.Size, err))
				}
			}
		}

		// Read Symbol Tables
		for _, sh := range meta.shdrs {
			if sh.Type == SHT_DYNSYM || sh.Type == SHT_SYMTAB {
				r, symIssues := meta.readSymbols(file, sh)
				issues = append(issues, symIssues...)
				meta.symbols = append(meta.symbols, r...)
			}
		}
	}

	if len(issues) == 0 {
		lg.Info("check:metadata", "phdrs", len(meta.phdrs), "shdrs", len(meta.shdrs), "symbols", len(meta.symbols))
	}

	return meta, issues
}

func (m *elfMetadata) readSymbols(file *os.File, sh Elf64_Shdr) ([]resolvedSymbol, []string) {
	var issues []string
	if sh.Entsize == 0 {
		return nil, []string{"symbols:bad_entsize zero"}
	}
	if sh.Entsize != uint64(sizeofSym) {
		return nil, []string{fmt.Sprintf("symbols:bad_entsize got=%d want=%d", sh.Entsize, sizeofSym)}
	}
	if sh.Size%sh.Entsize != 0 {
		return nil, []string{fmt.Sprintf("symbols:bad_size size=%d entsize=%d", sh.Size, sh.Entsize)}
	}
	if !rangeInFile(sh.Offset, sh.Size, m.fileSize) {
		return nil, []string{fmt.Sprintf("symbols:out_of_bounds offset=0x%x size=%d file_size=%d", sh.Offset, sh.Size, m.fileSize)}
	}
	count := sh.Size / sh.Entsize
	if count > maxSymbolCount {
		return nil, []string{fmt.Sprintf("symbols:count_overflow count=%d max=%d", count, maxSymbolCount)}
	}

	rawBuf := make([]byte, sh.Size)
	if n, err := file.ReadAt(rawBuf, int64(sh.Offset)); (err != nil && err != io.EOF) || uint64(n) != sh.Size {
		issues = append(issues, fmt.Sprintf("symbols:read failed at 0x%x: read=%d size=%d err=%v", sh.Offset, n, sh.Size, err))
		return nil, issues
	}

	var strtab []byte
	if sh.Link != 0 {
		if sh.Link >= uint32(len(m.shdrs)) {
			issues = append(issues, fmt.Sprintf("symbols:bad_link link=%d shnum=%d", sh.Link, len(m.shdrs)))
		} else {
			strsh := m.shdrs[sh.Link]
			if !rangeInFile(strsh.Offset, strsh.Size, m.fileSize) {
				issues = append(issues, fmt.Sprintf("strtab:out_of_bounds offset=0x%x size=%d file_size=%d", strsh.Offset, strsh.Size, m.fileSize))
			} else {
				strtab = make([]byte, strsh.Size)
				n, err := file.ReadAt(strtab, int64(strsh.Offset))
				if (err != nil && err != io.EOF) || uint64(n) != strsh.Size {
					issues = append(issues, fmt.Sprintf("strtab:read failed at 0x%x: read=%d size=%d err=%v", strsh.Offset, n, strsh.Size, err))
				}
			}
		}
	}

	shnum := uint16(len(m.shdrs))
	oobShndxCount := 0
	res := make([]resolvedSymbol, 0, count)
	for i := uint64(0); i < count; i++ {
		off := i * sizeofSym
		sName := binary.LittleEndian.Uint32(rawBuf[off:])
		sInfo := rawBuf[off+4]
		sShndx := binary.LittleEndian.Uint16(rawBuf[off+6:])
		sVal := binary.LittleEndian.Uint64(rawBuf[off+8:])
		sSize := binary.LittleEndian.Uint64(rawBuf[off+16:])

		if sShndx != SHN_UNDEF && sShndx < SHN_LORESERVE && sShndx >= shnum {
			oobShndxCount++
		}
		if sName == 0 && sVal == 0 {
			continue
		}
		res = append(res, resolvedSymbol{
			name:  readString(strtab, sName),
			value: sVal,
			size:  sSize,
			info:  sInfo,
			shndx: sShndx,
		})
	}
	if oobShndxCount > 0 {
		issues = append(issues, fmt.Sprintf("symbols:oob_shndx count=%d shnum=%d", oobShndxCount, shnum))
	}
	return res, issues
}

func checkProgramHeadersConsistency(phdrs []Elf64_Phdr, fileSize uint64) []string {
	var issues []string
	var loadCount int
	for i, p := range phdrs {
		if p.Type != PT_LOAD {
			continue
		}
		loadCount++
		if p.Filesz != p.Memsz {
			issues = append(issues, fmt.Sprintf("phdr[%d]:filesz!=memsz filesz=0x%x memsz=0x%x", i, p.Filesz, p.Memsz))
		}
		if !rangeInFile(p.Offset, p.Filesz, fileSize) {
			issues = append(issues, fmt.Sprintf("phdr[%d]:out_of_bounds offset=0x%x filesz=0x%x file_size=0x%x", i, p.Offset, p.Filesz, fileSize))
		}
		if p.Align > 1 && isPowerOfTwo(p.Align) && (p.Offset%p.Align) != (p.Vaddr%p.Align) {
			issues = append(issues, fmt.Sprintf("phdr[%d]:align_mismatch offset=0x%x vaddr=0x%x align=0x%x", i, p.Offset, p.Vaddr, p.Align))
		}
	}
	if loadCount == 0 {
		issues = append(issues, "phdr:no_pt_load")
	}
	return issues
}

func checkSectionHeadersConsistency(meta *elfMetadata) []string {
	var issues []string
	if len(meta.shdrs) == 0 {
		return issues
	}

	// gABI: section 0 must be all zeroes.
	if meta.shdrs[0] != (Elf64_Shdr{}) {
		issues = append(issues, "shdr[0]:non_zero_null_section")
	}

	shnum := uint32(len(meta.shdrs))
	type allocSpan struct {
		start, end uint64
		idx        int
		name       string
	}
	var allocSpans []allocSpan

	var dynShdr *Elf64_Shdr
	for i := 1; i < len(meta.shdrs); i++ {
		sh := &meta.shdrs[i]
		name := readString(meta.shstrtab, sh.Name)

		if sh.Type == SHT_DYNAMIC {
			dynShdr = sh
		}
		if sh.Type != SHT_NOBITS && sh.Size > 0 && !rangeInFile(sh.Offset, sh.Size, meta.fileSize) {
			issues = append(issues, fmt.Sprintf("shdr[%d](%s):out_of_bounds offset=0x%x size=0x%x", i, name, sh.Offset, sh.Size))
		}
		if sh.Addralign > 1 && !isPowerOfTwo(sh.Addralign) {
			issues = append(issues, fmt.Sprintf("shdr[%d](%s):bad_align align=0x%x", i, name, sh.Addralign))
		} else if sh.Addralign > 1 && sh.Addr != 0 && (sh.Addr%sh.Addralign) != 0 {
			issues = append(issues, fmt.Sprintf("shdr[%d](%s):addr_unaligned addr=0x%x align=0x%x", i, name, sh.Addr, sh.Addralign))
		}
		if sh.Entsize != 0 && sh.Size%sh.Entsize != 0 {
			issues = append(issues, fmt.Sprintf("shdr[%d](%s):size_not_multiple_of_entsize size=0x%x entsize=0x%x", i, name, sh.Size, sh.Entsize))
		}
		if sh.Link >= shnum {
			issues = append(issues, fmt.Sprintf("shdr[%d](%s):bad_link link=%d shnum=%d", i, name, sh.Link, shnum))
		}
		if (sh.Flags & SHF_INFO_LINK) != 0 {
			if sh.Info == 0 || sh.Info >= shnum {
				issues = append(issues, fmt.Sprintf("shdr[%d](%s):bad_info_link info=%d shnum=%d", i, name, sh.Info, shnum))
			}
		}

		if (sh.Flags&SHF_ALLOC) != 0 && sh.Type != SHT_NOBITS && (sh.Flags&SHF_TLS) == 0 && sh.Size > 0 {
			end := sh.Addr + sh.Size
			if end < sh.Addr {
				issues = append(issues, fmt.Sprintf("shdr[%d](%s):addr_overflow", i, name))
			} else {
				allocSpans = append(allocSpans, allocSpan{start: sh.Addr, end: end, idx: i, name: name})
			}
		}
	}

	sort.Slice(allocSpans, func(i, j int) bool {
		if allocSpans[i].start != allocSpans[j].start {
			return allocSpans[i].start < allocSpans[j].start
		}
		return allocSpans[i].end < allocSpans[j].end
	})
	for i := 1; i < len(allocSpans); i++ {
		if allocSpans[i].start < allocSpans[i-1].end {
			issues = append(issues, fmt.Sprintf(
				"shdr:overlap [%d](%s)@0x%x..0x%x and [%d](%s)@0x%x..0x%x",
				allocSpans[i-1].idx, allocSpans[i-1].name, allocSpans[i-1].start, allocSpans[i-1].end,
				allocSpans[i].idx, allocSpans[i].name, allocSpans[i].start, allocSpans[i].end,
			))
		}
	}

	// Verify .dynamic sh_size matches PT_DYNAMIC p_memsz when both exist.
	for _, p := range meta.phdrs {
		if p.Type == PT_DYNAMIC && dynShdr != nil && p.Memsz != 0 && dynShdr.Size != p.Memsz {
			issues = append(issues, fmt.Sprintf("dynamic:size_mismatch phdr=0x%x shdr=0x%x", p.Memsz, dynShdr.Size))
			break
		}
	}

	return issues
}

// readString returns the null-terminated string starting at `offset` in `data`,
// or "" if the offset is out of range.
func readString(data []byte, offset uint32) string {
	if offset >= uint32(len(data)) {
		return ""
	}
	end := offset
	for end < uint32(len(data)) && data[end] != 0 {
		end++
	}
	return string(data[offset:end])
}

// scanResidualAddresses scans writable PT_LOAD segments for pointer-aligned
// values that fall within a PT_LOAD's runtime range.
func scanResidualAddresses(lg *log.Logger, file *os.File, meta *elfMetadata, baseAddr uint64, excluded []interval) []string {
	var issues []string
	var totalScanned, totalResiduals int

	for _, p := range meta.phdrs {
		if p.Type != PT_LOAD || (p.Flags&PF_W) == 0 || p.Filesz < sizeofPtr {
			continue
		}
		if !rangeInFile(p.Offset, p.Filesz, meta.fileSize) {
			continue
		}

		data := make([]byte, p.Filesz)
		n, err := file.ReadAt(data, int64(p.Offset))
		if (err != nil && err != io.EOF) || n < sizeofPtr {
			continue
		}
		data = data[:n]

		alignedStart := int(AlignUp(p.Offset, sizeofPtr) - p.Offset)
		remaining := excluded
		for off := alignedStart; off+sizeofPtr <= len(data); off += sizeofPtr {
			if skipResidualWord(&remaining, p.Vaddr+uint64(off)) {
				continue
			}
			totalScanned++
			val := binary.LittleEndian.Uint64(data[off : off+sizeofPtr])
			rebased, ok := rebaseInLoad(meta.phdrs, baseAddr, val, false)
			if !ok {
				continue
			}

			totalResiduals++
			if totalResiduals <= 5 {
				vaddr := p.Vaddr + uint64(off)
				target := resolveAddress(meta, rebased)
				lg.Warn("check:residual",
					"vaddr", fmt.Sprintf("0x%x", vaddr),
					"val", fmt.Sprintf("0x%x", val),
					"rebased", fmt.Sprintf("0x%x", rebased),
					"target", target,
				)
			}
		}
	}

	if totalResiduals > 0 {
		issues = append(issues, fmt.Sprintf(
			"residual_addrs: %d values look like un-normalized pointers (%d total candidates, %d pointers scanned)",
			totalResiduals, totalResiduals, totalScanned,
		))
		lg.Warn("check:residuals", "legitimate", totalResiduals, "candidates", totalResiduals, "scanned", totalScanned)
	} else {
		lg.Info("check:residuals", "legitimate", 0, "candidates", totalResiduals, "scanned", totalScanned)
	}

	return issues
}

// resolveAddress checks what a rebased vaddr points to.
// Priority: Symbols > Sections > Segments.
func resolveAddress(meta *elfMetadata, vaddr uint64) string {
	// 1. Symbols (Best)
	for _, sym := range meta.symbols {
		if sym.value == 0 {
			continue
		}
		if vaddr == sym.value {
			return fmt.Sprintf("sym.%s", DemangleSymbol(sym.name))
		}
		end := sym.value + sym.size
		if sym.size != 0 && end > sym.value && vaddr > sym.value && vaddr < end {
			return fmt.Sprintf("sym.%s+0x%x", DemangleSymbol(sym.name), vaddr-sym.value)
		}
	}

	// 2. Sections
	for i, sh := range meta.shdrs {
		if sh.Addr == 0 || sh.Size == 0 {
			continue
		}
		end := sh.Addr + sh.Size
		if end > sh.Addr && vaddr >= sh.Addr && vaddr < end {
			name := "unnamed"
			if m := meta.shstrtab; m != nil {
				name = readString(m, sh.Name)
			}
			return fmt.Sprintf("section[%d].%s+0x%x", i, name, vaddr-sh.Addr)
		}
	}

	// 3. Segments (Fallback)
	for _, p := range meta.phdrs {
		if p.Type != PT_LOAD {
			continue
		}
		end := p.Vaddr + p.Memsz
		if end > p.Vaddr && vaddr >= p.Vaddr && vaddr < end {
			perms := ""
			if p.Flags&PF_R != 0 {
				perms += "R"
			}
			if p.Flags&PF_W != 0 {
				perms += "W"
			}
			if p.Flags&PF_X != 0 {
				perms += "X"
			}
			return fmt.Sprintf("%s@0x%x+0x%x", perms, p.Vaddr, vaddr-p.Vaddr)
		}
	}
	return ""
}
