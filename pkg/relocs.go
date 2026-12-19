package sofixer

import (
	"encoding/binary"
	"fmt"
	"io"
	"sort"

	"github.com/charmbracelet/log"
)

// segCache buffers PT_LOAD segments in memory during writeFixedRelocs so tens
// of thousands of relocations patch RAM instead of issuing per-word syscalls.
type segCacheEntry struct {
	offset uint64
	data   []byte
	dirty  bool
}

type segCache struct {
	r       *ElfRebuilder
	entries map[int]*segCacheEntry
}

func newSegCache(r *ElfRebuilder) *segCache {
	return &segCache{r: r, entries: make(map[int]*segCacheEntry)}
}

func (c *segCache) loadFor(fileOffset uint64) (*segCacheEntry, uint64, bool) {
	for i, p := range c.r.Phdrs {
		if p.Type != PT_LOAD || p.Memsz == 0 {
			continue
		}
		segLen := p.Filesz
		if segLen == 0 {
			segLen = p.Memsz
		}
		if fileOffset < p.Offset || fileOffset+sizeofPtr > p.Offset+segLen {
			continue
		}
		e, ok := c.entries[i]
		if !ok {
			buf := make([]byte, segLen)
			n, err := c.r.OutFile.ReadAt(buf, int64(p.Offset))
			if err != nil && err != io.EOF {
				return nil, 0, false
			}
			e = &segCacheEntry{offset: p.Offset, data: buf[:n]}
			c.entries[i] = e
		}
		rel := fileOffset - e.offset
		if rel+sizeofPtr > uint64(len(e.data)) {
			return nil, 0, false
		}
		return e, rel, true
	}
	return nil, 0, false
}

func (c *segCache) readUint64(fileOffset uint64) uint64 {
	if e, rel, ok := c.loadFor(fileOffset); ok {
		return binary.LittleEndian.Uint64(e.data[rel:])
	}
	return c.r.readUint64OutAt(fileOffset)
}

func (c *segCache) writeUint64(fileOffset uint64, val uint64) error {
	if e, rel, ok := c.loadFor(fileOffset); ok {
		if binary.LittleEndian.Uint64(e.data[rel:]) != val {
			binary.LittleEndian.PutUint64(e.data[rel:], val)
			e.dirty = true
		}
		return nil
	}
	return c.r.writeAtOffset(fileOffset, val)
}

func (c *segCache) flush() error {
	for idx, e := range c.entries {
		if !e.dirty {
			continue
		}
		if _, err := c.r.OutFile.WriteAt(e.data, int64(e.offset)); err != nil {
			return fmt.Errorf("failed to flush patched segment %d: %w", idx, err)
		}
		e.dirty = false
	}
	return nil
}

func pointerArrayCount(name string, size uint64) (uint64, error) {
	if size%sizeofPtr != 0 {
		return 0, fmt.Errorf("%s size %d is not pointer-aligned", name, size)
	}
	return size / sizeofPtr, nil
}

// normalizePointerArray rewrites each pointer slot in an init/fini/preinit array,
// subtracting the dump base from any word that still holds a runtime address.
func (r *ElfRebuilder) normalizePointerArray(name string, vaddr, size uint64) error {
	if size == 0 || vaddr == 0 {
		return nil
	}
	count, err := pointerArrayCount(name, size)
	if err != nil {
		return err
	}
	for i := range count {
		slotVaddr := vaddr + i*sizeofPtr
		fileOffset, ok := r.vaddrToFileOffset(slotVaddr)
		if !ok {
			r.logger.Warn(name+" skip", "index", i, "vaddr", slotVaddr, "reason", "not in pt_load")
			continue
		}
		value := r.readUint64OutAt(fileOffset)
		newVal := r.normalizeLoadedAddressValue(value)
		if newVal != value {
			if err := r.writeAtOffset(fileOffset, newVal); err != nil {
				return fmt.Errorf("failed to write %s: %w", name, err)
			}
			r.logger.Debug(name+" write", "index", i, "offset", fileOffset, "value", newVal)
		}
	}
	r.logger.Info(name+" write", "count", count)
	return nil
}

// writeFixedInitsFinis writes addresses for init_array, fini_array & preinit_array.
func (r *ElfRebuilder) writeFixedInitsFinis() error {
	// DT_INIT and DT_FINI are already normalized as dynamic tag values in
	// ReadDyns; those addresses point at code, not pointer tables.
	if err := r.normalizePointerArray("init_array", r.initArrayVaddr, r.initArraySize); err != nil {
		return err
	}
	if err := r.normalizePointerArray("fini_array", r.finiArrayVaddr, r.finiArraySize); err != nil {
		return err
	}
	return r.normalizePointerArray("preinit_array", r.preinitArrayVaddr, r.preinitArraySize)
}

// isDataRelocation returns true for 64-bit data relocation types that target
// data slots. Code relocations (ADR, CALL26, etc.) modify 4-byte instructions
// and must not be treated as data writes.
func isDataRelocation(rt RelocationType) bool {
	switch rt {
	case R_AARCH64_ABS64, R_AARCH64_PREL64, R_AARCH64_RELATIVE,
		R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_COPY,
		R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL, R_AARCH64_TLS_TPREL,
		R_AARCH64_TLSDESC, R_AARCH64_IRELATIVE,
		R_AARCH64_AUTH_ABS64, R_AARCH64_AUTH_RELATIVE,
		R_AARCH64_AUTH_GLOB_DAT, R_AARCH64_AUTH_TLSDESC, R_AARCH64_AUTH_IRELATIVE:
		return true
	default:
		return false
	}
}

// isPreserveAsIsRelocation reports 64-bit data relocations whose runtime slot
// values must never be overwritten (e.g., COPY symbols that may be < 8 bytes,
// base-invariant PREL64, and module/block-relative TLS slots).
func isPreserveAsIsRelocation(rt RelocationType) bool {
	switch rt {
	case R_AARCH64_COPY, R_AARCH64_PREL64,
		R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL, R_AARCH64_TLS_TPREL:
		return true
	default:
		return false
	}
}

// sharedDataRelocValue handles relocation types whose normalized slot value is
// identical for REL and RELA — preserving potentially useful runtime values
// while normalizing in-module base+offset pointers.
func (r *ElfRebuilder) sharedDataRelocValue(relocType RelocationType, currentVal uint64) (uint64, bool) {
	switch relocType {
	case R_AARCH64_COPY, R_AARCH64_PREL64,
		R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL, R_AARCH64_TLS_TPREL:
		return currentVal, true
	case R_AARCH64_GLOB_DAT, R_AARCH64_JUMP_SLOT, R_AARCH64_ABS64,
		R_AARCH64_AUTH_GLOB_DAT, R_AARCH64_AUTH_ABS64,
		R_AARCH64_IRELATIVE, R_AARCH64_AUTH_IRELATIVE,
		R_AARCH64_TLSDESC, R_AARCH64_AUTH_TLSDESC,
		R_AARCH64_AUTH_RELATIVE:
		// Preserve runtime-resolved / PAC-signed slots (never zero external
		// pointers); normalize only untagged in-module addresses.
		return r.normalizeLoadedAddressValue(currentVal), true
	default:
		return 0, false
	}
}

func (r *ElfRebuilder) resolveRelocSymValue(kind string, relocSym uint32) uint64 {
	if relocSym >= uint32(len(r.Symbols)) {
		return 0
	}
	sym := r.Symbols[relocSym]
	if r.logger.GetLevel() == log.DebugLevel {
		symName := DemangleSymbol(r.readStrtabString(sym.Name))
		r.logger.Debug(kind+" resolve", "symbol", symName, "type", sym.StType().String(), "bind", sym.StBind().String())
	}
	return sym.Value
}

// computeRelValue computes the fixed value for a REL relocation by reading its
// in-place slot from OutFile.
func (r *ElfRebuilder) computeRelValue(rel *Elf64_Rel, fileOffset uint64) uint64 {
	return r.computeRelValueWithSlot(rel, r.readUint64OutAt(fileOffset))
}

func (r *ElfRebuilder) computeRelValueWithSlot(rel *Elf64_Rel, currentVal uint64) uint64 {
	relocType := rel.Type()
	S := r.resolveRelocSymValue("rel", rel.Sym())
	if v, ok := r.sharedDataRelocValue(relocType, currentVal); ok {
		return v
	}
	if relocType == R_AARCH64_RELATIVE {
		return r.normalizeLoadedAddressValue(currentVal)
	}
	if S == 0 && currentVal != 0 {
		return r.normalizeLoadedAddressValue(currentVal)
	}
	return r.normalizeLoadedAddressValue(S)
}

// computeRelaValue computes the fixed value for a RELA relocation.
func (r *ElfRebuilder) computeRelaValue(rela *Elf64_Rela, fileOffset uint64) uint64 {
	return r.computeRelaValueWithSlot(rela, r.readUint64OutAt(fileOffset))
}

func (r *ElfRebuilder) computeRelaValueWithSlot(rela *Elf64_Rela, currentVal uint64) uint64 {
	relocType := rela.Type()
	S := int64(r.resolveRelocSymValue("rela", rela.Sym()))
	if v, ok := r.sharedDataRelocValue(relocType, currentVal); ok {
		return v
	}
	if relocType == R_AARCH64_RELATIVE {
		// Undo the loader's base + addend even for signed addends or
		// addresses outside the loads. A different value is live state:
		// never resurrect a cleared slot or discard a redirection.
		if currentVal == 0 {
			return 0
		}
		addend := uint64(rela.Addend)
		if currentVal == r.BaseAddr+addend {
			return addend
		}
		return r.normalizeLoadedAddressValue(currentVal)
	}
	if S == 0 && currentVal != 0 {
		return r.normalizeLoadedAddressValue(currentVal)
	}
	return r.normalizeLoadedAddressValue(uint64(S + rela.Addend))
}

func (r *ElfRebuilder) relocationTargetOffset(vaddr, width uint64) (uint64, error) {
	if width == 0 {
		return 0, fmt.Errorf("relocation target 0x%x has zero width", vaddr)
	}
	phdr, ok := findLoadSegment(r.Phdrs, vaddr, width)
	if !ok {
		return 0, fmt.Errorf("relocation target 0x%x (width %d) is outside loadable ranges", vaddr, width)
	}
	return phdr.Offset + (vaddr - phdr.Vaddr), nil
}

func (r *ElfRebuilder) patchRelocSlot(name string, index int, vaddr uint64, relocType RelocationType, cache *segCache, compute func(current uint64) uint64) error {
	debug := r.logger.GetLevel() == log.DebugLevel
	if !isDataRelocation(relocType) || isPreserveAsIsRelocation(relocType) {
		if debug {
			r.logger.Debug(name+" skip", "index", index, "type", relocType.String(), "reason", "preserve_or_unsupported")
		}
		return nil
	}
	targetFileOffset, err := r.relocationTargetOffset(vaddr, sizeofPtr)
	if err != nil {
		return fmt.Errorf("failed to map %s target at idx %d: %w", name, index, err)
	}
	currentVal := cache.readUint64(targetFileOffset)
	fixedVal := compute(currentVal)
	if fixedVal != currentVal {
		if err := cache.writeUint64(targetFileOffset, fixedVal); err != nil {
			return fmt.Errorf("failed to write %s: %w", name, err)
		}
	}
	if debug {
		r.logger.Debug(name+" write", "index", index, "offset", targetFileOffset, "value", fixedVal, "type", relocType.String())
	}
	return nil
}

// relTable / relaTable pair a table's log name with its entries so every pass
// (target patching, TLSDESC second slots) iterates the canonical set.
type relTable struct {
	name string
	list []Elf64_Rel
}

type relaTable struct {
	name string
	list []Elf64_Rela
}

func (r *ElfReader) relTables() []relTable {
	return []relTable{{"rel", r.Rel}, {"jmprel", r.JmpRel}, {"android_rel", r.AndroidRel}}
}

func (r *ElfReader) relaTables() []relaTable {
	return []relaTable{{"rela", r.Rela}, {"jmprela", r.JmpRela}, {"android_rela", r.AndroidRela}}
}

// writeFixedRelocs patches REL, RELA, JMPREL(A), Android-packed, RELR, and
// TLSDESC second-word target slots using an in-memory segment cache.
func (r *ElfRebuilder) writeFixedRelocs() error {
	cache := newSegCache(r)

	for _, t := range r.relTables() {
		for i := range t.list {
			rel := &t.list[i]
			if err := r.patchRelocSlot(t.name, i, rel.Offset, rel.Type(), cache, func(cur uint64) uint64 {
				return r.computeRelValueWithSlot(rel, cur)
			}); err != nil {
				return err
			}
		}
	}
	for _, t := range r.relaTables() {
		for i := range t.list {
			rela := &t.list[i]
			if err := r.patchRelocSlot(t.name, i, rela.Offset, rela.Type(), cache, func(cur uint64) uint64 {
				return r.computeRelaValueWithSlot(rela, cur)
			}); err != nil {
				return err
			}
		}
	}

	if len(r.Relr) > 0 {
		relrCount, err := r.walkRelr(true, func(vaddr uint64) error {
			fileOffset, err := r.relocationTargetOffset(vaddr, sizeofPtr)
			if err != nil {
				return err
			}
			return r.patchNormalizedWord(fileOffset, "relr", cache)
		})
		if err != nil {
			return err
		}
		r.logger.Info("relr write", "entries", len(r.Relr), "patched_count", relrCount)
	}

	if err := r.patchTLSDESCSecondSlots(cache); err != nil {
		return err
	}
	if err := cache.flush(); err != nil {
		return err
	}

	r.logger.Info("relocs write", "count", len(r.Rel)+len(r.Rela)+len(r.JmpRel)+len(r.JmpRela)+len(r.AndroidRel)+len(r.AndroidRela))
	return nil
}

func (r *ElfRebuilder) patchNormalizedWord(fileOffset uint64, name string, cache *segCache) error {
	currentVal := cache.readUint64(fileOffset)
	newVal := r.normalizeLoadedAddressValue(currentVal)
	if newVal != currentVal {
		if err := cache.writeUint64(fileOffset, newVal); err != nil {
			return fmt.Errorf("failed to write %s: %w", name, err)
		}
	}
	return nil
}

func (r *ElfRebuilder) patchTLSDESCSecond(kind string, index int, vaddr uint64, cache *segCache) error {
	if vaddr > ^uint64(0)-sizeofPtr {
		return fmt.Errorf("tlsdesc second slot overflow at 0x%x", vaddr)
	}
	secondSlot, err := r.relocationTargetOffset(vaddr+sizeofPtr, sizeofPtr)
	if err != nil {
		return fmt.Errorf("failed to map %s tlsdesc second slot at idx %d: %w", kind, index, err)
	}
	if err := r.patchNormalizedWord(secondSlot, "tlsdesc", cache); err != nil {
		return err
	}
	if r.logger.GetLevel() == log.DebugLevel {
		r.logger.Debug("tlsdesc second write", "kind", kind, "index", index, "offset", secondSlot)
	}
	return nil
}

func (r *ElfRebuilder) patchTLSDESCSecondSlots(cache *segCache) error {
	for _, t := range r.relTables() {
		for i, rel := range t.list {
			if rel.Type() == R_AARCH64_TLSDESC || rel.Type() == R_AARCH64_AUTH_TLSDESC {
				if err := r.patchTLSDESCSecond(t.name, i, rel.Offset, cache); err != nil {
					return err
				}
			}
		}
	}
	for _, t := range r.relaTables() {
		for i, rela := range t.list {
			if rela.Type() == R_AARCH64_TLSDESC || rela.Type() == R_AARCH64_AUTH_TLSDESC {
				if err := r.patchTLSDESCSecond(t.name, i, rela.Offset, cache); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// writeRelocationTables writes normalized relocation metadata back to the output.
// The relocation target slots are fixed separately by writeFixedRelocs.
func (r *ElfRebuilder) writeRelocationTables() error {
	if r.relVaddr != 0 && len(r.Rel) > 0 {
		off, ok := r.vaddrToFileOffset(r.relVaddr)
		if !ok {
			return fmt.Errorf("DT_REL vaddr 0x%x not in any PT_LOAD", r.relVaddr)
		}
		if err := r.writeAtOffset(off, r.Rel); err != nil {
			return fmt.Errorf("failed to write DT_REL table: %w", err)
		}
		r.logger.Info("rel table write", "count", len(r.Rel))
	}

	if r.relaVaddr != 0 && len(r.Rela) > 0 {
		off, ok := r.vaddrToFileOffset(r.relaVaddr)
		if !ok {
			return fmt.Errorf("DT_RELA vaddr 0x%x not in any PT_LOAD", r.relaVaddr)
		}
		if err := r.writeAtOffset(off, r.Rela); err != nil {
			return fmt.Errorf("failed to write DT_RELA table: %w", err)
		}
		r.logger.Info("rela table write", "count", len(r.Rela))
	}

	if r.jmprelVaddr != 0 {
		jmpOff, jmpOk := r.vaddrToFileOffset(r.jmprelVaddr)
		switch {
		case len(r.JmpRel) > 0 && len(r.JmpRela) > 0:
			return fmt.Errorf("DT_JMPREL has both REL and RELA decoded tables")
		case len(r.JmpRel) > 0:
			if !jmpOk {
				return fmt.Errorf("DT_JMPREL vaddr 0x%x not in any PT_LOAD", r.jmprelVaddr)
			}
			if err := r.writeAtOffset(jmpOff, r.JmpRel); err != nil {
				return fmt.Errorf("failed to write DT_JMPREL REL table: %w", err)
			}
			r.logger.Info("jmprel table write", "count", len(r.JmpRel), "type", "rel")
		case len(r.JmpRela) > 0:
			if !jmpOk {
				return fmt.Errorf("DT_JMPREL vaddr 0x%x not in any PT_LOAD", r.jmprelVaddr)
			}
			if err := r.writeAtOffset(jmpOff, r.JmpRela); err != nil {
				return fmt.Errorf("failed to write DT_JMPREL RELA table: %w", err)
			}
			r.logger.Info("jmprel table write", "count", len(r.JmpRela), "type", "rela")
		}
	}

	if r.relrVaddr != 0 && len(r.Relr) > 0 {
		normalized := append([]uint64(nil), r.Relr...)
		for i, entry := range normalized {
			if (entry & 1) == 0 {
				if rebased, ok := r.normalizeLoadedAddress(entry); ok {
					normalized[i] = rebased
				}
			}
		}
		relrOff, relrOk := r.vaddrToFileOffset(r.relrVaddr)
		if !relrOk {
			return fmt.Errorf("DT_RELR vaddr 0x%x not in any PT_LOAD", r.relrVaddr)
		}
		if err := r.writeAtOffset(relrOff, normalized); err != nil {
			return fmt.Errorf("failed to write DT_RELR table: %w", err)
		}
		r.Relr = normalized
		r.logger.Info("relr table write", "count", len(r.Relr))
	}

	return nil
}

// residualExclusions lists virtual ranges whose contents have explicit
// semantics, even when their bits happen to look like runtime pointers.
func (r *ElfReader) residualExclusions() []interval {
	var ranges []interval
	add := func(start, size uint64) {
		if size != 0 && start+size >= start {
			ranges = append(ranges, interval{start, start + size})
		}
	}
	add(r.dynamicVaddr, r.dynamicSize)
	add(r.symtabVaddr, uint64(len(r.Symbols))*sizeofSym)
	add(r.relVaddr, r.relSize)
	add(r.relaVaddr, r.relaSize)
	add(r.jmprelVaddr, r.jmprelSize)
	add(r.androidRelVaddr, r.androidRelSize)
	add(r.androidRelaVaddr, r.androidRelaSize)
	add(r.relrVaddr, r.relrSize)
	protect := func(addr uint64, typ RelocationType, sym uint32) {
		if !isPreserveAsIsRelocation(typ) {
			return
		}
		size := uint64(sizeofPtr)
		if typ == R_AARCH64_COPY && int(sym) < len(r.Symbols) && r.Symbols[sym].Size != 0 {
			size = r.Symbols[sym].Size
		}
		add(addr, size)
	}
	for _, t := range r.relTables() {
		for _, rel := range t.list {
			protect(rel.Offset, rel.Type(), rel.Sym())
		}
	}
	for _, t := range r.relaTables() {
		for _, rel := range t.list {
			protect(rel.Offset, rel.Type(), rel.Sym())
		}
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	return ranges
}

// Advance through sorted ranges as the scan visits successive words.
// Even a partial overlap (e.g. a short COPY) protects the entire word.
func skipResidualWord(ranges *[]interval, addr uint64) bool {
	for len(*ranges) > 0 && (*ranges)[0].end <= addr {
		*ranges = (*ranges)[1:]
	}
	return len(*ranges) > 0 && (*ranges)[0].start < addr+sizeofPtr
}

// patchResidualBasePointers scans writable PT_LOAD segments (including
// RAM-dumped .bss) for leftover in-module base+offset pointers and normalizes
// them in memory, preserving all other RAM values verbatim.
func (r *ElfRebuilder) patchResidualBasePointers() error {
	if r.BaseAddr == 0 || r.TotalSize == 0 {
		return nil
	}

	debug := r.logger.GetLevel() == log.DebugLevel
	excluded := r.residualExclusions()
	patchedCount := 0
	for _, phdr := range r.Phdrs {
		// Only writable data segments are safe to scan. Read-only PT_LOAD ranges
		// commonly contain metadata tables where pointer-like words are structure
		// fields, not residual data pointers.
		if phdr.Type != PT_LOAD || (phdr.Flags&PF_W) == 0 || phdr.Filesz < sizeofPtr {
			continue
		}

		buf := make([]byte, phdr.Filesz)
		n, err := r.OutFile.ReadAt(buf, int64(phdr.Offset))
		if err != nil && err != io.EOF {
			r.logger.Warn("residual scan", "reason", "read failed", "offset", phdr.Offset, "error", err)
			continue
		}
		buf = buf[:n]

		alignedStart := AlignUp(phdr.Offset, sizeofPtr) - phdr.Offset
		dirty := false
		remaining := excluded
		for rel := alignedStart; rel+sizeofPtr <= uint64(len(buf)); rel += sizeofPtr {
			absOff := phdr.Offset + rel
			if skipResidualWord(&remaining, phdr.Vaddr+rel) {
				continue
			}

			val := binary.LittleEndian.Uint64(buf[rel:])
			rebased, ok := r.normalizeLoadedAddress(val)
			if !ok {
				continue
			}

			binary.LittleEndian.PutUint64(buf[rel:], rebased)
			dirty = true
			patchedCount++
			if debug {
				symbName := ""
				if symb := r.findSymbolForAddr(rebased); symb != nil {
					symbName = r.readStrtabString(symb.Name)
				}
				r.logger.Debug("residual patch", "offset", absOff, "from", val, "to", rebased, "symbol", symbName)
			}
		}

		if dirty {
			if _, err := r.OutFile.WriteAt(buf, int64(phdr.Offset)); err != nil {
				r.logger.Warn("residual patch", "reason", "failed to flush segment", "offset", phdr.Offset, "error", err)
			}
		}
	}

	r.logger.Info("residual scan", "patched_count", patchedCount)
	return nil
}

func (r *ElfRebuilder) findSymbolForAddr(v uint64) *Elf64_Sym {
	for i, sym := range r.Symbols {
		if sym.Value == 0 {
			continue
		}
		if v == sym.Value || (sym.Size != 0 && v > sym.Value && v < sym.Value+sym.Size) {
			return &r.Symbols[i]
		}
	}
	return nil
}
