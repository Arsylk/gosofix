package sofixer

import (
	"bytes"
	"encoding/binary"
	"io"
)

// noteRegion records one PT_NOTE (or deduplicated PT_GNU_PROPERTY) segment.
type noteRegion struct {
	vaddr uint64
	size  uint64
	align uint64
	name  string
}

// detectPltSection locates the AArch64 .plt section in executable PT_LOAD
// segments by matching the PLT stub sequence against DT_JMPREL JUMP_SLOT
// target addresses. Supports standard 16-byte stubs, BTI stubs (16B or 24B),
// and PAC / BTI+PAC stubs, with or without a 32-byte PLT0 resolver header.
func (r *ElfReader) detectPltSection() {
	slots := r.jumpSlotTargets()
	if len(slots) == 0 {
		return
	}

	info, err := r.File.Stat()
	if err != nil {
		return
	}
	fileSize := uint64(info.Size())

	for _, phdr := range r.Phdrs {
		if phdr.Type != PT_LOAD || (phdr.Flags&PF_X) == 0 || phdr.Memsz < 16 {
			continue
		}
		if phdr.Offset >= fileSize {
			continue
		}
		readLen := min(phdr.Memsz, fileSize-phdr.Offset)
		if readLen < 16 {
			continue
		}

		buf := make([]byte, readLen)
		n, err := r.File.ReadAt(buf, int64(phdr.Offset))
		if err != nil && err != io.EOF {
			continue
		}
		buf = buf[:n]

		if vaddr, size, entSize, ok := scanAArch64Plt(buf, phdr.Vaddr, slots, r.pltGotVaddr); ok {
			r.pltVaddr = vaddr
			r.pltSize = size
			r.pltEntSize = entSize
			r.logger.Debug("plt detect", "vaddr", vaddr, "size", size, "entry_size", entSize, "entries", len(slots))
			return
		}
	}
}

func (r *ElfReader) jumpSlotTargets() []uint64 {
	var slots []uint64
	for _, rela := range r.JmpRela {
		if rela.Type() == R_AARCH64_JUMP_SLOT {
			slots = append(slots, rela.Offset)
		}
	}
	for _, rel := range r.JmpRel {
		if rel.Type() == R_AARCH64_JUMP_SLOT {
			slots = append(slots, rel.Offset)
		}
	}
	return slots
}

// decodeAdrpX16 checks whether insn is `adrp x16, #page` and returns the
// resolved 4 KiB page address relative to pc.
func decodeAdrpX16(pc uint64, insn uint32) (uint64, bool) {
	if (insn & 0x9f00001f) != 0x90000010 {
		return 0, false
	}
	immlo := uint64((insn >> 29) & 0x3)
	immhi := uint64((insn >> 5) & 0x7ffff)
	imm21 := (immhi << 2) | immlo
	if (imm21 & (1 << 20)) != 0 {
		imm21 |= ^uint64((1 << 21) - 1)
	}
	return (pc &^ 0xfff) + (imm21 << 12), true
}

// matchPltEntry checks whether buf[off:] begins an AArch64 PLT stub targeting
// wantSlot and returns (true, minLen) where minLen is the byte length of the
// matched instruction sequence (16, 20, or 24).
func matchPltEntry(buf []byte, off int, baseVaddr, wantSlot uint64) (bool, int) {
	if off < 0 || off+16 > len(buf) {
		return false, 0
	}
	pos := off
	insn := binary.LittleEndian.Uint32(buf[pos:])
	hasBTI := false
	if insn == 0xd503245f { // bti c
		hasBTI = true
		pos += 4
		if pos+12 > len(buf) {
			return false, 0
		}
		insn = binary.LittleEndian.Uint32(buf[pos:])
	}

	pc := baseVaddr + uint64(pos)
	page, ok := decodeAdrpX16(pc, insn)
	if !ok || page != (wantSlot&^0xfff) {
		return false, 0
	}

	// ldr x17, [x16, #imm12*8]
	ldr := binary.LittleEndian.Uint32(buf[pos+4:])
	if (ldr & 0xffc003ff) != 0xf9400211 {
		return false, 0
	}
	ldrOff := uint64((ldr>>10)&0xfff) << 3
	if page+ldrOff != wantSlot {
		return false, 0
	}

	nextPos := pos + 8
	if nextPos+4 > len(buf) {
		return false, 0
	}
	w := binary.LittleEndian.Uint32(buf[nextPos:])
	// Optional `add x16, x16, #lo12` (present on lazy-bind/standard stubs,
	// may be omitted on 16-byte BTI `-z now` stubs).
	if (w & 0xffc003ff) == 0x91000210 {
		addOff := uint64((w >> 10) & 0xfff)
		if addOff != (wantSlot & 0xfff) {
			return false, 0
		}
		nextPos += 4
		if nextPos+4 > len(buf) {
			return false, 0
		}
		w = binary.LittleEndian.Uint32(buf[nextPos:])
	} else if !hasBTI {
		// Standard non-BTI PLT stubs always include `add x16, x16, #lo12`.
		return false, 0
	}

	// Branch: `br x17`, `braa x17, x16`, or `autia1716; br x17`.
	switch w {
	case 0xd61f0220, 0xd71f0a30: // br x17 / braa x17, x16
		return true, (nextPos + 4) - off
	case 0xd503219f: // autia1716
		if nextPos+8 <= len(buf) && binary.LittleEndian.Uint32(buf[nextPos+4:]) == 0xd61f0220 {
			return true, (nextPos + 8) - off
		}
	}
	return false, 0
}

// matchPlt0 checks whether buf[off:off+32] is a standard or BTI AArch64 PLT0
// resolver stub targeting wantSlot (typically DT_PLTGOT + 16).
func matchPlt0(buf []byte, off int, baseVaddr, wantSlot uint64) bool {
	if off < 0 || off+32 > len(buf) {
		return false
	}
	pos := off
	w0 := binary.LittleEndian.Uint32(buf[pos:])
	if w0 == 0xd503245f { // bti c
		pos += 4
		w0 = binary.LittleEndian.Uint32(buf[pos:])
	}
	if w0 != 0xa9bf7bf0 { // stp x16, x30, [sp, #-16]!
		return false
	}
	ok, _ := matchPltEntry(buf, pos+4, baseVaddr, wantSlot)
	return ok
}

func scanAArch64Plt(buf []byte, segVaddr uint64, slots []uint64, pltGotVaddr uint64) (uint64, uint64, uint64, bool) {
	firstSlot := slots[0]
	for off := 0; off+16 <= len(buf); off += 4 {
		ok, minLen := matchPltEntry(buf, off, segVaddr, firstSlot)
		if !ok {
			continue
		}

		// Determine candidate entry strides (16 or 24 bytes).
		var strides []int
		if minLen <= 16 {
			strides = []int{16, 24}
		} else {
			strides = []int{24}
		}

		for _, stride := range strides {
			if off+len(slots)*stride > len(buf) {
				continue
			}
			allMatch := true
			for k := 1; k < len(slots); k++ {
				m, mLen := matchPltEntry(buf, off+k*stride, segVaddr, slots[k])
				if !m || mLen > stride {
					allMatch = false
					break
				}
			}
			if !allMatch {
				continue
			}

			// Check for a 32-byte PLT0 header immediately preceding entry 0.
			pltStartOff := off
			var plt0Target uint64
			if pltGotVaddr != 0 {
				plt0Target = pltGotVaddr + 2*sizeofPtr
			} else if firstSlot >= sizeofPtr {
				plt0Target = firstSlot - sizeofPtr
			}
			if plt0Target != 0 && matchPlt0(buf, off-32, segVaddr, plt0Target) {
				pltStartOff = off - 32
			}
			pltEndOff := off + len(slots)*stride
			return segVaddr + uint64(pltStartOff), uint64(pltEndOff - pltStartOff), uint64(stride), true
		}
	}
	return 0, 0, 0, false
}

// DWARF EH pointer encoding constants (LSB Core §10.5).
const (
	dwEhPeOmit    = 0xff
	dwEhPeAbsptr  = 0x00
	dwEhPeUleb128 = 0x01
	dwEhPeUdata2  = 0x02
	dwEhPeUdata4  = 0x03
	dwEhPeUdata8  = 0x04
	dwEhPeSleb128 = 0x09
	dwEhPeSdata2  = 0x0a
	dwEhPeSdata4  = 0x0b
	dwEhPeSdata8  = 0x0c

	dwEhPePcrel    = 0x10
	dwEhPeDatarel  = 0x30
	dwEhPeIndirect = 0x80
)

// decodeEhPointer decodes a single DWARF .eh_frame_hdr encoded pointer from
// buf at fieldVaddr (relative to hdrVaddr for DW_EH_PE_datarel), returning
// (value, bytesConsumed, ok).
func (r *ElfReader) decodeEhPointer(enc byte, buf []byte, fieldVaddr, hdrVaddr uint64) (uint64, int, bool) {
	if enc == dwEhPeOmit {
		return 0, 0, false
	}

	var raw uint64
	var consumed int
	var signed bool
	switch enc & 0x0f {
	case dwEhPeAbsptr, dwEhPeUdata8:
		if len(buf) < 8 {
			return 0, 0, false
		}
		raw = binary.LittleEndian.Uint64(buf[:8])
		consumed = 8
	case dwEhPeUdata2:
		if len(buf) < 2 {
			return 0, 0, false
		}
		raw = uint64(binary.LittleEndian.Uint16(buf[:2]))
		consumed = 2
	case dwEhPeUdata4:
		if len(buf) < 4 {
			return 0, 0, false
		}
		raw = uint64(binary.LittleEndian.Uint32(buf[:4]))
		consumed = 4
	case dwEhPeSdata2:
		if len(buf) < 2 {
			return 0, 0, false
		}
		raw = uint64(int64(int16(binary.LittleEndian.Uint16(buf[:2]))))
		consumed = 2
		signed = true
	case dwEhPeSdata4:
		if len(buf) < 4 {
			return 0, 0, false
		}
		raw = uint64(int64(int32(binary.LittleEndian.Uint32(buf[:4]))))
		consumed = 4
		signed = true
	case dwEhPeSdata8:
		if len(buf) < 8 {
			return 0, 0, false
		}
		raw = binary.LittleEndian.Uint64(buf[:8])
		consumed = 8
		signed = true
	case dwEhPeUleb128:
		v, n, ok := decodeULEB128Checked(buf)
		if !ok {
			return 0, 0, false
		}
		raw = v
		consumed = n
	case dwEhPeSleb128:
		v, n, ok := decodeSLEB128Checked(buf)
		if !ok {
			return 0, 0, false
		}
		raw = uint64(v)
		consumed = n
		signed = true
	default:
		return 0, 0, false
	}

	var addr uint64
	switch enc & 0x70 {
	case dwEhPeAbsptr:
		addr = r.normalizeLoadedAddressValue(raw)
	case dwEhPePcrel:
		if signed {
			addr = uint64(int64(fieldVaddr) + int64(raw))
		} else {
			addr = fieldVaddr + raw
		}
	case dwEhPeDatarel:
		if signed {
			addr = uint64(int64(hdrVaddr) + int64(raw))
		} else {
			addr = hdrVaddr + raw
		}
	default:
		return 0, 0, false
	}

	if (enc & dwEhPeIndirect) != 0 {
		off, ok := r.vaddrToFileOffset(addr)
		if !ok {
			return 0, 0, false
		}
		var ptrBuf [8]byte
		if _, err := r.File.ReadAt(ptrBuf[:], int64(off)); err != nil {
			return 0, 0, false
		}
		addr = r.normalizeLoadedAddressValue(binary.LittleEndian.Uint64(ptrBuf[:]))
	}
	return addr, consumed, true
}

// detectEhFrameSection decodes .eh_frame_hdr to find the .eh_frame start
// address and walks its DWARF CIE/FDE records (validating CIE back-pointers)
// to determine the exact size, handling both zero-terminated (LLD) and
// non-zero-terminated (Gold/BFD) .eh_frame tables.
func (r *ElfReader) detectEhFrameSection() {
	if r.ehFrameHdrVaddr == 0 || r.ehFrameHdrSize < 8 {
		return
	}
	hdrOff, ok := r.vaddrToFileOffset(r.ehFrameHdrVaddr)
	if !ok {
		return
	}
	hdrLen := min(r.ehFrameHdrSize, 32)
	hdr := make([]byte, hdrLen)
	if n, err := r.File.ReadAt(hdr, int64(hdrOff)); (err != nil && err != io.EOF) || n < 8 {
		return
	}
	if hdr[0] != 1 { // .eh_frame_hdr version must be 1
		return
	}

	ehStart, ptrBytes, ok := r.decodeEhPointer(hdr[1], hdr[4:], r.ehFrameHdrVaddr+4, r.ehFrameHdrVaddr)
	if !ok {
		return
	}
	var expectedFDEs uint64
	hasFDECount := false
	if hdr[2] != dwEhPeOmit && 4+ptrBytes < len(hdr) {
		if cnt, _, cntOk := r.decodeEhPointer(hdr[2], hdr[4+ptrBytes:], r.ehFrameHdrVaddr+4+uint64(ptrBytes), r.ehFrameHdrVaddr); cntOk {
			expectedFDEs = cnt
			hasFDECount = true
		}
	}

	// Find enclosing PT_LOAD segment.
	seg, ok := findLoadSegment(r.Phdrs, ehStart, 0)
	if !ok {
		return
	}

	info, err := r.File.Stat()
	if err != nil {
		return
	}
	fileSize := uint64(info.Size())
	fileOff := seg.Offset + (ehStart - seg.Vaddr)
	if fileOff+4 > fileSize {
		return
	}
	maxLen := min(seg.Vaddr+seg.Memsz-ehStart, fileSize-fileOff)

	buf := make([]byte, maxLen)
	n, err := r.File.ReadAt(buf, int64(fileOff))
	if err != nil && err != io.EOF {
		return
	}
	buf = buf[:n]

	cieOffsets := make(map[uint64]struct{})
	var pos uint64
	var records, fdes uint64
	for pos+4 <= uint64(len(buf)) {
		recLen := binary.LittleEndian.Uint32(buf[pos:])
		if recLen == 0 {
			pos += 4
			break
		}
		var headerSize, bodySize uint64
		if recLen == 0xffffffff {
			if pos+12 > uint64(len(buf)) {
				break
			}
			headerSize = 12
			bodySize = binary.LittleEndian.Uint64(buf[pos+4:])
		} else {
			headerSize = 4
			bodySize = uint64(recLen)
		}
		if bodySize < 4 || bodySize > uint64(len(buf))-pos-headerSize {
			break
		}

		// In .eh_frame, CIE has cie_id == 0; FDE has cie_id == backward offset
		// from the cie_id field itself (pos + headerSize) to its owning CIE.
		cieFieldOff := pos + headerSize
		cieID := uint64(binary.LittleEndian.Uint32(buf[cieFieldOff:]))
		if cieID == 0 {
			cieOffsets[pos] = struct{}{}
		} else {
			if cieID > cieFieldOff {
				break
			}
			if _, validCIE := cieOffsets[cieFieldOff-cieID]; !validCIE {
				break
			}
			fdes++
		}

		pos += headerSize + bodySize
		records++
	}

	if records == 0 || pos == 0 {
		return
	}
	// If .eh_frame_hdr advertised an FDE count and we stopped well short of it
	// without seeing any valid FDEs, reject as corrupt.
	if hasFDECount && expectedFDEs > 0 && fdes < expectedFDEs {
		return
	}

	r.ehFrameVaddr = ehStart
	r.ehFrameSize = pos
	r.logger.Debug("eh_frame detect", "vaddr", ehStart, "size", pos, "records", records, "fdes", fdes)
}

// resolveNoteName inspects a PT_NOTE segment and returns a specific standard
// section name when the segment contains a single unambiguous note record, or
// ".note" when multiple notes are concatenated or unrecognized.
func (r *ElfReader) resolveNoteName(vaddr, size, align uint64) string {
	if size < 12 {
		return ".note"
	}
	off, ok := r.vaddrToFileOffset(vaddr)
	if !ok {
		return ".note"
	}
	readLen := min(size, 256)
	buf := make([]byte, readLen)
	n, err := r.File.ReadAt(buf, int64(off))
	if (err != nil && err != io.EOF) || n < 12 {
		return ".note"
	}
	buf = buf[:n]

	noteAlign := uint64(4)
	if align == 8 {
		noteAlign = 8
	}
	namesz := uint64(binary.LittleEndian.Uint32(buf[0:4]))
	descsz := uint64(binary.LittleEndian.Uint32(buf[4:8]))
	ntype := binary.LittleEndian.Uint32(buf[8:12])
	if namesz == 0 || 12+namesz > uint64(len(buf)) {
		return ".note"
	}

	// Only claim a specific section identity if this single note covers the whole PT_NOTE.
	recSize := 12 + AlignUp(namesz, noteAlign) + AlignUp(descsz, noteAlign)
	if recSize != size && (12+AlignUp(namesz, 4)+AlignUp(descsz, 4)) != size {
		return ".note"
	}

	owner := string(bytes.TrimRight(buf[12:12+namesz], "\x00"))
	switch {
	case owner == "GNU" && ntype == 3: // NT_GNU_BUILD_ID
		return ".note.gnu.build-id"
	case owner == "GNU" && ntype == 5: // NT_GNU_PROPERTY_TYPE_0
		return ".note.gnu.property"
	case owner == "Android" && ntype == 1: // NT_ANDROID_IDENT
		return ".note.android.ident"
	default:
		return ".note"
	}
}

// calculateGotBounds derives .got.plt and .got section bounds from relocations
// without letting .got cross adjacent metadata sections (.dynamic, .got.plt,
// init/fini arrays) and expands .got across contiguous RELATIVE/RELR GOT slots.
func (r *ElfReader) calculateGotBounds() {
	inSameLoad := func(start, end uint64) bool {
		if end <= start {
			return false
		}
		_, ok := findLoadSegment(r.Phdrs, start, end-start)
		return ok
	}

	// Known barriers that neither .got.plt nor .got may cross.
	var barriers []interval
	addBarrier := func(start, size uint64) {
		if start != 0 && size != 0 {
			barriers = append(barriers, interval{start, start + size})
		}
	}
	addBarrier(r.dynamicVaddr, r.dynamicSize)
	addBarrier(r.initArrayVaddr, r.initArraySize)
	addBarrier(r.finiArrayVaddr, r.finiArraySize)
	addBarrier(r.preinitArrayVaddr, r.preinitArraySize)

	crossesBarrier := func(start, end uint64) bool {
		for _, b := range barriers {
			if start < b.end && end > b.start {
				return true
			}
		}
		return false
	}

	// 1. Calculate .got.plt first from DT_PLTGOT + actual JUMP_SLOT targets.
	if r.pltGotVaddr != 0 {
		const pltGotReservedSlots = 3
		maxPltGotEnd := uint64(0)
		foundJumpSlot := false
		for _, slot := range r.jumpSlotTargets() {
			if slot < r.pltGotVaddr || !inSameLoad(r.pltGotVaddr, slot+sizeofPtr) {
				continue
			}
			if crossesBarrier(r.pltGotVaddr, slot+sizeofPtr) {
				continue
			}
			if slot+sizeofPtr > maxPltGotEnd {
				maxPltGotEnd = slot + sizeofPtr
			}
			foundJumpSlot = true
		}
		if foundJumpSlot {
			minReservedEnd := r.pltGotVaddr + pltGotReservedSlots*sizeofPtr
			if maxPltGotEnd < minReservedEnd && inSameLoad(r.pltGotVaddr, minReservedEnd) && !crossesBarrier(r.pltGotVaddr, minReservedEnd) {
				maxPltGotEnd = minReservedEnd
			}
			r.pltGotSize = maxPltGotEnd - r.pltGotVaddr
			r.logger.Debug("gotplt calc", "start", r.pltGotVaddr, "size", r.pltGotSize)
		} else if r.jmprelSize > 0 && r.jmprelEntrySize > 0 {
			count := r.jmprelSize / r.jmprelEntrySize
			candSize := (count + pltGotReservedSlots) * sizeofPtr
			if inSameLoad(r.pltGotVaddr, r.pltGotVaddr+candSize) && !crossesBarrier(r.pltGotVaddr, r.pltGotVaddr+candSize) {
				r.pltGotSize = candSize
				r.logger.Debug("gotplt calc", "start", r.pltGotVaddr, "size", r.pltGotSize)
			}
		}
	}

	// Add .got.plt itself as a barrier so .got never overlaps it.
	addBarrier(r.pltGotVaddr, r.pltGotSize)

	// 2. Collect GOT-specific relocations (GLOB_DAT, TLSDESC, TLS_*) outside barriers.
	var gotSlots []interval
	considerGot := func(ttype uint32, offset uint64) {
		var width uint64
		switch RelocationType(ttype) {
		case R_AARCH64_GLOB_DAT, R_AARCH64_AUTH_GLOB_DAT,
			R_AARCH64_TLS_TPREL, R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL:
			width = sizeofPtr
		case R_AARCH64_TLSDESC, R_AARCH64_AUTH_TLSDESC:
			width = 2 * sizeofPtr
		default:
			return
		}
		if offset == 0 || crossesBarrier(offset, offset+width) {
			return
		}
		gotSlots = append(gotSlots, interval{offset, offset + width})
	}
	for _, t := range [][]Elf64_Rela{r.Rela, r.AndroidRela, r.JmpRela} {
		for _, rela := range t {
			considerGot(uint32(rela.Info), rela.Offset)
		}
	}
	for _, t := range [][]Elf64_Rel{r.Rel, r.AndroidRel, r.JmpRel} {
		for _, rel := range t {
			considerGot(uint32(rel.Info), rel.Offset)
		}
	}

	if len(gotSlots) == 0 {
		return
	}

	minGot := gotSlots[0].start
	maxGotEnd := gotSlots[0].end
	for _, s := range gotSlots[1:] {
		candMin := min(minGot, s.start)
		candMax := max(maxGotEnd, s.end)
		if inSameLoad(candMin, candMax) && !crossesBarrier(candMin, candMax) {
			minGot = candMin
			maxGotEnd = candMax
		}
	}

	// 3. Greedily absorb immediately adjacent 8-byte RELATIVE / RELR slots into .got
	// (stopped by the first gap, segment boundary, or metadata barrier).
	relSet := make(map[uint64]struct{})
	for _, t := range [][]Elf64_Rela{r.Rela, r.AndroidRela} {
		for _, rela := range t {
			if rela.Type() == R_AARCH64_RELATIVE || rela.Type() == R_AARCH64_AUTH_RELATIVE {
				relSet[rela.Offset] = struct{}{}
			}
		}
	}
	for _, t := range [][]Elf64_Rel{r.Rel, r.AndroidRel} {
		for _, rel := range t {
			if rel.Type() == R_AARCH64_RELATIVE || rel.Type() == R_AARCH64_AUTH_RELATIVE {
				relSet[rel.Offset] = struct{}{}
			}
		}
	}
	if len(r.Relr) > 0 {
		_, _ = r.walkRelr(false, func(vaddr uint64) error {
			relSet[vaddr] = struct{}{}
			return nil
		})
	}

	for minGot >= sizeofPtr {
		prev := minGot - sizeofPtr
		if _, ok := relSet[prev]; !ok || !inSameLoad(prev, maxGotEnd) || crossesBarrier(prev, maxGotEnd) {
			break
		}
		minGot = prev
	}
	for {
		next := maxGotEnd
		if _, ok := relSet[next]; !ok || !inSameLoad(minGot, next+sizeofPtr) || crossesBarrier(minGot, next+sizeofPtr) {
			break
		}
		maxGotEnd = next + sizeofPtr
	}

	r.gotVaddr = minGot
	r.gotSize = maxGotEnd - minGot
	r.logger.Debug("got calc", "start", r.gotVaddr, "size", r.gotSize)
}
