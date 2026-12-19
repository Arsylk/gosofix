package sofixer

import "fmt"

const (
	packedRelocMaxDecoded = 10_000_000

	packedGroupedByInfo        int64 = 1 // RELOCATION_GROUPED_BY_INFO_FLAG
	packedGroupedByOffsetDelta int64 = 2 // RELOCATION_GROUPED_BY_OFFSET_DELTA_FLAG
	packedGroupedByAddend      int64 = 4 // RELOCATION_GROUPED_BY_ADDEND_FLAG
	packedGroupHasAddend       int64 = 8 // RELOCATION_GROUP_HAS_ADDEND_FLAG
	packedGroupFlagMask              = packedGroupedByInfo | packedGroupedByOffsetDelta | packedGroupedByAddend | packedGroupHasAddend
)

func validatePackedGroupFlags(name string, flags int64) error {
	if flags < 0 || flags&^packedGroupFlagMask != 0 {
		return fmt.Errorf("%s:bad_group_flags flags=0x%x", name, flags)
	}
	return nil
}

func checkedInt64Add(name string, a int64, b int64) (int64, error) {
	const maxInt64 = int64(^uint64(0) >> 1)
	const minInt64 = -maxInt64 - 1
	if (b > 0 && a > maxInt64-b) || (b < 0 && a < minInt64-b) {
		return 0, fmt.Errorf("%s:overflow lhs=%d rhs=%d", name, a, b)
	}
	return a + b, nil
}

// slebCursor reads a sequence of SLEB128 values from a packed relocation blob,
// tracking position and producing consistent bad_sleb errors.
type slebCursor struct {
	buf  []byte
	pos  int
	name string
}

func (c *slebCursor) read(field string) (int64, error) {
	v, n, ok := decodeSLEB128Checked(c.buf[c.pos:])
	if !ok {
		return 0, fmt.Errorf("%s:%s:bad_sleb pos=%d remaining=%d", c.name, field, c.pos, len(c.buf)-c.pos)
	}
	c.pos += n
	return v, nil
}

// walkRelr expands a DT_RELR / DT_ANDROID_RELR table into module-relative
// target virtual addresses, invoking visit for each covered slot.
func (r *ElfReader) walkRelr(warn bool, visit func(vaddr uint64) error) (int, error) {
	const relrBitmapSlots = 63 // bits per RELR word minus the flag bit
	var where uint64
	var count int
	haveAnchor := false

	for _, entry := range r.Relr {
		if (entry & 1) == 0 {
			where = r.normalizeLoadedAddressValue(entry)
			if where == 0 {
				if warn {
					r.logger.Warn("relr skip", "reason", "zero_anchor", "raw_entry", entry)
				}
				where += sizeofPtr
				haveAnchor = false
				continue
			}
			if err := visit(where); err != nil {
				return count, err
			}
			count++
			if where > ^uint64(0)-sizeofPtr {
				return count, fmt.Errorf("relr anchor overflow at 0x%x", where)
			}
			where += sizeofPtr
			haveAnchor = true
		} else {
			if !haveAnchor {
				if warn {
					r.logger.Warn("relr skip", "reason", "bitmap_without_anchor", "raw_entry", entry)
				}
				continue
			}
			for i := range relrBitmapSlots {
				if (entry & (1 << (i + 1))) != 0 {
					delta := uint64(i) * sizeofPtr
					if where > ^uint64(0)-delta {
						return count, fmt.Errorf("relr bitmap address overflow at 0x%x + 0x%x", where, delta)
					}
					if err := visit(where + delta); err != nil {
						return count, err
					}
					count++
				}
			}
			step := uint64(relrBitmapSlots) * sizeofPtr
			if where > ^uint64(0)-step {
				haveAnchor = false
			} else {
				where += step
			}
		}
	}
	return count, nil
}

// decodePackedRela decodes APS2/APA1 packed relocations (DT_ANDROID_RELA) into Elf64_Rela entries.
// APS2 matches bionic's packed_reloc_iterator: offsets and RELA addends are cumulative state.
func (r *ElfReader) decodePackedRela(fileOffset uint64, size uint64) ([]Elf64_Rela, error) {
	buf, err := r.readBoundedBlob(fileOffset, size, "android_rela")
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, fmt.Errorf("android_rela:too_short size=%d", len(buf))
	}
	magic := string(buf[:4])
	if magic != "APS2" && magic != "APA1" {
		return nil, fmt.Errorf("android_rela:bad_magic got=%q", magic)
	}

	if magic == "APA1" {
		return r.decodeAPA1Rela(buf)
	}

	var result []Elf64_Rela
	err = r.decodeAPS2Groups(buf, "android_rela", true, func(offset, info uint64, addend int64) error {
		result = append(result, Elf64_Rela{Offset: offset, Info: info, Addend: addend})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// decodeAPA1Rela decodes the APA1 (offset-delta / addend-delta pair) RELA stream.
func (r *ElfReader) decodeAPA1Rela(buf []byte) ([]Elf64_Rela, error) {
	c := &slebCursor{buf: buf, pos: 4, name: "android_rela"}
	pairs, err := c.read("pairs")
	if err != nil {
		return nil, err
	}
	if pairs < 0 || pairs > packedRelocMaxDecoded {
		return nil, fmt.Errorf("android_rela:bad_pairs pairs=%d", pairs)
	}
	var result []Elf64_Rela
	var offset, addend int64
	for range pairs {
		odelta, err := c.read("offset_delta")
		if err != nil {
			return nil, err
		}
		adelta, err := c.read("addend_delta")
		if err != nil {
			return nil, err
		}
		if offset, err = checkedInt64Add("android_rela:offset", offset, odelta); err != nil {
			return nil, err
		}
		if addend, err = checkedInt64Add("android_rela:addend", addend, adelta); err != nil {
			return nil, err
		}
		normOffset, err := r.normalizePackedRelocOffset(offset, "android_rela")
		if err != nil {
			return nil, err
		}
		result = append(result, Elf64_Rela{Offset: normOffset, Info: uint64(R_AARCH64_RELATIVE), Addend: addend})
	}
	return result, nil
}

// decodePackedRel decodes APS2/APR1 packed relocations (DT_ANDROID_REL) into Elf64_Rel entries.
func (r *ElfReader) decodePackedRel(fileOffset uint64, size uint64) ([]Elf64_Rel, error) {
	buf, err := r.readBoundedBlob(fileOffset, size, "android_rel")
	if err != nil {
		return nil, err
	}
	if len(buf) < 4 {
		return nil, fmt.Errorf("android_rel:too_short size=%d", len(buf))
	}
	magic := string(buf[:4])
	if magic != "APS2" && magic != "APR1" {
		return nil, fmt.Errorf("android_rel:bad_magic got=%q", magic)
	}

	if magic == "APR1" {
		return r.decodeAPR1Rel(buf)
	}

	var result []Elf64_Rel
	err = r.decodeAPS2Groups(buf, "android_rel", false, func(offset, info uint64, _ int64) error {
		result = append(result, Elf64_Rel{Offset: offset, Info: info})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// decodeAPR1Rel decodes the APR1 (run-length count / delta pair) REL stream.
func (r *ElfReader) decodeAPR1Rel(buf []byte) ([]Elf64_Rel, error) {
	c := &slebCursor{buf: buf, pos: 4, name: "android_rel"}
	pairs, err := c.read("pairs")
	if err != nil {
		return nil, err
	}
	if pairs < 0 || pairs > packedRelocMaxDecoded {
		return nil, fmt.Errorf("android_rel:bad_pairs pairs=%d", pairs)
	}
	addr, err := c.read("initial_offset")
	if err != nil {
		return nil, err
	}

	var result []Elf64_Rel
	appendRel := func(offset int64) error {
		normOffset, err := r.normalizePackedRelocOffset(offset, "android_rel")
		if err != nil {
			return err
		}
		result = append(result, Elf64_Rel{Offset: normOffset, Info: uint64(R_AARCH64_RELATIVE)})
		return nil
	}
	if err := appendRel(addr); err != nil {
		return nil, err
	}
	for range pairs {
		count, err := c.read("pair_count")
		if err != nil {
			return nil, err
		}
		delta, err := c.read("pair_delta")
		if err != nil {
			return nil, err
		}
		if count < 0 || count > packedRelocMaxDecoded || int64(len(result))+count > packedRelocMaxDecoded {
			return nil, fmt.Errorf("android_rel:bad_pair_count count=%d", count)
		}
		for range count {
			if addr, err = checkedInt64Add("android_rel:offset", addr, delta); err != nil {
				return nil, err
			}
			if err := appendRel(addr); err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}

// decodeAPS2Groups decodes the APS2 grouped relocation stream shared by the REL
// and RELA packed decoders. When allowAddend is false any addend group flag is
// rejected (REL relocations carry no addend). Each decoded entry is passed to
// emit with its offset already normalized to a module-relative vaddr.
func (r *ElfReader) decodeAPS2Groups(buf []byte, name string, allowAddend bool, emit func(offset, info uint64, addend int64) error) error {
	c := &slebCursor{buf: buf, pos: 4, name: name}

	relocCount, err := c.read("reloc_count")
	if err != nil {
		return err
	}
	if relocCount < 0 || relocCount > packedRelocMaxDecoded {
		return fmt.Errorf("%s:bad_count count=%d", name, relocCount)
	}
	offset, err := c.read("initial_offset")
	if err != nil {
		return err
	}
	var addend int64
	var emitted int64

	for emitted < relocCount {
		groupSize, err := c.read("group_size")
		if err != nil {
			return err
		}
		groupFlags, err := c.read("group_flags")
		if err != nil {
			return err
		}
		if err := validatePackedGroupFlags(name, groupFlags); err != nil {
			return err
		}
		if groupSize <= 0 {
			return fmt.Errorf("%s:bad_group_size size=%d", name, groupSize)
		}
		if groupSize > relocCount-emitted {
			return fmt.Errorf("%s:group_overflow size=%d remaining=%d", name, groupSize, relocCount-emitted)
		}
		if !allowAddend && (groupFlags&(packedGroupedByAddend|packedGroupHasAddend)) != 0 {
			return fmt.Errorf("%s:unexpected_addend flags=0x%x", name, groupFlags)
		}

		var groupOffsetDelta int64
		if (groupFlags & packedGroupedByOffsetDelta) != 0 {
			if groupOffsetDelta, err = c.read("group_offset_delta"); err != nil {
				return err
			}
		}

		var groupInfo int64
		if (groupFlags & packedGroupedByInfo) != 0 {
			if groupInfo, err = c.read("group_info"); err != nil {
				return err
			}
			if groupInfo < 0 {
				return fmt.Errorf("%s:bad_group_info info=%d", name, groupInfo)
			}
		}

		entriesHaveAddends := allowAddend && (groupFlags&packedGroupHasAddend) != 0
		entriesShareAddend := allowAddend && (groupFlags&packedGroupedByAddend) != 0
		if entriesShareAddend && !entriesHaveAddends {
			return fmt.Errorf("%s:grouped_addend_without_addend flags=0x%x", name, groupFlags)
		}
		if entriesHaveAddends && entriesShareAddend {
			groupAddendDelta, err := c.read("group_addend_delta")
			if err != nil {
				return err
			}
			if addend, err = checkedInt64Add(name+":addend", addend, groupAddendDelta); err != nil {
				return err
			}
		} else if !entriesHaveAddends {
			addend = 0
		}

		for range groupSize {
			if (groupFlags & packedGroupedByOffsetDelta) != 0 {
				if offset, err = checkedInt64Add(name+":offset", offset, groupOffsetDelta); err != nil {
					return err
				}
			} else {
				entryOffsetDelta, err := c.read("entry_offset_delta")
				if err != nil {
					return err
				}
				if offset, err = checkedInt64Add(name+":offset", offset, entryOffsetDelta); err != nil {
					return err
				}
			}

			entryInfo := groupInfo
			if (groupFlags & packedGroupedByInfo) == 0 {
				if entryInfo, err = c.read("entry_info"); err != nil {
					return err
				}
				if entryInfo < 0 {
					return fmt.Errorf("%s:bad_entry_info info=%d", name, entryInfo)
				}
			}

			if entriesHaveAddends && !entriesShareAddend {
				addendDelta, err := c.read("entry_addend_delta")
				if err != nil {
					return err
				}
				if addend, err = checkedInt64Add(name+":addend", addend, addendDelta); err != nil {
					return err
				}
			}

			normOffset, err := r.normalizePackedRelocOffset(offset, name)
			if err != nil {
				return err
			}
			if err := emit(normOffset, uint64(entryInfo), addend); err != nil {
				return err
			}
			emitted++
		}
	}

	return nil
}

func (r *ElfReader) normalizePackedRelocOffset(offset int64, name string) (uint64, error) {
	if offset < 0 {
		return 0, fmt.Errorf("%s:negative_offset offset=%d", name, offset)
	}
	u := uint64(offset)
	if normalized, ok := r.normalizeLoadedAddress(u); ok {
		u = normalized
		switch name {
		case "android_rel":
			r.androidRelDirty = true
		case "android_rela":
			r.androidRelaDirty = true
		}
	}
	return u, nil
}

// DecodeSLEB128 decodes a signed LEB128 value from buf, returning the value and bytes consumed.
// Bails after 10 bytes (the max needed to encode an int64) to avoid spinning on corrupt input.
func DecodeSLEB128(buf []byte) (int64, int) {
	v, n, _ := decodeSLEB128Checked(buf)
	return v, n
}

func decodeSLEB128Checked(buf []byte) (int64, int, bool) {
	const maxBytes = 10
	var result int64
	var shift uint
	limit := min(len(buf), maxBytes)
	for i := range limit {
		b := buf[i]
		// On the 10th byte (bit 63), bits 1..6 must all match the sign bit
		// (0x00 for non-negative, 0x7f for negative) with continuation bit 0.
		if i == 9 && b != 0x00 && b != 0x7f {
			return 0, i + 1, false
		}
		if shift < 64 {
			result |= int64(b&0x7f) << shift
		}
		shift += 7
		if b&0x80 == 0 {
			if shift < 64 && (b&0x40) != 0 {
				result |= -(1 << shift)
			}
			return result, i + 1, true
		}
	}
	return result, limit, false
}

func decodeULEB128Checked(buf []byte) (uint64, int, bool) {
	const maxBytes = 10
	var result uint64
	var shift uint
	limit := min(len(buf), maxBytes)
	for i := range limit {
		b := buf[i]
		if i == 9 && b > 1 {
			return 0, i + 1, false
		}
		result |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			return result, i + 1, true
		}
		shift += 7
	}
	return 0, limit, false
}

// readBoundedBlob reads exactly `size` bytes at `fileOffset`.
func (r *ElfReader) readBoundedBlob(fileOffset uint64, size uint64, name string) ([]byte, error) {
	if size == 0 {
		return nil, fmt.Errorf("%s:zero_size", name)
	}
	if info, err := r.File.Stat(); err == nil {
		fileSize := uint64(info.Size())
		if fileOffset >= fileSize {
			return nil, &truncatedInputError{fmt.Sprintf("%s:offset_past_eof offset=0x%x file_size=0x%x", name, fileOffset, fileSize)}
		}
		remaining := fileSize - fileOffset
		if size > remaining {
			return nil, &truncatedInputError{fmt.Sprintf("%s:truncated_blob requested=%d remaining=%d", name, size, remaining)}
		}
	}
	buf := make([]byte, size)
	if _, err := r.File.ReadAt(buf, int64(fileOffset)); err != nil {
		return nil, fmt.Errorf("%s:read_raw: %w", name, err)
	}
	return buf, nil
}
