package sofixer

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/log"
)

func appendTestSLEB(buf []byte, value int64) []byte {
	for {
		b := byte(value & 0x7f)
		signSet := (b & 0x40) != 0
		value >>= 7
		done := (value == 0 && !signSet) || (value == -1 && signSet)
		if !done {
			b |= 0x80
		}
		buf = append(buf, b)
		if done {
			return buf
		}
	}
}

func testRebuilderWithBytes(t *testing.T, data []byte) *ElfRebuilder {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out.so")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return &ElfRebuilder{
		ElfReader: &ElfReader{
			logger: log.NewWithOptions(io.Discard, log.Options{}),
		},
		OutFile:           f,
		sections:          make([]Elf64_Shdr, 0),
		shstrtab:          []byte{0},
		sectionNameMap:    make(map[string]uint32),
		sectionNameLookup: make(map[uint32]string),
	}
}

func testReaderForBlob(t *testing.T, blob []byte) (*ElfReader, *os.File) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "packed.bin")
	if err := os.WriteFile(path, blob, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return &ElfReader{
		File:   f,
		logger: log.NewWithOptions(io.Discard, log.Options{}),
	}, f
}

func TestDecodePackedRelaAPS2CumulativeAddends(t *testing.T) {
	blob := []byte("APS2")
	for _, v := range []int64{
		3, 0x1000,
		2, packedGroupedByInfo | packedGroupedByOffsetDelta | packedGroupHasAddend,
		8, int64(R_AARCH64_RELATIVE),
		0x10, 0x20,
		1, packedGroupedByInfo,
		int64(R_AARCH64_RELATIVE),
		0x10,
	} {
		blob = appendTestSLEB(blob, v)
	}

	r, _ := testReaderForBlob(t, blob)
	got, err := r.decodePackedRela(0, uint64(len(blob)))
	if err != nil {
		t.Fatal(err)
	}

	wantOffsets := []uint64{0x1008, 0x1010, 0x1020}
	wantAddends := []int64{0x10, 0x30, 0}
	if len(got) != len(wantOffsets) {
		t.Fatalf("decoded %d relocs, want %d", len(got), len(wantOffsets))
	}
	for i := range got {
		if got[i].Offset != wantOffsets[i] || got[i].Addend != wantAddends[i] || got[i].Type() != R_AARCH64_RELATIVE {
			t.Fatalf("reloc[%d] = {off=0x%x type=%s add=%d}, want {off=0x%x type=%s add=%d}",
				i, got[i].Offset, got[i].Type().String(), got[i].Addend,
				wantOffsets[i], R_AARCH64_RELATIVE.String(), wantAddends[i])
		}
	}
}

func TestDecodePackedRelaRejectsTruncatedSLEB(t *testing.T) {
	blob := append([]byte("APS2"), 0x01)
	r, _ := testReaderForBlob(t, blob)
	_, err := r.decodePackedRela(0, uint64(len(blob)))
	if err == nil || !strings.Contains(err.Error(), "bad_sleb") {
		t.Fatalf("expected bad_sleb error, got %v", err)
	}
}

func TestDecodePackedRelRejectsAddends(t *testing.T) {
	blob := []byte("APS2")
	for _, v := range []int64{
		1, 0,
		1, packedGroupHasAddend,
	} {
		blob = appendTestSLEB(blob, v)
	}

	r, _ := testReaderForBlob(t, blob)
	_, err := r.decodePackedRel(0, uint64(len(blob)))
	if err == nil || !strings.Contains(err.Error(), "unexpected_addend") {
		t.Fatalf("expected unexpected_addend error, got %v", err)
	}
}

func TestReadRelocationTablesFailsOnBadAndroidPackedRel(t *testing.T) {
	blob := append([]byte{0}, []byte("APS2")...)
	blob = append(blob, 0x01)

	r, _ := testReaderForBlob(t, blob)
	r.androidRelVaddr = 1
	r.androidRelSize = uint64(len(blob) - 1)

	err := r.readRelocationTables()
	if err == nil || !strings.Contains(err.Error(), "android_rel decode") {
		t.Fatalf("expected android_rel decode error, got %v", err)
	}
}

func TestReadRelocationTablesRejectsDirtyAndroidPackedRel(t *testing.T) {
	blob := append([]byte{0}, []byte("APS2")...)
	for _, v := range []int64{
		1, 0x1000,
		1, packedGroupedByInfo | packedGroupedByOffsetDelta,
		0, int64(R_AARCH64_RELATIVE),
	} {
		blob = appendTestSLEB(blob, v)
	}

	r, _ := testReaderForBlob(t, blob)
	r.BaseAddr = 0x1000
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x2000}}
	r.androidRelVaddr = 1
	r.androidRelSize = uint64(len(blob) - 1)

	err := r.readRelocationTables()
	if err == nil || !strings.Contains(err.Error(), "dirty_offsets") {
		t.Fatalf("expected dirty_offsets error, got %v", err)
	}
}

func TestNormalizeLoadedAddressUsesPTLoadRanges(t *testing.T) {
	r := &ElfReader{
		BaseAddr: 0x100000,
		Phdrs: []Elf64_Phdr{
			{Type: PT_LOAD, Vaddr: 0x2000, Offset: 0x2000, Memsz: 0x100},
		},
	}

	if got := r.normalizeLoadedAddressValue(0x102040); got != 0x2040 {
		t.Fatalf("in-range normalized value = 0x%x, want 0x2040", got)
	}
	if got := r.normalizeLoadedAddressValue(0x101000); got != 0x101000 {
		t.Fatalf("out-of-range normalized value = 0x%x, want 0x101000", got)
	}
}

func TestReadDynsRejectsMisalignedDynamicSize(t *testing.T) {
	r, _ := testReaderForBlob(t, make([]byte, 0x40))
	r.Phdrs = []Elf64_Phdr{{Type: PT_DYNAMIC, Vaddr: 0, Offset: 0, Memsz: uint64(sizeofDyn) + 1}}

	err := r.ReadDyns()
	if err == nil || !strings.Contains(err.Error(), "not a multiple") {
		t.Fatalf("expected dynamic size alignment error, got %v", err)
	}
}

func TestRelocationEntryCountRejectsTruncatedTables(t *testing.T) {
	_, err := relocationEntryCount("DT_REL", uint64(sizeofRel)+1, uint64(sizeofRel))
	if err == nil || !strings.Contains(err.Error(), "bad_size") {
		t.Fatalf("expected bad_size error, got %v", err)
	}
}

func TestReadArrayRejectsTruncatedTable(t *testing.T) {
	_, f := testReaderForBlob(t, make([]byte, sizeofRel-1))
	_, err := readArray[Elf64_Rel](f, 0, 1, "DT_REL")
	if err == nil || !strings.Contains(err.Error(), "truncated table") {
		t.Fatalf("expected truncated table error, got %v", err)
	}
}

func TestReadBoundedBlobRejectsTruncatedBlob(t *testing.T) {
	r, _ := testReaderForBlob(t, []byte("APS2"))
	_, err := r.readBoundedBlob(0, 5, "android_rel")
	if err == nil || !strings.Contains(err.Error(), "truncated_blob") {
		t.Fatalf("expected truncated_blob error, got %v", err)
	}
}

func TestPointerArrayCountRejectsMisalignedSize(t *testing.T) {
	_, err := pointerArrayCount("init_array", 9)
	if err == nil || !strings.Contains(err.Error(), "not pointer-aligned") {
		t.Fatalf("expected pointer alignment error, got %v", err)
	}
}

func TestReadDynsTruncatesAtNull(t *testing.T) {
	var blob bytes.Buffer
	dyns := []Elf64_Dyn{
		{Tag: DT_STRTAB, Val: 0x1234},
		{Tag: DT_NULL},
		{Tag: DT_NEEDED, Val: 7},
	}
	if err := binary.Write(&blob, binary.LittleEndian, dyns); err != nil {
		t.Fatal(err)
	}

	r, _ := testReaderForBlob(t, blob.Bytes())
	r.Phdrs = []Elf64_Phdr{{Type: PT_DYNAMIC, Offset: 0, Vaddr: 0x100, Memsz: uint64(blob.Len())}}
	if err := r.ReadDyns(); err != nil {
		t.Fatal(err)
	}
	if len(r.Dyns) != 2 || r.Dyns[1].Tag != DT_NULL {
		t.Fatalf("dynamic entries = %v, want valid prefix through DT_NULL", r.Dyns)
	}
	// .dynamic section size stays equal to PT_DYNAMIC.Memsz so no size mismatch
	// or spurious gap section is introduced; trailing bytes are zero-padded on write.
	if r.dynamicSize != uint64(blob.Len()) {
		t.Fatalf("dynamic size = %d, want %d", r.dynamicSize, blob.Len())
	}

	// Verify writeDynamicSection zeroes stale trailing entries past DT_NULL.
	buf := make([]byte, 0x200)
	copy(buf[0x100:], blob.Bytes())
	reb := testRebuilderWithBytes(t, buf)
	reb.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Offset: 0, Vaddr: 0, Filesz: 0x200, Memsz: 0x200}}
	reb.dynamicVaddr = 0x100
	reb.dynamicSize = r.dynamicSize
	reb.Dyns = r.Dyns
	if err := reb.writeDynamicSection(); err != nil {
		t.Fatal(err)
	}
	if got := reb.readUint64OutAt(0x100 + 2*sizeofDyn); got != 0 {
		t.Fatalf("trailing dynamic tag after DT_NULL = 0x%x, want 0", got)
	}
	if got := reb.readUint64OutAt(0x100 + 2*sizeofDyn + 8); got != 0 {
		t.Fatalf("trailing dynamic val after DT_NULL = 0x%x, want 0", got)
	}
}

func TestReadRelocationTablesWarnsOnMissingRelrSize(t *testing.T) {
	var logs bytes.Buffer
	r, _ := testReaderForBlob(t, make([]byte, 16))
	r.logger = log.NewWithOptions(&logs, log.Options{})
	r.logger.SetLevel(log.WarnLevel)
	r.relrVaddr = 8
	if err := r.readRelocationTables(); err != nil {
		t.Fatalf("missing RELR size returned error: %v", err)
	}
	if !strings.Contains(logs.String(), "relr missing size") {
		t.Fatalf("missing RELR size warning not emitted: %q", logs.String())
	}
}

func TestReadElfMetadataReportsBadSymbolSectionSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad-symbol-size.so")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}

	ehdr := Elf64_Ehdr{
		Magic:        [4]byte{0x7f, 'E', 'L', 'F'},
		Class:        ELFCLASS64,
		Data:         ELFDATA2LSB,
		IdentVersion: 1,
		Type:         ET_DYN,
		Machine:      EM_AARCH64,
		Version:      1,
		Ehsize:       sizeofEhdr,
		ShdrOffset:   sizeofEhdr,
		Shentsize:    sizeofShdr,
		Shnum:        2,
	}
	shdrs := []Elf64_Shdr{
		{},
		{
			Type:    SHT_DYNSYM,
			Offset:  uint64(sizeofEhdr + 2*sizeofShdr),
			Size:    uint64(sizeofSym + 1),
			Entsize: uint64(sizeofSym),
		},
	}
	if err := binary.Write(f, binary.LittleEndian, &ehdr); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(f, binary.LittleEndian, shdrs); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })

	_, issues := readElfMetadata(log.NewWithOptions(io.Discard, log.Options{}), in)
	if !containsIssue(issues, "symbols:bad_size") {
		t.Fatalf("expected symbols:bad_size issue, got %v", issues)
	}
}

func containsIssue(issues []string, want string) bool {
	for _, issue := range issues {
		if strings.Contains(issue, want) {
			return true
		}
	}
	return false
}

func TestReadElfMetadataReportsBadSymbolLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad-symbol-link.so")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	ehdr := Elf64_Ehdr{
		Magic: [4]byte{0x7f, 'E', 'L', 'F'}, Class: ELFCLASS64, Data: ELFDATA2LSB,
		IdentVersion: 1, Type: ET_DYN, Machine: EM_AARCH64, Version: 1,
		Ehsize: sizeofEhdr, ShdrOffset: sizeofEhdr, Shentsize: sizeofShdr, Shnum: 2,
	}
	shdrs := []Elf64_Shdr{{}, {
		Type: SHT_DYNSYM, Offset: uint64(sizeofEhdr + 2*sizeofShdr),
		Size: sizeofSym, Entsize: sizeofSym, Link: 0x10000,
	}}
	if err := binary.Write(f, binary.LittleEndian, &ehdr); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(f, binary.LittleEndian, shdrs); err != nil {
		t.Fatal(err)
	}
	if err := binary.Write(f, binary.LittleEndian, Elf64_Sym{}); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	_, issues := readElfMetadata(log.NewWithOptions(io.Discard, log.Options{}), in)
	if !containsIssue(issues, "symbols:bad_link") {
		t.Fatalf("expected symbols:bad_link issue, got %v", issues)
	}
}

func TestNormalizeRelaRelativeAbsoluteAddend(t *testing.T) {
	const base = uint64(0x7000000000)
	r := testRebuilderWithBytes(t, make([]byte, 8))
	r.BaseAddr = base
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Memsz: 0x1000}}
	rela := Elf64_Rela{Info: uint64(R_AARCH64_RELATIVE), Addend: int64(base + 0x420)}
	list := []Elf64_Rela{rela}
	r.normalizeRelaOffsets(list)
	if got := list[0].Addend; got != 0x420 {
		t.Fatalf("RELATIVE addend = 0x%x, want 0x420", got)
	}
}

func TestSynthesizeLoadGapSectionsKeepsFragmentedText(t *testing.T) {
	r := testRebuilderWithBytes(t, make([]byte, 0x1000))
	r.ElfHeader = &Elf64_Ehdr{}
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Flags: PF_X, Vaddr: 0, Memsz: 0x1000}}
	known := []sectionInfo{{name: ".meta", addr: 0x200, size: 0x100}, {name: ".meta2", addr: 0x600, size: 0x100}}
	sections := r.synthesizeLoadGapSections(known)
	if len(sections) != 3 {
		t.Fatalf("coverage sections = %d, want 3", len(sections))
	}
	for i, want := range []interval{{0, 0x200}, {0x300, 0x600}, {0x700, 0x1000}} {
		if sections[i].addr != want.start || sections[i].size != want.end-want.start {
			t.Fatalf("section %d = {addr=0x%x size=0x%x}, want {addr=0x%x size=0x%x}", i, sections[i].addr, sections[i].size, want.start, want.end-want.start)
		}
	}
}

func TestComputeRelaPREL64PreservesRuntimeSlot(t *testing.T) {
	const want = uint64(0xfeedfacecafebabe)
	data := make([]byte, 8)
	binary.LittleEndian.PutUint64(data, want)
	r := testRebuilderWithBytes(t, data)

	rela := Elf64_Rela{Offset: 0x4000, Info: uint64(R_AARCH64_PREL64), Addend: 0x1234}
	if got := r.computeRelaValue(&rela, 0); got != want {
		t.Fatalf("computeRelaValue(PREL64) = 0x%x, want 0x%x", got, want)
	}
}

func TestTLSRelocationsPreserveRuntimeSlot(t *testing.T) {
	for _, rt := range []RelocationType{R_AARCH64_TLS_DTPMOD, R_AARCH64_TLS_DTPREL, R_AARCH64_TLS_TPREL} {
		t.Run(rt.String(), func(t *testing.T) {
			const want = uint64(0x123456789abcdef0)
			data := make([]byte, 8)
			binary.LittleEndian.PutUint64(data, want)

			relRebuilder := testRebuilderWithBytes(t, data)
			rel := Elf64_Rel{Info: uint64(rt)}
			if got := relRebuilder.computeRelValue(&rel, 0); got != want {
				t.Fatalf("computeRelValue(%s) = 0x%x, want 0x%x", rt.String(), got, want)
			}

			relaRebuilder := testRebuilderWithBytes(t, data)
			rela := Elf64_Rela{Info: uint64(rt), Addend: 0x40}
			if got := relaRebuilder.computeRelaValue(&rela, 0); got != want {
				t.Fatalf("computeRelaValue(%s) = 0x%x, want 0x%x", rt.String(), got, want)
			}
		})
	}
}

func TestWriteRelocationTablesPersistsNormalizedMetadata(t *testing.T) {
	r := testRebuilderWithBytes(t, make([]byte, 0x100))
	r.BaseAddr = 0x1000
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x100}}
	r.relVaddr = 0x20
	r.Rel = []Elf64_Rel{{Offset: 0x30, Info: uint64(R_AARCH64_RELATIVE)}}
	r.relrVaddr = 0x40
	r.Relr = []uint64{0x1038, 3}

	if err := r.writeRelocationTables(); err != nil {
		t.Fatal(err)
	}

	var rel Elf64_Rel
	if _, err := r.OutFile.Seek(0x20, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if err := binary.Read(r.OutFile, binary.LittleEndian, &rel); err != nil {
		t.Fatal(err)
	}
	if rel.Offset != 0x30 {
		t.Fatalf("written REL offset = 0x%x, want 0x30", rel.Offset)
	}

	var relr uint64
	if _, err := r.OutFile.Seek(0x40, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if err := binary.Read(r.OutFile, binary.LittleEndian, &relr); err != nil {
		t.Fatal(err)
	}
	if relr != 0x38 {
		t.Fatalf("written RELR entry = 0x%x, want 0x38", relr)
	}
}

func TestWriteSectionHeadersPreservesAndroidRelocationSectionTypes(t *testing.T) {
	r := testRebuilderWithBytes(t, make([]byte, 0x100))
	r.ElfHeader = &Elf64_Ehdr{PhdrOffset: 64, Phentsize: sizeofPhdr, Phnum: 1}
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Flags: PF_R, Vaddr: 0, Offset: 0, Filesz: 0x100, Memsz: 0x100}}
	r.androidRelVaddr = 0x20
	r.androidRelSize = 4
	r.androidRelaVaddr = 0x30
	r.androidRelaSize = 4
	r.relrVaddr = 0x40
	r.relrSize = 8
	r.relrSectionType = SHT_ANDROID_RELR

	if err := r.writeSectionHeaders(); err != nil {
		t.Fatal(err)
	}

	seen := map[string]SHT_Type{}
	for _, sec := range r.sections {
		seen[r.readSectionName(sec.Name)] = sec.Type
	}
	if seen[".android.rel.dyn"] != SHT_ANDROID_REL {
		t.Fatalf(".android.rel.dyn type = %s, want %s", seen[".android.rel.dyn"].String(), SHT_ANDROID_REL.String())
	}
	if seen[".android.rela.dyn"] != SHT_ANDROID_RELA {
		t.Fatalf(".android.rela.dyn type = %s, want %s", seen[".android.rela.dyn"].String(), SHT_ANDROID_RELA.String())
	}
	if seen[".relr.dyn"] != SHT_ANDROID_RELR {
		t.Fatalf(".relr.dyn type = %s, want %s", seen[".relr.dyn"].String(), SHT_ANDROID_RELR.String())
	}
}

func TestPatchResidualBasePointersSkipsReadOnlyLoadSegments(t *testing.T) {
	const want = uint64(0x1000)
	data := make([]byte, 8)
	binary.LittleEndian.PutUint64(data, want)

	r := testRebuilderWithBytes(t, data)
	r.BaseAddr = 0x1000
	r.TotalSize = 8
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Flags: PF_R, Vaddr: 0, Offset: 0, Filesz: 8, Memsz: 8}}

	if err := r.patchResidualBasePointers(); err != nil {
		t.Fatal(err)
	}

	got := r.readUint64OutAt(0)
	if got != want {
		t.Fatalf("read-only residual word was patched to 0x%x, want 0x%x", got, want)
	}
}

// TestIsDataRelocation exercises the real (unexported) isDataRelocation rather
// than a copy, so a change to the switch is actually caught.
func TestIsDataRelocation(t *testing.T) {
	tests := []struct {
		typ RelocationType
		ok  bool
	}{
		{R_AARCH64_NONE, false},
		{R_AARCH64_ABS64, true},
		{R_AARCH64_PREL64, true},
		{R_AARCH64_RELATIVE, true},
		{R_AARCH64_GLOB_DAT, true},
		{R_AARCH64_JUMP_SLOT, true},
		{R_AARCH64_COPY, true},
		{R_AARCH64_TLS_DTPMOD, true},
		{R_AARCH64_TLS_DTPREL, true},
		{R_AARCH64_TLS_TPREL, true},
		{R_AARCH64_TLSDESC, true},
		{R_AARCH64_IRELATIVE, true},
		{R_AARCH64_CALL26, false},
		{R_AARCH64_JUMP26, false},
		{R_AARCH64_ADR_PREL_PG_HI21, false},
		{RelocationType(0xDEAD), false},
	}
	for _, tt := range tests {
		if got := isDataRelocation(tt.typ); got != tt.ok {
			t.Errorf("isDataRelocation(%s)=%v, want %v", tt.typ.String(), got, tt.ok)
		}
	}
}

// TestCalculateSymbolCountFromHash covers the SysV .hash path: the count is the
// Nchain field of the hash header.
func TestCalculateSymbolCountFromHash(t *testing.T) {
	blob := make([]byte, 0x20)
	binary.LittleEndian.PutUint32(blob[0x10:], 3) // Nbucket
	binary.LittleEndian.PutUint32(blob[0x14:], 7) // Nchain
	r, _ := testReaderForBlob(t, blob)
	r.hashVaddr = 0x10
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x100}}

	got, err := r.calculateSymbolCount()
	if err != nil {
		t.Fatal(err)
	}
	if got != 7 {
		t.Fatalf("calculateSymbolCount = %d, want 7 (Nchain)", got)
	}
}

// TestWriteFixedRelocsNormalizesRELR covers RELR anchor + bitmap expansion: each
// covered slot holding base+offset is normalized to a module-relative offset.
func TestWriteFixedRelocsNormalizesRELR(t *testing.T) {
	data := make([]byte, 0x100)
	binary.LittleEndian.PutUint64(data[0x40:], 0x1040) // anchor slot: base(0x1000)+0x40
	binary.LittleEndian.PutUint64(data[0x48:], 0x1048) // bitmap slot: base+0x48
	r := testRebuilderWithBytes(t, data)
	r.BaseAddr = 0x1000
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Filesz: 0x100, Memsz: 0x100}}
	r.Relr = []uint64{0x40, 3} // even anchor 0x40, then bitmap bit 1 -> slot 0x48

	if err := r.writeFixedRelocs(); err != nil {
		t.Fatal(err)
	}
	if got := r.readUint64OutAt(0x40); got != 0x40 {
		t.Fatalf("RELR anchor slot = 0x%x, want 0x40", got)
	}
	if got := r.readUint64OutAt(0x48); got != 0x48 {
		t.Fatalf("RELR bitmap slot = 0x%x, want 0x48", got)
	}
}

// TestPatchResidualBasePointersRebasesWritableSlot is the positive counterpart to
// the read-only-skip test: a base+offset pointer in a writable segment that
// resolves back into the image is rebased.
func TestPatchResidualBasePointersRebasesWritableSlot(t *testing.T) {
	data := make([]byte, 0x100)
	binary.LittleEndian.PutUint64(data[0x40:], 0x1040) // base(0x1000)+0x40, resolves into PT_LOAD
	r := testRebuilderWithBytes(t, data)
	r.BaseAddr = 0x1000
	r.TotalSize = 0x100
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Flags: PF_R | PF_W, Vaddr: 0, Offset: 0, Filesz: 0x100, Memsz: 0x100}}

	if err := r.patchResidualBasePointers(); err != nil {
		t.Fatal(err)
	}
	if got := r.readUint64OutAt(0x40); got != 0x40 {
		t.Fatalf("writable residual slot = 0x%x, want 0x40 (rebased)", got)
	}
}

// TestDecodePackedRelaAPS2NonGrouped covers the non-grouped APS2 branch, where
// each entry carries its own offset delta and info (no group-level fields).
func TestDecodePackedRelaAPS2NonGrouped(t *testing.T) {
	blob := []byte("APS2")
	for _, v := range []int64{
		2, 0x1000, // reloc_count, initial_offset
		2, 0, // group_size, group_flags (ungrouped, no addend)
		8, int64(R_AARCH64_RELATIVE), // entry0: offset_delta, info
		8, int64(R_AARCH64_RELATIVE), // entry1: offset_delta, info
	} {
		blob = appendTestSLEB(blob, v)
	}

	r, _ := testReaderForBlob(t, blob)
	got, err := r.decodePackedRela(0, uint64(len(blob)))
	if err != nil {
		t.Fatal(err)
	}
	wantOffsets := []uint64{0x1008, 0x1010}
	if len(got) != len(wantOffsets) {
		t.Fatalf("decoded %d relocs, want %d", len(got), len(wantOffsets))
	}
	for i, want := range wantOffsets {
		if got[i].Offset != want || got[i].Addend != 0 || got[i].Type() != R_AARCH64_RELATIVE {
			t.Fatalf("reloc[%d] = {off=0x%x add=%d type=%s}, want {off=0x%x add=0 type=RELATIVE}",
				i, got[i].Offset, got[i].Addend, got[i].Type().String(), want)
		}
	}
}

// TestDecodePackedRelaAPA1 covers the APA1 RELA format: cumulative
// (offset_delta, addend_delta) pairs, all R_AARCH64_RELATIVE.
func TestDecodePackedRelaAPA1(t *testing.T) {
	blob := []byte("APA1")
	for _, v := range []int64{
		2,           // pairs
		0x100, 0x10, // pair 0: offset_delta, addend_delta
		0x8, 0x20, // pair 1
	} {
		blob = appendTestSLEB(blob, v)
	}
	r, _ := testReaderForBlob(t, blob)
	got, err := r.decodePackedRela(0, uint64(len(blob)))
	if err != nil {
		t.Fatal(err)
	}
	want := []Elf64_Rela{
		{Offset: 0x100, Info: uint64(R_AARCH64_RELATIVE), Addend: 0x10},
		{Offset: 0x108, Info: uint64(R_AARCH64_RELATIVE), Addend: 0x30},
	}
	if len(got) != len(want) {
		t.Fatalf("decoded %d relocs, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("reloc[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestDecodePackedRelAPR1 covers the APR1 REL format: an initial offset plus
// run-length (count, delta) pairs, all R_AARCH64_RELATIVE.
func TestDecodePackedRelAPR1(t *testing.T) {
	blob := []byte("APR1")
	for _, v := range []int64{
		1,      // pairs
		0x1000, // initial_offset
		2, 8,   // pair: count, delta
	} {
		blob = appendTestSLEB(blob, v)
	}
	r, _ := testReaderForBlob(t, blob)
	got, err := r.decodePackedRel(0, uint64(len(blob)))
	if err != nil {
		t.Fatal(err)
	}
	wantOffsets := []uint64{0x1000, 0x1008, 0x1010}
	if len(got) != len(wantOffsets) {
		t.Fatalf("decoded %d relocs, want %d", len(got), len(wantOffsets))
	}
	for i, off := range wantOffsets {
		if got[i].Offset != off || got[i].Type() != R_AARCH64_RELATIVE {
			t.Fatalf("rel[%d] = {off=0x%x type=%s}, want off=0x%x RELATIVE",
				i, got[i].Offset, got[i].Type().String(), off)
		}
	}
}

// TestWriteFixedRelocsTLSDESCSecondSlot drives the full writeFixedRelocs path
// for an R_AARCH64_TLSDESC entry and asserts both descriptor words (the resolver
// pointer and its argument at +8) are normalized.
func TestWriteFixedRelocsTLSDESCSecondSlot(t *testing.T) {
	data := make([]byte, 0x100)
	binary.LittleEndian.PutUint64(data[0x40:], 0x1040) // first word: base(0x1000)+0x40
	binary.LittleEndian.PutUint64(data[0x48:], 0x1048) // second word: base+0x48
	r := testRebuilderWithBytes(t, data)
	r.BaseAddr = 0x1000
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Filesz: 0x100, Memsz: 0x100}}
	r.Rela = []Elf64_Rela{{Offset: 0x40, Info: uint64(R_AARCH64_TLSDESC)}}

	if err := r.writeFixedRelocs(); err != nil {
		t.Fatal(err)
	}
	if got := r.readUint64OutAt(0x40); got != 0x40 {
		t.Fatalf("TLSDESC first word = 0x%x, want 0x40", got)
	}
	if got := r.readUint64OutAt(0x48); got != 0x48 {
		t.Fatalf("TLSDESC second word = 0x%x, want 0x48", got)
	}
}

// TestResolveAddress covers the checker's symbol > section > segment resolution.
func TestResolveAddress(t *testing.T) {
	meta := &elfMetadata{
		symbols:  []resolvedSymbol{{name: "foo", value: 0x2000, size: 0x40}},
		shdrs:    []Elf64_Shdr{{}, {Addr: 0x3000, Size: 0x100, Name: 1}},
		shstrtab: []byte{0, '.', 't', 'e', 'x', 't', 0},
		phdrs:    []Elf64_Phdr{{Type: PT_LOAD, Flags: PF_R | PF_X, Vaddr: 0x1000, Memsz: 0x2000}},
	}
	cases := []struct {
		addr uint64
		want string
	}{
		{0x2000, "sym.foo"},               // exact symbol
		{0x2010, "sym.foo+0x10"},          // inside symbol
		{0x3050, "section[1]..text+0x50"}, // inside section (name is ".text")
		{0x1500, "RX@0x1000+0x500"},       // segment fallback
		{0x9999, ""},                      // nothing
	}
	for _, c := range cases {
		if got := resolveAddress(meta, c.addr); got != c.want {
			t.Errorf("resolveAddress(0x%x) = %q, want %q", c.addr, got, c.want)
		}
	}
}

// TestNormalizeRelOffsets covers the REL-table offset normalizer (the sample
// corpus is RELA-only, so this path is otherwise unexercised).
func TestNormalizeRelOffsets(t *testing.T) {
	r := &ElfReader{
		BaseAddr: 0x1000,
		Phdrs:    []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x100}},
	}
	list := []Elf64_Rel{{Offset: 0x1040}, {Offset: 0x40}}
	r.normalizeRelOffsets(list)
	if list[0].Offset != 0x40 {
		t.Fatalf("rel[0].Offset = 0x%x, want 0x40 (normalized)", list[0].Offset)
	}
	if list[1].Offset != 0x40 {
		t.Fatalf("rel[1].Offset = 0x%x, want 0x40 (out of range, unchanged)", list[1].Offset)
	}
}

// TestEnumStringers covers every enum String() method, including the default
// (unknown value) branch of each.
func TestEnumStringers(t *testing.T) {
	cases := []struct{ got, want string }{
		{PF_Flags(0).String(), "0"},
		{(PF_R | PF_W | PF_X).String(), "PF_R|PF_W|PF_X"},
		{SHT_PROGBITS.String(), "SHT_PROGBITS"},
		{SHT_Type(0x12345678).String(), "SHT_UNKNOWN(0x12345678)"},
		{PT_LOAD.String(), "PT_LOAD"},
		{PT_Type(0x99).String(), "UNKNOWN_PT_TYPE(0x99)"},
		{DT_NULL.String(), "DT_NULL"},
		{DT_Tag(0x12345).String(), "DT_UNKNOWN(0x12345)"},
		{R_AARCH64_RELATIVE.String(), "R_AARCH64_RELATIVE"},
		{RelocationType(0xffff).String(), "UNKNOWN_RELOC_TYPE(65535)"},
		{STB_GLOBAL.String(), "STB_GLOBAL"},
		{SymbolBinding(9).String(), "STB_UNKNOWN_BINDING(9)"},
		{STT_FUNC.String(), "STT_FUNC"},
		{SymbolType(9).String(), "STT_UNKNOWN(9)"},
	}
	for i, c := range cases {
		if c.got != c.want {
			t.Errorf("stringer case %d: got %q, want %q", i, c.got, c.want)
		}
	}
}

// TestWriteFixedRelocsRELPath exercises applyRelRelocs and the REL branch of
// computeRelValue (AArch64 samples are RELA-only, so this path is otherwise
// unexercised end to end).
func TestWriteFixedRelocsRELPath(t *testing.T) {
	data := make([]byte, 0x100)
	binary.LittleEndian.PutUint64(data[0x40:], 0x1040) // RELATIVE slot: base+0x40
	binary.LittleEndian.PutUint64(data[0x50:], 0x1050) // GLOB_DAT slot: base+0x50
	r := testRebuilderWithBytes(t, data)
	r.BaseAddr = 0x1000
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Filesz: 0x100, Memsz: 0x100}}
	r.Rel = []Elf64_Rel{
		{Offset: 0x40, Info: uint64(R_AARCH64_RELATIVE)},
		{Offset: 0x50, Info: uint64(R_AARCH64_GLOB_DAT)},
	}
	if err := r.writeFixedRelocs(); err != nil {
		t.Fatal(err)
	}
	if got := r.readUint64OutAt(0x40); got != 0x40 {
		t.Fatalf("REL RELATIVE slot = 0x%x, want 0x40", got)
	}
	if got := r.readUint64OutAt(0x50); got != 0x50 {
		t.Fatalf("REL GLOB_DAT slot = 0x%x, want 0x50", got)
	}
}

// TestWriteSymbolTableRejectsOutOfLoadSymtab covers the case where an
// obfuscated DT_SYMTAB points outside every PT_LOAD segment. The old code
// silently fell back to writing at the raw vaddr, extending the output file
// with garbage. The fixed code returns a hard error instead.
func TestWriteSymbolTableRejectsOutOfLoadSymtab(t *testing.T) {
	r := testRebuilderWithBytes(t, make([]byte, 0x100))
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x100}}
	r.symtabVaddr = 0x99999 // outside PT_LOAD
	r.Symbols = []Elf64_Sym{{Name: 1}}

	err := r.writeSymbolTable()
	if err == nil || !strings.Contains(err.Error(), "not in any PT_LOAD") {
		t.Fatalf("expected PT_LOAD rejection, got %v", err)
	}
}

// TestWriteRelocationTablesRejectsOutOfLoadRel covers the same vaddrToOffset
// fallback bug in writeRelocationTables: a DT_REL pointing outside PT_LOAD
// must produce an error, not a silent file-extension write.
func TestWriteRelocationTablesRejectsOutOfLoadRel(t *testing.T) {
	r := testRebuilderWithBytes(t, make([]byte, 0x100))
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x100}}
	r.relVaddr = 0x99999
	r.Rel = []Elf64_Rel{{Offset: 0x30}}

	err := r.writeRelocationTables()
	if err == nil || !strings.Contains(err.Error(), "not in any PT_LOAD") {
		t.Fatalf("expected PT_LOAD rejection, got %v", err)
	}
}

// TestWriteDynamicSectionRejectsOutOfLoad covers the same fallback bug in
// writeDynamicSection.
func TestWriteDynamicSectionRejectsOutOfLoad(t *testing.T) {
	r := testRebuilderWithBytes(t, make([]byte, 0x100))
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x100}}
	r.dynamicVaddr = 0x99999
	r.Dyns = []Elf64_Dyn{{Tag: DT_NULL}}

	err := r.writeDynamicSection()
	if err == nil || !strings.Contains(err.Error(), "not in any PT_LOAD") {
		t.Fatalf("expected PT_LOAD rejection, got %v", err)
	}
}

// TestNormalizePointerArraySkipsOutOfLoadSlots verifies that individual
// init_array slots whose vaddr is outside PT_LOAD are skipped with a warning
// rather than silently extended into the output file.
func TestNormalizePointerArraySkipsOutOfLoadSlots(t *testing.T) {
	data := make([]byte, 0x100)
	binary.LittleEndian.PutUint64(data[0xF0:], 0x1040) // in-range slot at vaddr 0xF0
	binary.LittleEndian.PutUint64(data[0xF8:], 0x1048) // in-range slot at vaddr 0xF8
	r := testRebuilderWithBytes(t, data)
	r.BaseAddr = 0x1000
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x100}}

	// Four slots starting at vaddr 0xF0: 0xF0 and 0xF8 are in PT_LOAD,
	// 0x100 and 0x108 are outside (vaddr >= Vaddr+Memsz).
	err := r.normalizePointerArray("init_array", 0xF0, 32)
	if err != nil {
		t.Fatalf("expected no error, got %v", err)
	}
	if got := r.readUint64OutAt(0xF0); got != 0x40 {
		t.Fatalf("slot[0] = 0x%x, want 0x40 (normalized)", got)
	}
	if got := r.readUint64OutAt(0xF8); got != 0x48 {
		t.Fatalf("slot[1] = 0x%x, want 0x48 (normalized)", got)
	}
}

func TestWriteSectionHeadersSpecCompliance(t *testing.T) {
	r := testRebuilderWithBytes(t, make([]byte, 0x400))
	r.ElfHeader = &Elf64_Ehdr{PhdrOffset: sizeofEhdr, Phentsize: sizeofPhdr, Phnum: 1}
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Flags: PF_R, Vaddr: 0, Offset: 0, Filesz: 0x400, Memsz: 0x400}}
	r.strtabVaddr = 0x100
	r.strtabSize = 0x20
	r.jmprelVaddr = 0x120
	r.jmprelSize = sizeofRela
	r.jmprelEntrySize = sizeofRela
	r.ehFrameHdrVaddr = 0x140
	r.ehFrameHdrSize = 0x20
	r.notes = []noteRegion{
		{vaddr: 0x160, size: 0x24, align: 4, name: ".note.gnu.build-id"},
		{vaddr: 0x190, size: 0x20, align: 8, name: ".note.gnu.property"},
	}

	if err := r.writeSectionHeaders(); err != nil {
		t.Fatal(err)
	}

	if r.sections[0] != (Elf64_Shdr{}) {
		t.Fatalf("section[0] must be all zeroes, got %+v", r.sections[0])
	}
	byName := map[string]Elf64_Shdr{}
	for _, s := range r.sections {
		byName[r.readSectionName(s.Name)] = s
	}
	if byName[".dynstr"].Addralign != 1 {
		t.Errorf(".dynstr Addralign = %d, want 1", byName[".dynstr"].Addralign)
	}
	if byName[".shstrtab"].Addralign != 1 {
		t.Errorf(".shstrtab Addralign = %d, want 1", byName[".shstrtab"].Addralign)
	}
	if byName[".eh_frame_hdr"].Entsize != 0 || byName[".eh_frame_hdr"].Addralign != 4 {
		t.Errorf(".eh_frame_hdr es=%d al=%d, want es=0 al=4", byName[".eh_frame_hdr"].Entsize, byName[".eh_frame_hdr"].Addralign)
	}
	if byName[".note.gnu.build-id"].Entsize != 0 || byName[".note.gnu.build-id"].Addralign != 4 {
		t.Errorf(".note.gnu.build-id es=%d al=%d, want es=0 al=4", byName[".note.gnu.build-id"].Entsize, byName[".note.gnu.build-id"].Addralign)
	}
	if byName[".note.gnu.property"].Entsize != 0 || byName[".note.gnu.property"].Addralign != 8 {
		t.Errorf(".note.gnu.property es=%d al=%d, want es=0 al=8", byName[".note.gnu.property"].Entsize, byName[".note.gnu.property"].Addralign)
	}
	// No .got.plt or .plt exists, so .rela.plt must NOT set SHF_INFO_LINK with sh_info=0.
	if (byName[".rela.plt"].Flags & SHF_INFO_LINK) != 0 {
		t.Errorf(".rela.plt set SHF_INFO_LINK with sh_info=%d", byName[".rela.plt"].Info)
	}
}

func TestFixSymbolSectionIndicesBoundaryTLSAndUnmatched(t *testing.T) {
	r := testRebuilderWithBytes(t, make([]byte, 0x200))
	r.tlsVaddr = 0x100
	r.tlsFilesz = 0x10
	r.tlsMemsz = 0x20
	r.sections = []Elf64_Shdr{
		{},
		{Type: SHT_PROGBITS, Flags: SHF_ALLOC | SHF_EXECINSTR, Addr: 0x40, Size: 0x40},        // 1: .text [0x40, 0x80)
		{Type: SHT_PROGBITS, Flags: SHF_ALLOC | SHF_WRITE | SHF_TLS, Addr: 0x100, Size: 0x10}, // 2: .tdata
		{Type: SHT_NOBITS, Flags: SHF_ALLOC | SHF_WRITE | SHF_TLS, Addr: 0x110, Size: 0x10},   // 3: .tbss
		{Type: SHT_PROGBITS, Flags: SHF_ALLOC | SHF_WRITE, Addr: 0x100, Size: 0x100},          // 4: .rw [0x100, 0x200)
	}
	r.Symbols = []Elf64_Sym{
		{}, // 0: undef
		{Info: uint8(STB_GLOBAL<<4) | uint8(STT_NOTYPE), Shndx: 99, Value: 0x200}, // 1: _end (boundary of .rw)
		{Info: uint8(STB_GLOBAL<<4) | uint8(STT_TLS), Shndx: 99, Value: 0x0},      // 2: TLS in .tdata
		{Info: uint8(STB_GLOBAL<<4) | uint8(STT_TLS), Shndx: 99, Value: 0x14},     // 3: TLS in .tbss
		{Info: uint8(STB_GLOBAL<<4) | uint8(STT_NOTYPE), Shndx: 99, Value: 0x0},   // 4: unmatched -> SHN_ABS
	}
	r.fixSymbolSectionIndices()

	if r.Symbols[1].Shndx != 4 {
		t.Errorf("_end shndx = %d, want 4", r.Symbols[1].Shndx)
	}
	if r.Symbols[2].Shndx != 2 {
		t.Errorf("TLS .tdata shndx = %d, want 2", r.Symbols[2].Shndx)
	}
	if r.Symbols[3].Shndx != 3 {
		t.Errorf("TLS .tbss shndx = %d, want 3", r.Symbols[3].Shndx)
	}
	if r.Symbols[4].Shndx != SHN_ABS {
		t.Errorf("unmatched defined sym shndx = 0x%x, want SHN_ABS(0x%x)", r.Symbols[4].Shndx, SHN_ABS)
	}
}

func encodeAdrpX16(pc, target uint64) uint32 {
	deltaPages := int64((target&^0xfff)-(pc&^0xfff)) >> 12
	immlo := uint32(deltaPages&0x3) << 29
	immhi := uint32((deltaPages>>2)&0x7ffff) << 5
	return 0x90000010 | immlo | immhi
}

func TestScanAArch64PltStandardAndBTI(t *testing.T) {
	const (
		segVaddr    uint64 = 0x1000
		pltGotVaddr uint64 = 0x20000
	)
	slots := []uint64{pltGotVaddr + 24, pltGotVaddr + 32}

	// Standard PLT0 (32B) + 2 x 16B entries at offset 0x20.
	buf := make([]byte, 0x100)
	plt0Off := 0x20
	binary.LittleEndian.PutUint32(buf[plt0Off:], 0xa9bf7bf0) // stp x16, x30, [sp, #-16]!
	plt0Slot := pltGotVaddr + 16
	binary.LittleEndian.PutUint32(buf[plt0Off+4:], encodeAdrpX16(segVaddr+uint64(plt0Off+4), plt0Slot))
	binary.LittleEndian.PutUint32(buf[plt0Off+8:], 0xf9400211|uint32(((plt0Slot&0xfff)>>3)<<10))
	binary.LittleEndian.PutUint32(buf[plt0Off+12:], 0x91000210|uint32((plt0Slot&0xfff)<<10))
	binary.LittleEndian.PutUint32(buf[plt0Off+16:], 0xd61f0220) // br x17

	for k, slot := range slots {
		off := plt0Off + 32 + k*16
		binary.LittleEndian.PutUint32(buf[off:], encodeAdrpX16(segVaddr+uint64(off), slot))
		binary.LittleEndian.PutUint32(buf[off+4:], 0xf9400211|uint32(((slot&0xfff)>>3)<<10))
		binary.LittleEndian.PutUint32(buf[off+8:], 0x91000210|uint32((slot&0xfff)<<10))
		binary.LittleEndian.PutUint32(buf[off+12:], 0xd61f0220)
	}

	vaddr, size, entSize, ok := scanAArch64Plt(buf, segVaddr, slots, pltGotVaddr)
	if !ok || vaddr != segVaddr+uint64(plt0Off) || size != 32+32 || entSize != 16 {
		t.Fatalf("standard PLT = (0x%x, 0x%x, %d, %v), want (0x%x, 0x40, 16, true)",
			vaddr, size, entSize, ok, segVaddr+uint64(plt0Off))
	}

	// BTI 24-byte entries without PLT0.
	btiBuf := make([]byte, 0x100)
	for k, slot := range slots {
		off := 0x10 + k*24
		binary.LittleEndian.PutUint32(btiBuf[off:], 0xd503245f) // bti c
		binary.LittleEndian.PutUint32(btiBuf[off+4:], encodeAdrpX16(segVaddr+uint64(off+4), slot))
		binary.LittleEndian.PutUint32(btiBuf[off+8:], 0xf9400211|uint32(((slot&0xfff)>>3)<<10))
		binary.LittleEndian.PutUint32(btiBuf[off+12:], 0x91000210|uint32((slot&0xfff)<<10))
		binary.LittleEndian.PutUint32(btiBuf[off+16:], 0xd61f0220)
		binary.LittleEndian.PutUint32(btiBuf[off+20:], 0xd503201f) // nop
	}
	vaddr, size, entSize, ok = scanAArch64Plt(btiBuf, segVaddr, slots, pltGotVaddr)
	if !ok || vaddr != segVaddr+0x10 || size != 48 || entSize != 24 {
		t.Fatalf("BTI PLT = (0x%x, 0x%x, %d, %v), want (0x%x, 0x30, 24, true)",
			vaddr, size, entSize, ok, segVaddr+0x10)
	}
}

func TestCalculateVerneedSizeLLDSeparatedLayout(t *testing.T) {
	// LLD places all Elf64_Verneed structs first, then all Elf64_Vernaux structs.
	buf := make([]byte, 0x100)
	base := 0x20
	// Verneed[0]: cnt=1, aux=0x20 (points to +0x20), next=0x10
	binary.LittleEndian.PutUint16(buf[base+0:], 1)
	binary.LittleEndian.PutUint16(buf[base+2:], 1)
	binary.LittleEndian.PutUint32(buf[base+8:], 0x20)
	binary.LittleEndian.PutUint32(buf[base+12:], 0x10)
	// Verneed[1]: cnt=1, aux=0x20 (points to +0x30), next=0
	binary.LittleEndian.PutUint16(buf[base+0x10:], 1)
	binary.LittleEndian.PutUint16(buf[base+0x12:], 1)
	binary.LittleEndian.PutUint32(buf[base+0x18:], 0x20)
	binary.LittleEndian.PutUint32(buf[base+0x1c:], 0)
	// Vernaux[0] at +0x20 (next=0), Vernaux[1] at +0x30 (next=0)

	r, _ := testReaderForBlob(t, buf)
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Vaddr: 0, Offset: 0, Memsz: 0x100}}
	r.verneedVaddr = uint64(base)
	r.verneedNum = 2

	if got := r.calculateVerneedSize(); got != 0x40 {
		t.Fatalf("LLD verneed size = 0x%x, want 0x40", got)
	}
}

func TestRebuildFileLayoutNonZeroMinVaddrAndPreservesBss(t *testing.T) {
	// Segment starts at Vaddr=0x4000 with Align=0x4000; PT_GNU_STACK has Vaddr=0.
	// Also put live RAM bytes in the .bss tail (offset 0x18..0x20 beyond Filesz=0x18).
	dump := make([]byte, 0x200)
	const ramBssSentinel = uint64(0xdeadbeefcafebabe)
	binary.LittleEndian.PutUint64(dump[0x18:], ramBssSentinel)

	r, _ := testReaderForBlob(t, dump)
	r.BaseAddr = 0x7000000000
	r.ElfHeader = &Elf64_Ehdr{
		Magic: [4]byte{0x7f, 'E', 'L', 'F'}, Class: ELFCLASS64, Data: ELFDATA2LSB,
		IdentVersion: 1, Type: ET_DYN, Machine: EM_AARCH64, Version: 1, Ehsize: sizeofEhdr,
	}
	r.Phdrs = []Elf64_Phdr{
		{Type: PT_LOAD, Flags: PF_R | PF_W, Offset: 0, Vaddr: 0x4000, Filesz: 0x18, Memsz: 0x20, Align: 0x4000},
		{Type: PT_GNU_STACK, Flags: PF_R | PF_W, Offset: 0, Vaddr: 0, Filesz: 0, Memsz: 0, Align: 0},
	}

	outPath := filepath.Join(t.TempDir(), "out.so")
	reb, err := NewElfRebuilder(r, outPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reb.OutFile.Close() })

	if _, err := reb.rebuildFileLayout(); err != nil {
		t.Fatal(err)
	}
	if reb.Phdrs[1].Offset != 0 || reb.Phdrs[1].Vaddr != 0 {
		t.Fatalf("PT_GNU_STACK underflowed: offset=0x%x vaddr=0x%x", reb.Phdrs[1].Offset, reb.Phdrs[1].Vaddr)
	}
	if reb.Phdrs[0].Offset%reb.Phdrs[0].Align != reb.Phdrs[0].Vaddr%reb.Phdrs[0].Align {
		t.Fatalf("PT_LOAD align congruence broken: off=0x%x va=0x%x al=0x%x",
			reb.Phdrs[0].Offset, reb.Phdrs[0].Vaddr, reb.Phdrs[0].Align)
	}
	if got := reb.readUint64OutAt(reb.Phdrs[0].Offset + 0x18); got != ramBssSentinel {
		t.Fatalf("RAM .bss bytes were not preserved: got 0x%x, want 0x%x", got, ramBssSentinel)
	}
}

func TestCheckerCatchesSpecViolations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spec-bad.so")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	ehdr := Elf64_Ehdr{
		Magic: [4]byte{0x7f, 'E', 'L', 'F'}, Class: ELFCLASS64, Data: ELFDATA2LSB,
		IdentVersion: 1, Type: ET_DYN, Machine: EM_AARCH64, Version: 1,
		Ehsize: sizeofEhdr, Phentsize: sizeofPhdr, Phnum: 1, PhdrOffset: sizeofEhdr,
		ShdrOffset: 0x100, Shentsize: sizeofShdr, Shnum: 3, Shstrndx: 0,
	}
	phdrs := []Elf64_Phdr{{Type: PT_LOAD, Flags: PF_R, Offset: 0, Vaddr: 0, Filesz: 0x200, Memsz: 0x200, Align: 0x1000}}
	shdrs := []Elf64_Shdr{
		{Addralign: 8}, // bad: non-zero null section
		{Type: SHT_RELA, Flags: SHF_ALLOC | SHF_INFO_LINK, Addr: 0x80, Offset: 0x80, Size: 0x20, Info: 0, Addralign: 8}, // bad: SHF_INFO_LINK with info=0
		{Type: SHT_PROGBITS, Flags: SHF_ALLOC, Addr: 0x90, Offset: 0x90, Size: 0x20, Addralign: 8},                      // bad: overlaps section 1
	}
	buf := make([]byte, 0x200)
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, &ehdr)
	copy(buf[0:], b.Bytes())
	b.Reset()
	_ = binary.Write(&b, binary.LittleEndian, phdrs)
	copy(buf[sizeofEhdr:], b.Bytes())
	b.Reset()
	_ = binary.Write(&b, binary.LittleEndian, shdrs)
	copy(buf[0x100:], b.Bytes())
	if _, err := f.Write(buf); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	issues := CheckFixedElf(log.NewWithOptions(io.Discard, log.Options{}), path, 0)
	for _, want := range []string{"shdr[0]:non_zero_null_section", "bad_info_link", "shdr:overlap"} {
		if !containsIssue(issues, want) {
			t.Errorf("expected issue %q, got %v", want, issues)
		}
	}
}
