package tests

import (
	"debug/elf"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sf "github.com/Arsylk/gosofix/pkg"
	"github.com/charmbracelet/log"
)

const dumpBase = uint64(0x7000000000)

// Replace the RELR tags in buildRelrDumpImage, retaining the symbol metadata.
func setDynamicTags(t *testing.T, img []byte, tags ...sf.Elf64_Dyn) {
	t.Helper()
	tags = append(tags, sf.Elf64_Dyn{Tag: sf.DT_NULL})
	putStruct(t, img, 0x250, tags)
	size := uint64(5+len(tags)) * 16
	putStruct(t, img, 0x78+32, []uint64{size, size})
}

func TestRuntimeSlotsAndSymbols(t *testing.T) {
	img := buildRelrDumpImage(t, dumpBase)
	// Keep metadata in the writable load to exercise the residual scan too.
	putStruct(t, img, 0x228, uint64(0x500))
	putStruct(t, img, 0x140, []uint32{1, 4, 1, 0, 2, 3, 0})
	copy(img[0x100:], "\x00_end\x00")
	putStruct(t, img, 0x500, []sf.Elf64_Sym{
		{},
		{Info: 0x10, Shndx: sf.SHN_ABS, Value: dumpBase + 0x408},
		{Name: 1, Info: 0x10, Shndx: 7, Value: dumpBase + uint64(len(img))},
		{Info: 0x11, Shndx: 7, Value: dumpBase + 0x450, Size: 12},
	})
	relas := []sf.Elf64_Rela{
		{Offset: 0x400, Info: uint64(sf.R_AARCH64_RELATIVE), Addend: int64(dumpBase + 0x420)},
		{Offset: 0x408, Info: uint64(sf.R_AARCH64_RELATIVE), Addend: 0x420},
		{Offset: 0x410, Info: uint64(sf.R_AARCH64_RELATIVE), Addend: 0x420},
		{Offset: 0x418, Info: uint64(sf.R_AARCH64_PREL64)},
		{Offset: 0x420, Info: uint64(sf.R_AARCH64_TLS_TPREL)},
		{Offset: 0x428, Info: uint64(sf.R_AARCH64_RELATIVE), Addend: -16},
		{Offset: 0x430, Info: uint64(sf.R_AARCH64_RELATIVE), Addend: 0x1000},
		{Offset: 0x450, Info: 3<<32 | uint64(sf.R_AARCH64_COPY)},
	}
	setDynamicTags(t, img,
		sf.Elf64_Dyn{Tag: sf.DT_RELA, Val: 0x300},
		sf.Elf64_Dyn{Tag: sf.DT_RELASZ, Val: uint64(24 * len(relas))},
		sf.Elf64_Dyn{Tag: sf.DT_RELAENT, Val: 24},
	)
	putStruct(t, img, 0x300, relas)
	const external = uint64(0x7605c4abc8)
	putStruct(t, img, 0x400, []uint64{external, dumpBase + 0x600, 0, dumpBase + 8, dumpBase + 16, dumpBase - 16, dumpBase + 0x1000})
	putStruct(t, img, 0x450, []uint64{dumpBase + 32, dumpBase + 40, dumpBase + 48})
	out := testFixAndVerify(t, writeTempELF(t, img), dumpBase, "runtime")
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for off, want := range map[int]uint64{
		0x310: 0x420, 0x340: 0x420, // keep addends even for redirected and cleared slots
		0x400: external, 0x408: 0x600, 0x410: 0, 0x418: dumpBase + 8, 0x420: dumpBase + 16,
		0x428: ^uint64(15), 0x430: 0x1000,
		0x450: dumpBase + 32, 0x458: dumpBase + 40, 0x460: 48,
		0x520: dumpBase + 0x408, 0x538: 0x1000,
	} {
		if got := binary.LittleEndian.Uint64(data[off:]); got != want {
			t.Errorf("word at %#x = %#x, want %#x", off, got, want)
		}
	}
	if got := binary.LittleEndian.Uint16(data[0x51e:]); got != sf.SHN_ABS {
		t.Errorf("absolute index = %#x", got)
	}
	idx := binary.LittleEndian.Uint16(data[0x536:])
	f, err := elf.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if int(idx) >= len(f.Sections) || f.Sections[idx].Addr+f.Sections[idx].Size != 0x1000 {
		t.Errorf("_end has wrong section %d", idx)
	}

	// The standalone verifier must still detect an unprotected residual.
	putStruct(t, data, 0x460, dumpBase+48)
	if err := os.WriteFile(out, data, 0600); err != nil {
		t.Fatal(err)
	}
	issues := sf.CheckFixedElf(log.New(io.Discard), out, dumpBase)
	if len(issues) != 1 || !strings.Contains(issues[0], "residual_addrs: 1 ") {
		t.Fatalf("residual issues = %v", issues)
	}
}

func TestMissingDynamicTerminator(t *testing.T) {
	img := buildRelrDumpImage(t, dumpBase)
	out := testFixAndVerify(t, writeTempELF(t, img), dumpBase, "terminated")
	for _, path := range []string{writeTempELF(t, img), out} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		putStruct(t, data, 0x280, sf.Elf64_Dyn{Tag: sf.DT_STRSZ, Val: 8})
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if path == out {
			issues := sf.CheckFixedElf(log.New(io.Discard), path, 0)
			if !strings.Contains(strings.Join(issues, " "), "DT_NULL") {
				t.Fatalf("checker issues = %v", issues)
			}
		} else {
			_, err := sf.FixELFHeaders(path, dumpBase, filepath.Join(t.TempDir(), "out"), 0)
			if err == nil || !strings.Contains(err.Error(), "DT_NULL") {
				t.Fatalf("reader error = %v", err)
			}
		}
	}
}

func TestTruncationHintPipeline(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset uint64
		want   string
	}{
		{"packed offset", 0x1200, "offset_past_eof"},
		{"packed size", 0xff8, "truncated_blob"},
		{"segment copy", 0, "source range exceeds dump"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			img := buildRelrDumpImage(t, dumpBase)
			putStruct(t, img, 0x40+32, []uint64{0x2000, 0x2000})
			if tc.offset != 0 {
				setDynamicTags(t, img, sf.Elf64_Dyn{Tag: sf.DT_ANDROID_RELA, Val: tc.offset}, sf.Elf64_Dyn{Tag: sf.DT_ANDROID_RELASZ, Val: 24})
			}
			_, err := sf.FixELFHeaders(writeTempELF(t, img), dumpBase, filepath.Join(t.TempDir(), "out"), 0)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "multi-segment ELF mapping") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

// Exercise metadata found in the optional live dumps on every checkout.
func TestPackedRelocationsAndTLSMetadata(t *testing.T) {
	img := buildRelrDumpImage(t, dumpBase)
	// Move dynstr past the expanded program header table.
	putStruct(t, img, 0x208, uint64(0x600))
	copy(img[0x600:], "\x00V1\x00")
	putStruct(t, img, 56, uint16(4))
	putStruct(t, img, 0xb0, []sf.Elf64_Phdr{
		{Type: sf.PT_TLS, Flags: sf.PF_R, Vaddr: 0x700, Filesz: 8, Memsz: 24, Align: 8},
		{Type: sf.PT_GNU_PROPERTY, Flags: sf.PF_R, Vaddr: 0x640, Filesz: 32, Memsz: 32, Align: 8},
	})
	putStruct(t, img, 0x640, []uint32{4, 16, 5, 0x00554e47, 0xc0000000, 4, 1, 0})
	// One version definition with its Verdaux immediately following.
	putStruct(t, img, 0x680, []uint16{1, 1, 1, 1})
	putStruct(t, img, 0x688, []uint32{0x591, 20, 0, 1, 0})
	// APS2 group of one TLS_TPREL at 0x480. Its value resembles a pointer.
	packed := []byte{'A', 'P', 'S', '2', 1, 0, 1, 0, 0x80, 0x09, 0x86, 0x08}
	copy(img[0x380:], packed)
	putStruct(t, img, 0x480, dumpBase+0x900)
	setDynamicTags(t, img,
		sf.Elf64_Dyn{Tag: sf.DT_RELR, Val: 0x300}, sf.Elf64_Dyn{Tag: sf.DT_RELRSZ, Val: 8},
		sf.Elf64_Dyn{Tag: sf.DT_RELRENT, Val: 8},
		sf.Elf64_Dyn{Tag: sf.DT_ANDROID_RELA, Val: 0x380}, sf.Elf64_Dyn{Tag: sf.DT_ANDROID_RELASZ, Val: uint64(len(packed))},
		sf.Elf64_Dyn{Tag: sf.DT_VERDEF, Val: 0x680}, sf.Elf64_Dyn{Tag: sf.DT_VERDEFNUM, Val: 1},
	)
	out := testFixAndVerify(t, writeTempELF(t, img), dumpBase, "packed")
	f, err := elf.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for name, want := range map[string]uint64{
		".note.gnu.property": 32, ".gnu.version_d": 28, ".tdata": 8, ".tbss": 16,
		".android.rela.dyn": uint64(len(packed)), ".relr.dyn": 8, ".got": 8,
	} {
		if sec := f.Section(name); sec == nil || sec.Size != want {
			t.Errorf("want %s of size %d, got %v", name, want, sec)
		}
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint64(data[0x480:]); got != dumpBase+0x900 {
		t.Errorf("packed TLS slot changed to %#x", got)
	}
}
