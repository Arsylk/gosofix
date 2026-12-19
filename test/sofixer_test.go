package tests

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	sofixer "github.com/Arsylk/gosofix/pkg"
)

// ============================================================
// Unit Tests
// ============================================================

// TestRelocationConstants locks the on-the-wire values for the AArch64
// dynamic relocation types against the ARM ELF ABI (IHI 0056F §4.6.6).
// Catches regressions like the historic R_AARCH64_COPY = 0x108 typo.
func TestRelocationConstants(t *testing.T) {
	cases := []struct {
		name string
		got  sofixer.RelocationType
		want uint32
	}{
		{"COPY", sofixer.R_AARCH64_COPY, 1024},
		{"GLOB_DAT", sofixer.R_AARCH64_GLOB_DAT, 1025},
		{"JUMP_SLOT", sofixer.R_AARCH64_JUMP_SLOT, 1026},
		{"RELATIVE", sofixer.R_AARCH64_RELATIVE, 1027},
		{"TLS_DTPMOD", sofixer.R_AARCH64_TLS_DTPMOD, 1028},
		{"TLS_DTPREL", sofixer.R_AARCH64_TLS_DTPREL, 1029},
		{"TLS_TPREL", sofixer.R_AARCH64_TLS_TPREL, 1030},
		{"TLSDESC", sofixer.R_AARCH64_TLSDESC, 1031},
		{"IRELATIVE", sofixer.R_AARCH64_IRELATIVE, 1032},
		{"ABS64", sofixer.R_AARCH64_ABS64, 257},
		{"PREL64", sofixer.R_AARCH64_PREL64, 260},
	}
	for _, tc := range cases {
		if uint32(tc.got) != tc.want {
			t.Errorf("R_AARCH64_%s = %d (0x%x), want %d (0x%x)",
				tc.name, uint32(tc.got), uint32(tc.got), tc.want, tc.want)
		}
	}
}

func TestRelrDynamicConstants(t *testing.T) {
	cases := []struct {
		name string
		got  sofixer.DT_Tag
		want uint64
	}{
		{"DT_RELRSZ", sofixer.DT_RELRSZ, 35},
		{"DT_RELR", sofixer.DT_RELR, 36},
		{"DT_RELRENT", sofixer.DT_RELRENT, 37},
		{"DT_ANDROID_RELR", sofixer.DT_ANDROID_RELR, 0x6fffe000},
		{"DT_ANDROID_RELRSZ", sofixer.DT_ANDROID_RELRSZ, 0x6fffe001},
		{"DT_ANDROID_RELRENT", sofixer.DT_ANDROID_RELRENT, 0x6fffe003},
		{"DT_ANDROID_RELRCOUNT", sofixer.DT_ANDROID_RELRCOUNT, 0x6fffe005},
	}
	for _, tc := range cases {
		if uint64(tc.got) != tc.want {
			t.Errorf("%s = 0x%x, want 0x%x", tc.name, uint64(tc.got), tc.want)
		}
	}
	if uint32(sofixer.SHT_ANDROID_RELR) != 0x6fffff00 {
		t.Errorf("SHT_ANDROID_RELR = 0x%x, want 0x6fffff00", uint32(sofixer.SHT_ANDROID_RELR))
	}
}

func TestDecodeSLEB128(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want int64
		n    int
	}{
		{"zero", []byte{0x00}, 0, 1},
		{"one", []byte{0x01}, 1, 1},
		{"neg_one", []byte{0x7f}, -1, 1},
		{"128", []byte{0x80, 0x01}, 128, 2},
		{"neg_two", []byte{0x7e}, -2, 1},
		{"neg_127", []byte{0x81, 0x7f}, -127, 2},
		{"twelve", []byte{0x0c}, 12, 1},
		// Empty input: returns zero with zero bytes consumed.
		{"empty", []byte{}, 0, 0},
		// Malformed: never-terminating continuation bytes. Bails after 10 bytes.
		{"runaway", bytes.Repeat([]byte{0x80}, 32), 0, 10},
	}
	for _, tt := range tests {
		got, n := sofixer.DecodeSLEB128(tt.raw)
		if got != tt.want || n != tt.n {
			t.Errorf("DecodeSLEB128(%s) = (%d,%d), want (%d,%d)",
				tt.name, got, n, tt.want, tt.n)
		}
	}
}

func TestDemangleSymbol(t *testing.T) {
	if got := sofixer.DemangleSymbol("_Z3foov"); got != "foo()" {
		t.Errorf("_Z3foov -> %q, want \"foo()\"", got)
	}
	if got := sofixer.DemangleSymbol("plain_name"); got != "plain_name" {
		t.Errorf("plain_name -> %q, want \"plain_name\"", got)
	}
}

func TestAlignUp(t *testing.T) {
	cases := []struct{ val, align, want uint64 }{
		{0, 8, 0}, {1, 8, 8}, {7, 8, 8}, {8, 8, 8}, {9, 8, 16},
		{0, 0, 0},
	}
	for _, c := range cases {
		if got := sofixer.AlignUp(c.val, c.align); got != c.want {
			t.Errorf("AlignUp(%d,%d)=%d, want %d", c.val, c.align, got, c.want)
		}
	}
}

// validElfHeader returns a 64-byte ELF64 AArch64 ET_DYN header that passes
// every ReadElfHeader validation. Per-test mutations live next to their case.
func validElfHeader() []byte {
	b := make([]byte, 64)
	copy(b[0:4], []byte{0x7f, 'E', 'L', 'F'})
	b[4] = 2                                     // EI_CLASS = ELFCLASS64
	b[5] = 1                                     // EI_DATA  = little endian
	b[6] = 1                                     // EI_VERSION
	binary.LittleEndian.PutUint16(b[16:18], 3)   // e_type = ET_DYN
	binary.LittleEndian.PutUint16(b[18:20], 183) // e_machine = EM_AARCH64
	binary.LittleEndian.PutUint32(b[20:24], 1)   // e_version
	binary.LittleEndian.PutUint16(b[52:54], 64)  // e_ehsize
	binary.LittleEndian.PutUint16(b[54:56], 56)  // e_phentsize
	binary.LittleEndian.PutUint16(b[56:58], 0)   // e_phnum (zero → triggers phdr error, but it's our error)
	return b
}

func writeTempELF(t *testing.T, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "input.so")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFixELFHeaders_ErrorPaths(t *testing.T) {
	outDir := t.TempDir()
	out := filepath.Join(outDir, "out.so")

	t.Run("missing file", func(t *testing.T) {
		_, err := sofixer.FixELFHeaders("/nonexistent/path.so", 0x1000, out, 0)
		if err == nil {
			t.Fatal("expected error for missing input")
		}
	})

	t.Run("same input and output", func(t *testing.T) {
		path := writeTempELF(t, validElfHeader())
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err = sofixer.FixELFHeaders(path, 0x1000, path, 0)
		if err == nil || !strings.Contains(err.Error(), "same file") {
			t.Fatalf("expected same-file error, got: %v", err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("same-file rejection modified input")
		}
	})

	t.Run("failed rebuild preserves output", func(t *testing.T) {
		path := writeTempELF(t, validElfHeader())
		const sentinel = "existing output"
		if err := os.WriteFile(out, []byte(sentinel), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := sofixer.FixELFHeaders(path, 0x1000, out, 0)
		if err == nil {
			t.Fatal("expected rebuild error")
		}
		got, readErr := os.ReadFile(out)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(got) != sentinel {
			t.Fatalf("failed rebuild replaced output with %q", got)
		}
	})

	t.Run("invalid verbosity", func(t *testing.T) {
		_, err := sofixer.FixELFHeaders("/dev/null", 0x1000, out, 99)
		if err == nil || !strings.Contains(err.Error(), "invalid verbosity") {
			t.Fatalf("expected verbosity error, got: %v", err)
		}
	})

	t.Run("bad magic", func(t *testing.T) {
		hdr := validElfHeader()
		hdr[0] = 'X'
		_, err := sofixer.FixELFHeaders(writeTempELF(t, hdr), 0x1000, out, 0)
		if err == nil || !strings.Contains(err.Error(), "magic") {
			t.Fatalf("expected magic error, got: %v", err)
		}
	})

	t.Run("ELF32 rejected", func(t *testing.T) {
		hdr := validElfHeader()
		hdr[4] = 1 // ELFCLASS32
		_, err := sofixer.FixELFHeaders(writeTempELF(t, hdr), 0x1000, out, 0)
		if err == nil || !strings.Contains(err.Error(), "class") {
			t.Fatalf("expected class error, got: %v", err)
		}
	})

	t.Run("big endian rejected", func(t *testing.T) {
		hdr := validElfHeader()
		hdr[5] = 2 // ELFDATA2MSB
		_, err := sofixer.FixELFHeaders(writeTempELF(t, hdr), 0x1000, out, 0)
		if err == nil || !strings.Contains(err.Error(), "data encoding") {
			t.Fatalf("expected data encoding error, got: %v", err)
		}
	})

	t.Run("wrong architecture", func(t *testing.T) {
		hdr := validElfHeader()
		binary.LittleEndian.PutUint16(hdr[18:20], 62) // EM_X86_64
		_, err := sofixer.FixELFHeaders(writeTempELF(t, hdr), 0x1000, out, 0)
		if err == nil || !strings.Contains(err.Error(), "architecture") {
			t.Fatalf("expected architecture error, got: %v", err)
		}
	})

	t.Run("invalid version", func(t *testing.T) {
		hdr := validElfHeader()
		hdr[6] = 0
		_, err := sofixer.FixELFHeaders(writeTempELF(t, hdr), 0x1000, out, 0)
		if err == nil || !strings.Contains(err.Error(), "version") {
			t.Fatalf("expected version error, got: %v", err)
		}
	})

	t.Run("wrong ehsize", func(t *testing.T) {
		hdr := validElfHeader()
		binary.LittleEndian.PutUint16(hdr[52:54], 52) // ELF32 size
		_, err := sofixer.FixELFHeaders(writeTempELF(t, hdr), 0x1000, out, 0)
		if err == nil || !strings.Contains(err.Error(), "header size") {
			t.Fatalf("expected ehsize error, got: %v", err)
		}
	})

	t.Run("wrong phentsize", func(t *testing.T) {
		hdr := validElfHeader()
		binary.LittleEndian.PutUint16(hdr[54:56], 32)
		_, err := sofixer.FixELFHeaders(writeTempELF(t, hdr), 0x1000, out, 0)
		if err == nil || !strings.Contains(err.Error(), "program header entry size") {
			t.Fatalf("expected phentsize error, got: %v", err)
		}
	})

	t.Run("ET_EXEC rejected", func(t *testing.T) {
		hdr := validElfHeader()
		binary.LittleEndian.PutUint16(hdr[16:18], 2) // ET_EXEC
		_, err := sofixer.FixELFHeaders(writeTempELF(t, hdr), 0x1000, out, 0)
		if err == nil || !strings.Contains(err.Error(), "type") {
			t.Fatalf("expected type error, got: %v", err)
		}
	})

	t.Run("truncated header", func(t *testing.T) {
		_, err := sofixer.FixELFHeaders(writeTempELF(t, []byte{0x7f, 'E', 'L', 'F'}), 0x1000, out, 0)
		if err == nil {
			t.Fatal("expected error for truncated header")
		}
	})
}

func TestSymbolBindType(t *testing.T) {
	var sym sofixer.Elf64_Sym
	sym.Info = (uint8(sofixer.STB_GLOBAL) << 4) | uint8(sofixer.STT_FUNC)
	if got := sym.StBind(); got != sofixer.STB_GLOBAL {
		t.Errorf("stBind: got %v, want STB_GLOBAL", got)
	}
	if got := sym.StType(); got != sofixer.STT_FUNC {
		t.Errorf("stType: got %v, want STT_FUNC", got)
	}
}

// ============================================================
// Sample dump regression tests
// ============================================================

func testFixAndVerify(t *testing.T, inputPath string, baseAddr uint64, label string) string {
	t.Helper()
	tmpDir := t.TempDir()
	outputPath := filepath.Join(tmpDir, "output.so")
	issues, err := sofixer.FixELFHeaders(inputPath, baseAddr, outputPath, 0)
	if err != nil {
		t.Fatalf("[%s] FixELFHeaders failed: %v", label, err)
	}
	t.Logf("[%s] output=%s", label, outputPath)
	for _, iss := range issues {
		t.Errorf("[%s] verifier flagged issue: %s", label, iss)
	}
	info, err := os.Stat(outputPath)
	if err != nil || info.Size() == 0 {
		t.Fatalf("[%s] output missing or empty", label)
	}
	return outputPath
}

func TestSampleDumps(t *testing.T) {
	if _, err := exec.LookPath("readelf"); err != nil {
		t.Skip("readelf not in PATH; skipping sample regression tests")
	}
	repoRoot := "../samples"

	type sample struct {
		file         string
		base         uint64
		name         string
		wantSections []string
	}
	samples := []sample{
		{"libjiagu.so_dump_0x759b2b2000.so", 0x759b2b2000, "jiagu", []string{".plt", ".eh_frame"}},
		{"libdexprotector.so_dump_0x6ddc6d8000.so", 0x6ddc6d8000, "dexprotector", nil},
		{"saitcza.so_dump_0x76c8436000.so", 0x76c8436000, "saitcza", []string{".plt", ".eh_frame"}},
		{"libstubiest.so_dump_0x7572b00000.so", 0x7572b00000, "stubiest", []string{".note.gnu.build-id", ".note.android.ident", ".plt", ".eh_frame"}},
		{"libSt9w.so_dump_0x7366c6e000.so", 0x7366c6e000, "St9w", []string{".plt", ".eh_frame"}},
		{"libriskdetector.so_dump_0x6f3d8f4000.so", 0x6f3d8f4000, "riskdetector", []string{".plt", ".eh_frame"}},
		{"libhunter.so_dump_0x6bfda14000.so", 0x6bfda14000, "hunter", []string{".plt", ".eh_frame"}},
		{"libuseard.so_dump_0x71fcfa8000.so", 0x71fcfa8000, "useard", []string{".plt", ".eh_frame"}},
		{"libhjqqi.so_dump_0x76d8733000.so", 0x76d8733000, "hjqqi", []string{".plt", ".eh_frame"}},
		{"libqvjgup_0x76eb6d9000.so", 0x76eb6d9000, "qvjgup", []string{".plt", ".eh_frame"}},
		{"libwcyrugw.so_dump_0x76d8714000.so", 0x76d8714000, "wcyrugw", []string{".plt", ".eh_frame"}},
		{"libso_pdr_0x6ce858f000.so", 0x6ce858f000, "so_pdr", []string{".plt", ".eh_frame"}},
		{"libbhiak_0x6c18908000.so.BAK", 0x6c18908000, "bhiak", []string{".plt", ".eh_frame"}},
	}
	optional := []sample{
		// Android 16 live RAM dumps covering APS2 packed relocs, RELR bitmaps,
		// BTI PLT stubs, 8-byte .note.gnu.property, DT_VERDEF, and PT_TLS (.tdata/.tbss).
		{"libz.so_0x75dd814000.bin", 0x75dd814000, "android16_libz", []string{".note.gnu.property", ".android.rela.dyn", ".relr.dyn", ".plt", ".eh_frame", ".got", ".got.plt"}},
		{"libc.so_0x760f88f000.bin", 0x760f88f000, "android16_libc", []string{".note.gnu.property", ".gnu.version_d", ".gnu.version_r", ".tdata", ".tbss", ".plt", ".eh_frame", ".got", ".got.plt"}},
	}

	for _, s := range optional {
		if _, err := os.Stat(filepath.Join(repoRoot, s.file)); os.IsNotExist(err) {
			t.Logf("optional local dump %s absent", s.file)
			continue
		}
		samples = append(samples, s)
	}
	for _, s := range samples {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			inputPath := filepath.Join(repoRoot, s.file)
			if _, err := os.Stat(inputPath); os.IsNotExist(err) {
				t.Fatalf("committed sample %s is missing", s.file)
			}

			outputPath := testFixAndVerify(t, inputPath, s.base, s.name)

			// Verify ELF header
			f, err := os.Open(outputPath)
			if err != nil {
				t.Fatal(err)
			}
			var ehdr sofixer.Elf64_Ehdr
			if err := binary.Read(f, binary.LittleEndian, &ehdr); err != nil {
				f.Close()
				t.Fatal(err)
			}
			f.Close()

			if ehdr.Magic != [4]byte{0x7f, 'E', 'L', 'F'} {
				t.Error("bad magic")
			}
			if ehdr.Class != 2 {
				t.Error("not 64-bit")
			}
			if ehdr.Machine != 183 {
				t.Error("not AArch64")
			}
			if ehdr.Phnum == 0 {
				t.Error("no program headers")
			}
			if ehdr.Type != 3 {
				t.Errorf("expected ET_DYN(3), got %d", ehdr.Type)
			}
			if ehdr.Shnum == 0 {
				t.Error("section header count is zero")
			}

			// Verify dynamic section has key tags
			dynOut, err := exec.Command("readelf", "-d", outputPath).CombinedOutput()
			if err != nil {
				t.Errorf("readelf -d failed: %v", err)
				return
			}
			if s := string(dynOut); !strings.Contains(s, "SYMTAB") || !strings.Contains(s, "STRTAB") {
				t.Error("dynamic section missing SYMTAB or STRTAB")
			}

			// Verify section headers (wide mode so long names like .note.gnu.property are not truncated)
			secOut, err := exec.Command("readelf", "-W", "-S", outputPath).CombinedOutput()
			if err != nil {
				t.Errorf("readelf -S failed: %v", err)
				return
			}
			secStr := string(secOut)
			for _, name := range append([]string{".dynsym", ".dynstr", ".shstrtab"}, s.wantSections...) {
				if !strings.Contains(secStr, name) {
					t.Errorf("output missing section %q", name)
				}
			}

			// Verify defined function symbols have valid section indices and no BAD[...] entries exist.
			symOut, err := exec.Command("readelf", "--dyn-syms", outputPath).CombinedOutput()
			if err != nil {
				t.Errorf("readelf --dyn-syms failed: %v", err)
				return
			}
			if strings.Contains(string(symOut), "BAD[") {
				t.Errorf("readelf --dyn-syms reported out-of-range section index (BAD[...]):\n%s", symOut)
			}
			for line := range strings.SplitSeq(string(symOut), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 8 && strings.Contains(line, "FUNC") && !strings.Contains(line, "UND") {
					ndx := fields[6]
					if ndx == "0" || ndx == "UND" {
						t.Errorf("defined function symbol has invalid section index (Ndx=%s): %s", ndx, line)
					}
				}
			}

			// Verify llvm-objdump parses headers (and resolves @plt stubs when .plt exists) cleanly.
			if _, err := exec.LookPath("llvm-objdump"); err == nil {
				if out, err := exec.Command("llvm-objdump", "-h", outputPath).CombinedOutput(); err != nil {
					t.Errorf("llvm-objdump -h failed: %v\n%s", err, out)
				}
				if strings.Contains(secStr, ".plt ") {
					pltOut, err := exec.Command("llvm-objdump", "-d", "--section=.plt", outputPath).CombinedOutput()
					if err != nil {
						t.Errorf("llvm-objdump -d --section=.plt failed: %v\n%s", err, pltOut)
					} else if !strings.Contains(string(pltOut), "@plt>:") {
						t.Errorf("llvm-objdump .plt disassembly did not resolve any @plt labels")
					}
				}
			}

			// Verify all readelf invocations succeed
			for _, args := range [][]string{
				{"-h", outputPath},
				{"-l", outputPath},
				{"-S", outputPath},
				{"-d", outputPath},
				{"--dyn-syms", outputPath},
				{"-r", outputPath},
			} {
				if out, err := exec.Command("readelf", args...).CombinedOutput(); err != nil {
					t.Errorf("readelf %v failed: %v\n%s", args, err, out)
				}
			}
		})
	}
}
