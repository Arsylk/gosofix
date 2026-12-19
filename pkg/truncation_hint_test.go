package sofixer

import (
	"fmt"
	"strings"
	"testing"
)

// Regression for gomemdump ISSUE-MULTI-SEGMENT-ELF.md: a dump holding only the
// r-xp segment of libPhoenixAndroid.so (0x35c000 bytes) with PT_DYNAMIC at
// 0x377188 must explain the likely cause, not just report the bad offset.
func TestTruncatedDumpGetsMultiSegmentHint(t *testing.T) {
	r, f := testReaderForBlob(t, make([]byte, 0x1000))
	r.Phdrs = []Elf64_Phdr{
		{Type: PT_LOAD, Offset: 0, Filesz: 0x1000, Memsz: 0x1000},
		{Type: PT_LOAD, Offset: 0x3000, Filesz: 0x2000, Memsz: 0x2000},
		{Type: PT_DYNAMIC, Offset: 0x3188, Filesz: 0x200, Memsz: 0x200},
	}
	_, err := readArray[Elf64_Dyn](f, 0x3188, 0x20, "DT_DYNAMIC")
	err = fmt.Errorf("failed to read dynamic section: %w", r.withTruncationHint(err))
	if !strings.Contains(err.Error(), "past file size") || !strings.Contains(err.Error(), "multi-segment ELF mapping") {
		t.Fatalf("missing hint: %v", err)
	}
}

// When the headers fit the file the failure is something else (a corrupt
// d_ptr, say), and the multi-segment hint would mislead.
func TestNoHintWhenSegmentsFitFile(t *testing.T) {
	r, f := testReaderForBlob(t, make([]byte, 0x1000))
	r.Phdrs = []Elf64_Phdr{{Type: PT_LOAD, Offset: 0, Filesz: 0x1000, Memsz: 0x1000}}
	_, err := readArray[Elf64_Dyn](f, 0x5000, 1, "DT_DYNAMIC")
	if err == nil || strings.Contains(r.withTruncationHint(err).Error(), "hint:") {
		t.Fatalf("unexpected hint: %v", err)
	}
	other := fmt.Errorf("dynamic section has zero entries")
	if r.withTruncationHint(other) != other {
		t.Fatal("non-truncation error was rewritten")
	}
}
