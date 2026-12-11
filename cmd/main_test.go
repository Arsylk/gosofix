package main

import (
	"io"
	"strings"
	"testing"
)

func TestAutoparseMemAddr(t *testing.T) {
	cases := []struct {
		in      string
		want    uint64
		wantErr bool
	}{
		{"libfoo.so_dump_0x7abc123000.so", 0x7abc123000, false},
		{"0x1000", 0x1000, false},
		{"/path/to/saitcza.so_dump_0x76c8436000.so", 0x76c8436000, false},
		{"/tmp/dump_0x1000/libmail_uniffi.so_0x781ee0e000.bin", 0x781ee0e000, false},
		{"no-hex-here.so", 0, true},
		{"", 0, true},
		{"deadbeef", 0, true}, // missing 0x prefix must not be grabbed
	}
	for _, c := range cases {
		got, err := autoparseMemAddr(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("autoparseMemAddr(%q) = 0x%x, want error", c.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("autoparseMemAddr(%q) unexpected error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("autoparseMemAddr(%q) = 0x%x, want 0x%x", c.in, got, c.want)
		}
	}
}

func TestAutogenerateOutputPath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"dump.so", "dump_fix.so"},
		{"/path/to/lib.so", "/path/to/lib_fix.so"},
		{"noext", "noext_fix"},
	}
	for _, c := range cases {
		if got := autogenerateOutputPath(c.in); got != c.want {
			t.Errorf("autogenerateOutputPath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestFixElfErrorPaths(t *testing.T) {
	if _, err := fixElf("", 0x1000, "out.so", 0); err == nil || !strings.Contains(err.Error(), "missing input") {
		t.Errorf("empty input: expected missing-input error, got %v", err)
	}
	// memAddr 0 with a filename carrying no 0x-address must fail base detection.
	if _, err := fixElf("plainname.so", 0, "out.so", 0); err == nil || !strings.Contains(err.Error(), "incorrect memory addr") {
		t.Errorf("no-addr filename: expected incorrect-memory-addr error, got %v", err)
	}
}

func TestParseCLIArgsPositional(t *testing.T) {
	opts, err := parseCLIArgs([]string{"libfoo_0x7000.so", "out.so"}, io.Discard)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.inputPath != "libfoo_0x7000.so" || opts.memAddr != 0 || opts.outputPath != "out.so" {
		t.Fatalf("got %+v, want input=libfoo_0x7000.so memAddr=0 out=out.so", opts)
	}

	opts, err = parseCLIArgs([]string{"libfoo.so", "0x7000", "out.so"}, io.Discard)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.inputPath != "libfoo.so" || opts.memAddr != 0x7000 || opts.outputPath != "out.so" {
		t.Fatalf("got %+v, want input=libfoo.so memAddr=0x7000 out=out.so", opts)
	}

	if _, err := parseCLIArgs([]string{"libfoo.so", "0x7000", "out.so", "extra"}, io.Discard); err == nil {
		t.Fatal("expected error for extra positional argument")
	}
}
