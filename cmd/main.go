package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	sofixer "github.com/Arsylk/gosofix/pkg"
)

// FixElf is the quiet-mode shared-library entry. The returned C string must be
// freed by the caller.
//
//export FixElf
func FixElf(inputPath *C.char, memAddr uint64, outputPath *C.char) *C.char {
	return FixElfV(inputPath, memAddr, outputPath, 0)
}

// FixElfV is identical to FixElf but accepts an explicit verbosity level
// (0=warn, 1=info, 2=debug). Passing NULL for outputPath auto-generates the
// output path.
//
//export FixElfV
func FixElfV(inputPath *C.char, memAddr uint64, outputPath *C.char, verbosity C.int) *C.char {
	var goInputPath, goOutputPath string
	if inputPath != nil {
		goInputPath = C.GoString(inputPath)
	}
	if outputPath != nil {
		goOutputPath = C.GoString(outputPath)
	}

	msg, _, err := fixElfRun(goInputPath, memAddr, goOutputPath, int(verbosity))
	if err != nil {
		return C.CString(fmt.Sprintf("error: %v", err))
	}
	return C.CString(msg)
}

// fixElfRun is the shared core for both CLI and C-shared library entrypoints.
func fixElfRun(inputPath string, memAddr uint64, outputPath string, verbosity int) (string, []string, error) {
	if inputPath == "" {
		return "", nil, fmt.Errorf("missing input file")
	}

	if memAddr == 0 {
		var err error
		memAddr, err = autoparseMemAddr(inputPath)
		if err != nil || memAddr == 0 {
			return "", nil, fmt.Errorf("incorrect memory addr: %v", err)
		}
	}

	if outputPath == "" {
		outputPath = autogenerateOutputPath(inputPath)
	}

	issues, err := sofixer.FixELFHeaders(inputPath, memAddr, outputPath, verbosity)
	if err != nil {
		return "", nil, err
	}
	return "elf fin output_path=" + outputPath, issues, nil
}

// fixElf is kept for CLI/test callers that print warnings to stderr.
func fixElf(inputPath string, memAddr uint64, outputPath string, verbosity int) (string, error) {
	msg, issues, err := fixElfRun(inputPath, memAddr, outputPath, verbosity)
	if err != nil {
		return "", err
	}
	for _, iss := range issues {
		fmt.Fprintf(os.Stderr, "warning: %s\n", iss)
	}
	return msg, nil
}

type cliOptions struct {
	verbosity  int
	version    bool
	memAddr    uint64
	inputPath  string
	outputPath string
}

var pureHexAddrRegex = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$`)

func parseCLIArgs(args []string, errOut io.Writer) (cliOptions, error) {
	var opts cliOptions
	fs := flag.NewFlagSet("gosofix", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.BoolVar(&opts.version, "version", false, "Show version information")
	fs.IntVar(&opts.verbosity, "v", 0, "Verbosity level (0=warn, 1=info, 2=debug)")
	fs.StringVar(&opts.inputPath, "i", "", "Input file")
	fs.Uint64Var(&opts.memAddr, "m", 0, "Memory address")
	fs.StringVar(&opts.outputPath, "o", "", "Output file")
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if opts.version {
		return opts, nil
	}

	pos := fs.Args()
	idx := 0
	if opts.inputPath == "" && idx < len(pos) {
		opts.inputPath = pos[idx]
		idx++
	}

	// If a remaining positional arg is an exact 0x-prefixed hex address, treat it
	// as memAddr; if only one arg remains and it is not a hex address (e.g.
	// `gosofix libfoo_0x7000.so out.so`), treat it as outputPath.
	if opts.memAddr == 0 && idx < len(pos) {
		arg := pos[idx]
		if pureHexAddrRegex.MatchString(arg) {
			addr, err := strconv.ParseUint(arg, 0, 64)
			if err != nil {
				return opts, fmt.Errorf("positional arg %q is not a valid hex address: %w", arg, err)
			}
			opts.memAddr = addr
			idx++
		} else if opts.outputPath == "" && idx == len(pos)-1 {
			opts.outputPath = arg
			idx++
		} else {
			return opts, fmt.Errorf("positional arg %q is not a hex address", arg)
		}
	}

	if opts.outputPath == "" && idx < len(pos) {
		opts.outputPath = pos[idx]
		idx++
	}
	if idx < len(pos) {
		return opts, fmt.Errorf("unexpected extra positional argument %q", pos[idx])
	}
	return opts, nil
}

func cliMain() {
	opts, err := parseCLIArgs(os.Args[1:], os.Stderr)
	if err != nil {
		if err == flag.ErrHelp {
			os.Exit(0)
		}
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if opts.version {
		fmt.Println("gosofix v0.0.5")
		os.Exit(0)
	}

	msg, err := fixElf(opts.inputPath, opts.memAddr, opts.outputPath, opts.verbosity)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(msg)
}

func autogenerateOutputPath(inputPath string) string {
	ext := filepath.Ext(inputPath)
	base := inputPath[:len(inputPath)-len(ext)]
	return base + "_fix" + ext
}

var hexAddrRegex = regexp.MustCompile(`0[xX][0-9a-fA-F]+`)

// autoparseMemAddr extracts a base address from a filename's basename or
// accepts a literal 0x-prefixed hex address. Scanning only the basename avoids
// accidentally picking up hex strings from parent directory names.
func autoparseMemAddr(addrStr string) (uint64, error) {
	base := filepath.Base(addrStr)
	matches := hexAddrRegex.FindAllString(base, -1)
	if len(matches) > 0 {
		return strconv.ParseUint(matches[len(matches)-1], 0, 64)
	}
	return 0, fmt.Errorf("no 0x-prefixed hex address found in %q", addrStr)
}

func main() {
	cliMain()
}
