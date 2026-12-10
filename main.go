// Command pqtoken shows how a JWT grows under post-quantum signatures and
// which real-world size limits it would break.
package main

import (
	"io"
	"os"
	"runtime/debug"

	"github.com/flatanimals/pqtoken/internal/cli"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, debug.ReadBuildInfo))
}

// run executes the command line and returns the process exit code.
// readBuildInfo is debug.ReadBuildInfo in production.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, readBuildInfo func() (*debug.BuildInfo, bool)) int {
	return cli.Run(args, stdin, stdout, stderr, version(readBuildInfo))
}

func version(readBuildInfo func() (*debug.BuildInfo, bool)) string {
	if bi, ok := readBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
