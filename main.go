// Command pqtoken shows how a JWT grows under post-quantum signatures and
// which real-world size limits it would break.
package main

import (
	"os"
	"runtime/debug"

	"github.com/flatanimals/pqtoken/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, version()))
}

func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
