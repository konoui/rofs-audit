//go:build linux

// Command uringmkdir creates a directory through io_uring. The tests run it in a
// container to check that such operations are reported, too.
package main

import (
	"fmt"
	"os"

	"github.com/konoui/rofs-audit/internal/uring"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: uringmkdir <path>")
		os.Exit(2)
	}
	if err := uring.Mkdir(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "uringmkdir:", err)
		os.Exit(1)
	}
}
