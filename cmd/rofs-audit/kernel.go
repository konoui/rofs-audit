package main

import (
	"fmt"
	"os"
	"strings"
)

// The last Linux version whose source was checked with tools/kernelcheck.
const reviewedMajor, reviewedMinor = 7, 3

// warnNewKernel points out what the self-test cannot know: whether the kernel
// refuses operations that did not exist when the self-test was written.
func warnNewKernel() {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err == nil && isNewer(string(release)) {
		fmt.Fprintf(os.Stderr, "rofs-audit: warning: Linux %s has not been reviewed (the last version is %d.%d); operations that are new in it may be missed\n",
			strings.TrimSpace(string(release)), reviewedMajor, reviewedMinor)
	}
}

func isNewer(release string) bool {
	var major, minor int
	if _, err := fmt.Sscanf(release, "%d.%d", &major, &minor); err != nil {
		return true // unknown
	}
	return major > reviewedMajor || major == reviewedMajor && minor > reviewedMinor
}
