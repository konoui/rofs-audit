package main

import (
	"fmt"
	"testing"
)

func TestIsNewer(t *testing.T) {
	for release, want := range map[string]bool{
		"5.15.0-217-generic\n":                                     false,
		fmt.Sprintf("%d.%d.9", reviewedMajor, reviewedMinor):       false,
		fmt.Sprintf("%d.%d.0-rc1", reviewedMajor, reviewedMinor+1): true,
		fmt.Sprintf("%d.%d.2", reviewedMajor, reviewedMinor+10):    true, // not compared as text
		fmt.Sprintf("%d.0", reviewedMajor+1):                       true,
		"unknown":                                                  true,
	} {
		if got := isNewer(release); got != want {
			t.Errorf("isNewer(%q) = %t, want %t", release, got, want)
		}
	}
}
