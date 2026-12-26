package main

import "testing"

func TestIsNewer(t *testing.T) {
	for release, want := range map[string]bool{
		"5.15.0-217-generic\n": false,
		"7.3.9":                false,
		"7.4.0-rc1":            true,
		"7.10.2":               true,
		"8.0":                  true,
		"unknown":              true,
	} {
		if got := isNewer(release); got != want {
			t.Errorf("isNewer(%q) = %t, want %t", release, got, want)
		}
	}
}
