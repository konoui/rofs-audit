package selftest

import "testing"

func TestCompare(t *testing.T) {
	results := func() []Result { return []Result{{Op: "chmod", ReadOnly: "EROFS"}, {Op: "read", ReadOnly: "ok"}} }
	if err := compare(results(), map[int]bool{0: true}); err != nil {
		t.Error(err)
	}
	if compare(results(), nil) == nil {
		t.Error("a missed operation passed")
	}
	if compare([]Result{{Op: "chmod", ReadOnly: "ok"}}, nil) == nil {
		t.Error("a self-test that refuses nothing passed")
	}
}

func TestSkippedIsNotMissed(t *testing.T) {
	results := []Result{{Op: "chmod", ReadOnly: "EROFS"}, {Op: "file_setattr", ReadOnly: "EROFS", Writable: outcome(errUnavailable)}}
	if err := compare(results, map[int]bool{0: true}); err != nil {
		t.Error(err)
	}
	if compare(results[1:], nil) == nil {
		t.Error("a self-test in which everything was skipped passed")
	}
}
