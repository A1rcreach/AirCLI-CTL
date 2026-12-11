package main

import (
	"strings"
	"testing"
)

func TestEmailChannelRefused(t *testing.T) {
	if _, err := channels([]string{"email"}); err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("email: %v", err)
	}
	if _, err := channels([]string{"pager"}); err == nil {
		t.Fatal("unknown channel accepted")
	}
	if c, err := channels(nil); err != nil || len(c) != 0 {
		t.Fatal("inbox only")
	}
}
