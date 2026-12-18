package main

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/masterkey"
)

func TestEmailChannelRefused(t *testing.T) {
	if _, err := channels([]string{"email"}, nil); err == nil || !strings.Contains(err.Error(), "not implemented") {
		t.Fatalf("email: %v", err)
	}
	if _, err := channels([]string{"pager"}, nil); err == nil {
		t.Fatal("unknown channel accepted")
	}
	if c, err := channels(nil, nil); err != nil || len(c) != 0 {
		t.Fatal("inbox only")
	}
}

// The master key the host agent generates is the size the control service loads.
func TestMasterKeySizeAgrees(t *testing.T) {
	if api.CTLMasterKeySize != masterkey.Size {
		t.Fatalf("daemon seals %d bytes, the control service loads %d", api.CTLMasterKeySize, masterkey.Size)
	}
}
