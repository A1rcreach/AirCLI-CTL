package spi_test

import (
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/registry"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

type stubBackend struct {
	spi.Backend
	kind spi.RuntimeKind
}

func (s stubBackend) Kind() spi.RuntimeKind { return s.kind }

func TestNewBackendSetRejectsDuplicateAndSortsAll(t *testing.T) {
	if _, err := spi.NewBackendSet(stubBackend{kind: spi.RuntimeDocker}, stubBackend{kind: spi.RuntimeDocker}); !errors.Is(err, registry.ErrDuplicate) {
		t.Fatalf("duplicate kind error = %v, want ErrDuplicate", err)
	}
	if _, err := spi.NewBackendSet(nil); err == nil {
		t.Fatal("nil backend must be rejected")
	}
	set, err := spi.NewBackendSet(stubBackend{kind: spi.RuntimeSystemd}, stubBackend{kind: spi.RuntimeDocker})
	if err != nil {
		t.Fatal(err)
	}
	all := set.All()
	if len(all) != 2 || all[0].Kind() != spi.RuntimeDocker || all[1].Kind() != spi.RuntimeSystemd {
		t.Fatalf("All() order = %v, want [docker systemd]", all)
	}
	if _, err := set.For(spi.RuntimeKube); err == nil {
		t.Fatal("missing runtime must return error")
	}
}
