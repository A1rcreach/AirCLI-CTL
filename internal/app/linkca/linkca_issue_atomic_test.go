package linkca_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type failWriteFiles struct {
	spi.Files
	failPath string
}

func (f *failWriteFiles) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	if abs == f.failPath {
		return errors.New("simulated disk full on bundle write")
	}
	return f.Files.WriteFile(abs, data, mode, uid, gid)
}

func TestIssueDoesNotMutateIssuedJSONWhenBundleWriteFails(t *testing.T) {
	clk := &hostfake.Clock{}
	clk.Set(time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC))
	baseFS := hostfake.NewFiles("/secrets", "/run/airctl")
	fs := &failWriteFiles{Files: baseFS, failPath: "/run/airctl/bundle.pem"}
	ca := &linkca.CA{Creds: &hostfake.Creds{}, Files: fs, Clock: clk, IDs: ids.Random{Clock: clk}, Dir: "/secrets/linkca"}
	if err := ca.Open(context.Background()); err != nil {
		t.Fatalf("Open: %v", err)
	}
	first, err := ca.Issue("web", "/run/airctl/ok.pem", 0, false, "")
	if err != nil {
		t.Fatalf("first issue: %v", err)
	}
	if _, err := ca.Issue("web", "/run/airctl/bundle.pem", 0, false, ""); err == nil {
		t.Fatal("expected error when bundle write fails")
	}
	if !ca.Valid("web", first.Serial) {
		t.Fatalf("first cert %s was revoked despite bundle write failure", first.Serial)
	}
}
