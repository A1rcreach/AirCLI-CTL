package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// An event the host agent sent is copied once: a replay of the same
// source seq is ignored; the control service's own events have no source
// seq and are all kept.
func TestAgentEventCopiedOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "ctl.db"), "k1")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, e := range []port.Event{
		{TS: 1, Source: port.SourceAgent, SourceSeq: 7, Kind: "plan.applied", Subject: "web"},
		{TS: 2, Source: port.SourceAgent, SourceSeq: 7, Kind: "plan.applied", Subject: "web"},
		{TS: 3, Source: port.SourceControl, Kind: "sshd.updated", Subject: "a"},
		{TS: 4, Source: port.SourceControl, Kind: "sshd.updated", Subject: "b"},
	} {
		var added bool
		if err := s.Write(context.Background(), func(w port.Tx) error {
			var err error
			added, err = w.AppendEvent(e)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if added != (i != 1) {
			t.Errorf("event %d added %v", i, added)
		}
	}
}
