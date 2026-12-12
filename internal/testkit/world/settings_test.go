package world

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The System section: settings are admin only; the link operations take
// a link name (ctl or remote) and refuse an unconfigured or unknown one.
func TestSystemSection(t *testing.T) {
	w := New(t)
	var s api.SystemSettingsResult
	if err := w.As("bob", api.OpSystemSettings, api.Empty{}, &s); err == nil {
		t.Fatal("a member read the System section")
	}
	w.Must("alice", api.OpSystemSettings, api.Empty{}, &s)
	if len(s.Links) != 0 {
		t.Fatalf("links of a world without TCP links: %+v", s.Links)
	}
	var st api.LinkStatusResult
	if err := w.As("alice", api.OpSystemLinkStatus, api.LinkParams{Link: api.LinkRemote}, &st); err == nil || !strings.Contains(err.Error(), "AIR-UNSUPPORTED") {
		t.Fatalf("unconfigured remote link: %v", err)
	}
	if err := w.As("alice", api.OpSystemLinkRotate, api.LinkParams{Link: "bogus"}, &st); err == nil || !strings.Contains(err.Error(), "unknown link") {
		t.Fatalf("unknown link: %v", err)
	}
}
