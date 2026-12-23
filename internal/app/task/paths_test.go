package task

import (
	"path"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

func TestTaskPaths(t *testing.T) {
	t.Parallel()
	m := &Module{Env: module.Env{Layout: layout.Layout{Root: "/aircreach"}}}
	if got := m.dir(); got != path.Join("/aircreach", layout.OwnName, "data", "host", "tasks") {
		t.Fatalf("dir %q", got)
	}
	if got := m.taskDir("op1"); got != path.Join(m.dir(), "op1") {
		t.Fatalf("taskDir %q", got)
	}
	if got := m.logPath("op1"); got != path.Join(m.taskDir("op1"), "log") {
		t.Fatalf("log %q", got)
	}
	if got := m.endPath("op1"); got != path.Join(m.taskDir("op1"), "end") {
		t.Fatalf("end %q", got)
	}
}

func TestPromisedOutcomes(t *testing.T) {
	t.Parallel()
	p := promised{m: &Module{}}
	out := p.Outcomes(nil)
	if len(out) != 2 {
		t.Fatalf("%v", out)
	}
}
