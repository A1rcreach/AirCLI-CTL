package e2e_test

import (
	"encoding/json"
	"errors"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

const opExec = "service.ext.docker.exec"

// inputs is a session source giving each input, then waiting for the end.
func inputs(done <-chan struct{}, ins ...api.SessionInput) func() (api.SessionInput, error) {
	return func() (api.SessionInput, error) {
		if len(ins) == 0 {
			<-done
			return api.SessionInput{}, errors.New("over")
		}
		in := ins[0]
		ins = ins[1:]
		return in, nil
	}
}

// session runs an exec session as user: the streamed frames and the
// final one.
func session(t *testing.T, w *world.World, user string, p api.ExecParams, ins ...api.SessionInput) ([]api.ExecFrame, api.ExecFrame, error) {
	t.Helper()
	done := make(chan struct{})
	defer close(done)
	var frames []api.ExecFrame
	var fin api.ExecFrame
	err := w.Session(user, opExec, p, inputs(done, ins...), func(raw json.RawMessage, more bool) error {
		var f api.ExecFrame
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		if more {
			frames = append(frames, f)
		} else {
			fin = f
		}
		return nil
	})
	return frames, fin, err
}

// ctlRecords are the control plane's audit records of op in phase.
func ctlRecords(w *world.World, op, phase string) []string {
	var out []string
	for _, r := range w.CTLAudit() {
		if r.Op == op && r.Phase == phase {
			out = append(out, r.Decision+"|"+r.ReasonCode+"|"+r.Outcome+"|"+r.Detail)
		}
	}
	return out
}

// closed are the audit results of the sessions that ran (outcome ok).
func closed(w *world.World) []string {
	var out []string
	for _, r := range ctlRecords(w, opExec, "result") {
		if strings.HasPrefix(r, "||ok|") {
			out = append(out, r)
		}
	}
	return out
}

// An exec session through the control service: admin only, the
// container named first, input relayed, output streamed, the command's
// exit code in the final frame; its audit opens with the intent and
// closes with a summary (no content). session.input outside a session is
// refused and audited on both planes; a client hanging up ends the
// session as "client".
func TestDockerExecSession(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.StartDocker(dockerState(), fakedocker.Options{})
	adoptContainer(t, w, "web")
	w.Permit("bob", "service.restart")
	if _, _, err := session(t, w, "bob", api.ExecParams{Name: "web", Cmd: []string{"sh"}}); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob execs: %v", err)
	}
	frames, fin, err := session(t, w, "alice", api.ExecParams{Name: "web", Cmd: []string{"sh"}},
		api.SessionInput{Data: []byte("hello\n")}, api.SessionInput{EOF: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) < 2 || frames[0].Container != fakedocker.ID("web") || string(frames[1].Data) != "hello\n" {
		t.Fatalf("frames %+v", frames)
	}
	if fin.Ended != api.SessionExited || fin.Exit == nil || *fin.Exit != 0 || fin.BytesIn != 6 || fin.BytesOut != 6 || fin.Container != fakedocker.ID("web") {
		t.Fatalf("final %+v", fin)
	}
	res := closed(w)
	if len(res) != 1 || !strings.Contains(res[0], "container "+fakedocker.ID("web")) || !strings.Contains(res[0], `cmd "sh"`) ||
		!strings.Contains(res[0], "ended exited, exit 0, in 6 B, out 6 B") || strings.Contains(res[0], "hello") {
		t.Fatalf("session close %q", res)
	}
	if in := ctlRecords(w, opExec, "intent"); len(in) != 2 || !strings.HasPrefix(in[0], "deny|") || !strings.HasPrefix(in[1], "allow|") {
		t.Fatalf("session open %q", in)
	}
	_, fin, err = session(t, w, "alice", api.ExecParams{Name: "web", Cmd: []string{"false"}})
	if err != nil || fin.Exit == nil || *fin.Exit != 1 {
		t.Fatalf("false: %+v %v", fin, err)
	}
	if runs := w.Docker.ExecRuns(); len(runs) != 2 {
		t.Fatalf("engine exec runs %d", len(runs))
	}
	// the counter-example: input outside a session writes nothing
	if err := w.As("alice", api.OpSessionInput, api.SessionInput{Data: []byte("rm -rf /\n")}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("input outside a session (control plane): %v", err)
	}
	if got := ctlRecords(w, string(api.OpSessionInput), "intent"); len(got) != 1 || !strings.HasPrefix(got[0], "deny|outside-session|") {
		t.Fatalf("outside-session audit %q", got)
	}
	if err := w.Daemon(api.OpSessionInput, api.SessionInput{Data: []byte("x")}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("input outside a session (host agent): %v", err)
	}
	if runs := w.Docker.ExecRuns(); len(runs) != 2 {
		t.Fatalf("input outside a session reached the engine: %d runs", len(runs))
	}
	// a client hanging up ends the session
	gone := errors.New("hang up")
	n := 0
	err = w.Session("alice", opExec, api.ExecParams{Name: "web", Cmd: []string{"sh"}}, func() (api.SessionInput, error) {
		if n++; n == 1 {
			return api.SessionInput{Data: []byte("x\n")}, nil
		}
		return api.SessionInput{}, gone
	}, func(json.RawMessage, bool) error { return nil })
	if err == nil {
		t.Fatal("a hung-up session answered")
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		res := closed(w)
		if len(res) == 3 && strings.Contains(res[2], "ended client") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hang-up not closed: %q", res)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// not a docker service, no command, a stopped container
	if _, _, err := session(t, w, "alice", api.ExecParams{Name: "web", Cmd: nil}); world.Code(err) != api.CodeInvalid {
		t.Fatalf("no command: %v", err)
	}
	w.Must("alice", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	if _, _, err := session(t, w, "alice", api.ExecParams{Name: "web", Cmd: []string{"sh"}}); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("exec in a stopped container: %v", err)
	}
}
