package docker

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// drain reads a session to its end: stdout, stderr.
func drain(t *testing.T, x spi.ExecStream) (string, string) {
	t.Helper()
	var out, errs strings.Builder
	buf := make([]byte, 64)
	for {
		n, stderr, err := x.Read(buf)
		if stderr {
			errs.Write(buf[:n])
		} else {
			out.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			return out.String(), errs.String()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestExec(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	web := ref("web")
	for _, bad := range []spi.ExecArgs{{}, {Cmd: []string{""}}, {Cmd: []string{"sh"}, User: "root;id"}, {Cmd: make([]string, 65)}} {
		if _, err := b.Exec(ctx, web, bad); !errors.Is(err, fault.Invalid) {
			t.Errorf("exec %+v: %v", bad, err)
		}
	}
	// a terminal: one raw stream, sized, ends with the command's code
	x, err := b.Exec(ctx, web, spi.ExecArgs{Cmd: []string{"sh"}, User: "app", TTY: true, Rows: 30, Cols: 100})
	if err != nil {
		t.Fatal(err)
	}
	if x.Object() != fakedocker.ID("web") {
		t.Errorf("object %s", x.Object())
	}
	if _, err := x.Write([]byte("hi\nexit 3\n")); err != nil {
		t.Fatal(err)
	}
	if out, _ := drain(t, x); out != "hi\n" {
		t.Errorf("tty out %q", out)
	}
	if code, err := x.Exit(ctx); err != nil || code == nil || *code != 3 {
		t.Errorf("exit %v %v", code, err)
	}
	if err := x.Resize(ctx, 0, 10); !errors.Is(err, fault.Invalid) {
		t.Errorf("resize 0: %v", err)
	}
	x.Close()
	runs := e.ExecRuns()
	if len(runs) != 1 || runs[0].User != "app" || !runs[0].Tty || runs[0].Rows != 30 || runs[0].Cols != 100 {
		t.Errorf("runs %+v", runs)
	}
	// plain streams: demultiplexed, stderr apart
	x, err = b.Exec(ctx, web, spi.ExecArgs{Cmd: []string{"printf-err", "oops"}})
	if err != nil {
		t.Fatal(err)
	}
	if out, errs := drain(t, x); out != "" || errs != "oops" {
		t.Errorf("stderr %q %q", out, errs)
	}
	if code, _ := x.Exit(ctx); code == nil || *code != 2 {
		t.Errorf("exit %v", code)
	}
	x.Close()
	// the end of input reaches the command
	x, err = b.Exec(ctx, web, spi.ExecArgs{Cmd: []string{"cat"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.Write([]byte("a\nb")); err != nil {
		t.Fatal(err)
	}
	if err := x.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if out, _ := drain(t, x); out != "a\nb" {
		t.Errorf("cat %q", out)
	}
	if err := x.Resize(ctx, 10, 10); !errors.Is(err, fault.Invalid) {
		t.Errorf("resize without a terminal: %v", err)
	}
	x.Close()
	if _, err := b.Exec(ctx, ref("nosuch"), spi.ExecArgs{Cmd: []string{"sh"}}); err == nil {
		t.Error("exec in a missing container")
	}
}
