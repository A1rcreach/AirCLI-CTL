package fakedocker

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Exec is an exec instance the engine ran or runs.
type Exec struct {
	ID, Container, User string
	Cmd                 []string
	Tty, Running        bool
	ExitCode            int
	Rows, Cols          int
}

// serveExec answers exec: create in a running container, start hijacked
// to the raw stream (101; frames with 8-byte headers without a
// terminal), resize and inspect. Its commands: "echo ARGS" prints them,
// "false" exits 1, "id" prints the user, "printf-err ARGS" prints them
// to stderr and exits 2; anything else echoes its input back until the
// input ends (exit 0) or a line is "exit N" (exit N).
func (e *Engine) serveExec(w http.ResponseWriter, r *http.Request, path string) bool {
	switch {
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/exec") && r.Method == http.MethodPost:
		ref := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/exec")
		c, ok := e.container(ref)
		if !ok {
			fail(w, http.StatusNotFound, "No such container: "+ref)
			return true
		}
		if c.Status != "running" {
			fail(w, http.StatusConflict, "container "+c.ID+" is not running")
			return true
		}
		var body struct {
			Cmd  []string
			User string
			Tty  bool
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Cmd) == 0 {
			fail(w, http.StatusBadRequest, "bad exec")
			return true
		}
		e.mu.Lock()
		if e.execs == nil {
			e.execs = map[string]*Exec{}
		}
		x := &Exec{ID: ID(fmt.Sprintf("exec-%d", len(e.execs)+1)), Container: c.ID, User: body.User, Cmd: body.Cmd, Tty: body.Tty}
		e.execs[x.ID] = x
		e.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": x.ID})
	case strings.HasPrefix(path, "/exec/"):
		id, what, _ := strings.Cut(strings.TrimPrefix(path, "/exec/"), "/")
		e.mu.Lock()
		x, ok := e.execs[id]
		var cp Exec
		if ok {
			cp = *x
		}
		e.mu.Unlock()
		if !ok {
			fail(w, http.StatusNotFound, "No such exec instance: "+id)
			return true
		}
		switch {
		case what == "json" && r.Method == http.MethodGet:
			answer(w, map[string]any{"ID": cp.ID, "Running": cp.Running, "ExitCode": cp.ExitCode, "ContainerID": cp.Container})
		case what == "resize" && r.Method == http.MethodPost:
			rows, _ := strconv.Atoi(r.URL.Query().Get("h"))
			cols, _ := strconv.Atoi(r.URL.Query().Get("w"))
			e.mu.Lock()
			x.Rows, x.Cols = rows, cols
			e.mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case what == "start" && r.Method == http.MethodPost:
			e.startExec(w, r, x)
		default:
			fail(w, http.StatusNotFound, "page not found")
		}
	default:
		return false
	}
	return true
}

// ExecRuns are the exec instances so far.
func (e *Engine) ExecRuns() []Exec {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Exec
	for _, x := range e.execs {
		out = append(out, *x)
	}
	return out
}

func (e *Engine) startExec(w http.ResponseWriter, r *http.Request, x *Exec) {
	if r.Header.Get("Upgrade") != "tcp" {
		fail(w, http.StatusBadRequest, "exec start without an upgrade")
		return
	}
	_, _ = io.Copy(io.Discard, r.Body) // the start options; the stream follows
	hj, ok := w.(http.Hijacker)
	if !ok {
		fail(w, http.StatusInternalServerError, "no hijack")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	e.mu.Lock()
	x.Running = true
	tty, cmd, user := x.Tty, x.Cmd, x.User
	e.mu.Unlock()
	_, _ = rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
	_ = rw.Flush()
	out := func(stream byte, s string) {
		if tty {
			_, _ = conn.Write([]byte(s))
			return
		}
		h := make([]byte, 8, 8+len(s))
		h[0] = stream
		binary.BigEndian.PutUint32(h[4:], uint32(len(s)))
		_, _ = conn.Write(append(h, s...))
	}
	code := 0
	switch cmd[0] {
	case "echo":
		out(1, strings.Join(cmd[1:], " ")+"\n")
	case "false":
		code = 1
	case "id":
		if user == "" {
			user = "root"
		}
		out(1, "user="+user+"\n")
	case "printf-err":
		out(2, strings.Join(cmd[1:], " "))
		code = 2
	default:
		in := bufio.NewReader(io.MultiReader(rw.Reader, conn))
		for {
			line, err := in.ReadString('\n')
			if n, ok := strings.CutPrefix(strings.TrimSpace(line), "exit "); ok {
				code, _ = strconv.Atoi(n)
				break
			}
			if line != "" {
				out(1, line)
			}
			if err != nil {
				break
			}
		}
	}
	e.mu.Lock()
	x.Running, x.ExitCode = false, code
	e.mu.Unlock()
}
