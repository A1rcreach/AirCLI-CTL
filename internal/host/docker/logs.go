package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/inotify"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// maxLine bounds one log line (longer ones are cut).
const maxLine = 64 << 10

// cursor is where a follow goes on: the last delivered line's time
// (unix nanoseconds) and how many lines of that very time were
// delivered. On the wire "<nanos>:<count>".
type cursor struct {
	at    int64
	count int
}

func parseCursor(s string) (cursor, error) {
	a, b, ok := strings.Cut(s, ":")
	at, err1 := strconv.ParseInt(a, 10, 64)
	n, err2 := strconv.Atoi(b)
	if !ok || err1 != nil || err2 != nil || at <= 0 || n < 1 {
		return cursor{}, fault.User(fault.Invalid, "err.detail.docker.malformed_container_log_cursor", nil, "malformed container log cursor")
	}
	return cursor{at, n}, nil
}

func (c cursor) String() string { return fmt.Sprintf("%d:%d", c.at, c.count) }

// Logs reads the container's stdout and stderr with timestamps: the last
// q.Tail lines, the lines since q.Since, or the lines after q.Cursor;
// the answer is cut at q.MaxLines or q.MaxBytes. A compose project's
// are its containers' merged (logsProject).
func (b *Backend) Logs(ctx context.Context, r spi.Ref, q spi.LogQuery) (spi.LogChunk, error) {
	if isProject(&r) {
		p, err := projectOf(r)
		if err != nil {
			return spi.LogChunk{}, err
		}
		return b.logsProject(ctx, p, q)
	}
	c, err := containerOf(r)
	if err != nil {
		return spi.LogChunk{}, err
	}
	a, err := b.inspect(ctx, c.ID)
	if err != nil {
		return spi.LogChunk{}, err
	}
	var from cursor
	if q.Cursor != "" {
		if from, err = parseCursor(q.Cursor); err != nil {
			return spi.LogChunk{}, err
		}
	}
	got, cut, err := b.stamped(ctx, a, from, q)
	out := spi.LogChunk{Lines: []spi.LogLine{}, Cut: cut}
	last := from
	for _, l := range got {
		out.Lines = append(out.Lines, spi.LogLine{At: l.at / 1e9, Text: l.text})
		if l.at == last.at {
			last.count++
		} else {
			last = cursor{l.at, 1}
		}
	}
	if last.at > 0 {
		out.Cursor = last.String()
	}
	return out, err
}

// stampedLine is a log line with its time in unix nanoseconds.
type stampedLine struct {
	at   int64
	text string
}

// stamped reads a container's lines after from (the engine's since is
// inclusive: the lines up to the cursor are skipped), else since
// q.Since, else its last q.Tail; a limit cuts the rest.
func (b *Backend) stamped(ctx context.Context, a inspectAnswer, from cursor, q spi.LogQuery) ([]stampedLine, bool, error) {
	v := url.Values{"stdout": {"1"}, "stderr": {"1"}, "timestamps": {"1"}}
	switch {
	case from.at > 0:
		v.Set("since", fmt.Sprintf("%d.%09d", from.at/1e9, from.at%1e9))
	case q.Since > 0:
		v.Set("since", strconv.FormatInt(q.Since, 10))
	default:
		v.Set("tail", strconv.Itoa(min(max(q.Tail, 1), q.MaxLines)))
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := b.api().stream(ctx, idPath(a.ID, "/logs?"+v.Encode()))
	if err != nil {
		return nil, false, err
	}
	defer res.Body.Close()
	return collect(res.Body, a.Config.Tty, from, q)
}

// collect turns a log stream into lines: those up to the cursor are
// skipped, the rest kept until a limit cuts.
func collect(body io.Reader, tty bool, from cursor, q spi.LogQuery) ([]stampedLine, bool, error) {
	out := []stampedLine{}
	size, skipped, cut := 0, 0, false
	emit := func(raw []byte) bool {
		at, text := stamp(raw)
		if at < from.at || at == from.at && skipped < from.count {
			if at == from.at {
				skipped++
			}
			return true
		}
		size += len(text)
		if len(out) == q.MaxLines || size > q.MaxBytes {
			cut = true
			return false
		}
		out = append(out, stampedLine{at, text})
		return true
	}
	var err error
	if tty {
		err = lines(body, emit)
	} else {
		err = frames(body, emit)
	}
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return out, cut, fault.User(fault.ServiceFailed, "err.detail.docker.engine_reading_logs", map[string]string{"detail": err.Error()}, "docker engine: reading logs: %v", err)
	}
	return out, cut, nil
}

// stamp splits the RFC 3339 time the engine puts before each line.
func stamp(raw []byte) (int64, string) {
	head, rest, ok := bytes.Cut(raw, []byte(" "))
	if t, err := time.Parse(time.RFC3339Nano, string(head)); ok && err == nil {
		return t.UnixNano(), string(rest)
	}
	return 0, string(raw)
}

// lines splits a raw (TTY) stream at newlines; carriage returns before
// a newline go too.
func lines(r io.Reader, emit func([]byte) bool) error {
	br := bufio.NewReaderSize(r, maxLine)
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line) < maxLine {
			line = append(line, chunk[:min(len(chunk), maxLine-len(line))]...)
		}
		switch {
		case err == nil:
			if !emit(bytes.TrimRight(line, "\r\n")) {
				return nil
			}
			line = line[:0]
		case errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			if len(line) > 0 {
				emit(bytes.TrimRight(line, "\r\n"))
			}
			return nil
		default:
			return err
		}
	}
}

// frames reads the multiplexed stream of a container without a TTY:
// each frame is an 8-byte header (stream type, three zero bytes, the
// big-endian payload length) and the payload; stdout and stderr each
// split into lines on their own.
func frames(r io.Reader, emit func([]byte) bool) error {
	var head [8]byte
	pending := map[byte][]byte{}
	flush := func(s byte, all bool) bool {
		buf := pending[s]
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				break
			}
			if !emit(bytes.TrimRight(buf[:i], "\r")) {
				return false
			}
			buf = buf[i+1:]
		}
		if all && len(buf) > 0 {
			if !emit(buf) {
				return false
			}
			buf = nil
		}
		if len(buf) > maxLine {
			buf = buf[:maxLine]
		}
		pending[s] = append([]byte(nil), buf...)
		return true
	}
	for {
		if _, err := io.ReadFull(r, head[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				for _, s := range []byte{1, 2} {
					if !flush(s, true) {
						return nil
					}
				}
				return nil
			}
			return err
		}
		n := binary.BigEndian.Uint32(head[4:])
		if n > maxLine {
			return fault.User(fault.Invalid, "err.detail.docker.container_log_frame_too_large_bytes", map[string]string{"name": fmt.Sprint(n)}, "container log frame too large (%d bytes)", n)
		}
		s := head[0]
		if s != 1 && s != 2 {
			if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
				return nil
			}
			continue
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil
		}
		pending[s] = append(pending[s], payload...)
		if !flush(s, false) {
			return nil
		}
	}
}

// Watch subscribes to the engine's events: each container event names
// its container, an engine event (daemon) names no object. The channel
// closes when the feed ends.
func (b *Backend) Watch(ctx context.Context) (<-chan spi.Ref, error) {
	res, err := b.api().stream(ctx, eventsPath)
	if err != nil {
		if _, serr := os.Lstat(b.Socket); errors.Is(serr, fs.ErrNotExist) {
			return b.awaitSocket(ctx)
		}
		return nil, err
	}
	out := make(chan spi.Ref, 64)
	go func() {
		defer close(out)
		defer res.Body.Close()
		dec := json.NewDecoder(res.Body)
		for {
			var ev struct {
				Type   string
				Action string
				Actor  struct {
					ID         string
					Attributes map[string]string
				}
			}
			if dec.Decode(&ev) != nil {
				return
			}
			if strings.HasPrefix(ev.Action, "exec_") {
				continue // health checks and docker exec: the container itself did not change
			}
			ref := spi.Ref{Kind: spi.RuntimeDocker}
			if ev.Type == "container" {
				ref.Docker = &spi.DockerRef{Name: ev.Actor.Attributes["name"], ID: ev.Actor.ID}
			}
			select {
			case out <- ref:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// awaitSocket is the feed while the engine has no socket: it waits for
// the socket to appear in its directory (inotify), reports the runtime
// itself changed and ends, so the caller probes and subscribes again.
func (b *Backend) awaitSocket(ctx context.Context) (<-chan spi.Ref, error) {
	n, err := inotify.New()
	if err != nil {
		return nil, err
	}
	if _, err := n.Add(filepath.Dir(b.Socket), inotify.Create|inotify.MovedTo); err != nil {
		n.Close()
		return nil, fmt.Errorf("watch %s: %w", filepath.Dir(b.Socket), err)
	}
	out := make(chan spi.Ref, 1)
	stop := context.AfterFunc(ctx, func() { n.Close() })
	go func() {
		defer close(out)
		defer stop()
		defer n.Close()
		for {
			// checked after the watch is in place: a socket created in
			// between is not missed
			if _, err := os.Lstat(b.Socket); err == nil {
				out <- spi.Ref{Kind: spi.RuntimeDocker}
				return
			}
			if _, err := n.Read(); err != nil {
				return
			}
		}
	}()
	return out, nil
}
