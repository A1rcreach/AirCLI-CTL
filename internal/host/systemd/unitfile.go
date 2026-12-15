// Package unitfile keeps airctl's drop-ins (and, for units without a
// fragment of their own, airctl's minimal base units) under
// /etc/systemd/system, verifies them with systemd-analyze and reads
// journald logs as JSON.
package systemd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// DropIn is the file name of airctl's drop-in inside <unit>.d/.
const DropIn = "50-airctl.conf"

// Store implements spi.UnitFiles.
type Store struct {
	UnitDir    string  // /etc/systemd/system
	ScratchDir string  // root-only dir for verification copies
	IDs        ids.IDs // names the verification copies
	// Base renders the base unit of a unit without a fragment; IsBase
	// tells a base unit Remove may delete (the composition root passes
	// the daemon's rules).
	Base   func(unit string) []byte
	IsBase func(text []byte) bool
}

var _ spi.UnitFiles = (*Store)(nil)

// Dir returns the unit directory.
func (s *Store) Dir() string { return s.UnitDir }

// DropInPath is <dir>/<unit>.d/50-airctl.conf.
func (s *Store) DropInPath(unit string) string { return path.Join(s.UnitDir, unit+".d", DropIn) }

func (s *Store) paths(unit string) (frag, dir, file string, err error) {
	if err := validate.UnitName(unit); err != nil {
		return "", "", "", err
	}
	dir = path.Join(s.UnitDir, unit+".d")
	return path.Join(s.UnitDir, unit), dir, path.Join(dir, DropIn), nil
}

// Read returns airctl's drop-in and its mode.
func (s *Store) Read(unit string) ([]byte, uint32, error) {
	_, _, p, err := s.paths(unit)
	if err != nil {
		return nil, 0, err
	}
	b, st, err := fsx.ReadFileAt(p, 1<<20)
	if fsx.IsNotExist(err) {
		return nil, 0, fmt.Errorf("drop-in of %s: %w", unit, fault.NotFound)
	}
	return b, st.Mode & 0o7777, err
}

// Write atomically writes the drop-in (and the base unit when asked and
// no unit file is there).
func (s *Store) Write(unit string, dropIn []byte, base bool) error {
	frag, _, _, err := s.paths(unit)
	if err != nil {
		return err
	}
	d, err := fsx.OpenDir(s.UnitDir)
	if err != nil {
		return err
	}
	defer d.Close()
	if base {
		ok, err := fsx.Exists(frag)
		if err != nil {
			return err
		}
		if !ok {
			if err := d.WriteFile(unit, s.Base(unit), 0o644, 0, 0); err != nil {
				return err
			}
		}
	}
	sub, _, err := d.EnsureDir(unit+".d", 0o755, 0, 0)
	if err != nil {
		return err
	}
	defer sub.Close()
	return sub.WriteFile(DropIn, dropIn, 0o644, 0, 0)
}

// Remove deletes the drop-in, its directory when empty, and airctl's base
// unit. Absent files are not an error.
func (s *Store) Remove(unit string) error {
	frag, _, _, err := s.paths(unit)
	if err != nil {
		return err
	}
	d, err := fsx.OpenDir(s.UnitDir)
	if err != nil {
		return err
	}
	defer d.Close()
	if sub, err := d.OpenDir(unit + ".d"); err == nil {
		err := sub.Remove(DropIn)
		names, _ := sub.Names()
		sub.Close()
		if err != nil && !fsx.IsNotExist(err) {
			return err
		}
		if len(names) == 0 {
			if err := d.RemoveDir(unit + ".d"); err != nil && !fsx.IsNotExist(err) {
				return err
			}
		}
	} else if !fsx.IsNotExist(err) {
		return err
	}
	text, _, err := fsx.ReadFileAt(frag, 1<<20)
	if fsx.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if s.IsBase(text) {
		return d.Remove(unit)
	}
	return nil
}

// Verify runs systemd-analyze verify on a private copy: the fragment
// (vendor file, the admin unit file or airctl's base) named like the unit
// with the drop-in beside it in <unit>.d/.
func (s *Store) Verify(ctx context.Context, unit, fragment string, dropIn []byte) error {
	frag, _, _, err := s.paths(unit)
	if err != nil {
		return err
	}
	var text []byte
	switch {
	case fragment != "":
		text, _, err = fsx.ReadFileAt(fragment, 1<<20)
	default:
		text, _, err = fsx.ReadFileAt(frag, 1<<20)
		if fsx.IsNotExist(err) {
			text, err = s.Base(unit), nil
		}
	}
	if err != nil {
		return err
	}
	d, err := fsx.OpenDir(s.ScratchDir)
	if err != nil {
		return err
	}
	defer d.Close()
	sub := "verify-" + s.IDs.New()
	vd, _, err := d.EnsureDir(sub, 0o700, 0, 0)
	if err != nil {
		return err
	}
	defer func() { vd.Close(); _ = d.RemoveTree(sub) }()
	if err := vd.CreateExcl(unit, text, 0o600, 0, 0); err != nil {
		return err
	}
	dd, _, err := vd.EnsureDir(unit+".d", 0o700, 0, 0)
	if err != nil {
		return err
	}
	defer dd.Close()
	if err := dd.CreateExcl(DropIn, dropIn, 0o600, 0, 0); err != nil {
		return err
	}
	res, err := execx.Run(ctx, []string{"/usr/bin/systemd-analyze", "verify", "--man=no", path.Join(s.ScratchDir, sub, unit)}, execx.Options{Timeout: time.Minute})
	if err != nil {
		return errors.New("unit verification failed: " + strings.TrimSpace(string(append(res.Stderr, res.Stdout...))))
	}
	return nil
}

// MaxLogLines bounds one journal read.
const MaxLogLines = 2000

// Logs reads the unit's journal as JSON: the last q.Tail entries, the
// entries since q.Since, or the entries after q.Cursor. The chunk is cut
// at MaxLogLines or q.MaxBytes; its Cursor is the last delivered entry's,
// so the next read goes on from there.
func (s *Store) Logs(ctx context.Context, unit string, q spi.LogQuery) (spi.LogChunk, error) {
	if err := validate.UnitName(unit); err != nil {
		return spi.LogChunk{}, err
	}
	argv := []string{"/usr/bin/journalctl", "-u", unit, "-o", "json", "--no-pager"}
	switch {
	case q.Cursor != "":
		if len(q.Cursor) > 512 || strings.ContainsAny(q.Cursor, " \n\x00") {
			return spi.LogChunk{}, fault.New(fault.Invalid, "malformed journal cursor")
		}
		argv = append(argv, "--after-cursor="+q.Cursor)
	case q.Since > 0:
		argv = append(argv, "--since=@"+strconv.FormatInt(q.Since, 10))
	default:
		argv = append(argv, "-n", strconv.Itoa(min(max(q.Tail, 1), MaxLogLines)))
	}
	res, err := execx.Run(ctx, argv, execx.Options{Timeout: time.Minute})
	if err != nil && len(res.Stdout) == 0 {
		return spi.LogChunk{}, err
	}
	var out spi.LogChunk
	size := 0
	sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		var rec map[string]json.RawMessage
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		line := spi.LogLine{Text: message(rec["MESSAGE"])}
		var ts, cur string
		_ = json.Unmarshal(rec["__REALTIME_TIMESTAMP"], &ts)
		_ = json.Unmarshal(rec["__CURSOR"], &cur)
		if us, err := strconv.ParseInt(ts, 10, 64); err == nil {
			line.At = us / 1_000_000
		}
		size += len(line.Text)
		if len(out.Lines) == MaxLogLines || (q.MaxBytes > 0 && size > q.MaxBytes) {
			out.Cut = true
			break
		}
		out.Lines = append(out.Lines, line)
		if cur != "" {
			out.Cursor = cur
		}
	}
	if out.Cursor == "" {
		out.Cursor = q.Cursor
	}
	return out, nil
}

// message decodes MESSAGE, which journald emits as a string or byte array.
func message(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []byte
	var ints []int
	if json.Unmarshal(raw, &ints) == nil {
		for _, i := range ints {
			b = append(b, byte(i))
		}
		return string(b)
	}
	return ""
}
