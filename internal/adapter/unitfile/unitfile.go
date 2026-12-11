// Package unitfile reads and writes unit files under /etc/systemd/system,
// verifies them with systemd-analyze and reads journald logs as JSON.
package unitfile

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
)

// Store implements port.UnitFiles.
type Store struct {
	UnitDir    string   // /etc/systemd/system
	ScratchDir string   // root-only dir for verification copies
	IDs        port.IDs // names the verification copies
}

var _ port.UnitFiles = (*Store)(nil)

// Dir returns the unit directory.
func (s *Store) Dir() string { return s.UnitDir }

func (s *Store) path(unit string) (string, error) {
	if err := validate.UnitName(unit); err != nil {
		return "", err
	}
	return path.Join(s.UnitDir, unit), nil
}

// Read returns the unit file content and mode.
func (s *Store) Read(unit string) ([]byte, uint32, error) {
	p, err := s.path(unit)
	if err != nil {
		return nil, 0, err
	}
	b, st, err := fsx.ReadFileAt(p, 1<<20)
	if fsx.IsNotExist(err) {
		return nil, 0, fmt.Errorf("unit file %s: %w", unit, fault.NotFound)
	}
	return b, st.Mode & 0o7777, err
}

// Write atomically writes a unit file owned by root.
func (s *Store) Write(unit string, data []byte, mode uint32) error {
	p, err := s.path(unit)
	if err != nil {
		return err
	}
	return fsx.WriteFileAt(p, data, mode, 0, 0)
}

// Remove deletes a unit file.
func (s *Store) Remove(unit string) error {
	p, err := s.path(unit)
	if err != nil {
		return err
	}
	return fsx.RemoveAt(p)
}

// Verify runs systemd-analyze verify on a private copy named like the unit.
func (s *Store) Verify(ctx context.Context, unit string, data []byte) error {
	if _, err := s.path(unit); err != nil {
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
	if err := vd.CreateExcl(unit, data, 0o600, 0, 0); err != nil {
		return err
	}
	res, err := execx.Run(ctx, []string{"/usr/bin/systemd-analyze", "verify", "--man=no", path.Join(s.ScratchDir, sub, unit)}, execx.Options{Timeout: time.Minute})
	if err != nil {
		return fmt.Errorf("unit verification failed: %s", bytes.TrimSpace(append(res.Stderr, res.Stdout...)))
	}
	return nil
}

// Logs returns the last lines of the unit's journal (MESSAGE fields).
func (s *Store) Logs(ctx context.Context, unit string, lines int) ([]string, error) {
	if _, err := s.path(unit); err != nil {
		return nil, err
	}
	res, err := execx.Run(ctx, []string{"/usr/bin/journalctl", "-u", unit, "-o", "json", "--no-pager", "-n", strconv.Itoa(lines)}, execx.Options{Timeout: time.Minute})
	if err != nil && len(res.Stdout) == 0 {
		return nil, err
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		var rec map[string]json.RawMessage
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		out = append(out, message(rec["MESSAGE"]))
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
