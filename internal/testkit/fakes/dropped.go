package fakes

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Dropped keeps authorized_keys per home in memory.
type Dropped struct {
	mu    sync.Mutex
	Keys  map[string]string // home → content
	Tars  []string
	Calls []string
}

// NewDropped creates an empty key store.
func NewDropped() *Dropped { return &Dropped{Keys: map[string]string{}} }

// ReadKeys reads keys.
func (d *Dropped) ReadKeys(ctx context.Context, c port.Cred, home string) (string, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Calls = append(d.Calls, fmt.Sprintf("read %d %s", c.UID, home))
	s, ok := d.Keys[home]
	return s, ok, nil
}

// WriteKeys writes keys.
func (d *Dropped) WriteKeys(ctx context.Context, c port.Cred, home, content string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c.UID == 0 {
		return errors.New("refusing uid 0")
	}
	d.Calls = append(d.Calls, fmt.Sprintf("write %d %s", c.UID, home))
	d.Keys[home] = content
	return nil
}

// Tar writes a fake archive.
func (d *Dropped) Tar(ctx context.Context, c port.Cred, dir string, out io.Writer) error {
	d.mu.Lock()
	d.Tars = append(d.Tars, fmt.Sprintf("%d:%s", c.UID, dir))
	d.mu.Unlock()
	_, err := out.Write([]byte("tar of " + dir))
	return err
}
