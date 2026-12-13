// Package linkfiles implements spi.LinkKeys over a keyring key file.
package linkfiles

import (
	"crypto/sha256"
	"io/fs"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Keys is the daemon's link key: the hot-reloaded ring and how to write
// the next version (owner root, the CTL service's group, Mode).
type Keys struct {
	Ring *keyring.Ring
	Path string
	UID  int
	GID  int
	Mode fs.FileMode
	IDs  ids.IDs
}

var _ spi.LinkKeys = (*Keys)(nil)

// Status reports versions and the reload record.
func (k *Keys) Status() spi.LinkStatus {
	cur, prev, until := k.Ring.Versions()
	st := spi.LinkStatus{Current: cur, Previous: prev}
	if prev != 0 {
		st.PreviousUntil = until.Unix()
	}
	for _, r := range k.Ring.History() {
		st.Reloads = append(st.Reloads, spi.LinkReload{At: r.At.Unix(), Version: r.Version, Err: r.Err})
	}
	return st
}

// FileVersion reads the version in the key file.
func (k *Keys) FileVersion() (int, error) { return keyring.Peek(k.Path) }

// Rotate writes the next version with a fresh 32-byte secret.
func (k *Keys) Rotate() (int, error) {
	v, err := keyring.Peek(k.Path)
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256([]byte(k.IDs.Token() + k.IDs.Token()))
	next := keyring.Key{Version: v + 1, Secret: sum[:]}
	if err := keyring.Write(k.Path, next, k.UID, k.GID, k.Mode); err != nil {
		return 0, err
	}
	return next.Version, nil
}
