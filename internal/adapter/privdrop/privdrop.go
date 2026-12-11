// Package privdrop performs file work in a child process that runs with
// the target user's credentials (re-executing this binary), so writes into
// home and service directories can never act with root's rights, and every
// path is still resolved without following symlinks.
package privdrop

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
)

// Command is the hidden subcommand the child runs.
const Command = "__privdrop"

const (
	exitUnsafe   = 3
	exitNotFound = 4
	maxKeys      = 1 << 20
)

// Dropper implements port.Dropped.
type Dropper struct {
	Self string // path to this executable ("/proc/self/exe")
}

var _ port.Dropped = (*Dropper)(nil)

// cred drops every supplementary group.
func cred(c port.Cred) *syscall.Credential {
	return &syscall.Credential{Uid: c.UID, Gid: c.GID, Groups: []uint32{}}
}

func (d *Dropper) run(ctx context.Context, c port.Cred, args []string, stdin []byte, stdout io.Writer) (execx.Result, error) {
	if c.UID == 0 || c.GID == 0 {
		return execx.Result{}, &fsx.UnsafeError{Path: args[len(args)-1], Msg: "refusing to act as uid/gid 0"}
	}
	argv := append([]string{d.Self, Command}, args...)
	res, err := execx.Run(ctx, argv, execx.Options{Stdin: stdin, Credential: cred(c), Timeout: 30 * time.Minute, Stdout: stdout, Dir: "/"})
	if err != nil {
		msg := strings.TrimSpace(string(res.Stderr))
		switch res.Code {
		case exitUnsafe:
			return res, &fsx.UnsafeError{Path: args[len(args)-1], Msg: msg}
		case exitNotFound:
			return res, fmt.Errorf("%s: %w", msg, fault.NotFound)
		}
	}
	return res, err
}

// ReadKeys reads ~/.ssh/authorized_keys as the user.
func (d *Dropper) ReadKeys(ctx context.Context, c port.Cred, home string) (string, bool, error) {
	res, err := d.run(ctx, c, []string{"read-keys", home}, nil, nil)
	if errors.Is(err, fault.NotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return string(res.Stdout), true, nil
}

// WriteKeys atomically writes ~/.ssh/authorized_keys (0600) as the user.
func (d *Dropper) WriteKeys(ctx context.Context, c port.Cred, home, content string) error {
	_, err := d.run(ctx, c, []string{"write-keys", home}, []byte(content), nil)
	return err
}

// Tar streams a gzip tar of dir, read as the user, to out.
func (d *Dropper) Tar(ctx context.Context, c port.Cred, dir string, out io.Writer) error {
	_, err := d.run(ctx, c, []string{"tar", dir}, nil, out)
	return err
}

// Main is the child entry point: Main(args after Command).
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		fmt.Fprintln(stderr, "privdrop child must not run as root")
		return 1
	}
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: __privdrop read-keys|write-keys|tar PATH")
		return 2
	}
	var err error
	switch args[0] {
	case "read-keys":
		err = readKeys(args[1], stdout)
	case "write-keys":
		err = writeKeys(args[1], stdin)
	case "tar":
		err = tarDir(args[1], stdout)
	default:
		err = fmt.Errorf("unknown task %q", args[0])
	}
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, err)
	var ue *fsx.UnsafeError
	switch {
	case errors.As(err, &ue):
		return exitUnsafe
	case fsx.IsNotExist(err):
		return exitNotFound
	}
	return 1
}

func readKeys(home string, out io.Writer) error {
	d, err := fsx.OpenDir(home)
	if err != nil {
		return err
	}
	defer d.Close()
	b, _, err := d.ReadFile(".ssh/authorized_keys", maxKeys)
	if err != nil {
		return err
	}
	_, err = out.Write(b)
	return err
}

func writeKeys(home string, in io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(in, maxKeys+1))
	if err != nil {
		return err
	}
	if len(data) > maxKeys {
		return errors.New("authorized_keys too large")
	}
	d, err := fsx.OpenDir(home)
	if err != nil {
		return err
	}
	defer d.Close()
	uid, gid := os.Getuid(), os.Getgid()
	ssh, _, err := d.EnsureDir(".ssh", 0o700, uid, gid)
	if err != nil {
		return err
	}
	defer ssh.Close()
	return ssh.WriteFile("authorized_keys", data, 0o600, uid, gid)
}

func tarDir(dir string, out io.Writer) error {
	d, err := fsx.OpenDir(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	if err := walk(d, path.Base(dir), tw); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func header(name string, st fsx.Stat, typ byte) *tar.Header {
	return &tar.Header{Name: name, Mode: int64(st.Mode & 0o7777), Uid: int(st.Uid), Gid: int(st.Gid),
		ModTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec), Typeflag: typ, Format: tar.FormatPAX}
}

func walk(d *fsx.Dir, prefix string, tw *tar.Writer) error {
	st, err := d.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(header(prefix+"/", st, tar.TypeDir)); err != nil {
		return err
	}
	names, err := d.Names()
	if err != nil {
		return err
	}
	for _, n := range names {
		est, err := d.Lstat(n)
		if err != nil {
			return err
		}
		name := prefix + "/" + n
		switch est.Mode & fsx.TypeMask {
		case fsx.TypeDir:
			sub, err := d.OpenDir(n)
			if err != nil {
				return err
			}
			err = walk(sub, name, tw)
			sub.Close()
			if err != nil {
				return err
			}
		case fsx.TypeLink: // recorded, never followed
			target, err := d.Readlink(n)
			if err != nil {
				return err
			}
			h := header(name, est, tar.TypeSymlink)
			h.Linkname = target
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
		case fsx.TypeReg:
			f, fst, err := d.OpenFile(n)
			if err != nil {
				return err
			}
			h := header(name, fst, tar.TypeReg)
			h.Size = fst.Size
			err = tw.WriteHeader(h)
			if err == nil {
				_, err = io.CopyN(tw, f, fst.Size)
			}
			f.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
}
