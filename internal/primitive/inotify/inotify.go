// Package inotify is the inotify primitive: watches by path, decoded
// events. It never follows symlinks (IN_DONT_FOLLOW) and watches
// directories only (IN_ONLYDIR).
package inotify

import (
	"bytes"
	"errors"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Masks.
const (
	Create     = unix.IN_CREATE
	Delete     = unix.IN_DELETE
	MovedFrom  = unix.IN_MOVED_FROM
	MovedTo    = unix.IN_MOVED_TO
	Attrib     = unix.IN_ATTRIB
	DeleteSelf = unix.IN_DELETE_SELF
	MoveSelf   = unix.IN_MOVE_SELF
	IsDir      = unix.IN_ISDIR
	Overflow   = unix.IN_Q_OVERFLOW
	Ignored    = unix.IN_IGNORED
	// Shallow is the entry-level event set the monitor watches.
	Shallow = Create | Delete | MovedFrom | MovedTo | Attrib | DeleteSelf | MoveSelf
)

// ErrNoSpace reports an exhausted watch limit.
var ErrNoSpace = errors.New("inotify watch limit reached")

// Event is one decoded event.
type Event struct {
	WD   int
	Mask uint32
	Name string
}

// Inotify is one inotify instance.
type Inotify struct{ f *os.File }

// New creates an instance (non-blocking, so Close unblocks Read).
func New() (*Inotify, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, err
	}
	return &Inotify{f: os.NewFile(uintptr(fd), "inotify")}, nil
}

// Add watches a directory.
func (n *Inotify) Add(p string, mask uint32) (int, error) {
	rc, err := n.f.SyscallConn()
	if err != nil {
		return -1, err
	}
	wd := -1
	var aerr error
	if err := rc.Control(func(fd uintptr) {
		wd, aerr = unix.InotifyAddWatch(int(fd), p, mask|unix.IN_DONT_FOLLOW|unix.IN_ONLYDIR)
	}); err != nil {
		return -1, err
	}
	if errors.Is(aerr, unix.ENOSPC) {
		return -1, ErrNoSpace
	}
	return wd, aerr
}

// Read blocks for the next batch of events.
func (n *Inotify) Read() ([]Event, error) {
	buf := make([]byte, 64*1024)
	k, err := n.f.Read(buf)
	if err != nil {
		return nil, err
	}
	var out []Event
	for off := 0; off+unix.SizeofInotifyEvent <= k; {
		raw := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
		name := buf[off+unix.SizeofInotifyEvent : off+unix.SizeofInotifyEvent+int(raw.Len)]
		out = append(out, Event{WD: int(raw.Wd), Mask: raw.Mask, Name: string(bytes.TrimRight(name, "\x00"))})
		off += unix.SizeofInotifyEvent + int(raw.Len)
	}
	return out, nil
}

// Close releases the instance.
func (n *Inotify) Close() error { return n.f.Close() }
