package sftp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"golang.org/x/crypto/ssh"
)

type sftpTestHooks struct {
	openDirStatus func(dir string) (uint32, string, bool)
	readDirStatus func(dir string) (uint32, string, bool)
}

func startTestSFTPServer(t *testing.T, root string) (host string, portNum int, hostFP string, closeFn func()) {
	return startTestSFTPServerWithHooks(t, root, sftpTestHooks{})
}

func startTestSFTPServerWithHooks(t *testing.T, root string, hooks sftpTestHooks) (host string, portNum int, hostFP string, closeFn func()) {
	t.Helper()
	seed := ids.Random{}.Secret(ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	hostFP = ssh.FingerprintSHA256(signer.PublicKey())

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "backup" && string(pass) == "secret-pw" {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad auth")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSHConn(conn, cfg, root, hooks)
		}
	}()

	h, ps, _ := net.SplitHostPort(ln.Addr().String())
	pn, _ := strconv.Atoi(ps)
	return h, pn, hostFP, func() { _ = ln.Close() }
}

func serveSSHConn(conn net.Conn, cfg *ssh.ServerConfig, root string, hooks sftpTestHooks) {
	defer conn.Close()
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for req := range requests {
				if req.Type == "subsystem" && len(req.Payload) >= 4 {
					sub, _, _ := readStr(req.Payload)
					if sub == "sftp" {
						_ = req.Reply(true, nil)
						serveSFTP(ch, root, hooks)
						return
					}
				}
				_ = req.Reply(false, nil)
			}
		}()
	}
}

func serveSFTP(rw io.ReadWriter, root string, hooks sftpTestHooks) {
	files := map[string]*os.File{}
	dirs := map[string]struct {
		path string
		done bool
	}{}
	var nextH int
	send := func(typ byte, body []byte) {
		var hdr [5]byte
		binary.BigEndian.PutUint32(hdr[:4], uint32(1+len(body)))
		hdr[4] = typ
		_, _ = rw.Write(hdr[:])
		_, _ = rw.Write(body)
	}
	sendStatus := func(id, code uint32, msg string) {
		p := binary.BigEndian.AppendUint32(nil, id)
		p = binary.BigEndian.AppendUint32(p, code)
		p = appendStr(p, msg)
		p = appendStr(p, "")
		send(fxpStatus, p)
	}
	for {
		var lb [4]byte
		if _, err := io.ReadFull(rw, lb[:]); err != nil {
			return
		}
		pkt := make([]byte, binary.BigEndian.Uint32(lb[:]))
		if _, err := io.ReadFull(rw, pkt); err != nil {
			return
		}
		typ, body := pkt[0], pkt[1:]
		if typ == fxpInit {
			p := binary.BigEndian.AppendUint32(nil, sftpProtoNum)
			p = appendStr(p, fsyncExtName)
			p = appendStr(p, "1")
			send(fxpVersion, p)
			continue
		}
		id := binary.BigEndian.Uint32(body[:4])
		rest := body[4:]
		switch typ {
		case fxpStat:
			p, _, _ := readStr(rest)
			st, err := os.Stat(p)
			if err != nil {
				sendStatus(id, fxNoSuchFile, err.Error())
				continue
			}
			out := binary.BigEndian.AppendUint32(nil, id)
			out = binary.BigEndian.AppendUint32(out, attrSize|attrPerms|attrModTim)
			out = binary.BigEndian.AppendUint64(out, uint64(st.Size()))
			mode := uint32(0o100600)
			if st.IsDir() {
				mode = 0o040700
			}
			out = binary.BigEndian.AppendUint32(out, mode)
			out = binary.BigEndian.AppendUint32(out, uint32(st.ModTime().Unix()))
			out = binary.BigEndian.AppendUint32(out, uint32(st.ModTime().Unix()))
			send(fxpAttrs, out)
		case fxpMkdir:
			p, _, _ := readStr(rest)
			if err := os.MkdirAll(p, 0o700); err != nil {
				sendStatus(id, fxFailure, err.Error())
			} else {
				sendStatus(id, fxOK, "ok")
			}
		case fxpOpen:
			p, n, _ := readStr(rest)
			flags := binary.BigEndian.Uint32(rest[n : n+4])
			osFlags := os.O_RDONLY
			if flags&fxfWrite != 0 {
				osFlags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
			}
			f, err := os.OpenFile(p, osFlags, 0o600)
			if err != nil {
				sendStatus(id, fxNoSuchFile, err.Error())
				continue
			}
			nextH++
			hk := fmt.Sprintf("h%d", nextH)
			files[hk] = f
			out := binary.BigEndian.AppendUint32(nil, id)
			out = appendStr(out, hk)
			send(fxpHandle, out)
		case fxpWrite:
			hk, n, _ := readStr(rest)
			off := binary.BigEndian.Uint64(rest[n : n+8])
			data, _, _ := readStr(rest[n+8:])
			if f, ok := files[hk]; ok {
				_, err := f.WriteAt([]byte(data), int64(off))
				if err != nil {
					sendStatus(id, fxFailure, err.Error())
				} else {
					sendStatus(id, fxOK, "ok")
				}
			} else {
				sendStatus(id, fxFailure, "bad handle")
			}
		case fxpRead:
			hk, n, _ := readStr(rest)
			off := binary.BigEndian.Uint64(rest[n : n+8])
			rlen := binary.BigEndian.Uint32(rest[n+8 : n+12])
			f := files[hk]
			buf := make([]byte, rlen)
			rn, err := f.ReadAt(buf, int64(off))
			if rn == 0 && errors.Is(err, io.EOF) {
				sendStatus(id, fxEOF, "eof")
				continue
			}
			out := binary.BigEndian.AppendUint32(nil, id)
			out = appendStr(out, string(buf[:rn]))
			send(fxpData, out)
		case fxpOpenDir:
			p, _, _ := readStr(rest)
			if hooks.openDirStatus != nil {
				if code, msg, ok := hooks.openDirStatus(p); ok {
					sendStatus(id, code, msg)
					continue
				}
			}
			if st, err := os.Stat(p); err != nil || !st.IsDir() {
				sendStatus(id, fxNoSuchFile, "not a dir")
				continue
			}
			nextH++
			hk := fmt.Sprintf("d%d", nextH)
			dirs[hk] = struct {
				path string
				done bool
			}{path: p}
			out := binary.BigEndian.AppendUint32(nil, id)
			out = appendStr(out, hk)
			send(fxpHandle, out)
		case fxpReadDir:
			hk, _, _ := readStr(rest)
			d, ok := dirs[hk]
			if !ok || d.done {
				sendStatus(id, fxEOF, "eof")
				continue
			}
			if hooks.readDirStatus != nil {
				if code, msg, inject := hooks.readDirStatus(d.path); inject {
					sendStatus(id, code, msg)
					continue
				}
			}
			d.done = true
			dirs[hk] = d
			entries, err := os.ReadDir(d.path)
			if err != nil {
				sendStatus(id, fxFailure, err.Error())
				continue
			}
			out := binary.BigEndian.AppendUint32(nil, id)
			out = binary.BigEndian.AppendUint32(out, uint32(len(entries)))
			for _, ent := range entries {
				info, _ := ent.Info()
				out = appendStr(out, ent.Name())
				out = appendStr(out, ent.Name())
				out = binary.BigEndian.AppendUint32(out, attrSize|attrPerms|attrModTim)
				var sz uint64
				var mt uint32
				mode := uint32(0o100600)
				if info != nil {
					sz = uint64(info.Size())
					mt = uint32(info.ModTime().Unix())
					if info.IsDir() {
						mode = 0o040700
					}
				}
				out = binary.BigEndian.AppendUint64(out, sz)
				out = binary.BigEndian.AppendUint32(out, mode)
				out = binary.BigEndian.AppendUint32(out, mt)
				out = binary.BigEndian.AppendUint32(out, mt)
			}
			send(fxpName, out)
		case fxpClose:
			hk, _, _ := readStr(rest)
			if f, ok := files[hk]; ok {
				_ = f.Close()
				delete(files, hk)
			}
			delete(dirs, hk)
			sendStatus(id, fxOK, "ok")
		case fxpExtended:
			ext, n, _ := readStr(rest)
			if ext == fsyncExtName {
				hk, _, _ := readStr(rest[n:])
				if f, ok := files[hk]; ok {
					_ = f.Sync()
				}
				sendStatus(id, fxOK, "ok")
			} else {
				sendStatus(id, fxFailure, "unsupported")
			}
		case fxpRename:
			oldP, n, _ := readStr(rest)
			newP, _, _ := readStr(rest[n:])
			if err := os.Rename(oldP, newP); err != nil {
				sendStatus(id, fxFailure, err.Error())
			} else {
				sendStatus(id, fxOK, "ok")
			}
		case fxpRemove:
			p, _, _ := readStr(rest)
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				sendStatus(id, fxFailure, err.Error())
			} else {
				sendStatus(id, fxOK, "ok")
			}
		default:
			sendStatus(id, fxFailure, "unsupported")
		}
	}
}

func TestSFTPHostKeyPinningAndAtomicPut(t *testing.T) {
	root := filepath.Join(t.TempDir(), "sftp-root")
	_ = os.MkdirAll(root, 0o700)
	host, portNum, hostFP, stop := startTestSFTPServer(t, root)
	defer stop()

	sec := []byte(`{"auth":"password","password":"secret-pw"}`)
	ctx := context.Background()

	// 1. Wrong host key pin must be rejected as ErrBlobPermanent.
	badTarget := dbackup.Target{
		ID:                "t-bad",
		Name:              "sftp-bad",
		Kind:              dbackup.TargetSFTP,
		ConfigJSON:        fmt.Sprintf(`{"host":%q,"port":%d,"username":"backup","path":%q,"prefix":"","host_key_pins":["SHA256:wrongpin"],"auth":"password"}`, host, portNum, root),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
	}
	badStore, err := Open(badTarget, sec, ids.Random{}, Options{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := badStore.Probe(ctx); !errors.Is(err, port.ErrBlobPermanent) {
		t.Fatalf("expected ErrBlobPermanent on wrong host key, got %v", err)
	}

	// 2. Correct host key pin passes Probe (with fsync + CreateOnly), PutStream, GetStream, Delete.
	goodTarget := badTarget
	goodTarget.ConfigJSON = fmt.Sprintf(`{"host":%q,"port":%d,"username":"backup","path":%q,"prefix":"","host_key_pins":[%q],"auth":"password"}`, host, portNum, root, hostFP)
	st, err := Open(goodTarget, sec, ids.Random{}, Options{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if st.Capabilities().AtomicCreateOnly {
		t.Fatal("sftp must report AtomicCreateOnly=false")
	}
	rep, err := st.Probe(ctx)
	if err != nil || !rep.Reachable || rep.ConditionalCreateSupported || !rep.FsyncSupported {
		t.Fatalf("probe = (%+v, %v), want Reachable=true ConditionalCreateSupported=false FsyncSupported=true", rep, err)
	}
	if _, err := st.PutStream(ctx, "pol/snap1.acbk", bytes.NewReader([]byte("sftp-payload")), port.PutOptions{CreateOnly: true}); !errors.Is(err, port.ErrBlobPermanent) {
		t.Fatalf("CreateOnly on SFTP must fail closed with ErrBlobPermanent, got %v", err)
	}
	if _, found, err := st.Head(ctx, "pol/snap1.acbk"); err != nil || found {
		t.Fatalf("rejected CreateOnly must not create object: found=%v err=%v", found, err)
	}
	if _, err := st.PutStream(ctx, "pol/snap1.acbk", bytes.NewReader([]byte("sftp-payload")), port.PutOptions{CreateOnly: false}); err != nil {
		t.Fatalf("put (CreateOnly=false): %v", err)
	}
	rc, _, err := st.GetStream(ctx, "pol/snap1.acbk")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "sftp-payload" {
		t.Fatalf("got %q, want sftp-payload", got)
	}
	if err := st.Delete(ctx, "pol/snap1.acbk"); err != nil {
		t.Fatal(err)
	}
}

func TestParseAttrsUIDGIDBoundsAndExtended(t *testing.T) {
	// Truncated uidgid must return error instead of advancing past buffer.
	shortUID := make([]byte, 8) // 4 flags + only 4 bytes instead of 8
	binary.BigEndian.PutUint32(shortUID[:4], attrUIDGID)
	if _, _, err := parseAttrs(shortUID); err == nil {
		t.Fatal("expected error for truncated uidgid")
	}

	// Valid size + uidgid + extended attributes must advance offset accurately.
	var b []byte
	b = binary.BigEndian.AppendUint32(b, attrSize|attrUIDGID|attrExtended)
	b = binary.BigEndian.AppendUint64(b, 12345)
	b = binary.BigEndian.AppendUint32(b, 1000)
	b = binary.BigEndian.AppendUint32(b, 1000)
	b = binary.BigEndian.AppendUint32(b, 1) // 1 extended pair
	b = appendStr(b, "ext-key")
	b = appendStr(b, "ext-val")
	a, n, err := parseAttrs(b)
	if err != nil {
		t.Fatalf("parseAttrs failed: %v", err)
	}
	if a.size != 12345 || n != len(b) {
		t.Fatalf("got size=%d n=%d want size=12345 n=%d", a.size, n, len(b))
	}
}

func TestClassifyRenameStatus(t *testing.T) {
	if err := classifyRenameStatus(fxPermissionDenied, "permission denied"); !errors.Is(err, port.ErrBlobPermanent) {
		t.Fatalf("permission denied: got %v want ErrBlobPermanent", err)
	}
	if err := classifyRenameStatus(fxNoSpaceOnFilesystem, "no space"); !errors.Is(err, port.ErrBlobTransient) {
		t.Fatalf("no space: got %v want ErrBlobTransient", err)
	}
	if err := classifyRenameStatus(fxFailure, "No space left on device"); !errors.Is(err, port.ErrBlobTransient) {
		t.Fatalf("failure no space: got %v want ErrBlobTransient", err)
	}
	if err := classifyRenameStatus(fxFileAlreadyExists, "exists"); !errors.Is(err, port.ErrBlobPrecondition) {
		t.Fatalf("already exists: got %v want ErrBlobPrecondition", err)
	}
	if err := classifyRenameStatus(fxFailure, "Failure"); !errors.Is(err, port.ErrBlobPrecondition) {
		t.Fatalf("generic failure: got %v want ErrBlobPrecondition", err)
	}
}

func TestListIncompleteUploadsFindsPartFiles(t *testing.T) {
	root := t.TempDir()
	host, portNum, hostFP, closeFn := startTestSFTPServer(t, root)
	defer closeFn()

	sub := filepath.Join(root, "hub", "pol-1")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	orphan := filepath.Join(sub, partPrefix+"deadbeef")
	if err := os.WriteFile(orphan, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	normal := filepath.Join(sub, "snap-1.acbk")
	if err := os.WriteFile(normal, []byte("done"), 0o600); err != nil {
		t.Fatal(err)
	}

	tg := dbackup.Target{
		Kind:              dbackup.TargetSFTP,
		ConfigJSON:        fmt.Sprintf(`{"host":%q,"port":%d,"username":"backup","path":%q,"prefix":"","host_key_pins":[%q],"auth":"password"}`, host, portNum, root, hostFP),
		NetworkScope:      dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
	}
	st, err := Open(tg, []byte(`{"auth":"password","password":"secret-pw"}`), ids.Random{}, Options{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	ups, err := st.ListIncompleteUploads(context.Background(), "hub/")
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 1 || ups[0].Key != "hub/pol-1/"+partPrefix+"deadbeef" {
		t.Fatalf("unexpected incomplete uploads: %+v", ups)
	}
	if err := st.AbortUpload(context.Background(), ups[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("expected orphan part file deleted, stat err=%v", err)
	}
}

func TestSFTPListAndListIncompletePropagateStatusErrors(t *testing.T) {
	ctx := context.Background()
	sec := []byte(`{"auth":"password","password":"secret-pw"}`)

	cases := []struct {
		name    string
		hooks   sftpTestHooks
		wantErr error
	}{
		{
			name: "opendir permission denied",
			hooks: sftpTestHooks{
				openDirStatus: func(string) (uint32, string, bool) { return fxPermissionDenied, "access denied", true },
			},
			wantErr: port.ErrBlobPermanent,
		},
		{
			name: "opendir generic failure",
			hooks: sftpTestHooks{
				openDirStatus: func(string) (uint32, string, bool) { return fxFailure, "i/o failure", true },
			},
			wantErr: port.ErrBlobTransient,
		},
		{
			name: "readdir permission denied",
			hooks: sftpTestHooks{
				readDirStatus: func(string) (uint32, string, bool) { return fxPermissionDenied, "read denied", true },
			},
			wantErr: port.ErrBlobPermanent,
		},
		{
			name: "readdir generic failure",
			hooks: sftpTestHooks{
				readDirStatus: func(string) (uint32, string, bool) { return fxFailure, "disk io error", true },
			},
			wantErr: port.ErrBlobTransient,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			host, portNum, hostFP, stop := startTestSFTPServerWithHooks(t, root, tc.hooks)
			defer stop()

			tg := dbackup.Target{
				Kind:              dbackup.TargetSFTP,
				ConfigJSON:        fmt.Sprintf(`{"host":%q,"port":%d,"username":"backup","path":%q,"prefix":"","host_key_pins":[%q],"auth":"password"}`, host, portNum, root, hostFP),
				NetworkScope:      dbackup.NetworkPrivateAllowed,
				ConditionalCreate: dbackup.ConditionalUnsupported,
				RetentionLockJSON: `{"mode":"none"}`,
			}
			st, err := Open(tg, sec, ids.Random{}, Options{AllowLoopback: true})
			if err != nil {
				t.Fatal(err)
			}

			var listErr error
			for _, err := range st.List(ctx, "") {
				if err != nil {
					listErr = err
					break
				}
			}
			if !errors.Is(listErr, tc.wantErr) {
				t.Fatalf("List err = %v, want %v", listErr, tc.wantErr)
			}

			if _, err := st.ListIncompleteUploads(ctx, ""); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ListIncompleteUploads err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
