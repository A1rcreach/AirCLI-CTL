// Package sftp implements port.BlobStore over SSH/SFTP using
// golang.org/x/crypto/ssh with mandatory Host Key Pinning, netguard dialing,
// atomic staged writes, and negotiated fsync@openssh.com durability.
package sftp

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
	"golang.org/x/crypto/ssh"
)

const (
	sftpProtoNum = 3
	partPrefix   = ".acbk-part-"

	fxpInit     = 1
	fxpVersion  = 2
	fxpOpen     = 3
	fxpClose    = 4
	fxpRead     = 5
	fxpWrite    = 6
	fxpOpenDir  = 11
	fxpReadDir  = 12
	fxpRemove   = 13
	fxpMkdir    = 14
	fxpStat     = 17
	fxpRename   = 18
	fxpStatus   = 101
	fxpHandle   = 102
	fxpData     = 103
	fxpName     = 104
	fxpAttrs    = 105
	fxpExtended = 200

	fxfRead  = 0x00000001
	fxfWrite = 0x00000002
	fxfCreat = 0x00000008
	fxfTrunc = 0x00000010
	fxfExcl  = 0x00000020

	fxOK                  = 0
	fxEOF                 = 1
	fxNoSuchFile          = 2
	fxPermissionDenied    = 3
	fxFailure             = 4
	fxBadMessage          = 5
	fxNoConnection        = 6
	fxConnectionLost      = 7
	fxOpUnsupported       = 8
	fxFileAlreadyExists   = 11
	fxNoSpaceOnFilesystem = 14
	fxQuotaExceeded       = 15

	attrSize     = 0x00000001
	attrUIDGID   = 0x00000002
	attrPerms    = 0x00000004
	attrModTim   = 0x00000008
	attrExtended = 0x80000000

	fsyncExtName = "fsync@openssh.com"
	maxPacket    = 16 * 1024 * 1024
	rwChunkSize  = 32 * 1024
)

// Options tunes SFTP client construction.
type Options struct {
	AllowLoopback bool // test-only
}

// Store is an SFTP-backed BlobStore.
type Store struct {
	cfg   dbackup.SFTPConfig
	auth  ssh.AuthMethod
	guard *netguard.Guard
	ids   ids.IDs
}

var _ port.BlobStore = (*Store)(nil)

// Open validates configuration and credentials and returns an SFTP BlobStore.
func Open(target dbackup.Target, secret []byte, idGen ids.IDs, opts Options) (*Store, error) {
	cfg, err := dbackup.ParseSFTPConfig(target.ConfigJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	sec, err := dbackup.ParseSFTPSecret(secret, cfg.Auth)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
	}
	var auth ssh.AuthMethod
	switch sec.Auth {
	case "private_key":
		var signer ssh.Signer
		if sec.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(sec.PrivateKey), []byte(sec.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(sec.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("%w: parse private key: %v", port.ErrBlobPermanent, err)
		}
		auth = ssh.PublicKeys(signer)
	case "password":
		auth = ssh.Password(sec.Password)
	default:
		return nil, fmt.Errorf("%w: unsupported sftp auth %q", port.ErrBlobPermanent, sec.Auth)
	}

	guard := netguard.New(netguard.Config{
		AllowPrivate:  target.NetworkScope == dbackup.NetworkPrivateAllowed,
		AllowLoopback: opts.AllowLoopback,
		StreamBody:    true,
	})
	return &Store{cfg: cfg, auth: auth, guard: guard, ids: idGen}, nil
}

type session struct {
	sshClient *ssh.Client
	sshSess   *ssh.Session
	stdin     io.WriteCloser
	stdout    io.Reader
	reqID     atomic.Uint32
	hasFsync  bool
}

func (s *Store) dial(ctx context.Context) (*session, error) {
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	rawConn, err := s.guard.DialContext(ctx, "tcp", addr)
	if err != nil {
		if errors.Is(err, netguard.ErrBlockedAddress) || errors.Is(err, netguard.ErrBlockedHost) {
			return nil, fmt.Errorf("%w: %v", port.ErrBlobPermanent, err)
		}
		return nil, fmt.Errorf("%w: dial sftp: %v", port.ErrBlobTransient, err)
	}

	pins := s.cfg.HostKeyPins
	sshCfg := &ssh.ClientConfig{
		User: s.cfg.Username,
		Auth: []ssh.AuthMethod{s.auth},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := ssh.FingerprintSHA256(key)
			if !slices.Contains(pins, fp) {
				return fmt.Errorf("%w: sftp host key %s not in pinned set", port.ErrBlobPermanent, fp)
			}
			return nil
		},
		Timeout: 10 * time.Second,
	}

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		if errors.Is(err, port.ErrBlobPermanent) || strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fmt.Errorf("%w: ssh handshake: %v", port.ErrBlobPermanent, err)
		}
		return nil, fmt.Errorf("%w: ssh handshake: %v", port.ErrBlobTransient, err)
	}
	client := ssh.NewClient(c, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("%w: new ssh session: %v", port.ErrBlobTransient, err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, err
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		_ = sess.Close()
		_ = client.Close()
		return nil, fmt.Errorf("%w: request sftp subsystem: %v", port.ErrBlobPermanent, err)
	}

	sc := &session{sshClient: client, sshSess: sess, stdin: stdin, stdout: stdout}
	if err := sc.handshake(); err != nil {
		sc.close()
		return nil, err
	}
	return sc, nil
}

func (sc *session) close() {
	_ = sc.stdin.Close()
	_ = sc.sshSess.Close()
	_ = sc.sshClient.Close()
}

func (sc *session) sendPacket(typ byte, payload []byte) error {
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[:4], uint32(1+len(payload)))
	hdr[4] = typ
	if _, err := sc.stdin.Write(hdr[:]); err != nil {
		return fmt.Errorf("%w: sftp write: %v", port.ErrBlobTransient, err)
	}
	if len(payload) > 0 {
		if _, err := sc.stdin.Write(payload); err != nil {
			return fmt.Errorf("%w: sftp write: %v", port.ErrBlobTransient, err)
		}
	}
	return nil
}

func (sc *session) recvPacket() (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(sc.stdout, lenBuf[:]); err != nil {
		return 0, nil, fmt.Errorf("%w: sftp read len: %v", port.ErrBlobTransient, err)
	}
	pktLen := binary.BigEndian.Uint32(lenBuf[:])
	if pktLen < 1 || pktLen > maxPacket {
		return 0, nil, fmt.Errorf("%w: invalid sftp packet length %d", port.ErrBlobPermanent, pktLen)
	}
	buf := make([]byte, pktLen)
	if _, err := io.ReadFull(sc.stdout, buf); err != nil {
		return 0, nil, fmt.Errorf("%w: sftp read body: %v", port.ErrBlobTransient, err)
	}
	return buf[0], buf[1:], nil
}

func (sc *session) handshake() error {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], sftpProtoNum)
	if err := sc.sendPacket(fxpInit, payload[:]); err != nil {
		return err
	}
	typ, body, err := sc.recvPacket()
	if err != nil {
		return err
	}
	if typ != fxpVersion || len(body) < 4 {
		return fmt.Errorf("%w: unexpected sftp version packet %d", port.ErrBlobPermanent, typ)
	}
	// Parse optional extension pairs.
	off := 4
	for off+4 <= len(body) {
		k, n1, ok := readStr(body[off:])
		if !ok {
			break
		}
		off += n1
		_, n2, ok := readStr(body[off:])
		if !ok {
			break
		}
		off += n2
		if k == fsyncExtName {
			sc.hasFsync = true
		}
	}
	return nil
}

func appendStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

func readStr(b []byte) (string, int, bool) {
	if len(b) < 4 {
		return "", 0, false
	}
	n := int(binary.BigEndian.Uint32(b[:4]))
	if n < 0 || 4+n > len(b) {
		return "", 0, false
	}
	return string(b[4 : 4+n]), 4 + n, true
}

type fileAttrs struct {
	size  int64
	mtime int64
	isDir bool
}

func parseAttrs(b []byte) (fileAttrs, int, error) {
	if len(b) < 4 {
		return fileAttrs{}, 0, errors.New("short attrs")
	}
	flags := binary.BigEndian.Uint32(b[:4])
	off := 4
	var a fileAttrs
	if flags&attrSize != 0 {
		if off+8 > len(b) {
			return a, 0, errors.New("short attr size")
		}
		a.size = int64(binary.BigEndian.Uint64(b[off : off+8]))
		off += 8
	}
	if flags&attrUIDGID != 0 {
		if off+8 > len(b) {
			return a, 0, errors.New("short attr uidgid")
		}
		off += 8
	}
	if flags&attrPerms != 0 {
		if off+4 > len(b) {
			return a, 0, errors.New("short attr perms")
		}
		perms := binary.BigEndian.Uint32(b[off : off+4])
		a.isDir = (perms & 0o170000) == 0o040000
		off += 4
	}
	if flags&attrModTim != 0 {
		if off+8 > len(b) {
			return a, 0, errors.New("short attr time")
		}
		a.mtime = int64(binary.BigEndian.Uint32(b[off+4 : off+8]))
		off += 8
	}
	if flags&attrExtended != 0 {
		if off+4 > len(b) {
			return a, 0, errors.New("short attr extended count")
		}
		extCount := binary.BigEndian.Uint32(b[off : off+4])
		off += 4
		for i := uint32(0); i < extCount; i++ {
			_, n1, ok := readStr(b[off:])
			if !ok {
				return a, 0, errors.New("short attr extended key")
			}
			off += n1
			_, n2, ok := readStr(b[off:])
			if !ok {
				return a, 0, errors.New("short attr extended value")
			}
			off += n2
		}
	}
	return a, off, nil
}

func parseStatus(body []byte) (uint32, string) {
	if len(body) < 8 {
		return fxFailure, "short status"
	}
	code := binary.BigEndian.Uint32(body[4:8])
	msg, _, _ := readStr(body[8:])
	return code, msg
}

func (sc *session) stat(remote string) (fileAttrs, bool, error) {
	id := sc.reqID.Add(1)
	p := binary.BigEndian.AppendUint32(nil, id)
	p = appendStr(p, remote)
	if err := sc.sendPacket(fxpStat, p); err != nil {
		return fileAttrs{}, false, err
	}
	typ, body, err := sc.recvPacket()
	if err != nil {
		return fileAttrs{}, false, err
	}
	if typ == fxpStatus {
		code, msg := parseStatus(body)
		if code == fxNoSuchFile {
			return fileAttrs{}, false, nil
		}
		if code == fxPermissionDenied {
			return fileAttrs{}, false, fmt.Errorf("%w: sftp stat: %s", port.ErrBlobPermanent, msg)
		}
		return fileAttrs{}, false, fmt.Errorf("%w: sftp stat (%d): %s", port.ErrBlobTransient, code, msg)
	}
	if typ != fxpAttrs || len(body) < 4 {
		return fileAttrs{}, false, fmt.Errorf("%w: unexpected stat reply %d", port.ErrBlobPermanent, typ)
	}
	a, _, err := parseAttrs(body[4:])
	return a, true, err
}

func (sc *session) mkdirAll(dir string) error {
	clean := path.Clean(dir)
	if clean == "/" || clean == "." {
		return nil
	}
	if _, found, err := sc.stat(clean); err == nil && found {
		return nil
	}
	if err := sc.mkdirAll(path.Dir(clean)); err != nil {
		return err
	}
	id := sc.reqID.Add(1)
	p := binary.BigEndian.AppendUint32(nil, id)
	p = appendStr(p, clean)
	p = binary.BigEndian.AppendUint32(p, 0) // empty attrs
	if err := sc.sendPacket(fxpMkdir, p); err != nil {
		return err
	}
	_, body, err := sc.recvPacket()
	if err != nil {
		return err
	}
	code, msg := parseStatus(body)
	if code == fxOK || code == fxFailure { // fxFailure may mean already exists
		return nil
	}
	return fmt.Errorf("%w: sftp mkdir %s (%d): %s", port.ErrBlobPermanent, clean, code, msg)
}

func (sc *session) openFile(remote string, flags uint32) (string, error) {
	id := sc.reqID.Add(1)
	p := binary.BigEndian.AppendUint32(nil, id)
	p = appendStr(p, remote)
	p = binary.BigEndian.AppendUint32(p, flags)
	p = binary.BigEndian.AppendUint32(p, attrPerms)
	p = binary.BigEndian.AppendUint32(p, 0o600)
	if err := sc.sendPacket(fxpOpen, p); err != nil {
		return "", err
	}
	typ, body, err := sc.recvPacket()
	if err != nil {
		return "", err
	}
	if typ == fxpStatus {
		code, msg := parseStatus(body)
		if code == fxPermissionDenied || code == fxNoSuchFile {
			return "", fmt.Errorf("%w: sftp open (%d): %s", port.ErrBlobPermanent, code, msg)
		}
		return "", fmt.Errorf("%w: sftp open (%d): %s", port.ErrBlobTransient, code, msg)
	}
	if typ != fxpHandle || len(body) < 4 {
		return "", fmt.Errorf("%w: unexpected open reply %d", port.ErrBlobPermanent, typ)
	}
	h, _, ok := readStr(body[4:])
	if !ok {
		return "", fmt.Errorf("%w: malformed handle", port.ErrBlobPermanent)
	}
	return h, nil
}

func (sc *session) closeHandle(handle string) error {
	id := sc.reqID.Add(1)
	p := binary.BigEndian.AppendUint32(nil, id)
	p = appendStr(p, handle)
	if err := sc.sendPacket(fxpClose, p); err != nil {
		return err
	}
	_, body, err := sc.recvPacket()
	if err != nil {
		return err
	}
	if code, msg := parseStatus(body); code != fxOK {
		return fmt.Errorf("%w: sftp close (%d): %s", port.ErrBlobTransient, code, msg)
	}
	return nil
}

func (sc *session) fsyncHandle(handle string) error {
	if !sc.hasFsync {
		return nil
	}
	id := sc.reqID.Add(1)
	p := binary.BigEndian.AppendUint32(nil, id)
	p = appendStr(p, fsyncExtName)
	p = appendStr(p, handle)
	if err := sc.sendPacket(fxpExtended, p); err != nil {
		return err
	}
	_, body, err := sc.recvPacket()
	if err != nil {
		return err
	}
	if code, msg := parseStatus(body); code != fxOK {
		return fmt.Errorf("%w: sftp fsync (%d): %s", port.ErrBlobTransient, code, msg)
	}
	return nil
}

func (sc *session) rename(oldPath, newPath string) error {
	id := sc.reqID.Add(1)
	p := binary.BigEndian.AppendUint32(nil, id)
	p = appendStr(p, oldPath)
	p = appendStr(p, newPath)
	if err := sc.sendPacket(fxpRename, p); err != nil {
		return err
	}
	_, body, err := sc.recvPacket()
	if err != nil {
		return err
	}
	if code, msg := parseStatus(body); code != fxOK {
		return classifyRenameStatus(code, msg)
	}
	return nil
}

func classifyRenameStatus(code uint32, msg string) error {
	switch code {
	case fxFileAlreadyExists:
		return fmt.Errorf("%w: sftp rename (%d): %s", port.ErrBlobPrecondition, code, msg)
	case fxPermissionDenied, fxNoSuchFile, fxBadMessage, fxOpUnsupported:
		return fmt.Errorf("%w: sftp rename (%d): %s", port.ErrBlobPermanent, code, msg)
	case fxNoConnection, fxConnectionLost, fxNoSpaceOnFilesystem, fxQuotaExceeded:
		return fmt.Errorf("%w: sftp rename (%d): %s", port.ErrBlobTransient, code, msg)
	case fxFailure:
		low := strings.ToLower(msg)
		if strings.Contains(low, "no space") || strings.Contains(low, "disk full") ||
			strings.Contains(low, "quota") || strings.Contains(low, "input/output") ||
			strings.Contains(low, "i/o error") {
			return fmt.Errorf("%w: sftp rename (%d): %s", port.ErrBlobTransient, code, msg)
		}
		// OpenSSH SFTP reports SSH_FX_FAILURE when renaming onto an existing path.
		return fmt.Errorf("%w: sftp rename (%d): %s", port.ErrBlobPrecondition, code, msg)
	default:
		return fmt.Errorf("%w: sftp rename (%d): %s", port.ErrBlobTransient, code, msg)
	}
}

func (sc *session) remove(remote string) error {
	id := sc.reqID.Add(1)
	p := binary.BigEndian.AppendUint32(nil, id)
	p = appendStr(p, remote)
	if err := sc.sendPacket(fxpRemove, p); err != nil {
		return err
	}
	_, body, err := sc.recvPacket()
	if err != nil {
		return err
	}
	code, msg := parseStatus(body)
	if code == fxOK || code == fxNoSuchFile {
		return nil
	}
	if code == fxPermissionDenied {
		return fmt.Errorf("%w: sftp remove: %s", port.ErrBlobLocked, msg)
	}
	return fmt.Errorf("%w: sftp remove (%d): %s", port.ErrBlobTransient, code, msg)
}

func (s *Store) remotePath(key string) (string, error) {
	if key == "" || strings.HasPrefix(key, "/") || strings.Contains(key, "..") || strings.Contains(key, "\x00") {
		return "", fmt.Errorf("%w: invalid key %q", port.ErrBlobPermanent, key)
	}
	return path.Join(s.cfg.Path, key), nil
}

func (s *Store) PutStream(ctx context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	if err := port.CheckCreateOnly(s, opts); err != nil {
		return port.ObjectMeta{}, err
	}
	remote, err := s.remotePath(key)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	sc, err := s.dial(ctx)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	defer sc.close()

	dir := path.Dir(remote)
	if err := sc.mkdirAll(dir); err != nil {
		return port.ObjectMeta{}, err
	}

	tmpPath := path.Join(dir, partPrefix+s.ids.Token()[:16])
	handle, err := sc.openFile(tmpPath, fxfWrite|fxfCreat|fxfTrunc|fxfExcl)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = sc.closeHandle(handle)
			_ = sc.remove(tmpPath)
		}
	}()

	buf := make([]byte, rwChunkSize)
	var offset uint64
	for {
		if err := ctx.Err(); err != nil {
			return port.ObjectMeta{}, err
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			id := sc.reqID.Add(1)
			p := binary.BigEndian.AppendUint32(nil, id)
			p = appendStr(p, handle)
			p = binary.BigEndian.AppendUint64(p, offset)
			p = binary.BigEndian.AppendUint32(p, uint32(n))
			p = append(p, buf[:n]...)
			if err := sc.sendPacket(fxpWrite, p); err != nil {
				return port.ObjectMeta{}, err
			}
			_, body, err := sc.recvPacket()
			if err != nil {
				return port.ObjectMeta{}, err
			}
			if code, msg := parseStatus(body); code != fxOK {
				return port.ObjectMeta{}, fmt.Errorf("%w: sftp write (%d): %s", port.ErrBlobTransient, code, msg)
			}
			offset += uint64(n)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return port.ObjectMeta{}, fmt.Errorf("%w: read stream: %v", port.ErrBlobTransient, rerr)
		}
	}

	if err := sc.fsyncHandle(handle); err != nil {
		return port.ObjectMeta{}, err
	}
	if err := sc.closeHandle(handle); err != nil {
		_ = sc.remove(tmpPath)
		cleanup = false
		return port.ObjectMeta{}, err
	}
	if err := sc.rename(tmpPath, remote); err != nil {
		_ = sc.remove(tmpPath)
		cleanup = false
		return port.ObjectMeta{}, err
	}
	cleanup = false
	return port.ObjectMeta{Key: key, Size: int64(offset)}, nil
}

func (s *Store) GetStream(ctx context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	remote, err := s.remotePath(key)
	if err != nil {
		return nil, port.ObjectMeta{}, err
	}
	sc, err := s.dial(ctx)
	if err != nil {
		return nil, port.ObjectMeta{}, err
	}
	attrs, found, err := sc.stat(remote)
	if err != nil || !found {
		sc.close()
		if err != nil {
			return nil, port.ObjectMeta{}, err
		}
		return nil, port.ObjectMeta{}, fmt.Errorf("%w: sftp object %q not found", port.ErrBlobPermanent, key)
	}
	handle, err := sc.openFile(remote, fxfRead)
	if err != nil {
		sc.close()
		return nil, port.ObjectMeta{}, err
	}
	return &sftpReadCloser{sc: sc, handle: handle}, port.ObjectMeta{Key: key, Size: attrs.size, LastModified: attrs.mtime}, nil
}

type sftpReadCloser struct {
	sc     *session
	handle string
	offset uint64
	buf    []byte
	closed bool
}

func (r *sftpReadCloser) Read(p []byte) (int, error) {
	if len(r.buf) > 0 {
		n := copy(p, r.buf)
		r.buf = r.buf[n:]
		return n, nil
	}
	id := r.sc.reqID.Add(1)
	req := binary.BigEndian.AppendUint32(nil, id)
	req = appendStr(req, r.handle)
	req = binary.BigEndian.AppendUint64(req, r.offset)
	req = binary.BigEndian.AppendUint32(req, rwChunkSize)
	if err := r.sc.sendPacket(fxpRead, req); err != nil {
		return 0, err
	}
	typ, body, err := r.sc.recvPacket()
	if err != nil {
		return 0, err
	}
	if typ == fxpStatus {
		code, msg := parseStatus(body)
		if code == fxEOF {
			return 0, io.EOF
		}
		return 0, fmt.Errorf("%w: sftp read (%d): %s", port.ErrBlobTransient, code, msg)
	}
	if typ != fxpData || len(body) < 4 {
		return 0, fmt.Errorf("%w: unexpected read reply %d", port.ErrBlobPermanent, typ)
	}
	data, _, ok := readStr(body[4:])
	if !ok {
		return 0, fmt.Errorf("%w: malformed read data", port.ErrBlobPermanent)
	}
	r.offset += uint64(len(data))
	n := copy(p, data)
	if n < len(data) {
		r.buf = append(r.buf[:0], data[n:]...)
	}
	return n, nil
}

func (r *sftpReadCloser) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	err := r.sc.closeHandle(r.handle)
	r.sc.close()
	return err
}

func (s *Store) Head(ctx context.Context, key string) (port.ObjectMeta, bool, error) {
	remote, err := s.remotePath(key)
	if err != nil {
		return port.ObjectMeta{}, false, err
	}
	sc, err := s.dial(ctx)
	if err != nil {
		return port.ObjectMeta{}, false, err
	}
	defer sc.close()
	attrs, found, err := sc.stat(remote)
	if err != nil || !found || attrs.isDir {
		return port.ObjectMeta{}, false, err
	}
	return port.ObjectMeta{Key: key, Size: attrs.size, LastModified: attrs.mtime}, true, nil
}

func (s *Store) List(ctx context.Context, prefix string) iter.Seq2[port.ObjectMeta, error] {
	return func(yield func(port.ObjectMeta, error) bool) {
		sc, err := s.dial(ctx)
		if err != nil {
			yield(port.ObjectMeta{}, err)
			return
		}
		defer sc.close()
		var walk func(remoteDir, rel string) bool
		walk = func(remoteDir, rel string) bool {
			if err := ctx.Err(); err != nil {
				yield(port.ObjectMeta{}, err)
				return false
			}
			id := sc.reqID.Add(1)
			p := binary.BigEndian.AppendUint32(nil, id)
			p = appendStr(p, remoteDir)
			if err := sc.sendPacket(fxpOpenDir, p); err != nil {
				yield(port.ObjectMeta{}, err)
				return false
			}
			typ, body, err := sc.recvPacket()
			if err != nil {
				yield(port.ObjectMeta{}, err)
				return false
			}
			if typ == fxpStatus {
				code, msg := parseStatus(body)
				if code == fxNoSuchFile {
					return true
				}
				yield(port.ObjectMeta{}, classifyDirStatus("opendir", remoteDir, code, msg))
				return false
			}
			if typ != fxpHandle || len(body) < 4 {
				yield(port.ObjectMeta{}, fmt.Errorf("%w: sftp opendir %q: unexpected packet type %d", port.ErrBlobTransient, remoteDir, typ))
				return false
			}
			handle, _, ok := readStr(body[4:])
			if !ok {
				yield(port.ObjectMeta{}, fmt.Errorf("%w: sftp opendir %q: malformed handle", port.ErrBlobTransient, remoteDir))
				return false
			}
			defer func() { _ = sc.closeHandle(handle) }()
			for {
				rid := sc.reqID.Add(1)
				rp := binary.BigEndian.AppendUint32(nil, rid)
				rp = appendStr(rp, handle)
				if err := sc.sendPacket(fxpReadDir, rp); err != nil {
					yield(port.ObjectMeta{}, err)
					return false
				}
				rtyp, rbody, err := sc.recvPacket()
				if err != nil {
					yield(port.ObjectMeta{}, err)
					return false
				}
				if rtyp == fxpStatus {
					code, msg := parseStatus(rbody)
					if code == fxEOF {
						return true
					}
					yield(port.ObjectMeta{}, classifyDirStatus("readdir", remoteDir, code, msg))
					return false
				}
				if rtyp != fxpName || len(rbody) < 8 {
					yield(port.ObjectMeta{}, fmt.Errorf("%w: sftp readdir %q: unexpected packet type %d", port.ErrBlobTransient, remoteDir, rtyp))
					return false
				}
				count := int(binary.BigEndian.Uint32(rbody[4:8]))
				off := 8
				for i := 0; i < count && off < len(rbody); i++ {
					name, n1, ok := readStr(rbody[off:])
					if !ok {
						break
					}
					off += n1
					_, n2, ok := readStr(rbody[off:])
					if !ok {
						break
					}
					off += n2
					attrs, n3, err := parseAttrs(rbody[off:])
					if err != nil {
						break
					}
					off += n3
					if name == "." || name == ".." || strings.HasPrefix(name, partPrefix) {
						continue
					}
					childRel := name
					if rel != "" {
						childRel = rel + "/" + name
					}
					if attrs.isDir {
						if !walk(path.Join(remoteDir, name), childRel) {
							return false
						}
						continue
					}
					if prefix != "" && !strings.HasPrefix(childRel, prefix) {
						continue
					}
					if !yield(port.ObjectMeta{Key: childRel, Size: attrs.size, LastModified: attrs.mtime}, nil) {
						return false
					}
				}
			}
		}
		walk(s.cfg.Path, "")
	}
}

func (s *Store) Delete(ctx context.Context, key string) error {
	remote, err := s.remotePath(key)
	if err != nil {
		return err
	}
	sc, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer sc.close()
	return sc.remove(remote)
}

func (s *Store) ListIncompleteUploads(ctx context.Context, prefix string) ([]port.IncompleteUpload, error) {
	sc, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer sc.close()

	var out []port.IncompleteUpload
	var walk func(remoteDir, rel string) error
	walk = func(remoteDir, rel string) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		id := sc.reqID.Add(1)
		p := binary.BigEndian.AppendUint32(nil, id)
		p = appendStr(p, remoteDir)
		if err := sc.sendPacket(fxpOpenDir, p); err != nil {
			return err
		}
		typ, body, err := sc.recvPacket()
		if err != nil {
			return err
		}
		if typ == fxpStatus {
			code, msg := parseStatus(body)
			if code == fxNoSuchFile {
				return nil
			}
			return classifyDirStatus("opendir", remoteDir, code, msg)
		}
		if typ != fxpHandle || len(body) < 4 {
			return fmt.Errorf("%w: sftp opendir %q: unexpected packet type %d", port.ErrBlobTransient, remoteDir, typ)
		}
		handle, _, ok := readStr(body[4:])
		if !ok {
			return fmt.Errorf("%w: sftp opendir %q: malformed handle", port.ErrBlobTransient, remoteDir)
		}
		defer func() { _ = sc.closeHandle(handle) }()
		for {
			rid := sc.reqID.Add(1)
			rp := binary.BigEndian.AppendUint32(nil, rid)
			rp = appendStr(rp, handle)
			if err := sc.sendPacket(fxpReadDir, rp); err != nil {
				return err
			}
			rtyp, rbody, err := sc.recvPacket()
			if err != nil {
				return err
			}
			if rtyp == fxpStatus {
				code, msg := parseStatus(rbody)
				if code == fxEOF {
					return nil
				}
				return classifyDirStatus("readdir", remoteDir, code, msg)
			}
			if rtyp != fxpName || len(rbody) < 8 {
				return fmt.Errorf("%w: sftp readdir %q: unexpected packet type %d", port.ErrBlobTransient, remoteDir, rtyp)
			}
			count := int(binary.BigEndian.Uint32(rbody[4:8]))
			off := 8
			for i := 0; i < count && off < len(rbody); i++ {
				name, n1, ok := readStr(rbody[off:])
				if !ok {
					break
				}
				off += n1
				_, n2, ok := readStr(rbody[off:])
				if !ok {
					break
				}
				off += n2
				attrs, n3, err := parseAttrs(rbody[off:])
				if err != nil {
					break
				}
				off += n3
				if name == "." || name == ".." {
					continue
				}
				childRel := name
				if rel != "" {
					childRel = rel + "/" + name
				}
				if attrs.isDir {
					if err := walk(path.Join(remoteDir, name), childRel); err != nil {
						return err
					}
					continue
				}
				if !strings.HasPrefix(name, partPrefix) {
					continue
				}
				if prefix != "" && !strings.HasPrefix(childRel, prefix) {
					continue
				}
				out = append(out, port.IncompleteUpload{
					Key:         childRel,
					UploadID:    name,
					InitiatedAt: time.Unix(attrs.mtime, 0),
				})
			}
		}
	}
	if err := walk(s.cfg.Path, ""); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) AbortUpload(ctx context.Context, u port.IncompleteUpload) error {
	return s.Delete(ctx, u.Key)
}

func classifyDirStatus(op, remoteDir string, code uint32, msg string) error {
	switch code {
	case fxPermissionDenied, fxNoSuchFile, fxBadMessage, fxOpUnsupported:
		return fmt.Errorf("%w: sftp %s %q (%d): %s", port.ErrBlobPermanent, op, remoteDir, code, msg)
	default:
		return fmt.Errorf("%w: sftp %s %q (%d): %s", port.ErrBlobTransient, op, remoteDir, code, msg)
	}
}

// Capabilities reports SFTP's protocol-level guarantees: the SFTP protocol has
// no atomic create-only primitive, so AtomicCreateOnly is false and PutStream
// fails closed on PutOptions{CreateOnly: true}.
func (s *Store) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: false}
}

func (s *Store) Probe(ctx context.Context) (port.ProbeReport, error) {
	sc, err := s.dial(ctx)
	if err != nil {
		return port.ProbeReport{Reachable: false, Detail: err.Error()}, err
	}
	hasFsync := sc.hasFsync
	sc.close()

	probeKey := ".probe/" + s.ids.Token()[:16]
	if _, err := s.PutStream(ctx, probeKey, bytes.NewReader([]byte("probe")), port.PutOptions{CreateOnly: false}); err != nil {
		return port.ProbeReport{Reachable: false, Detail: err.Error()}, err
	}
	defer func() { _ = s.Delete(ctx, probeKey) }()
	return port.ProbeReport{
		Reachable:                  true,
		ConditionalCreateSupported: s.Capabilities().AtomicCreateOnly,
		FsyncSupported:             hasFsync,
		Detail:                     "sftp target verified (atomic conditional create unsupported by SFTP)",
	}, nil
}
