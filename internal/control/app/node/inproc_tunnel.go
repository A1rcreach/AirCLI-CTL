package node

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
)

const (
	blobChunkSize    = 64 << 10
	maxBlobTotalSize = 512 << 20
)

func writeBlobFrame(w io.Writer, data []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := w.Write(data)
		return err
	}
	return nil
}

func writeBlobStream(w io.Writer, r io.Reader) (int64, string, error) {
	buf := make([]byte, blobChunkSize)
	h := sha256.New()
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxBlobTotalSize {
				return total, "", fmt.Errorf("blob exceeds maximum size %d", maxBlobTotalSize)
			}
			_, _ = h.Write(buf[:n])
			if werr := writeBlobFrame(w, buf[:n]); werr != nil {
				return total, "", werr
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return total, "", err
		}
	}
	if err := writeBlobFrame(w, nil); err != nil {
		return total, "", err
	}
	return total, hex.EncodeToString(h.Sum(nil)), nil
}

// blobFrameReader turns length-prefixed 64 KiB StreamBlob frames into an io.Reader
// terminated by a 0-length EOF sentinel without relying on CloseWrite.
type blobFrameReader struct {
	r     io.Reader
	h     io.Writer
	total int64
	buf   []byte
	eof   bool
}

func (b *blobFrameReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(b.buf) == 0 {
		if b.eof {
			return 0, io.EOF
		}
		var hdr [4]byte
		if _, err := io.ReadFull(b.r, hdr[:]); err != nil {
			return 0, err
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 {
			b.eof = true
			return 0, io.EOF
		}
		if n > blobChunkSize {
			return 0, fmt.Errorf("blob frame %d exceeds %d", n, blobChunkSize)
		}
		b.total += int64(n)
		if b.total > maxBlobTotalSize {
			return 0, fmt.Errorf("blob exceeds maximum size %d", maxBlobTotalSize)
		}
		chunk := make([]byte, n)
		if _, err := io.ReadFull(b.r, chunk); err != nil {
			return 0, err
		}
		if b.h != nil {
			_, _ = b.h.Write(chunk)
		}
		b.buf = chunk
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}

// InprocTunnel is a PeerTunnel backed by net.Pipe that dispatches streams
// in-process into target Module (used for the local Hub node and tests).
type InprocTunnel struct {
	id     string
	target *Module
	ctx    context.Context
	cancel context.CancelFunc
	closed chan struct{}
	once   sync.Once
}

// NewInprocTunnel creates an in-process PeerTunnel for nodeID backed by target.
func NewInprocTunnel(ctx context.Context, nodeID string, target *Module) *InprocTunnel {
	cctx, cancel := context.WithCancel(ctx)
	return &InprocTunnel{
		id:     nodeID,
		target: target,
		ctx:    cctx,
		cancel: cancel,
		closed: make(chan struct{}),
	}
}

func (t *InprocTunnel) NodeID() string { return t.id }

func (t *InprocTunnel) OpenStream(kind dn.StreamKind) (net.Conn, error) {
	select {
	case <-t.closed:
		return nil, io.ErrClosedPipe
	default:
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		t.target.HandleInboundStream(t.ctx, kind, server)
	}()
	return client, nil
}

func (t *InprocTunnel) Close() error {
	t.once.Do(func() {
		t.cancel()
		close(t.closed)
	})
	return nil
}

func (t *InprocTunnel) Closed() <-chan struct{} { return t.closed }

// HandleInboundStream dispatches an inbound multiplexed stream on a Spoke
// (or InprocTunnel) by its stream kind.
func (m *Module) HandleInboundStream(ctx context.Context, kind dn.StreamKind, st net.Conn) {
	defer st.Close()
	switch kind {
	case dn.StreamOpRPC:
		m.handleOpRPCStream(ctx, st)
	case dn.StreamDescribe:
		m.handleDescribeStream(ctx, st)
	case dn.StreamDropPlan:
		m.handleDropPlanStream(st)
	case dn.StreamBlob:
		m.handleBlobStream(ctx, st)
	case dn.StreamSession:
		if m.SessionStream != nil {
			m.SessionStream(ctx, st)
		}
	}
}

func (m *Module) handleDescribeStream(ctx context.Context, st net.Conn) {
	raw, err := api.ReadFrame(st)
	if err != nil {
		return
	}
	var p api.NodeDescribeParams
	if err := api.DecodeStrict(raw, &p); err != nil {
		_ = api.WriteFrame(st, api.Response{Error: api.AsError(err)})
		return
	}
	if m.DescribeFacts == nil {
		_ = api.WriteFrame(st, api.Response{Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.node_describe_is_not_wired"), "node describe is not wired")})
		return
	}
	out, err := m.DescribeFacts(ctx, p)
	if err != nil {
		_ = api.WriteFrame(st, api.Response{Error: api.AsError(err)})
		return
	}
	_ = api.WriteFrame(st, api.Response{OK: true, Result: mustJSON(out)})
}

func mustJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("null")
	}
	return b
}

func (m *Module) handleOpRPCStream(ctx context.Context, st net.Conn) {
	raw, err := api.ReadFrame(st)
	if err != nil {
		return
	}
	var req api.Request
	if err := api.DecodeStrict(raw, &req); err != nil {
		_ = api.WriteFrame(st, api.Response{Error: api.AsError(err)})
		return
	}
	if m.LocalOp == nil {
		_ = api.WriteFrame(st, api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "local op handler not configured")})
		return
	}
	final := m.LocalOp(ctx, req, func(r api.Response) bool {
		return api.WriteFrame(st, r) == nil
	})
	_ = api.WriteFrame(st, final)
}

func (m *Module) handleDropPlanStream(st net.Conn) {
	raw, err := api.ReadFrame(st)
	if err != nil {
		return
	}
	var p api.NodeDropPlanParams
	if err := api.DecodeStrict(raw, &p); err != nil {
		_ = api.WriteFrame(st, api.Response{Error: api.AsError(err)})
		return
	}
	if p.ID == "" {
		_ = api.WriteFrame(st, api.Response{Error: api.ErrorText(api.CodeInvalid, api.Detail("err.detail.node.bad_request"), "plan id is required")})
		return
	}
	if m.DropPlan == nil {
		_ = api.WriteFrame(st, api.Response{Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "spoke cannot drop a plan")})
		return
	}
	m.DropPlan(p.ID)
	_ = api.WriteFrame(st, api.Response{OK: true, Result: json.RawMessage(`{}`)})
}

func (m *Module) handleBlobStream(ctx context.Context, st net.Conn) {
	rawHdr, err := api.ReadFrame(st)
	if err != nil {
		return
	}
	var hdr BlobHeader
	if err := json.Unmarshal(rawHdr, &hdr); err != nil {
		_ = api.WriteFrame(st, BlobAck{Error: "bad blob header"})
		return
	}
	switch hdr.Op {
	case "fetch_archive":
		if m.Archives == nil {
			_ = api.WriteFrame(st, BlobAck{Error: "archive store not configured"})
			return
		}
		rc, err := m.Archives.OpenArchive(ctx, hdr.Service, hdr.Archive)
		if err != nil {
			_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
			return
		}
		defer rc.Close()
		if err := api.WriteFrame(st, BlobAck{OK: true}); err != nil {
			return
		}
		n, sum, err := writeBlobStream(st, rc)
		if err != nil {
			_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
			return
		}
		_ = api.WriteFrame(st, BlobAck{OK: true, Size: n, ContentSHA256: sum})
	case "stage_restore":
		if m.Archives == nil {
			_ = api.WriteFrame(st, BlobAck{Error: "archive store not configured"})
			return
		}
		if err := dn.RequireRestoreRemaps(hdr.Remaps); err != nil {
			_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
			return
		}
		if hdr.Size < -1 || hdr.Size > maxBlobTotalSize {
			_ = api.WriteFrame(st, BlobAck{Error: "invalid blob size"})
			return
		}
		h := sha256.New()
		br := &blobFrameReader{r: st, h: h}
		if err := m.Archives.StageRestoreStream(ctx, hdr.Service, hdr.Archive, hdr.Size, br, hdr.Remaps, hdr.ContentSHA256, hdr.JobID); err != nil {
			if !br.eof {
				_, _ = io.Copy(io.Discard, br)
			}
			_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
			return
		}
		// Drain trailing EOF sentinel if StageRestoreStream stopped on exact length.
		if !br.eof {
			_, _ = io.Copy(io.Discard, br)
		}
		sum := hex.EncodeToString(h.Sum(nil))
		if hdr.ContentSHA256 != "" && sum != hdr.ContentSHA256 {
			_ = m.Archives.AbortStagedRestore(context.WithoutCancel(ctx), hdr.Service, hdr.Archive)
			_ = api.WriteFrame(st, BlobAck{Error: "content hash mismatch"})
			return
		}
		if hdr.Size > 0 && br.total != hdr.Size {
			_ = m.Archives.AbortStagedRestore(context.WithoutCancel(ctx), hdr.Service, hdr.Archive)
			_ = api.WriteFrame(st, BlobAck{Error: errors.New("blob size mismatch").Error()})
			return
		}
		_ = api.WriteFrame(st, BlobAck{OK: true, Size: br.total, ContentSHA256: sum})
	case "fetch_backup_relay":
		m.handleFetchBackupRelay(ctx, st, hdr)
	case "push_backup_restore":
		m.handlePushBackupRestore(ctx, st, hdr)
	default:
		_ = api.WriteFrame(st, BlobAck{Error: "unknown blob op"})
	}
}
