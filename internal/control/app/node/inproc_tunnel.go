package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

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

func (t *InprocTunnel) OpenStream(kind byte) (net.Conn, error) {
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
// (or InprocTunnel) by its stream kind byte.
func (m *Module) HandleInboundStream(ctx context.Context, kind byte, st net.Conn) {
	switch kind {
	case StreamOpRPC:
		m.handleOpRPCStream(ctx, st)
	case StreamBlob:
		m.handleBlobStream(ctx, st)
	case StreamSession:
		if m.SessionStream != nil {
			m.SessionStream(ctx, st)
		}
	}
}

func (m *Module) handleOpRPCStream(ctx context.Context, st net.Conn) {
	raw, err := api.ReadFrame(st)
	if err != nil {
		return
	}
	var req api.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		_ = api.WriteFrame(st, api.Response{Error: api.Errorf(api.CodeInvalid, "bad request")})
		return
	}
	if m.LocalOp == nil {
		_ = api.WriteFrame(st, api.Response{ID: req.ID, Error: api.Errorf(api.CodeInternal, "local op handler not configured")})
		return
	}
	final := m.LocalOp(ctx, req, func(r api.Response) bool {
		return api.WriteFrame(st, r) == nil
	})
	_ = api.WriteFrame(st, final)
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
		data, err := m.Archives.ReadArchive(ctx, hdr.Service, hdr.Archive)
		if err != nil {
			_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
			return
		}
		sum := sha256hex.Sum(data)
		if hdr.ContentSHA256 != "" && sum != hdr.ContentSHA256 {
			_ = api.WriteFrame(st, BlobAck{Error: "content hash mismatch"})
			return
		}
		if err := api.WriteFrame(st, BlobAck{OK: true, Size: int64(len(data)), ContentSHA256: sum}); err != nil {
			return
		}
		_, _ = io.Copy(st, bytes.NewReader(data))
	case "stage_restore":
		if m.Archives == nil {
			_ = api.WriteFrame(st, BlobAck{Error: "archive store not configured"})
			return
		}
		if err := dn.RequireRestoreRemaps(hdr.Remaps); err != nil {
			_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
			return
		}
		if hdr.Size < 0 || hdr.Size > 512<<20 {
			_ = api.WriteFrame(st, BlobAck{Error: "invalid blob size"})
			return
		}
		h := sha256.New()
		data := make([]byte, hdr.Size)
		if _, err := io.ReadFull(io.TeeReader(st, h), data); err != nil {
			_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
			return
		}
		sum := hex.EncodeToString(h.Sum(nil))
		if hdr.ContentSHA256 != "" && sum != hdr.ContentSHA256 {
			_ = api.WriteFrame(st, BlobAck{Error: "content hash mismatch"})
			return
		}
		if err := m.Archives.StageRestore(ctx, hdr.Service, hdr.Archive, data, hdr.Remaps, hdr.JobID); err != nil {
			_ = api.WriteFrame(st, BlobAck{Error: err.Error()})
			return
		}
		_ = api.WriteFrame(st, BlobAck{OK: true, Size: int64(len(data)), ContentSHA256: sum})
	default:
		_ = api.WriteFrame(st, BlobAck{Error: "unknown blob op"})
	}
}
