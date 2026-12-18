package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// LocalOpFunc executes an operation locally in-process (used when targeting
// the Hub itself or standalone mode).
type LocalOpFunc func(ctx context.Context, req api.Request, send func(api.Response) bool) api.Response

// NodeRouter routes operations, interactive sessions, and binary blob
// transfers by node_id: local nodes run via Local (Inproc), while remote
// Spokes run over their active multiplexed tunnel.
type NodeRouter struct {
	LocalNodeID func() string
	Tunnels     *TunnelRegistry
	Local       LocalOpFunc
}

func (r *NodeRouter) isLocal(nodeID string) bool {
	if nodeID == "" {
		return true
	}
	if r.LocalNodeID != nil && nodeID == r.LocalNodeID() {
		return true
	}
	return false
}

// ForwardOp dispatches req to nodeID, streaming intermediate responses to send
// and returning the final response.
func (r *NodeRouter) ForwardOp(ctx context.Context, nodeID string, req api.Request, send func(api.Response) bool) api.Response {
	if r.isLocal(nodeID) {
		if r.Local == nil {
			return api.Response{ID: req.ID, Error: api.Errorf(api.CodeInternal, "local dispatcher unavailable")}
		}
		return r.Local(ctx, req, send)
	}
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return api.Response{ID: req.ID, Error: api.Errorf(api.CodeUnavailable, "node %s is offline", nodeID)}
	}
	st, err := t.OpenStream(StreamOpRPC)
	if err != nil {
		return api.Response{ID: req.ID, Error: api.Errorf(api.CodeUnavailable, "open op stream to %s: %v", nodeID, err)}
	}
	defer st.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = st.Close()
		case <-done:
		}
	}()
	defer close(done)

	if err := api.WriteFrame(st, req); err != nil {
		return api.Response{ID: req.ID, Error: api.Errorf(api.CodeUnavailable, "send op to %s: %v", nodeID, err)}
	}
	for {
		raw, err := api.ReadFrame(st)
		if err != nil {
			return api.Response{ID: req.ID, Error: api.Errorf(api.CodeUnavailable, "read op response from %s: %v", nodeID, err)}
		}
		var resp api.Response
		if err := json.Unmarshal(raw, &resp); err != nil {
			return api.Response{ID: req.ID, Error: api.Errorf(api.CodeInternal, "decode op response from %s: %v", nodeID, err)}
		}
		if resp.More {
			if send != nil && !send(resp) {
				return api.Response{ID: req.ID, Error: api.Errorf(api.CodeInterrupted, "stream cancelled")}
			}
			continue
		}
		return resp
	}
}

// OpenSession opens a bidirectional StreamSession (0x04) to nodeID and sends
// the initial session request frame. The caller owns and closes the returned conn.
func (r *NodeRouter) OpenSession(ctx context.Context, nodeID string, req api.Request) (net.Conn, error) {
	if r.isLocal(nodeID) {
		return nil, api.Errorf(api.CodeInvalid, "local session does not use node tunnel")
	}
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return nil, api.Errorf(api.CodeUnavailable, "node %s is offline", nodeID)
	}
	st, err := t.OpenStream(StreamSession)
	if err != nil {
		return nil, api.Errorf(api.CodeUnavailable, "open session stream to %s: %v", nodeID, err)
	}
	if err := api.WriteFrame(st, req); err != nil {
		_ = st.Close()
		return nil, api.Errorf(api.CodeUnavailable, "send session start to %s: %v", nodeID, err)
	}
	return st, nil
}

// TransferBlob streams a binary payload over StreamBlob (0x05) to nodeID,
// computing SHA-256 on the fly and returning the Spoke's BlobAck.
func (r *NodeRouter) TransferBlob(ctx context.Context, nodeID string, hdr BlobHeader, src io.Reader) (BlobAck, error) {
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return BlobAck{}, api.Errorf(api.CodeUnavailable, "node %s is offline", nodeID)
	}
	st, err := t.OpenStream(StreamBlob)
	if err != nil {
		return BlobAck{}, api.Errorf(api.CodeUnavailable, "open blob stream to %s: %v", nodeID, err)
	}
	defer st.Close()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = st.Close()
		case <-done:
		}
	}()
	defer close(done)

	if err := api.WriteFrame(st, hdr); err != nil {
		return BlobAck{}, api.Errorf(api.CodeUnavailable, "write blob header: %v", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(st, h), src)
	if err != nil {
		return BlobAck{}, api.Errorf(api.CodeUnavailable, "stream blob body: %v", err)
	}
	if cw, ok := st.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	rawAck, err := api.ReadFrame(st)
	if err != nil {
		return BlobAck{}, api.Errorf(api.CodeUnavailable, "read blob ack: %v", err)
	}
	var ack BlobAck
	if err := json.Unmarshal(rawAck, &ack); err != nil {
		return BlobAck{}, api.Errorf(api.CodeInternal, "decode blob ack: %v", err)
	}
	if ack.Size == 0 {
		ack.Size = n
	}
	if ack.ContentSHA256 == "" {
		ack.ContentSHA256 = hex.EncodeToString(h.Sum(nil))
	}
	return ack, nil
}
