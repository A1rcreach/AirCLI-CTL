package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
)

// LocalOpFunc executes an operation locally in-process (used when targeting
// the Hub itself or standalone mode).
type LocalOpFunc func(ctx context.Context, req api.Request, send func(api.Response) bool) api.Response

// NodeRouter routes operations, interactive sessions, and binary blob
// transfers by node_id: local nodes run via Local (Inproc), while remote
// Spokes run over their active multiplexed tunnel.
type NodeRouter struct {
	LocalNodeID   func() string
	Tunnels       *TunnelRegistry
	Local         LocalOpFunc
	LocalDescribe func(ctx context.Context, p api.NodeDescribeParams) (api.NodeDescribed, error)
	LocalDropPlan func(id string) error
}

// Describe asks nodeID for the facts of an operation. Local targets load
// in-process; remote targets use StreamDescribe.
func (r *NodeRouter) Describe(ctx context.Context, nodeID string, p api.NodeDescribeParams) (api.NodeDescribed, error) {
	if r.IsLocal(nodeID) {
		if r.LocalDescribe == nil {
			return api.NodeDescribed{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "local describe unavailable")
		}
		return r.LocalDescribe(ctx, p)
	}
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return api.NodeDescribed{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	st, err := t.OpenStream(dn.StreamDescribe)
	if err != nil {
		return api.NodeDescribed{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("open describe stream to %s: %v", nodeID, err))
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
	if err := api.WriteFrame(st, p); err != nil {
		return api.NodeDescribed{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("send describe to %s: %v", nodeID, err))
	}
	raw, err := api.ReadFrame(st)
	if err != nil {
		return api.NodeDescribed{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("read describe from %s: %v", nodeID, err))
	}
	var resp api.Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return api.NodeDescribed{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("decode describe from %s: %v", nodeID, err))
	}
	if resp.Error != nil {
		return api.NodeDescribed{}, resp.Error
	}
	var out api.NodeDescribed
	if err := json.Unmarshal(resp.Result, &out); err != nil {
		return api.NodeDescribed{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.decode_facts_from_s_v", "node", fmt.Sprint(nodeID), "other", fmt.Sprint(err)), fmt.Sprintf("decode facts from %s: %v", nodeID, err))
	}
	return out, nil
}

// DropPlan deletes a stored reconcile plan on nodeID. Local targets run
// in-process; remote targets use StreamDropPlan.
func (r *NodeRouter) DropPlan(ctx context.Context, nodeID, id string) error {
	if r.IsLocal(nodeID) {
		if r.LocalDropPlan == nil {
			return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "local plan drop unavailable")
		}
		return r.LocalDropPlan(id)
	}
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	st, err := t.OpenStream(dn.StreamDropPlan)
	if err != nil {
		return api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("open drop_plan stream to %s: %v", nodeID, err))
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
	if err := api.WriteFrame(st, api.NodeDropPlanParams{ID: id}); err != nil {
		return api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("send drop_plan to %s: %v", nodeID, err))
	}
	raw, err := api.ReadFrame(st)
	if err != nil {
		return api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("read drop_plan from %s: %v", nodeID, err))
	}
	var resp api.Response
	if err := json.Unmarshal(raw, &resp); err != nil {
		return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("decode drop_plan from %s: %v", nodeID, err))
	}
	if resp.Error != nil {
		return resp.Error
	}
	if !resp.OK {
		return api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "remote plan drop failed")
	}
	return nil
}

// LocalID is this node's id, or "local" when the hub has not named it.
func (r *NodeRouter) LocalID() string {
	if r.LocalNodeID != nil {
		if id := r.LocalNodeID(); id != "" {
			return id
		}
	}
	return dn.LocalNodeID
}

// IsLocal reports whether nodeID targets this node (empty, "local", or matching LocalNodeID).
func (r *NodeRouter) IsLocal(nodeID string) bool {
	if nodeID == "" || nodeID == dn.LocalNodeID {
		return true
	}
	if r.LocalNodeID != nil {
		if local := r.LocalNodeID(); local != "" && nodeID == local {
			return true
		}
	}
	return false
}

// ForwardOp dispatches req to nodeID, streaming intermediate responses to send
// and returning the final response.
func (r *NodeRouter) ForwardOp(ctx context.Context, nodeID string, req api.Request, send func(api.Response) bool) api.Response {
	if r.IsLocal(nodeID) {
		if r.Local == nil {
			return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), "local dispatcher unavailable")}
		}
		return r.Local(ctx, req, send)
	}
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))}
	}
	st, err := t.OpenStream(dn.StreamOpRPC)
	if err != nil {
		return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("open op stream to %s: %v", nodeID, err))}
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
		return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("send op to %s: %v", nodeID, err))}
	}
	for {
		raw, err := api.ReadFrame(st)
		if err != nil {
			return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("read op response from %s: %v", nodeID, err))}
		}
		var resp api.Response
		if err := json.Unmarshal(raw, &resp); err != nil {
			return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("decode op response from %s: %v", nodeID, err))}
		}
		if resp.More {
			if send != nil && !send(resp) {
				return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeInterrupted, api.Detail("err.detail.interrupted"), "stream cancelled")}
			}
			continue
		}
		return resp
	}
}

// OpenSession opens a bidirectional StreamSession (0x04) to nodeID and sends
// the initial session request frame. The caller owns and closes the returned conn.
func (r *NodeRouter) OpenSession(ctx context.Context, nodeID string, req api.Request) (net.Conn, error) {
	if r.IsLocal(nodeID) {
		return nil, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.node.local_session_no_tunnel"), "local session does not use node tunnel")
	}
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return nil, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	st, err := t.OpenStream(dn.StreamSession)
	if err != nil {
		return nil, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("open session stream to %s: %v", nodeID, err))
	}
	if err := api.WriteFrame(st, req); err != nil {
		_ = st.Close()
		return nil, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("send session start to %s: %v", nodeID, err))
	}
	return st, nil
}

// TransferBlob streams a binary payload over StreamBlob (0x05) to nodeID using
// length-prefixed 64 KiB frames + 0-byte EOF sentinel, returning the Spoke's BlobAck.
func (r *NodeRouter) TransferBlob(ctx context.Context, nodeID string, hdr BlobHeader, src io.Reader) (BlobAck, error) {
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	st, err := t.OpenStream(dn.StreamBlob)
	if err != nil {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("open blob stream to %s: %v", nodeID, err))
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
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.internal"), fmt.Sprintf("write blob header: %v", err))
	}
	n, sum, err := writeBlobStream(st, src)
	if err != nil {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.internal"), fmt.Sprintf("stream blob body: %v", err))
	}
	rawAck, err := api.ReadFrame(st)
	if err != nil {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.internal"), fmt.Sprintf("read blob ack: %v", err))
	}
	var ack BlobAck
	if err := json.Unmarshal(rawAck, &ack); err != nil {
		return BlobAck{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("decode blob ack: %v", err))
	}
	if ack.Size == 0 {
		ack.Size = n
	}
	if ack.ContentSHA256 == "" {
		ack.ContentSHA256 = sum
	}
	return ack, nil
}

// FetchArchive streams an archive from nodeID over StreamBlob (0x05) into dst,
// verifying SHA-256 on the fly.
func (r *NodeRouter) FetchArchive(ctx context.Context, nodeID string, hdr BlobHeader, dst io.Writer) (BlobAck, error) {
	t, ok := r.Tunnels.Get(nodeID)
	if !ok {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", fmt.Sprint(nodeID)), fmt.Sprintf("node %s is offline", nodeID))
	}
	st, err := t.OpenStream(dn.StreamBlob)
	if err != nil {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.stream", "node", fmt.Sprint(nodeID)), fmt.Sprintf("open blob stream to %s: %v", nodeID, err))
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

	if hdr.Op == "" {
		hdr.Op = "fetch_archive"
	}
	if err := api.WriteFrame(st, hdr); err != nil {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.internal"), fmt.Sprintf("write blob header: %v", err))
	}
	rawStart, err := api.ReadFrame(st)
	if err != nil {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.internal"), fmt.Sprintf("read fetch start ack: %v", err))
	}
	var startAck BlobAck
	if err := json.Unmarshal(rawStart, &startAck); err != nil {
		return BlobAck{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("decode fetch start ack: %v", err))
	}
	if !startAck.OK {
		return startAck, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("fetch archive: %s", startAck.Error))
	}
	h := sha256.New()
	br := &blobFrameReader{r: st, h: h}
	if _, err := io.Copy(dst, br); err != nil {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.internal"), fmt.Sprintf("stream fetched archive: %v", err))
	}
	rawEnd, err := api.ReadFrame(st)
	if err != nil {
		return BlobAck{}, api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.internal"), fmt.Sprintf("read fetch end ack: %v", err))
	}
	var endAck BlobAck
	if err := json.Unmarshal(rawEnd, &endAck); err != nil {
		return BlobAck{}, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("decode fetch end ack: %v", err))
	}
	if !endAck.OK {
		return endAck, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("fetch archive: %s", endAck.Error))
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if hdr.ContentSHA256 != "" && sum != hdr.ContentSHA256 {
		return BlobAck{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.node.archive_hash"), "fetched archive content hash mismatch")
	}
	return endAck, nil
}

// IsNodeOnline reports whether nodeID has an active tunnel (or is local).
func (r *NodeRouter) IsNodeOnline(nodeID string) bool {
	if r.IsLocal(nodeID) {
		return true
	}
	_, ok := r.Tunnels.Get(nodeID)
	return ok
}

// PullBackupBlob pulls an encrypted ACBK ciphertext stream from nodeID over
// StreamBlob (0x05) into dst, verifying SHA-256 on the fly.
func (r *NodeRouter) PullBackupBlob(ctx context.Context, nodeID, runID, token, expectedSHA string, dst io.Writer) (int64, string, error) {
	ack, err := r.FetchArchive(ctx, nodeID, BlobHeader{
		Op:            "fetch_backup_relay",
		JobID:         runID,
		Archive:       token,
		ContentSHA256: expectedSHA,
	}, dst)
	if err != nil {
		return 0, "", err
	}
	return ack.Size, ack.ContentSHA256, nil
}

// PushRestoreBlob pushes an encrypted ACBK ciphertext stream to nodeID over
// StreamBlob (0x05) for hub_relay restore.
func (r *NodeRouter) PushRestoreBlob(ctx context.Context, nodeID, restoreID, token, expectedSHA string, size int64, src io.Reader) (int64, string, error) {
	ack, err := r.TransferBlob(ctx, nodeID, BlobHeader{
		Op:            "push_backup_restore",
		JobID:         restoreID,
		Archive:       token,
		Size:          size,
		ContentSHA256: expectedSHA,
	}, src)
	if err != nil {
		return 0, "", err
	}
	if !ack.OK {
		return 0, "", api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("push restore blob: %s", ack.Error))
	}
	return ack.Size, ack.ContentSHA256, nil
}
