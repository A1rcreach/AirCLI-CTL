package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
)

// FrameKind identifies the three protocol-level states of an SSE stream.
type FrameKind string

const (
	FrameData  FrameKind = "data"
	FrameDone  FrameKind = "done"
	FrameError FrameKind = "error"
)

// ErrorFramePayload is the structured JSON body carried by an SSE
// "event: error" frame when a stream fails after headers have been flushed.
type ErrorFramePayload struct {
	Code      api.Code `json:"code"`
	Detail    string   `json:"detail"`
	RequestID string   `json:"request_id,omitempty"`
}

// Frame is a strongly-typed three-state SSE frame (data / done / error).
type Frame[T any] struct {
	Kind  FrameKind
	Event string
	ID    string
	Data  T
	Error *ErrorFramePayload
}

// DataFrame builds a FrameData frame.
func DataFrame[T any](data T) Frame[T] {
	return Frame[T]{Kind: FrameData, Data: data}
}

// DoneFrame builds a FrameDone terminal frame.
func DoneFrame[T any]() Frame[T] {
	return Frame[T]{Kind: FrameDone}
}

// ErrorFrame builds a FrameError terminal frame.
func ErrorFrame[T any](code api.Code, detail, requestID string) Frame[T] {
	return Frame[T]{
		Kind: FrameError,
		Error: &ErrorFramePayload{
			Code:      code,
			Detail:    detail,
			RequestID: requestID,
		},
	}
}

// Encode serializes f into wire-format Server-Sent Events bytes.
func (f Frame[T]) Encode() ([]byte, error) {
	var buf bytes.Buffer
	switch f.Kind {
	case FrameData:
		raw, err := json.Marshal(f.Data)
		if err != nil {
			return nil, err
		}
		if f.ID != "" {
			fmt.Fprintf(&buf, "id: %s\n", f.ID)
		}
		if f.Event != "" {
			fmt.Fprintf(&buf, "event: %s\n", f.Event)
		}
		fmt.Fprintf(&buf, "data: %s\n\n", raw)
		return buf.Bytes(), nil
	case FrameDone:
		buf.WriteString("event: done\ndata: {}\n\n")
		return buf.Bytes(), nil
	case FrameError:
		payload := f.Error
		if payload == nil {
			payload = &ErrorFramePayload{
				Code:   api.CodeInternal,
				Detail: api.DetailOf(api.CodeInternal).Key,
			}
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&buf, "event: error\ndata: %s\n\n", raw)
		return buf.Bytes(), nil
	default:
		return nil, fmt.Errorf("sse: unknown frame kind %q", f.Kind)
	}
}

// serveSSE runs a control-plane streaming operation as Server-Sent Events with
// strongly-typed three-state frames (data / done / error), shared keep-alive
// heartbeats, periodic bearer re-verification, deadline clearing, and pre-open
// JSON error responses.
func serveSSE[T any](s *Server, w http.ResponseWriter, r *http.Request, req api.Request, decode func(raw json.RawMessage) ([]Frame[T], bool)) {
	token, via := credential(r)
	caller, ok := s.caller(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	rc := http.NewResponseController(w)
	var mu sync.Mutex
	open := false
	terminalSent := false
	var refused *api.Error
	var rid string

	openLocked := func() {
		if open {
			return
		}
		_ = rc.SetWriteDeadline(time.Time{})
		h := w.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
		open = true
	}

	writeLocked := func(b []byte) bool {
		if _, err := w.Write(b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	writeErrorFrame := func(err error, fallbackRID string) {
		_, code, text, id := mapError(err)
		if id == "" {
			id = fallbackRID
		}
		raw, encErr := ErrorFrame[T](code, text.Key, id).Encode()
		if encErr != nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !open || terminalSent {
			return
		}
		terminalSent = true
		_ = writeLocked(raw)
	}

	// failStream handles any server-side failure: before headers are flushed it
	// records refused so serveSSE answers with a non-200 JSON error; after the
	// stream is open it emits a terminal "event: error" SSE frame.
	failStream := func(apiErr *api.Error, reqID string) {
		mu.Lock()
		started := open
		if !started && refused == nil {
			refused, rid = apiErr, reqID
			terminalSent = true
		}
		mu.Unlock()
		if started {
			var err error = apiErr
			if reqID != "" {
				err = fmt.Errorf("%w (request %s)", apiErr, reqID)
			}
			writeErrorFrame(err, reqID)
		}
	}

	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	every := s.KeepAlive
	if every <= 0 {
		every = DefaultKeepAlive
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, err := s.Bearer(ctx, token, did.CTLService, via); err != nil {
					var ae *api.Error
					if !errors.As(err, &ae) {
						ae = api.ErrorText(api.CodeDenied, api.DetailOf(api.CodeDenied), err.Error())
					}
					failStream(ae, "")
					cancel()
					return
				}
				mu.Lock()
				shouldPing := open && !terminalSent
				ok := true
				if shouldPing {
					ok = writeLocked([]byte(": keep-alive\n\n"))
				}
				mu.Unlock()
				if shouldPing && !ok {
					cancel()
					return
				}
			}
		}
	}()

	s.Dispatch(ctx, caller, s.NewID(), req, func(resp api.Response) bool {
		if resp.Error != nil {
			failStream(resp.Error, resp.RequestID)
			return false
		}
		if resp.OK && !resp.More {
			raw, encErr := DoneFrame[T]().Encode()
			if encErr != nil {
				failStream(api.ErrorText(api.CodeInternal, api.DetailOf(api.CodeInternal), "sse encode error"), resp.RequestID)
				return false
			}
			mu.Lock()
			defer mu.Unlock()
			if terminalSent {
				return false
			}
			openLocked()
			terminalSent = true
			return writeLocked(raw)
		}
		frames, ok := decode(resp.Result)
		if !ok {
			failStream(api.ErrorText(api.CodeInternal, api.DetailOf(api.CodeInternal), "sse decode error"), resp.RequestID)
			return false
		}
		if len(frames) == 0 {
			mu.Lock()
			defer mu.Unlock()
			if terminalSent {
				return false
			}
			openLocked()
			return writeLocked([]byte(": open\n\n"))
		}
		var batch bytes.Buffer
		for _, f := range frames {
			enc, encErr := f.Encode()
			if encErr != nil {
				failStream(api.ErrorText(api.CodeInternal, api.DetailOf(api.CodeInternal), "sse encode error"), resp.RequestID)
				return false
			}
			batch.Write(enc)
		}
		mu.Lock()
		defer mu.Unlock()
		if terminalSent {
			return false
		}
		openLocked()
		return writeLocked(batch.Bytes())
	})
	cancel()
	wg.Wait()
	if refused != nil && !open {
		var err error = refused
		if rid != "" {
			err = fmt.Errorf("%w (request %s)", refused, rid)
		}
		status, code, msg, id := mapError(err)
		s.fail(w, r, status, code, msg, id)
	}
}
