package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func TestStreamCallbackErrorPoisonsConnection(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()

	serverWriteErr := make(chan error, 1)
	go func() {
		raw, err := api.ReadFrame(srvConn)
		if err != nil {
			serverWriteErr <- err
			return
		}
		var req api.Request
		if err := json.Unmarshal(raw, &req); err != nil {
			serverWriteErr <- err
			return
		}
		if err := api.WriteFrame(srvConn, api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"seq":1}`)}); err != nil {
			serverWriteErr <- err
			return
		}
		_ = srvConn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		err = api.WriteFrame(srvConn, api.Response{ID: req.ID, OK: true, More: false, Result: json.RawMessage(`{"seq":2}`)})
		serverWriteErr <- err
	}()

	c := Wrap(cliConn)
	cbErr := errors.New("consumer aborted")
	err := c.Stream(api.OpSystemEvents, api.Empty{}, func(raw json.RawMessage, more bool) error {
		return cbErr
	})
	if !errors.Is(err, cbErr) {
		t.Fatalf("Stream err = %v, want %v", err, cbErr)
	}
	if werr := <-serverWriteErr; werr == nil {
		t.Fatal("expected server write after callback abort to fail, but it succeeded")
	}
	var out json.RawMessage
	err = c.Call(api.OpSystemHealth, api.Empty{}, &out)
	var ue *UnavailableError
	if !errors.As(err, &ue) {
		t.Fatalf("reuse after poison err = %v, want UnavailableError", err)
	}
}

func TestStreamContextCancelPoisonsConnection(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()

	firstSent := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		raw, err := api.ReadFrame(srvConn)
		if err != nil {
			serverDone <- err
			return
		}
		var req api.Request
		_ = json.Unmarshal(raw, &req)
		if err := api.WriteFrame(srvConn, api.Response{ID: req.ID, OK: true, More: true, Result: json.RawMessage(`{"seq":1}`)}); err != nil {
			serverDone <- err
			return
		}
		close(firstSent)
		_, err = api.ReadFrame(srvConn)
		serverDone <- err
	}()

	ctx, cancel := context.WithCancel(context.Background())
	c := Wrap(cliConn)
	err := c.StreamContext(ctx, api.OpSystemEvents, api.Empty{}, func(raw json.RawMessage, more bool) error {
		<-firstSent
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("StreamContext err = %v, want context.Canceled", err)
	}
	select {
	case rerr := <-serverDone:
		if rerr == nil {
			t.Fatal("expected server ReadFrame to see closed connection")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe connection close after ctx cancel")
	}
	var out json.RawMessage
	err = c.Call(api.OpSystemHealth, api.Empty{}, &out)
	var ue *UnavailableError
	if !errors.As(err, &ue) {
		t.Fatalf("reuse after cancel poison err = %v, want UnavailableError", err)
	}
}

func TestStreamParseErrorPoisonsConnection(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer srvConn.Close()

	go func() {
		_, _ = api.ReadFrame(srvConn)
		_, _ = srvConn.Write([]byte{0, 0, 0, 4, 'n', 'o', 'p', 'e'})
	}()

	c := Wrap(cliConn)
	if err := c.Stream(api.OpSystemHealth, api.Empty{}, func(json.RawMessage, bool) error { return nil }); err == nil {
		t.Fatal("expected JSON parse error")
	}
	var out json.RawMessage
	err := c.Call(api.OpSystemHealth, api.Empty{}, &out)
	var ue *UnavailableError
	if !errors.As(err, &ue) {
		t.Fatalf("reuse after parse error = %v, want UnavailableError", err)
	}
}
