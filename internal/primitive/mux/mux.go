// Package mux provides a bidirectional multiplexed stream session over a
// single connection (such as mTLS 1.3), encapsulating yamux behind a typed
// stream header protocol.
package mux

import (
	"fmt"
	"io"
	"net"
	"time"

	"github.com/hashicorp/yamux"
)

// Logical stream types carried as the 1-byte header of each yamux stream.
const (
	StreamControl   byte = 0x01
	StreamTelemetry byte = 0x02
	StreamOpRPC     byte = 0x03
	StreamSession   byte = 0x04
	StreamBlob      byte = 0x05
)

// StreamName returns a human-readable label for a stream type byte.
func StreamName(t byte) string {
	switch t {
	case StreamControl:
		return "control"
	case StreamTelemetry:
		return "telemetry"
	case StreamOpRPC:
		return "op_rpc"
	case StreamSession:
		return "session"
	case StreamBlob:
		return "blob"
	default:
		return fmt.Sprintf("unknown(0x%02x)", t)
	}
}

// Config tunes a multiplexed session. Zero values select safe defaults.
type Config struct {
	KeepAliveInterval      time.Duration
	ConnectionWriteTimeout time.Duration
	StreamOpenTimeout      time.Duration
	MaxStreamWindowSize    uint32
}

func (c *Config) yamuxConfig() *yamux.Config {
	yc := yamux.DefaultConfig()
	yc.LogOutput = io.Discard
	yc.KeepAliveInterval = 15 * time.Second
	yc.ConnectionWriteTimeout = 10 * time.Second
	yc.StreamOpenTimeout = 15 * time.Second
	yc.MaxStreamWindowSize = 512 << 10
	if c != nil {
		if c.KeepAliveInterval > 0 {
			yc.KeepAliveInterval = c.KeepAliveInterval
		}
		if c.ConnectionWriteTimeout > 0 {
			yc.ConnectionWriteTimeout = c.ConnectionWriteTimeout
		}
		if c.StreamOpenTimeout > 0 {
			yc.StreamOpenTimeout = c.StreamOpenTimeout
		}
		if c.MaxStreamWindowSize > 0 {
			yc.MaxStreamWindowSize = c.MaxStreamWindowSize
		}
	}
	return yc
}

// Session is a multiplexed stream session over one underlying connection.
type Session struct {
	s *yamux.Session
}

// Client wraps conn as the client side of a multiplexed session.
func Client(conn io.ReadWriteCloser, cfg *Config) (*Session, error) {
	s, err := yamux.Client(conn, cfg.yamuxConfig())
	if err != nil {
		return nil, err
	}
	return &Session{s: s}, nil
}

// Server wraps conn as the server side of a multiplexed session.
func Server(conn io.ReadWriteCloser, cfg *Config) (*Session, error) {
	s, err := yamux.Server(conn, cfg.yamuxConfig())
	if err != nil {
		return nil, err
	}
	return &Session{s: s}, nil
}

// OpenTyped opens a new stream and writes its 1-byte type header.
func (s *Session) OpenTyped(streamType byte) (net.Conn, error) {
	st, err := s.s.OpenStream()
	if err != nil {
		return nil, err
	}
	if _, err := st.Write([]byte{streamType}); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

// AcceptTyped accepts the next inbound stream and reads its 1-byte type header.
func (s *Session) AcceptTyped() (byte, net.Conn, error) {
	st, err := s.s.AcceptStream()
	if err != nil {
		return 0, nil, err
	}
	var hdr [1]byte
	if _, err := io.ReadFull(st, hdr[:]); err != nil {
		_ = st.Close()
		return 0, nil, err
	}
	return hdr[0], st, nil
}

// Close closes the multiplexed session and underlying connection.
func (s *Session) Close() error { return s.s.Close() }

// IsClosed reports whether the session has been closed.
func (s *Session) IsClosed() bool { return s.s.IsClosed() }

// CloseChan returns a channel that is closed when the session terminates.
func (s *Session) CloseChan() <-chan struct{} { return s.s.CloseChan() }

// NumStreams returns the number of currently open streams.
func (s *Session) NumStreams() int { return s.s.NumStreams() }
