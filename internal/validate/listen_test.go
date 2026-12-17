package validate

import "testing"

// A listening address is host:port or :port (every address), port 1-65535.
func TestListenAddr(t *testing.T) {
	for _, s := range []string{":320", ":80", "0.0.0.0:443", "[::]:8443", "127.0.0.1:65535", "gw.example.org:320"} {
		if err := ListenAddr(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", ":", "320", ":0", ":65536", ":+320", ":0320", ": 320", "0.0.0.0", "host:port", "a b:320"} {
		if err := ListenAddr(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}
