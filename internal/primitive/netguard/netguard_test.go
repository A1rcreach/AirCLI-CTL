package netguard

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

type stubResolver struct {
	addrs map[string][]netip.Addr
	calls int
}

func (s *stubResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	s.calls++
	out, ok := s.addrs[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return out, nil
}

func TestCheckAddr(t *testing.T) {
	blocked := []string{
		"0.0.0.0",
		"0.1.2.3",       // RFC 1122/6890 0.0.0.0/8
		"0.255.255.254", // RFC 1122/6890 0.0.0.0/8
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"224.0.0.1",
		"100.64.0.1",        // CGNAT
		"100.127.255.254",   // CGNAT upper
		"192.0.0.1",         // IETF protocol
		"198.18.0.1",        // Benchmarking
		"240.0.0.1",         // Reserved
		"255.255.255.255",   // Broadcast
		"::",                // Unspecified
		"::1",               // Loopback
		"fc00::1",           // Unique local
		"fe80::1",           // Link-local
		"fe80::1%eth0",      // Zone-scoped
		"ff02::1",           // Multicast
		"::ffff:127.0.0.1",  // IPv4-mapped loopback
		"::ffff:10.0.0.5",   // IPv4-mapped private
		"::ffff:100.64.1.2", // IPv4-mapped CGNAT
		"64:ff9b::1.1.1.1",  // NAT64 well-known
		"64:ff9b:1::1",      // NAT64 local-use
		"2002:0a00:0001::1", // 6to4 embedding 10.0.0.1
		"2002:7f00:0001::1", // 6to4 embedding 127.0.0.1
		"2002:0001:0203::1", // 6to4 embedding 0.1.2.3
		"192.0.2.1",         // TEST-NET-1
		"198.51.100.1",      // TEST-NET-2
		"203.0.113.1",       // TEST-NET-3
		"2001::1",           // Teredo (RFC 4380)
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo
		"2001:db8::1",      // Documentation
		"fec0::1",          // Deprecated site-local (RFC 3879)
		"::ffff:0:1.2.3.4", // IPv4-translated (RFC 2765)
	}
	for _, raw := range blocked {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if err := CheckAddr(addr); !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("CheckAddr(%s) = %v, want ErrBlockedAddress", raw, err)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"::ffff:93.184.216.34", // IPv4-mapped public
		"2606:4700:4700::1111",
		"2002:5db8:d822::1", // 6to4 embedding 93.184.216.34 (public)
	}
	for _, raw := range allowed {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if err := CheckAddr(addr); err != nil {
			t.Errorf("CheckAddr(%s) unexpected error: %v", raw, err)
		}
	}
}

func TestDialContextPinsResolvedIPAndBlocksRebinding(t *testing.T) {
	res := &stubResolver{
		addrs: map[string][]netip.Addr{
			"hooks.example.com": {netip.MustParseAddr("93.184.216.34")},
			"mixed.example.com": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")},
		},
	}
	var dialed []string
	g := New(Config{
		Resolver: res,
		RawDial: func(_ context.Context, _, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	conn, err := g.DialContext(context.Background(), "tcp", "hooks.example.com:443")
	if err != nil {
		t.Fatalf("DialContext public: %v", err)
	}
	_ = conn.Close()
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("expected pinned IP 93.184.216.34:443, got %v", dialed)
	}

	// If any resolved IP is private/link-local, the dial must be rejected before connecting.
	_, err = g.DialContext(context.Background(), "tcp", "mixed.example.com:443")
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for mixed resolution, got %v", err)
	}
	if len(dialed) != 1 {
		t.Fatalf("mixed host should not have been dialed; dialed=%v", dialed)
	}

	// Zone-scoped literal host must be rejected.
	_, err = g.DialContext(context.Background(), "tcp", "[fe80::1%eth0]:443")
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress for zone-scoped host, got %v", err)
	}
}

func TestHTTPClientBlocksRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1/secret", http.StatusFound)
	}))
	defer srv.Close()

	client := New(Config{AllowLoopback: true}).HTTPClient()
	resp, err := client.Get(srv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked, got resp=%v err=%v", resp, err)
	}
}

func TestDrainBodyCap(t *testing.T) {
	payload := bytes.Repeat([]byte("a"), int(DefaultDrainLimit)+1024)
	got, err := DrainBody(bytes.NewReader(payload), 0)
	if err != nil {
		t.Fatalf("DrainBody: %v", err)
	}
	if int64(len(got)) != DefaultDrainLimit {
		t.Fatalf("got %d bytes, want %d", len(got), DefaultDrainLimit)
	}
}

func TestValidateURL(t *testing.T) {
	if _, err := ValidateURL("https://hooks.example.com/abc", false); err != nil {
		t.Fatalf("valid https failed: %v", err)
	}
	for _, bad := range []string{
		"http://hooks.example.com/abc",
		"file:///etc/passwd",
		"https://user:pass@hooks.example.com/abc",
		"https:///no-host",
		"https://[fe80::1%25eth0]/a",
	} {
		if _, err := ValidateURL(bad, false); err == nil {
			t.Errorf("ValidateURL(%q) expected error", bad)
		}
	}
	if u, err := ValidateURL("http://127.0.0.1:8080/hook", true); err != nil || !strings.HasPrefix(u.String(), "http://") {
		t.Fatalf("allowHTTP failed: u=%v err=%v", u, err)
	}
}

func TestStripURLRedactsSensitivePathAndQuery(t *testing.T) {
	raw := &url.Error{
		Op:  "Post",
		URL: "https://api.telegram.org/bot123456:SUPER_SECRET_TOKEN/sendMessage?chat_id=99",
		Err: errors.New("dial tcp: connection refused"),
	}
	clean := StripURL(raw)
	if clean == nil {
		t.Fatal("expected non-nil error")
	}
	msg := clean.Error()
	if strings.Contains(msg, "SUPER_SECRET_TOKEN") || strings.Contains(msg, "sendMessage") || strings.Contains(msg, "chat_id") {
		t.Fatalf("StripURL leaked secret URL components: %q", msg)
	}
	if !strings.Contains(msg, "https://api.telegram.org") || !strings.Contains(msg, "connection refused") {
		t.Fatalf("StripURL dropped scheme/host or cause: %q", msg)
	}

	// ValidateURL parse error must also not leak raw URL.
	_, err := ValidateURL("https://hooks.slack.com/services/T00/B00/SECRET\x7f", false)
	if err == nil {
		t.Fatal("expected ValidateURL error for control char")
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("ValidateURL leaked secret: %q", err.Error())
	}
}

func TestDialTLSContextAppliesHandshakeTimeoutWhenNoDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	// Accept and stall without speaking TLS.
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted <- c
		}
	}()
	defer func() {
		select {
		case c := <-accepted:
			_ = c.Close()
		default:
		}
	}()

	g := New(Config{
		AllowLoopback:       true,
		TLSHandshakeTimeout: 80 * time.Millisecond,
	})
	start := time.Now()
	_, err = g.DialTLSContext(context.Background(), "tcp", ln.Addr().String())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected TLS handshake timeout error")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("DialTLSContext took %v, expected ~80ms timeout", elapsed)
	}
}

func TestAllowPrivateAndHardRejects(t *testing.T) {
	g := New(Config{AllowPrivate: true})

	allowed := []string{
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.50",
		"fc00::1",
		"fd12:3456::1",
		"93.184.216.34",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if err := g.CheckAddr(addr); err != nil {
			t.Fatalf("AllowPrivate should allow %s, got %v", raw, err)
		}
	}

	// Default Guard still rejects private addresses.
	def := New(Config{})
	if err := def.CheckAddr(netip.MustParseAddr("10.0.0.1")); !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("default guard should block 10.0.0.1, got %v", err)
	}

	// Even with AllowPrivate=true, loopback, unspecified, link-local/metadata,
	// multicast, and CGNAT remain hard-blocked.
	blocked := []string{
		"127.0.0.1",
		"::1",
		"0.0.0.0",
		"0.1.2.3",
		"::",
		"169.254.169.254",
		"fe80::1",
		"224.0.0.1",
		"100.64.0.1",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := g.CheckAddr(addr); !errors.Is(err, ErrBlockedAddress) {
			t.Fatalf("AllowPrivate must still block %s, got %v", raw, err)
		}
	}
}

func TestStreamBodyTimeoutPolicy(t *testing.T) {
	defClient := New(Config{}).HTTPClient()
	if defClient.Timeout != DefaultRequestTimeout {
		t.Fatalf("default client Timeout = %v, want %v", defClient.Timeout, DefaultRequestTimeout)
	}

	streamGuard := New(Config{StreamBody: true})
	streamClient := streamGuard.HTTPClient()
	if streamClient.Timeout != 0 {
		t.Fatalf("StreamBody client Timeout = %v, want 0", streamClient.Timeout)
	}
	tr, ok := streamClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport %T", streamClient.Transport)
	}
	if tr.ResponseHeaderTimeout != DefaultResponseHeaderTimeout {
		t.Fatalf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, DefaultResponseHeaderTimeout)
	}
	if tr.TLSHandshakeTimeout != DefaultTLSHandshakeTimeout {
		t.Fatalf("TLSHandshakeTimeout = %v, want %v", tr.TLSHandshakeTimeout, DefaultTLSHandshakeTimeout)
	}
}
