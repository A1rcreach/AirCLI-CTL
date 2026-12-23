// Package netguard builds SSRF-resistant HTTP clients and raw TCP/TLS dialers.
// Every resolved IP is canonicalized with netip.Addr.Unmap(), zone-scoped
// addresses and non-public ranges (loopback, private, link-local, multicast,
// CGNAT, NAT64, 6to4-to-private, benchmarking, reserved) are rejected, and the
// validated IP is pinned directly in DialContext to prevent DNS rebinding.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultDrainLimit caps response body reads to prevent memory or bandwidth exhaustion.
const DefaultDrainLimit int64 = 4096

// Default timeouts for outbound requests.
const (
	DefaultDialTimeout           = 5 * time.Second
	DefaultTLSHandshakeTimeout   = 5 * time.Second
	DefaultResponseHeaderTimeout = 10 * time.Second
	DefaultRequestTimeout        = 15 * time.Second
)

var (
	// ErrBlockedHost reports a URL or host blocked by SSRF policy.
	ErrBlockedHost = errors.New("netguard: host is blocked")
	// ErrBlockedAddress reports a resolved IP address blocked by SSRF policy.
	ErrBlockedAddress = errors.New("netguard: address is not publicly routable")
	// ErrRedirectBlocked reports an HTTP redirect refused by SSRF policy.
	ErrRedirectBlocked = errors.New("netguard: redirects are disabled")
)

// nonPublicPrefixes are reserved, shared, or special-purpose ranges beyond
// stdlib's IsPrivate/IsLoopback/IsLinkLocal/IsMulticast/IsUnspecified checks.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This host on this network" (RFC 1122/6890)
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved / Class E + broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known prefix (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use prefix (RFC 8215)
	netip.MustParsePrefix("100::/64"),        // Discard-only (RFC 6666)
	netip.MustParsePrefix("2001::/32"),       // Teredo (RFC 4380)
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
	netip.MustParsePrefix("fec0::/10"),       // Deprecated site-local (RFC 3879)
	netip.MustParsePrefix("::ffff:0:0:0/96"), // IPv4-translated (RFC 2765)
}

var prefix6to4 = netip.MustParsePrefix("2002::/16")

// Resolver resolves hostnames to IP addresses (injectable for deterministic tests).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// RawDialFunc dials a pinned network address (injectable for deterministic tests).
type RawDialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Config configures a Guard.
type Config struct {
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	RequestTimeout        time.Duration
	TLSConfig             *tls.Config
	// AllowLoopback permits loopback destinations (for local integration tests only).
	AllowLoopback bool
	// AllowPrivate permits RFC1918 and ULA private ranges (e.g. internal MinIO/NAS)
	// while still refusing loopback, unspecified, link-local/cloud metadata, and
	// multicast/reserved ranges.
	AllowPrivate bool
	// StreamBody disables http.Client.Timeout (setting it to 0) so long-lived
	// streaming uploads/downloads are governed by request context deadlines while
	// preserving DialTimeout, TLSHandshakeTimeout, and ResponseHeaderTimeout.
	StreamBody bool
	// Resolver overrides net.DefaultResolver when non-nil.
	Resolver Resolver
	// RawDial overrides net.Dialer.DialContext when non-nil.
	RawDial RawDialFunc
}

// Guard enforces SSRF-safe outbound dialing and HTTP requests.
type Guard struct {
	cfg Config
}

// New constructs a Guard with safe defaults filled in.
func New(cfg Config) *Guard {
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.TLSHandshakeTimeout <= 0 {
		cfg.TLSHandshakeTimeout = DefaultTLSHandshakeTimeout
	}
	if cfg.ResponseHeaderTimeout <= 0 {
		cfg.ResponseHeaderTimeout = DefaultResponseHeaderTimeout
	}
	if cfg.StreamBody {
		cfg.RequestTimeout = 0
	} else if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = DefaultRequestTimeout
	}
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.RawDial == nil {
		d := &net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second}
		cfg.RawDial = d.DialContext
	}
	return &Guard{cfg: cfg}
}

// CheckAddr validates that addr is a safe, publicly routable IP address.
func CheckAddr(addr netip.Addr) error {
	return checkAddr(addr, false, false)
}

// CheckAddr validates addr under this Guard's address policy.
func (g *Guard) CheckAddr(addr netip.Addr) error {
	return checkAddr(addr, g.cfg.AllowLoopback, g.cfg.AllowPrivate)
}

func checkAddr(addr netip.Addr, allowLoopback, allowPrivate bool) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid address", ErrBlockedAddress)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("%w: zone-scoped address %q", ErrBlockedAddress, addr.String())
	}
	addr = addr.Unmap()
	if allowLoopback && addr.IsLoopback() {
		return nil
	}
	if addr.IsUnspecified() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, addr.String())
	}
	if !allowPrivate && addr.IsPrivate() {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, addr.String())
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s in %s", ErrBlockedAddress, addr.String(), p.String())
		}
	}
	if prefix6to4.Contains(addr) {
		b := addr.As16()
		embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		if err := checkAddr(embedded, allowLoopback, allowPrivate); err != nil {
			return fmt.Errorf("%w: 6to4 %s embeds %v", ErrBlockedAddress, addr.String(), err)
		}
	}
	return nil
}

// ValidateURL validates an outbound webhook/API URL syntax and scheme.
func ValidateURL(rawURL string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBlockedHost, StripURL(err))
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo in URL is not allowed", ErrBlockedHost)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowHTTP {
			return nil, fmt.Errorf("%w: scheme must be https", ErrBlockedHost)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported scheme %q", ErrBlockedHost, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: missing host", ErrBlockedHost)
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("%w: zone identifier in host", ErrBlockedHost)
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrBlockedHost, p)
		}
	}
	return u, nil
}

// DialContext resolves host, verifies every candidate IP, and dials the first
// validated IP directly (pinning the resolved address against DNS rebinding).
func (g *Guard) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBlockedHost, err)
	}
	if host == "" {
		return nil, fmt.Errorf("%w: empty host", ErrBlockedHost)
	}
	if strings.Contains(host, "%") {
		return nil, fmt.Errorf("%w: zone identifier in host", ErrBlockedAddress)
	}

	var addrs []netip.Addr
	if literal, parseErr := netip.ParseAddr(host); parseErr == nil {
		if err := g.CheckAddr(literal); err != nil {
			return nil, err
		}
		addrs = []netip.Addr{literal.Unmap()}
	} else {
		resolved, lookupErr := g.cfg.Resolver.LookupNetIP(ctx, "ip", host)
		if lookupErr != nil {
			return nil, lookupErr
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf("%w: no addresses for %q", ErrBlockedHost, host)
		}
		addrs = make([]netip.Addr, 0, len(resolved))
		for _, a := range resolved {
			if err := g.CheckAddr(a); err != nil {
				return nil, err
			}
			addrs = append(addrs, a.Unmap())
		}
	}

	var lastErr error
	for _, ip := range addrs {
		pinned := net.JoinHostPort(ip.String(), port)
		conn, dialErr := g.cfg.RawDial(ctx, network, pinned)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

// DialTLSContext establishes a TLS connection over a guarded TCP dial, preserving
// the original hostname as ServerName for certificate verification.
func (g *Guard) DialTLSContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBlockedHost, err)
	}
	raw, err := g.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tlsCfg := g.tlsConfig(host)
	conn := tls.Client(raw, tlsCfg)
	hctx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && g.cfg.TLSHandshakeTimeout > 0 {
		hctx, cancel = context.WithTimeout(ctx, g.cfg.TLSHandshakeTimeout)
		defer cancel()
	}
	if err := conn.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

func (g *Guard) tlsConfig(serverName string) *tls.Config {
	var cfg *tls.Config
	if g.cfg.TLSConfig != nil {
		cfg = g.cfg.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = serverName
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	return cfg
}

// HTTPClient returns an *http.Client using this Guard with proxy disabled and
// redirects refused.
func (g *Guard) HTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           g.DialContext,
		TLSClientConfig:       g.tlsConfig(""),
		TLSHandshakeTimeout:   g.cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout: g.cfg.ResponseHeaderTimeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   g.cfg.RequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
}

// DrainBody reads and returns at most limit bytes from r (defaulting to
// DefaultDrainLimit when limit <= 0).
func DrainBody(r io.Reader, limit int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = DefaultDrainLimit
	}
	return io.ReadAll(io.LimitReader(r, limit))
}

// StripURL redacts sensitive URL components (path, query, fragment, userinfo)
// from any *url.Error in err, preserving only "scheme://host" and the
// underlying error so credentials in URL paths (e.g. Telegram bot tokens,
// Slack incoming webhook paths) are never leaked to logs, DBs, or APIs.
func StripURL(err error) error {
	if err == nil {
		return nil
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return &url.Error{
			Op:  uerr.Op,
			URL: redactURL(uerr.URL),
			Err: StripURL(uerr.Err),
		}
	}
	return err
}

func redactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted>"
	}
	return u.Scheme + "://" + u.Host
}
