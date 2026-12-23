// Package smtp implements port.ChannelSender for outbound email over netguard
// TCP/TLS dialers with strict CRLF injection guards, RFC 2047 UTF-8 subject
// encoding, and fail-closed TLS (STARTTLS default).
package smtp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"mime"
	"net"
	netsmtp "net/smtp"
	"strconv"
	"strings"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tmpl"
)

// Sender delivers alert signals via SMTP.
type Sender struct {
	Guard     *netguard.Guard
	TLSConfig *tls.Config // optional test override; nil enforces TLS 1.2 + ServerName
}

// New constructs a production SSRF-guarded SMTP sender.
func New() *Sender {
	return &Sender{Guard: netguard.New(netguard.Config{})}
}

// Kind implements port.ChannelSender.
func (*Sender) Kind() dn.ChannelKind { return dn.ChannelSMTP }

// Send delivers msg via SMTP. secret is the already-opened JSON of dn.SMTPSecret.
func (s *Sender) Send(ctx context.Context, ch dn.Channel, secret []byte, msg dn.DeliveryMessage) (port.SendResult, error) {
	cfg, ok := ch.Config.(dn.SMTPConfig)
	if !ok {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("smtp sender received non-smtp config %T", ch.Config)}
	}
	if err := cfg.Validate(); err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: err}
	}
	subject := strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(
		fmt.Sprintf("[%s] %s", strings.ToUpper(string(msg.Signal.Severity)), msg.TitleRendered),
	)
	if err := tmpl.RejectCRLF(subject); err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("smtp subject: %w", err)}
	}

	var sec dn.SMTPSecret
	if len(secret) > 0 {
		if err := json.Unmarshal(secret, &sec); err != nil {
			return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("invalid smtp secret")}
		}
	}

	guard := s.Guard
	if guard == nil {
		guard = netguard.New(netguard.Config{})
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	mode := cfg.EffectiveTLSMode()

	tlsCfg := &tls.Config{
		ServerName: cfg.Host,
		MinVersion: tls.VersionTLS12,
	}
	if s.TLSConfig != nil {
		tlsCfg = s.TLSConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = cfg.Host
		}
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	var conn net.Conn
	var err error
	switch mode {
	case dn.SMTPSMTPS:
		rawConn, derr := guard.DialContext(ctx, "tcp", addr)
		if derr != nil {
			return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: derr}
		}
		tconn := tls.Client(rawConn, tlsCfg)
		hctx := ctx
		var hcancel context.CancelFunc
		if _, ok := ctx.Deadline(); !ok {
			hctx, hcancel = context.WithTimeout(ctx, netguard.DefaultTLSHandshakeTimeout)
		}
		herr := tconn.HandshakeContext(hctx)
		if hcancel != nil {
			hcancel()
		}
		if herr != nil {
			_ = rawConn.Close()
			return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: fmt.Errorf("smtps handshake: %w", herr)}
		}
		conn = tconn
	case dn.SMTPStartTLS:
		conn, err = guard.DialContext(ctx, "tcp", addr)
		if err != nil {
			return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: err}
		}
	case dn.SMTPPlainLocalOnly:
		d := net.Dialer{Timeout: netguard.DefaultDialTimeout}
		conn, err = d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: err}
		}
	default:
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("unsupported smtp tls_mode %q", mode)}
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, netguard.DefaultRequestTimeout)
		defer cancel()
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	client, err := netsmtp.NewClient(conn, cfg.Host)
	if err != nil {
		_ = conn.Close()
		return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: err}
	}
	defer func() {
		_ = client.Quit()
		_ = conn.Close()
	}()

	if mode == dn.SMTPStartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("smtp server %s does not advertise STARTTLS (fail-closed)", cfg.Host)}
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: fmt.Errorf("smtp STARTTLS: %w", err)}
		}
	}

	if cfg.Username != "" {
		auth := netsmtp.PlainAuth("", cfg.Username, sec.Password, cfg.Host)
		if err := client.Auth(auth); err != nil {
			return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("smtp auth failed: %w", err)}
		}
	}

	if err := client.Mail(cfg.From); err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: err}
	}
	for _, rcpt := range cfg.To {
		if err := client.Rcpt(rcpt); err != nil {
			return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: err}
		}
	}
	wc, err := client.Data()
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: err}
	}
	rawMsg := BuildMessage(cfg.From, cfg.To, subject, msg.BodyRendered, msg.Signal)
	if _, err := wc.Write([]byte(rawMsg)); err != nil {
		_ = wc.Close()
		return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: err}
	}
	if err := wc.Close(); err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: err}
	}
	return port.SendResult{StatusCode: 250}, nil
}

// BuildMessage formats an RFC 5322 email with RFC 2047 UTF-8 Subject encoding.
func BuildMessage(from string, to []string, subject, body string, sig dn.SignalRecord) string {
	encSubject := mime.BEncoding.Encode("utf-8", subject)
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", encSubject)
	fmt.Fprintf(&b, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&b, "Content-Type: text/plain; charset=utf-8\r\n")
	fmt.Fprintf(&b, "\r\n")
	if body != "" {
		b.WriteString(body)
		b.WriteString("\r\n\r\n")
	}
	fmt.Fprintf(&b, "Topic: %s\r\nSeverity: %s\r\nState: %s\r\n", sig.Topic, sig.Severity, sig.State)
	if sig.NodeID != "" {
		fmt.Fprintf(&b, "Node: %s\r\n", sig.NodeID)
	}
	return b.String()
}
