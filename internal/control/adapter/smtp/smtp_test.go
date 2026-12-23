package smtp

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
)

func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Unix(1_700_000_000, 0),
		NotAfter:     time.Unix(1_900_000_000, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
}

func startFakeSMTP(t *testing.T, offerStartTLS bool, serverTLS *tls.Config) (int, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		w := bufio.NewWriter(conn)
		write := func(s string) {
			_, _ = w.WriteString(s + "\r\n")
			_ = w.Flush()
		}
		write("220 fake.smtp ESMTP")
		var dataBuf strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO"):
				if offerStartTLS {
					write("250-fake.smtp")
					write("250-STARTTLS")
					write("250 AUTH PLAIN")
				} else {
					write("250 fake.smtp")
				}
			case upper == "STARTTLS" && offerStartTLS:
				write("220 Ready to start TLS")
				tconn := tls.Server(conn, serverTLS)
				if err := tconn.Handshake(); err != nil {
					return
				}
				conn = tconn
				r = bufio.NewReader(conn)
				w = bufio.NewWriter(conn)
			case strings.HasPrefix(upper, "AUTH PLAIN"):
				write("235 Authenticated")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				write("250 OK")
			case strings.HasPrefix(upper, "RCPT TO:"):
				write("250 OK")
			case upper == "DATA":
				write("354 End data with <CR><LF>.<CR><LF>")
				for {
					dl, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if strings.TrimRight(dl, "\r\n") == "." {
						break
					}
					dataBuf.WriteString(dl)
				}
				got <- dataBuf.String()
				write("250 Queued")
			case upper == "QUIT":
				write("221 Bye")
				return
			default:
				write("250 OK")
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestSMTP_RFC2047_CRLF_FailClosed_And_STARTTLS(t *testing.T) {
	t.Parallel()

	badCfg := dn.SMTPConfig{Host: "127.0.0.1", Port: 25, From: "a@b.com\r\nBcc: evil@x.com", To: []string{"ops@b.com"}}
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected CRLF in From to be rejected")
	}
	badPlain := dn.SMTPConfig{Host: "mail.example.com", Port: 25, From: "a@b.com", To: []string{"ops@b.com"}, TLSMode: dn.SMTPPlainLocalOnly}
	if err := badPlain.Validate(); err == nil {
		t.Fatal("expected non-loopback plain_local_only to be rejected")
	}

	portNoTLS, _ := startFakeSMTP(t, false, nil)
	sender := &Sender{Guard: netguard.New(netguard.Config{AllowLoopback: true})}
	chNoTLS := dn.Channel{
		ID: "ch-smtp-1", Kind: dn.ChannelSMTP,
		Config: dn.SMTPConfig{Host: "127.0.0.1", Port: portNoTLS, From: "alerts@example.test", To: []string{"ops@example.test"}},
	}
	_, err := sender.Send(context.Background(), chNoTLS, nil, dn.DeliveryMessage{
		Signal: dn.SignalRecord{Severity: dn.Error, Topic: "svc.down"}, TitleRendered: "down", Timestamp: 1_750_000_000,
	})
	var derr *dn.DeliveryError
	if !errors.As(err, &derr) || !derr.Permanent {
		t.Fatalf("expected permanent fail-closed STARTTLS error, got %v", err)
	}

	srvTLS := selfSignedTLS(t)
	portTLS, gotCh := startFakeSMTP(t, true, srvTLS)
	senderTLS := &Sender{
		Guard:     netguard.New(netguard.Config{AllowLoopback: true}),
		TLSConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12},
	}
	chTLS := dn.Channel{
		ID: "ch-smtp-2", Kind: dn.ChannelSMTP,
		Config: dn.SMTPConfig{
			Host: "127.0.0.1", Port: portTLS,
			From: "alerts@example.test", To: []string{"ops@example.test"},
			Username: "bot", TLSMode: dn.SMTPStartTLS,
		},
	}
	sec, _ := json.Marshal(dn.SMTPSecret{Password: "s3cr3t"})
	res, err := senderTLS.Send(context.Background(), chTLS, sec, dn.DeliveryMessage{
		Signal:        dn.SignalRecord{Severity: dn.Critical, Topic: "disk.full", NodeID: "edge-cn"},
		TitleRendered: "磁盘空间告急",
		BodyRendered:  "根分区使用率超过 95%",
		Timestamp:     1_750_000_000,
	})
	if err != nil || res.StatusCode != 250 {
		t.Fatalf("STARTTLS send failed: res=%+v err=%v", res, err)
	}
	raw := <-gotCh
	if !strings.Contains(raw, "=?utf-8?b?") && !strings.Contains(raw, "=?UTF-8?b?") {
		t.Fatalf("expected RFC 2047 UTF-8 Subject encoding, got:\n%s", raw)
	}
	if !strings.Contains(raw, "Content-Type: text/plain; charset=utf-8") {
		t.Fatalf("missing UTF-8 Content-Type header:\n%s", raw)
	}

	_, err = senderTLS.Send(context.Background(), chTLS, sec, dn.DeliveryMessage{
		Signal: dn.SignalRecord{Severity: dn.Error, Topic: "svc.down"}, TitleRendered: "ok\x00X-Injected: yes", Timestamp: 1_750_000_000,
	})
	if !errors.As(err, &derr) || !derr.Permanent {
		t.Fatalf("expected permanent NUL subject rejection, got %v", err)
	}
}

func TestSMTPSubjectFoldsNewlines(t *testing.T) {
	t.Parallel()
	portPlain, gotCh := startFakeSMTP(t, false, nil)
	sender := &Sender{Guard: netguard.New(netguard.Config{AllowLoopback: true})}
	ch := dn.Channel{
		ID: "ch-smtp-nl", Kind: dn.ChannelSMTP,
		Config: dn.SMTPConfig{
			Host:    "127.0.0.1",
			Port:    portPlain,
			From:    "alerts@example.test",
			To:      []string{"ops@example.test"},
			TLSMode: dn.SMTPPlainLocalOnly,
		},
	}
	_, err := sender.Send(context.Background(), ch, nil, dn.DeliveryMessage{
		Signal:        dn.SignalRecord{Severity: dn.Warn, Topic: "svc.flap"},
		TitleRendered: "line1\r\nBcc: evil@example.com\nline3",
		Timestamp:     1_750_000_000,
	})
	if err != nil {
		t.Fatalf("expected newlines in rendered subject to be folded, got err: %v", err)
	}
	raw := <-gotCh
	if strings.Contains(raw, "\r\nBcc:") || strings.Contains(raw, "\nBcc:") {
		t.Fatalf("SMTP header injection occurred: %q", raw)
	}
}
