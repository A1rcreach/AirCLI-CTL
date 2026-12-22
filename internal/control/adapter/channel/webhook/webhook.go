// Package webhook implements port.NotifyChannel over HTTPS webhooks with
// SSRF protection, HMAC-SHA256 payload signing, i18n message rendering, and
// pluggable formatters (generic, feishu, dingtalk, slack).
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Kind selects the webhook payload format.
type Kind string

const (
	KindGeneric  Kind = "generic"
	KindFeishu   Kind = "feishu"
	KindDingTalk Kind = "dingtalk"
	KindSlack    Kind = "slack"
)

// Channel delivers notifications to an HTTPS webhook endpoint.
type Channel struct {
	Name              string
	URL               string
	Secret            string
	Format            Kind
	Translate         func(key string, args map[string]string) string
	Client            *http.Client
	AllowInsecureHTTP bool
}

// ID returns the channel identifier (default "webhook").
func (c *Channel) ID() string {
	if c.Name != "" {
		return c.Name
	}
	return "webhook"
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
}

// ValidateURL ensures the webhook URL uses HTTPS (unless AllowInsecureHTTP) and has no userinfo.
func (c *Channel) ValidateURL() (*url.URL, error) {
	if c.URL == "" {
		return nil, fmt.Errorf("webhook %s: empty URL", c.ID())
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("webhook %s: invalid URL", c.ID())
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !c.AllowInsecureHTTP {
			return nil, fmt.Errorf("webhook %s: https required", c.ID())
		}
	default:
		return nil, fmt.Errorf("webhook %s: unsupported scheme %q", c.ID(), u.Scheme)
	}
	if host := u.Hostname(); host == "" {
		return nil, fmt.Errorf("webhook %s: missing host", c.ID())
	} else if ip := net.ParseIP(host); ip != nil && !isPublicIP(ip) && !c.AllowInsecureHTTP {
		return nil, fmt.Errorf("webhook %s: non-public IP %s rejected", c.ID(), ip)
	}
	return u, nil
}

func ssrfSafeClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("webhook dns lookup failed for %q", host)
			}
			var target net.IP
			for _, ip := range ips {
				if !isPublicIP(ip.IP) {
					return nil, fmt.Errorf("webhook ssrf: target %s resolved to non-public IP %s", host, ip.IP)
				}
				if target == nil {
					target = ip.IP
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(target.String(), port))
		},
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Deliver posts n to c.URL, signing the JSON payload with HMAC-SHA256 when
// c.Secret is non-empty.
func (c *Channel) Deliver(ctx context.Context, n notify.Notification, _ []port.Recipient, idempotencyKey string) error {
	if c.Translate == nil {
		return fmt.Errorf("webhook %s: translate is not set", c.ID())
	}
	if _, err := c.ValidateURL(); err != nil {
		return err
	}
	body, err := c.formatPayload(n)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if idempotencyKey != "" {
		req.Header.Set("X-Airctl-Idempotency-Key", idempotencyKey)
	}
	if c.Secret != "" {
		mac := hmac.New(sha256.New, []byte(c.Secret))
		mac.Write(body)
		req.Header.Set("X-Airctl-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	cl := c.Client
	if cl == nil {
		cl = ssrfSafeClient()
	}
	res, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("webhook %s: status %d", c.ID(), res.StatusCode)
	}
	return nil
}

func (c *Channel) renderText(n notify.Notification) (string, string) {
	title := n.Title.Key
	body := n.Body.Key
	if c.Translate != nil {
		if t := c.Translate(n.Title.Key, n.Title.Args); t != "" {
			title = t
		}
		if b := c.Translate(n.Body.Key, n.Body.Args); b != "" {
			body = b
		}
	}
	return title, body
}

func (c *Channel) formatPayload(n notify.Notification) ([]byte, error) {
	title, body := c.renderText(n)
	summary := fmt.Sprintf("[%s] %s (%s): %s", n.Severity, n.Topic, n.Subject, title)
	if body != "" && body != title {
		summary += "\n" + body
	}
	switch c.Format {
	case KindFeishu:
		return json.Marshal(map[string]any{
			"msg_type": "text",
			"content":  map[string]string{"text": summary},
		})
	case KindDingTalk:
		return json.Marshal(map[string]any{
			"msgtype": "text",
			"text":    map[string]string{"content": summary},
		})
	case KindSlack:
		return json.Marshal(map[string]any{
			"text": summary,
		})
	default:
		return json.Marshal(map[string]any{
			"topic":      n.Topic,
			"severity":   n.Severity,
			"subject":    n.Subject,
			"title":      title,
			"body":       body,
			"title_key":  n.Title.Key,
			"title_args": n.Title.Args,
			"body_key":   n.Body.Key,
			"body_args":  n.Body.Args,
			"created_at": n.CreatedAt,
		})
	}
}
