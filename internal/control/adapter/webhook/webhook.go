// Package webhook implements port.ChannelSender for outbound HTTPS webhooks
// using netguard SSRF protection, allowlisted tmpl rendering, and timestamped
// HMAC-SHA256 signatures.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tmpl"
)

// Sender delivers alert signals to webhook channels.
type Sender struct {
	Guard     *netguard.Guard
	AllowHTTP bool

	clientOnce sync.Once
	client     *http.Client
}

func (s *Sender) httpClient() *http.Client {
	s.clientOnce.Do(func() {
		g := s.Guard
		if g == nil {
			g = netguard.New(netguard.Config{})
		}
		s.client = g.HTTPClient()
	})
	return s.client
}

// New constructs a production SSRF-guarded webhook sender (HTTPS only, public IPs only).
func New() *Sender {
	return &Sender{Guard: netguard.New(netguard.Config{})}
}

// Kind implements port.ChannelSender.
func (*Sender) Kind() dn.ChannelKind { return dn.ChannelWebhook }

type defaultPayload struct {
	ID          string            `json:"id"`
	Origin      string            `json:"origin"`
	NodeID      string            `json:"node_id,omitempty"`
	Topic       string            `json:"topic"`
	Severity    string            `json:"severity"`
	State       string            `json:"state"`
	Fingerprint string            `json:"fingerprint,omitempty"`
	Subject     string            `json:"subject,omitempty"`
	Title       string            `json:"title"`
	Body        string            `json:"body,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
	OccurredAt  int64             `json:"occurred_at"`
	ReceivedAt  int64             `json:"received_at"`
	Timestamp   int64             `json:"timestamp"`
}

// Send delivers msg to a webhook channel. secret is the already-opened JSON
// bytes of dn.WebhookSecret (may be empty if unsigned).
func (s *Sender) Send(ctx context.Context, ch dn.Channel, secret []byte, msg dn.DeliveryMessage) (port.SendResult, error) {
	cfg, ok := ch.Config.(dn.WebhookConfig)
	if !ok {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("webhook sender received non-webhook config %T", ch.Config)}
	}
	u, err := netguard.ValidateURL(cfg.URL, s.AllowHTTP)
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: netguard.StripURL(err)}
	}

	body, err := renderPayload(cfg, msg)
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: netguard.StripURL(err)}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", "AirCreach-Notify")
	if msg.IdempotencyKey != "" {
		req.Header.Set("X-AirCreach-Delivery", msg.IdempotencyKey)
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}

	if len(secret) > 0 {
		var ws dn.WebhookSecret
		if err := json.Unmarshal(secret, &ws); err != nil {
			return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("decode webhook secret: %w", err)}
		}
		if ws.SigningSecret != "" {
			ts := strconv.FormatInt(msg.Timestamp, 10)
			sig := Sign(ws.SigningSecret, ts, body)
			req.Header.Set("X-AirCreach-Timestamp", ts)
			req.Header.Set("X-AirCreach-Signature", "sha256="+sig)
		}
	}

	resp, err := s.httpClient().Do(req)
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Err: netguard.StripURL(err)}
	}
	defer resp.Body.Close()

	respSnippet, _ := netguard.DrainBody(resp.Body, netguard.DefaultDrainLimit)
	res := port.SendResult{
		StatusCode: resp.StatusCode,
		RetryAfter: resp.Header.Get("Retry-After"),
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return res, nil
	}
	permanent := resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests
	return res, &dn.DeliveryError{
		StatusCode: resp.StatusCode,
		RetryAfter: res.RetryAfter,
		Permanent:  permanent,
		Err:        fmt.Errorf("webhook status %d: %s", resp.StatusCode, dn.SafeError(string(respSnippet))),
	}
}

// Sign computes the hex-encoded HMAC-SHA256 signature over "<timestamp>.<body>".
func Sign(signingSecret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func renderPayload(cfg dn.WebhookConfig, msg dn.DeliveryMessage) ([]byte, error) {
	if cfg.PayloadTemplate != "" {
		tp, err := tmpl.Parse(cfg.PayloadTemplate, dn.WebhookTemplateFields)
		if err != nil {
			return nil, err
		}
		data := map[string]string{
			"id":          msg.Signal.ID,
			"origin":      string(msg.Signal.Origin),
			"node_id":     msg.Signal.NodeID,
			"topic":       msg.Signal.Topic,
			"severity":    string(msg.Signal.Severity),
			"state":       string(msg.Signal.State),
			"fingerprint": msg.Signal.Fingerprint,
			"subject":     msg.Signal.Subject,
			"title":       msg.TitleRendered,
			"body":        msg.BodyRendered,
			"occurred_at": strconv.FormatInt(msg.Signal.OccurredAt, 10),
			"received_at": strconv.FormatInt(msg.Signal.ReceivedAt, 10),
		}
		return []byte(tp.Render(data, tmpl.JSON)), nil
	}
	p := defaultPayload{
		ID:          msg.Signal.ID,
		Origin:      string(msg.Signal.Origin),
		NodeID:      msg.Signal.NodeID,
		Topic:       msg.Signal.Topic,
		Severity:    string(msg.Signal.Severity),
		State:       string(msg.Signal.State),
		Fingerprint: msg.Signal.Fingerprint,
		Subject:     msg.Signal.Subject,
		Title:       msg.TitleRendered,
		Body:        msg.BodyRendered,
		Labels:      msg.Signal.Labels,
		OccurredAt:  msg.Signal.OccurredAt,
		ReceivedAt:  msg.Signal.ReceivedAt,
		Timestamp:   msg.Timestamp,
	}
	return json.Marshal(p)
}
