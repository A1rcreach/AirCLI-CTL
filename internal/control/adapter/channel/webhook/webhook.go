// Package webhook implements port.NotifyChannel over HTTPS webhooks with
// HMAC-SHA256 payload signing and pluggable formatters (generic, feishu,
// dingtalk, slack).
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
	"net/http"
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

// Channel delivers notifications to an HTTP/HTTPS webhook endpoint.
type Channel struct {
	Name   string
	URL    string
	Secret string
	Format Kind
	Client *http.Client
}

// ID returns the channel identifier (default "webhook").
func (c *Channel) ID() string {
	if c.Name != "" {
		return c.Name
	}
	return "webhook"
}

// Deliver posts n to c.URL, signing the JSON payload with HMAC-SHA256 when
// c.Secret is non-empty.
func (c *Channel) Deliver(ctx context.Context, n notify.Notification, _ []port.Recipient, idempotencyKey string) error {
	if c.URL == "" {
		return fmt.Errorf("webhook %s: empty URL", c.ID())
	}
	body, err := formatPayload(c.Format, n)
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
		cl = &http.Client{Timeout: 5 * time.Second}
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

func formatPayload(k Kind, n notify.Notification) ([]byte, error) {
	summary := fmt.Sprintf("[%s] %s (%s): %s", n.Severity, n.Topic, n.Subject, n.Title.Key)
	switch k {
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
		return json.Marshal(map[string]string{"text": summary})
	default:
		return json.Marshal(n)
	}
}
