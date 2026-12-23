// Package slack implements port.ChannelSender for Slack incoming webhooks
// with netguard SSRF protection and Slack mrkdwn escaping.
package slack

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tmpl"
)

// Sender delivers alert signals to Slack incoming webhooks.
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

// New constructs a production SSRF-guarded Slack sender.
func New() *Sender {
	return &Sender{Guard: netguard.New(netguard.Config{})}
}

// Kind implements port.ChannelSender.
func (*Sender) Kind() dn.ChannelKind { return dn.ChannelSlack }

type slackPayload struct {
	Text string `json:"text"`
}

// Send delivers msg to a Slack channel. secret is the already-opened JSON of dn.SlackSecret.
func (s *Sender) Send(ctx context.Context, ch dn.Channel, secret []byte, msg dn.DeliveryMessage) (port.SendResult, error) {
	if _, ok := ch.Config.(dn.SlackConfig); !ok {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("slack sender received non-slack config %T", ch.Config)}
	}
	var sec dn.SlackSecret
	if len(secret) == 0 || json.Unmarshal(secret, &sec) != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("slack channel secret missing or invalid")}
	}
	u, err := netguard.ValidateURL(sec.WebhookURL, s.AllowHTTP)
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: netguard.StripURL(err)}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "*[%s]* %s", tmpl.SlackMrkdwn(strings.ToUpper(string(msg.Signal.Severity))), tmpl.SlackMrkdwn(msg.TitleRendered))
	if msg.BodyRendered != "" {
		fmt.Fprintf(&b, "\n%s", tmpl.SlackMrkdwn(msg.BodyRendered))
	}
	if msg.Signal.NodeID != "" {
		fmt.Fprintf(&b, "\n_node:_ %s  _topic:_ %s", tmpl.SlackMrkdwn(msg.Signal.NodeID), tmpl.SlackMrkdwn(msg.Signal.Topic))
	}
	body, err := json.Marshal(slackPayload{Text: b.String()})
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: err}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: netguard.StripURL(err)}
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := s.httpClient().Do(req)
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: false, Err: netguard.StripURL(err)}
	}
	defer resp.Body.Close()
	_, _ = netguard.DrainBody(resp.Body, netguard.DefaultDrainLimit)

	res := port.SendResult{
		StatusCode: resp.StatusCode,
		RetryAfter: resp.Header.Get("Retry-After"),
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return res, nil
	}
	permanent := resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusRequestTimeout
	return res, &dn.DeliveryError{
		Permanent:  permanent,
		StatusCode: resp.StatusCode,
		RetryAfter: res.RetryAfter,
		Err:        fmt.Errorf("slack webhook returned HTTP %d", resp.StatusCode),
	}
}
