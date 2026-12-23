// Package telegram implements port.ChannelSender for the Telegram Bot API
// with netguard SSRF protection, HTML escaping, and parameters.retry_after parsing.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/netguard"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tmpl"
)

const defaultBaseURL = "https://api.telegram.org"

// Sender delivers alert signals via Telegram Bot sendMessage.
type Sender struct {
	Guard     *netguard.Guard
	BaseURL   string // optional override for tests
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

// New constructs a production SSRF-guarded Telegram sender.
func New() *Sender {
	return &Sender{Guard: netguard.New(netguard.Config{}), BaseURL: defaultBaseURL}
}

// Kind implements port.ChannelSender.
func (*Sender) Kind() dn.ChannelKind { return dn.ChannelTelegram }

type sendMessageReq struct {
	ChatID    string `json:"chat_id"`
	Text      string `json:"text"`
	ParseMode string `json:"parse_mode"`
}

type tgErrorResp struct {
	OK          bool   `json:"ok"`
	Description string `json:"description"`
	Parameters  struct {
		RetryAfter int `json:"retry_after"`
	} `json:"parameters"`
}

// Send delivers msg to a Telegram chat. secret is the already-opened JSON of dn.TelegramSecret.
func (s *Sender) Send(ctx context.Context, ch dn.Channel, secret []byte, msg dn.DeliveryMessage) (port.SendResult, error) {
	cfg, ok := ch.Config.(dn.TelegramConfig)
	if !ok {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("telegram sender received non-telegram config %T", ch.Config)}
	}
	var sec dn.TelegramSecret
	if len(secret) == 0 || json.Unmarshal(secret, &sec) != nil || sec.Validate() != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: fmt.Errorf("telegram bot_token missing or invalid")}
	}
	base := strings.TrimRight(s.BaseURL, "/")
	if base == "" {
		base = defaultBaseURL
	}
	endpoint := base + "/bot" + sec.BotToken + "/sendMessage"
	u, err := netguard.ValidateURL(endpoint, s.AllowHTTP)
	if err != nil {
		return port.SendResult{}, &dn.DeliveryError{Permanent: true, Err: netguard.StripURL(err)}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "<b>[%s]</b> %s", tmpl.TelegramHTML(strings.ToUpper(string(msg.Signal.Severity))), tmpl.TelegramHTML(msg.TitleRendered))
	if msg.BodyRendered != "" {
		fmt.Fprintf(&b, "\n%s", tmpl.TelegramHTML(msg.BodyRendered))
	}
	if msg.Signal.NodeID != "" {
		fmt.Fprintf(&b, "\n<code>%s</code> (%s)", tmpl.TelegramHTML(msg.Signal.NodeID), tmpl.TelegramHTML(msg.Signal.Topic))
	}
	body, err := json.Marshal(sendMessageReq{
		ChatID:    cfg.ChatID,
		Text:      b.String(),
		ParseMode: "HTML",
	})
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
	respBody, _ := netguard.DrainBody(resp.Body, netguard.DefaultDrainLimit)

	retryAfter := resp.Header.Get("Retry-After")
	if resp.StatusCode == http.StatusTooManyRequests {
		var er tgErrorResp
		if json.Unmarshal(respBody, &er) == nil && er.Parameters.RetryAfter > 0 {
			retryAfter = strconv.Itoa(er.Parameters.RetryAfter)
		}
	}
	res := port.SendResult{
		StatusCode: resp.StatusCode,
		RetryAfter: retryAfter,
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return res, nil
	}
	permanent := resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusRequestTimeout
	return res, &dn.DeliveryError{
		Permanent:  permanent,
		StatusCode: resp.StatusCode,
		RetryAfter: retryAfter,
		Err:        fmt.Errorf("telegram api returned HTTP %d", resp.StatusCode),
	}
}
