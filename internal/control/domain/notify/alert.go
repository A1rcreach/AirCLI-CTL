package notify

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tmpl"
)

// SignalOrigin identifies where an AlertSignal originated.
type SignalOrigin string

const (
	OriginLocal  SignalOrigin = "local"
	OriginSpoke  SignalOrigin = "spoke"
	OriginSystem SignalOrigin = "system"
)

// SignalState is the lifecycle state of an AlertSignal.
type SignalState string

const (
	StateFiring   SignalState = "firing"
	StateResolved SignalState = "resolved"
)

// AlertSignal is the unified producer contract handed to module.Notifier.Emit.
type AlertSignal struct {
	Origin      SignalOrigin
	NodeID      string
	Topic       string
	Scope       string
	Severity    Severity
	State       SignalState
	Fingerprint string
	DedupeKey   string
	EventKey    string
	Subject     string
	Title       Text
	Body        Text
	Audience    Audience
	Labels      map[string]string
	OccurredAt  int64
	Remind      bool
}

// SignalFromDraft builds a firing local AlertSignal from an inbox Draft.
func SignalFromDraft(d Draft, eventKey string) AlertSignal {
	return AlertSignal{
		Origin:      OriginLocal,
		NodeID:      d.NodeID,
		Topic:       d.Topic,
		Severity:    d.Severity,
		State:       StateFiring,
		Fingerprint: d.DedupeKey,
		DedupeKey:   d.DedupeKey,
		EventKey:    eventKey,
		Subject:     d.Subject,
		Title:       d.Title,
		Body:        d.Body,
		Audience:    d.Audience,
	}
}

// ResolveSignal builds a resolved AlertSignal for a dedupe key / fingerprint.
func ResolveSignal(dedupeKey string) AlertSignal {
	return AlertSignal{
		Origin:      OriginLocal,
		State:       StateResolved,
		Fingerprint: dedupeKey,
		DedupeKey:   dedupeKey,
	}
}

// Draft returns the inbox Draft projection of this signal.
func (s AlertSignal) Draft() Draft {
	return Draft{
		NodeID:    s.NodeID,
		Topic:     s.Topic,
		Severity:  s.Severity,
		Subject:   s.Subject,
		Title:     s.Title,
		Body:      s.Body,
		Audience:  s.Audience,
		DedupeKey: s.DedupeKey,
	}
}

// EffectiveOrigin returns Origin defaulting to OriginLocal.
func (s AlertSignal) EffectiveOrigin() SignalOrigin {
	if s.Origin == "" {
		return OriginLocal
	}
	return s.Origin
}

// EffectiveState returns State defaulting to StateFiring.
func (s AlertSignal) EffectiveState() SignalState {
	if s.State == "" {
		return StateFiring
	}
	return s.State
}

// EffectiveFingerprint returns Fingerprint, falling back to DedupeKey.
func (s AlertSignal) EffectiveFingerprint() string {
	if s.Fingerprint != "" {
		return s.Fingerprint
	}
	return s.DedupeKey
}

// Validate checks a signal before persistence.
func (s AlertSignal) Validate() error {
	switch s.EffectiveOrigin() {
	case OriginLocal, OriginSpoke, OriginSystem:
	default:
		return fmt.Errorf("signal origin %q is not local|spoke|system", s.Origin)
	}
	switch s.EffectiveState() {
	case StateFiring:
		return s.Draft().Validate()
	case StateResolved:
		if s.EffectiveFingerprint() == "" && s.DedupeKey == "" {
			return errors.New("resolved signal requires a fingerprint or dedupe key")
		}
		return nil
	default:
		return fmt.Errorf("signal state %q is not firing|resolved", s.State)
	}
}

// IsAntiLoopTopic reports whether topic must be written to the inbox only and
// never trigger outbound channel deliveries (prevents self-amplifying loops).
func IsAntiLoopTopic(topic string) bool {
	return topic == "notify.delivery.dead" || topic == "notify.spoke.abuse"
}

// ChannelKind names a delivery channel adapter type.
type ChannelKind string

const (
	ChannelWebhook  ChannelKind = "webhook"
	ChannelSlack    ChannelKind = "slack"
	ChannelTelegram ChannelKind = "telegram"
	ChannelSMTP     ChannelKind = "smtp"
)

// ChannelConfig is a sealed interface implemented by each channel kind's
// non-secret configuration.
type ChannelConfig interface {
	Kind() ChannelKind
	Validate() error
	LocaleCode() string
	channelConfigSealed()
}

// WebhookTemplateFields are the allowlisted placeholders for custom webhook templates.
var WebhookTemplateFields = map[string]bool{
	"id":          true,
	"origin":      true,
	"node_id":     true,
	"topic":       true,
	"severity":    true,
	"state":       true,
	"fingerprint": true,
	"subject":     true,
	"title":       true,
	"body":        true,
	"occurred_at": true,
	"received_at": true,
}

// WebhookConfig is the non-secret configuration of a webhook channel.
type WebhookConfig struct {
	URL             string            `json:"url"`
	Locale          string            `json:"locale,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	PayloadTemplate string            `json:"payload_template,omitempty"`
}

func (WebhookConfig) Kind() ChannelKind    { return ChannelWebhook }
func (c WebhookConfig) LocaleCode() string { return c.Locale }
func (WebhookConfig) channelConfigSealed() {}

// SlackConfig is the non-secret configuration of a Slack incoming webhook channel.
type SlackConfig struct {
	Locale string `json:"locale,omitempty"`
}

func (SlackConfig) Kind() ChannelKind    { return ChannelSlack }
func (c SlackConfig) LocaleCode() string { return c.Locale }
func (SlackConfig) channelConfigSealed() {}

func (c SlackConfig) Validate() error { return nil }

// SlackSecret is the sealed credential payload for a Slack channel.
type SlackSecret struct {
	WebhookURL string `json:"webhook_url"`
}

func (s SlackSecret) Validate() error {
	if strings.TrimSpace(s.WebhookURL) == "" {
		return errors.New("slack webhook_url is required")
	}
	u, err := url.Parse(s.WebhookURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("slack webhook_url must be a valid https URL")
	}
	return nil
}

// TelegramConfig is the non-secret configuration of a Telegram Bot API channel.
type TelegramConfig struct {
	ChatID string `json:"chat_id"`
	Locale string `json:"locale,omitempty"`
}

func (TelegramConfig) Kind() ChannelKind    { return ChannelTelegram }
func (c TelegramConfig) LocaleCode() string { return c.Locale }
func (TelegramConfig) channelConfigSealed() {}

func (c TelegramConfig) Validate() error {
	if strings.TrimSpace(c.ChatID) == "" {
		return errors.New("telegram chat_id is required")
	}
	if err := tmpl.RejectCRLF(c.ChatID); err != nil {
		return err
	}
	return nil
}

// TelegramSecret is the sealed credential payload for a Telegram channel.
type TelegramSecret struct {
	BotToken string `json:"bot_token"`
}

func (s TelegramSecret) Validate() error {
	tok := strings.TrimSpace(s.BotToken)
	if tok == "" {
		return errors.New("telegram bot_token is required")
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		ok := (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == ':' || c == '_' || c == '-'
		if !ok {
			return errors.New("telegram bot_token contains disallowed characters")
		}
	}
	return nil
}

// SMTPMode controls transport security for SMTP channels (fail-closed default: starttls).
type SMTPMode string

const (
	SMTPStartTLS       SMTPMode = "starttls"
	SMTPSMTPS          SMTPMode = "smtps"
	SMTPPlainLocalOnly SMTPMode = "plain_local_only"
)

// SMTPConfig is the non-secret configuration of an SMTP email channel.
type SMTPConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	From     string   `json:"from"`
	To       []string `json:"to"`
	Username string   `json:"username,omitempty"`
	TLSMode  SMTPMode `json:"tls_mode,omitempty"`
	Locale   string   `json:"locale,omitempty"`
}

func (SMTPConfig) Kind() ChannelKind    { return ChannelSMTP }
func (c SMTPConfig) LocaleCode() string { return c.Locale }
func (SMTPConfig) channelConfigSealed() {}

func (c SMTPConfig) EffectiveTLSMode() SMTPMode {
	if c.TLSMode == "" {
		return SMTPStartTLS
	}
	return c.TLSMode
}

func (c SMTPConfig) Validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return errors.New("smtp host is required")
	}
	if err := tmpl.RejectCRLF(c.Host); err != nil {
		return fmt.Errorf("smtp host: %w", err)
	}
	if c.Port <= 0 || c.Port > 65535 {
		return errors.New("smtp port must be 1..65535")
	}
	if strings.TrimSpace(c.From) == "" || !strings.Contains(c.From, "@") {
		return errors.New("smtp from must be a valid email address")
	}
	if err := tmpl.RejectCRLF(c.From); err != nil {
		return fmt.Errorf("smtp from: %w", err)
	}
	if len(c.To) == 0 || len(c.To) > 50 {
		return errors.New("smtp to must contain 1..50 recipients")
	}
	for _, rcpt := range c.To {
		if strings.TrimSpace(rcpt) == "" || !strings.Contains(rcpt, "@") {
			return fmt.Errorf("smtp recipient %q is invalid", rcpt)
		}
		if err := tmpl.RejectCRLF(rcpt); err != nil {
			return fmt.Errorf("smtp recipient: %w", err)
		}
	}
	if err := tmpl.RejectCRLF(c.Username); err != nil {
		return fmt.Errorf("smtp username: %w", err)
	}
	switch c.EffectiveTLSMode() {
	case SMTPStartTLS, SMTPSMTPS:
	case SMTPPlainLocalOnly:
		h := strings.ToLower(strings.TrimSpace(c.Host))
		if h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return errors.New("smtp plain_local_only is restricted to loopback hosts (localhost, 127.0.0.1, ::1)")
		}
	default:
		return fmt.Errorf("unsupported smtp tls_mode %q", c.TLSMode)
	}
	return nil
}

// SMTPSecret is the sealed credential payload for an SMTP channel.
type SMTPSecret struct {
	Password string `json:"password,omitempty"`
}

// Validate checks a WebhookConfig's syntax and safety invariants.
func (c WebhookConfig) Validate() error {
	raw := strings.TrimSpace(c.URL)
	if raw == "" {
		return errors.New("webhook url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("webhook url: %w", err)
	}
	if u.User != nil {
		return errors.New("webhook url must not include userinfo")
	}
	if u.Scheme != "https" {
		return fmt.Errorf("webhook url scheme %q must be https", u.Scheme)
	}
	if u.Hostname() == "" || strings.Contains(u.Hostname(), "%") {
		return errors.New("webhook url host is invalid")
	}
	if c.Locale != "" && c.Locale != "en" && c.Locale != "zh-CN" {
		return fmt.Errorf("webhook locale %q must be en or zh-CN", c.Locale)
	}
	if len(c.Headers) > 16 {
		return errors.New("webhook headers exceed limit of 16")
	}
	for k, v := range c.Headers {
		if k == "" || len(k) > 64 || strings.ContainsFunc(k, unicode.IsSpace) {
			return fmt.Errorf("webhook header name %q is invalid", k)
		}
		if err := tmpl.RejectCRLF(k); err != nil {
			return fmt.Errorf("webhook header name %q: %w", k, err)
		}
		if err := tmpl.RejectCRLF(v); err != nil {
			return fmt.Errorf("webhook header %q value: %w", k, err)
		}
	}
	if c.PayloadTemplate != "" {
		if len(c.PayloadTemplate) > 8192 {
			return errors.New("webhook payload_template exceeds 8 KiB")
		}
		if _, err := tmpl.Parse(c.PayloadTemplate, WebhookTemplateFields); err != nil {
			return fmt.Errorf("webhook payload_template: %w", err)
		}
	}
	return nil
}

// ParseChannelConfig strictly decodes configJSON into the concrete sealed ChannelConfig for kind.
func ParseChannelConfig(kind ChannelKind, configJSON string) (ChannelConfig, error) {
	raw := []byte(strings.TrimSpace(configJSON))
	switch kind {
	case ChannelWebhook:
		var cfg WebhookConfig
		if err := jsonstrict.Decode(raw, &cfg); err != nil {
			return nil, fmt.Errorf("decode webhook config: %w", err)
		}
		return cfg, nil
	case ChannelSlack:
		if len(raw) == 0 {
			return SlackConfig{}, nil
		}
		var cfg SlackConfig
		if err := jsonstrict.Decode(raw, &cfg); err != nil {
			return nil, fmt.Errorf("decode slack config: %w", err)
		}
		return cfg, nil
	case ChannelTelegram:
		var cfg TelegramConfig
		if err := jsonstrict.Decode(raw, &cfg); err != nil {
			return nil, fmt.Errorf("decode telegram config: %w", err)
		}
		return cfg, nil
	case ChannelSMTP:
		var cfg SMTPConfig
		if err := jsonstrict.Decode(raw, &cfg); err != nil {
			return nil, fmt.Errorf("decode smtp config: %w", err)
		}
		return cfg, nil
	default:
		return nil, fmt.Errorf("unknown channel kind %q", kind)
	}
}

// WebhookSecret is the sealed credential payload of a webhook channel.
type WebhookSecret struct {
	SigningSecret string `json:"signing_secret,omitempty"`
}

// Channel is a configured outbound notification channel.
type Channel struct {
	ID           string
	Name         string
	Kind         ChannelKind
	Enabled      bool
	Config       ChannelConfig
	SecretSealed []byte
	HasSecret    bool
	CreatedAt    int64
	UpdatedAt    int64
}

// ValidateChannelName checks channel display/lookup names.
func ValidateChannelName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return errors.New("channel name must be 1..64 characters")
	}
	if strings.ContainsFunc(name, unicode.IsControl) {
		return errors.New("channel name must not contain control characters")
	}
	return nil
}

// DeliveryState is the durable state of an outbound delivery job.
type DeliveryState string

const (
	DeliveryQueued    DeliveryState = "queued"
	DeliveryLeased    DeliveryState = "leased"
	DeliverySent      DeliveryState = "sent"
	DeliveryFailed    DeliveryState = "failed"
	DeliveryDead      DeliveryState = "dead"
	DeliveryCancelled DeliveryState = "cancelled"
)

// SignalRecord is a persisted row in notify_signals.
type SignalRecord struct {
	ID             string
	Origin         SignalOrigin
	NodeID         string
	Topic          string
	Severity       Severity
	State          SignalState
	Fingerprint    string
	DedupeKey      string
	Subject        string
	Title          Text
	Body           Text
	Labels         map[string]string
	OccurredAt     int64
	ReceivedAt     int64
	ResolvedAt     int64
	RepeatCount    int
	FlapCount      int
	SpokeEpoch     string
	FirstFiredAt   int64
	LastResolvedAt int64
}

// DeliveryRecord is a persisted row in notify_deliveries.
type DeliveryRecord struct {
	ID            string
	ChannelID     string
	SignalID      string
	GroupKey      string
	State         DeliveryState
	Attempt       int
	NextAttemptAt int64
	LeaseToken    string
	LeaseUntil    int64
	LastError     string
	CreatedAt     int64
	UpdatedAt     int64
}

// DeliveryAttempt is one audit row in notify_delivery_attempts.
type DeliveryAttempt struct {
	ID         string
	DeliveryID string
	Attempt    int
	Outcome    string
	StatusCode int
	Error      string
	LatencyMS  int64
	At         int64
}

// DeliveryMessage is the rendered payload handed to a ChannelSender.
type DeliveryMessage struct {
	IdempotencyKey string
	Signal         SignalRecord
	TitleRendered  string
	BodyRendered   string
	Timestamp      int64
}

// DeliveryError wraps a channel send failure with retryability metadata.
type DeliveryError struct {
	StatusCode int
	RetryAfter string
	Permanent  bool
	Err        error
}

func (e *DeliveryError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("delivery failed with status %d", e.StatusCode)
}

func (e *DeliveryError) Unwrap() error { return e.Err }

// PipelineStats summarizes the durable delivery pipeline.
type PipelineStats struct {
	QueueByState   map[DeliveryState]int64
	DeadCount      int64
	ActiveSignals  int64
	ChannelsByKind map[ChannelKind][2]int64 // [total, enabled]
}

// EscalationState is the explicit finite state machine for one-tier escalation.
type EscalationState string

const (
	EscalationNone      EscalationState = "none"
	EscalationArmed     EscalationState = "armed"
	EscalationFired     EscalationState = "fired"
	EscalationCancelled EscalationState = "cancelled"
)

// GroupRecord represents a notification aggregation & escalation group.
type GroupRecord struct {
	GroupKey           string
	WaitUntil          int64
	LastSentAt         int64
	RepeatAfterAt      int64
	EscalateAt         int64
	EscalatedAt        int64
	EscalationState    EscalationState
	EscalateChannelIDs []string
	SignalID           string
	UpdatedAt          int64
}
