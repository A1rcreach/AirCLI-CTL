package notify

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
)

func channelToAPI(ch dn.Channel) api.NotifyChannelInfo {
	info := api.NotifyChannelInfo{
		ID:        ch.ID,
		Name:      ch.Name,
		Kind:      string(ch.Kind),
		Enabled:   ch.Enabled,
		HasSecret: ch.HasSecret,
		CreatedAt: ch.CreatedAt,
		UpdatedAt: ch.UpdatedAt,
	}
	if raw, err := json.Marshal(ch.Config); err == nil {
		info.Config = raw
	}
	switch cfg := ch.Config.(type) {
	case dn.WebhookConfig:
		info.URL = cfg.URL
		info.Locale = cfg.Locale
		info.Headers = cfg.Headers
		info.PayloadTemplate = cfg.PayloadTemplate
	case dn.SlackConfig:
		info.Locale = cfg.Locale
	case dn.TelegramConfig:
		info.Locale = cfg.Locale
	case dn.SMTPConfig:
		info.Locale = cfg.Locale
	}
	return info
}

func (m *Module) sealChannelSecret(kind dn.ChannelKind, channelID string, signingSecret string, secretJSON json.RawMessage) ([]byte, error) {
	raw := strings.TrimSpace(string(secretJSON))
	if kind == dn.ChannelWebhook && raw == "" && signingSecret == "" {
		return nil, nil
	}
	if kind == dn.ChannelSMTP && raw == "" {
		return nil, nil
	}
	if m.Sealer == nil {
		return nil, fault.New(fault.ServiceFailed, "master sealer is unavailable")
	}
	b := port.Binding{
		Table:   "notify_channels",
		Row:     channelID,
		Purpose: "notify-channel-secret",
	}
	switch kind {
	case dn.ChannelWebhook:
		var sec dn.WebhookSecret
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &sec); err != nil {
				return nil, fault.New(fault.Invalid, "invalid webhook secret: %s", err.Error())
			}
		} else {
			sec.SigningSecret = signingSecret
		}
		if sec.SigningSecret == "" {
			return nil, nil
		}
		return port.SealJSON(m.Sealer, b, sec)
	case dn.ChannelSlack:
		var sec dn.SlackSecret
		if raw == "" || json.Unmarshal([]byte(raw), &sec) != nil {
			return nil, fault.New(fault.Invalid, "slack secret JSON with webhook_url is required")
		}
		if err := sec.Validate(); err != nil {
			return nil, fault.New(fault.Invalid, "%s", err.Error())
		}
		return port.SealJSON(m.Sealer, b, sec)
	case dn.ChannelTelegram:
		var sec dn.TelegramSecret
		if raw == "" || json.Unmarshal([]byte(raw), &sec) != nil {
			return nil, fault.New(fault.Invalid, "telegram secret JSON with bot_token is required")
		}
		if err := sec.Validate(); err != nil {
			return nil, fault.New(fault.Invalid, "%s", err.Error())
		}
		return port.SealJSON(m.Sealer, b, sec)
	case dn.ChannelSMTP:
		var sec dn.SMTPSecret
		if err := json.Unmarshal([]byte(raw), &sec); err != nil {
			return nil, fault.New(fault.Invalid, "invalid smtp secret: %s", err.Error())
		}
		if sec.Password == "" {
			return nil, nil
		}
		return port.SealJSON(m.Sealer, b, sec)
	default:
		return nil, fault.New(fault.Invalid, "unsupported channel kind %q", kind)
	}
}

func (m *Module) openChannelSecret(kind dn.ChannelKind, channelID string, sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, nil
	}
	if m.Sealer == nil {
		return nil, fault.New(fault.ServiceFailed, "master sealer is unavailable")
	}
	b := port.Binding{
		Table:   "notify_channels",
		Row:     channelID,
		Purpose: "notify-channel-secret",
	}
	switch kind {
	case dn.ChannelWebhook:
		ws, err := port.OpenJSON[dn.WebhookSecret](m.Sealer, b, sealed)
		if err != nil {
			return nil, err
		}
		return json.Marshal(ws)
	case dn.ChannelSlack:
		ss, err := port.OpenJSON[dn.SlackSecret](m.Sealer, b, sealed)
		if err != nil {
			return nil, err
		}
		return json.Marshal(ss)
	case dn.ChannelTelegram:
		ts, err := port.OpenJSON[dn.TelegramSecret](m.Sealer, b, sealed)
		if err != nil {
			return nil, err
		}
		return json.Marshal(ts)
	case dn.ChannelSMTP:
		es, err := port.OpenJSON[dn.SMTPSecret](m.Sealer, b, sealed)
		if err != nil {
			return nil, err
		}
		return json.Marshal(es)
	default:
		return nil, fault.New(fault.Invalid, "unsupported channel kind %q", kind)
	}
}

func (m *Module) channelCreate(c module.TypedCall[api.NotifyChannelCreateParams]) (any, error) {
	p := c.Params
	name := strings.TrimSpace(p.Name)
	if err := dn.ValidateChannelName(name); err != nil {
		return nil, fault.New(fault.Invalid, "%s", err.Error())
	}
	kind := dn.ChannelKind(strings.TrimSpace(p.Kind))
	if kind == "" {
		kind = dn.ChannelWebhook
	}
	var cfg dn.ChannelConfig
	var err error
	if len(p.Config) > 0 {
		cfg, err = dn.ParseChannelConfig(kind, string(p.Config))
		if err != nil {
			return nil, fault.New(fault.Invalid, "%s", err.Error())
		}
		if err := cfg.Validate(); err != nil {
			return nil, fault.New(fault.Invalid, "%s", err.Error())
		}
	} else {
		switch kind {
		case dn.ChannelWebhook:
			wc := dn.WebhookConfig{
				URL:             strings.TrimSpace(p.URL),
				Locale:          strings.TrimSpace(p.Locale),
				Headers:         p.Headers,
				PayloadTemplate: p.PayloadTemplate,
			}
			if err := wc.Validate(); err != nil {
				return nil, fault.New(fault.Invalid, "%s", err.Error())
			}
			cfg = wc
		case dn.ChannelSlack:
			cfg = dn.SlackConfig{Locale: strings.TrimSpace(p.Locale)}
		default:
			return nil, fault.New(fault.Invalid, "config JSON is required for channel kind %q", kind)
		}
	}

	id := m.newID()
	sealed, err := m.sealChannelSecret(kind, id, p.SigningSecret, p.Secret)
	if err != nil {
		return nil, err
	}
	enabled := !p.Disabled
	now := m.Env.Now().Unix()
	ch := dn.Channel{
		ID:           id,
		Name:         name,
		Kind:         kind,
		Enabled:      enabled,
		Config:       cfg,
		SecretSealed: sealed,
		HasSecret:    len(sealed) > 0,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if _, exists, err := tx.GetChannelByName(name); err != nil {
			return err
		} else if exists {
			return fault.New(fault.Conflict, "channel %q already exists", name)
		}
		return tx.CreateChannel(ch)
	}); err != nil {
		return nil, err
	}
	return channelToAPI(ch), nil
}

func (m *Module) channelList(c module.TypedCall[api.Empty]) (any, error) {
	res := api.NotifyChannelListResult{Channels: []api.NotifyChannelInfo{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		list, err := tx.ListChannels()
		if err != nil {
			return err
		}
		for _, ch := range list {
			res.Channels = append(res.Channels, channelToAPI(ch))
		}
		return nil
	})
	return res, err
}

func (m *Module) channelGet(c module.TypedCall[api.NotifyChannelIDParams]) (any, error) {
	p := c.Params
	if strings.TrimSpace(p.ID) == "" {
		return nil, fault.New(fault.Invalid, "channel id is required")
	}
	var out dn.Channel
	var found bool
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		out, found, err = tx.GetChannel(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !found {
		return nil, fault.New(fault.NotFound, "channel not found")
	}
	return channelToAPI(out), nil
}

func (m *Module) channelUpdate(c module.TypedCall[api.NotifyChannelUpdateParams]) (any, error) {
	p := c.Params
	if strings.TrimSpace(p.ID) == "" {
		return nil, fault.New(fault.Invalid, "channel id is required")
	}
	var cur dn.Channel
	var found bool
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		cur, found, err = tx.GetChannel(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !found {
		return nil, fault.New(fault.NotFound, "channel not found")
	}

	if name := strings.TrimSpace(p.Name); name != "" {
		if err := dn.ValidateChannelName(name); err != nil {
			return nil, fault.New(fault.Invalid, "%s", err.Error())
		}
		cur.Name = name
	}
	switch strings.TrimSpace(p.State) {
	case "":
	case "enabled":
		cur.Enabled = true
	case "disabled":
		cur.Enabled = false
	default:
		return nil, fault.New(fault.Invalid, "state must be enabled or disabled")
	}
	if len(p.Config) > 0 {
		newCfg, err := dn.ParseChannelConfig(cur.Kind, string(p.Config))
		if err != nil {
			return nil, fault.New(fault.Invalid, "%s", err.Error())
		}
		if err := newCfg.Validate(); err != nil {
			return nil, fault.New(fault.Invalid, "%s", err.Error())
		}
		cur.Config = newCfg
	} else {
		switch cfg := cur.Config.(type) {
		case dn.WebhookConfig:
			if strings.TrimSpace(p.URL) != "" {
				cfg.URL = strings.TrimSpace(p.URL)
			}
			if p.Locale != "" {
				cfg.Locale = strings.TrimSpace(p.Locale)
			}
			if p.Headers != nil {
				cfg.Headers = p.Headers
			}
			if p.PayloadTemplate != "" {
				cfg.PayloadTemplate = p.PayloadTemplate
			}
			if err := cfg.Validate(); err != nil {
				return nil, fault.New(fault.Invalid, "%s", err.Error())
			}
			cur.Config = cfg
		}
	}

	// Write-only secret semantics: empty secret preserves existing sealed bytes.
	if p.SigningSecret != "" || len(p.Secret) > 0 {
		sealed, err := m.sealChannelSecret(cur.Kind, cur.ID, p.SigningSecret, p.Secret)
		if err != nil {
			return nil, err
		}
		cur.SecretSealed = sealed
		cur.HasSecret = len(sealed) > 0
	}
	cur.UpdatedAt = m.Env.Now().Unix()

	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if existing, ok, err := tx.GetChannelByName(cur.Name); err != nil {
			return err
		} else if ok && existing.ID != cur.ID {
			return fault.New(fault.Conflict, "channel %q already exists", cur.Name)
		}
		return tx.UpdateChannel(cur)
	}); err != nil {
		return nil, err
	}
	return channelToAPI(cur), nil
}

func (m *Module) channelDelete(c module.TypedCall[api.NotifyChannelIDParams]) (any, error) {
	p := c.Params
	if strings.TrimSpace(p.ID) == "" {
		return nil, fault.New(fault.Invalid, "channel id is required")
	}
	var deleted bool
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		var err error
		deleted, err = tx.DeleteChannel(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !deleted {
		return nil, fault.New(fault.NotFound, "channel not found")
	}
	m.ensureInit()
	m.breaker.Delete(p.ID)
	return api.OpResult{}, nil
}

func (m *Module) channelTest(c module.TypedCall[api.NotifyChannelIDParams]) (any, error) {
	m.ensureInit()
	p := c.Params
	if strings.TrimSpace(p.ID) == "" {
		return nil, fault.New(fault.Invalid, "channel id is required")
	}
	now := m.Env.Now()
	if !m.testLimiter.Allow(p.ID, now) {
		return nil, fault.New(fault.Invalid, "channel test rate limit exceeded; retry shortly")
	}
	var ch dn.Channel
	var found bool
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		ch, found, err = tx.GetChannel(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !found {
		return nil, fault.New(fault.NotFound, "channel not found")
	}
	sender := m.Senders[ch.Kind]
	if sender == nil {
		return nil, fault.New(fault.ServiceFailed, "no sender registered for kind %q", ch.Kind)
	}

	// Open secret and send OUTSIDE any DB transaction.
	secretBytes, err := m.openChannelSecret(ch.Kind, ch.ID, ch.SecretSealed)
	if err != nil {
		return api.NotifyChannelTestResult{OK: false, Error: dn.SafeError(err.Error())}, nil
	}
	msg := dn.DeliveryMessage{
		IdempotencyKey: "test:" + m.newID(),
		TitleRendered:  "AirCreach Test Notification",
		BodyRendered:   "This is a test delivery verifying channel connectivity and signature.",
		Timestamp:      now.Unix(),
		Signal: dn.SignalRecord{
			ID:         "test",
			Origin:     dn.OriginSystem,
			Topic:      "notify.channel.test",
			Severity:   dn.Info,
			State:      dn.StateFiring,
			Subject:    ch.Name,
			OccurredAt: now.Unix(),
			ReceivedAt: now.Unix(),
		},
	}
	start := m.Env.Now()
	sendRes, sendErr := sender.Send(c.Ctx, ch, secretBytes, msg)
	latencyMS := m.Env.Now().Sub(start).Milliseconds()
	if sendErr != nil {
		return api.NotifyChannelTestResult{
			OK:         false,
			StatusCode: sendRes.StatusCode,
			LatencyMS:  latencyMS,
			Error:      dn.SafeError(sendErr.Error()),
		}, nil
	}
	return api.NotifyChannelTestResult{
		OK:         true,
		StatusCode: sendRes.StatusCode,
		LatencyMS:  latencyMS,
	}, nil
}

func (m *Module) pipelineStatus(c module.TypedCall[api.Empty]) (any, error) {
	m.ensureInit()
	var stats dn.PipelineStats
	var channels []dn.Channel
	var lagMax, overflowNodes int64
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		stats, err = tx.PipelineStatus()
		if err == nil {
			channels, err = tx.ListChannels()
		}
		if err == nil {
			lagMax, overflowNodes, err = tx.SpokeMetricsSummary()
		}
		return err
	}); err != nil {
		return nil, err
	}

	res := api.NotifyPipelineStatusResult{
		QueueByState:       map[string]int64{},
		DeadCount:          stats.DeadCount,
		ActiveSignals:      stats.ActiveSignals,
		SpokeLagMax:        lagMax,
		SpokeOverflowNodes: overflowNodes,
	}
	for st, cnt := range stats.QueueByState {
		res.QueueByState[string(st)] = cnt
	}

	openByKind := map[dn.ChannelKind]int64{}
	now := m.Env.Now()
	for _, ch := range channels {
		if m.breaker.State(ch.ID, now) == resilience.StateOpen {
			openByKind[ch.Kind]++
		}
	}
	kinds := make([]string, 0, len(stats.ChannelsByKind))
	for k := range stats.ChannelsByKind {
		kinds = append(kinds, string(k))
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		ck := dn.ChannelKind(k)
		pair := stats.ChannelsByKind[ck]
		res.Kinds = append(res.Kinds, api.NotifyKindSummary{
			Kind:         k,
			Total:        pair[0],
			Enabled:      pair[1],
			OpenCircuits: openByKind[ck],
		})
	}
	return res, nil
}
