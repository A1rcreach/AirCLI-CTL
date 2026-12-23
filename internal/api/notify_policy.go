package api

// NotifyMatcherSpec is the wire representation of a label matcher predicate.
type NotifyMatcherSpec struct {
	Name    string `json:"name"`
	Op      string `json:"op"` // = | != | =~ | !~
	Pattern string `json:"pattern"`
}

// ---- Routes ----

type NotifyRouteInfo struct {
	ID                 string              `json:"id"`
	Name               string              `json:"name"`
	Priority           int                 `json:"priority"`
	Enabled            bool                `json:"enabled"`
	Matchers           []NotifyMatcherSpec `json:"matchers"`
	ChannelIDs         []string            `json:"channel_ids"`
	ContinueChain      bool                `json:"continue_chain"`
	GroupBy            []string            `json:"group_by,omitempty"`
	GroupWaitSec       int                 `json:"group_wait_sec"`
	RepeatIntervalSec  int                 `json:"repeat_interval_sec"`
	EscalateAfterSec   int                 `json:"escalate_after_sec,omitempty"`
	EscalateChannelIDs []string            `json:"escalate_channel_ids,omitempty"`
	CreatedAt          int64               `json:"created_at"`
	UpdatedAt          int64               `json:"updated_at"`
}

type NotifyRouteCreateParams struct {
	Name               string              `json:"name"`
	Priority           int                 `json:"priority"`
	Enabled            *bool               `json:"enabled,omitempty"`
	Matchers           []NotifyMatcherSpec `json:"matchers"`
	ChannelIDs         []string            `json:"channel_ids"`
	ContinueChain      bool                `json:"continue_chain,omitempty"`
	GroupBy            []string            `json:"group_by,omitempty"`
	GroupWaitSec       int                 `json:"group_wait_sec,omitempty"`
	RepeatIntervalSec  int                 `json:"repeat_interval_sec,omitempty"`
	EscalateAfterSec   int                 `json:"escalate_after_sec,omitempty"`
	EscalateChannelIDs []string            `json:"escalate_channel_ids,omitempty"`
}

type NotifyRouteUpdateParams struct {
	ID                 string               `json:"id"`
	Name               *string              `json:"name,omitempty"`
	Priority           *int                 `json:"priority,omitempty"`
	Enabled            *bool                `json:"enabled,omitempty"`
	Matchers           *[]NotifyMatcherSpec `json:"matchers,omitempty"`
	ChannelIDs         *[]string            `json:"channel_ids,omitempty"`
	ContinueChain      *bool                `json:"continue_chain,omitempty"`
	GroupBy            *[]string            `json:"group_by,omitempty"`
	GroupWaitSec       *int                 `json:"group_wait_sec,omitempty"`
	RepeatIntervalSec  *int                 `json:"repeat_interval_sec,omitempty"`
	EscalateAfterSec   *int                 `json:"escalate_after_sec,omitempty"`
	EscalateChannelIDs *[]string            `json:"escalate_channel_ids,omitempty"`
}

type NotifyRouteIDParams struct {
	ID string `json:"id"`
}

type NotifyRouteListResult struct {
	Routes []NotifyRouteInfo `json:"routes"`
}

type NotifyRoutePreviewParams struct {
	Labels      map[string]string `json:"labels"`
	Fingerprint string            `json:"fingerprint,omitempty"`
}

type NotifyRoutePreviewResult struct {
	MatchedRouteIDs    []string `json:"matched_route_ids"`
	ChannelIDs         []string `json:"channel_ids"`
	GroupKey           string   `json:"group_key"`
	GroupWaitSec       int      `json:"group_wait_sec"`
	RepeatIntervalSec  int      `json:"repeat_interval_sec"`
	Silenced           bool     `json:"silenced"`
	SilenceID          string   `json:"silence_id,omitempty"`
	Inhibited          bool     `json:"inhibited"`
	InhibitRuleID      string   `json:"inhibit_rule_id,omitempty"`
	InhibitSourceFP    string   `json:"inhibit_source_fp,omitempty"`
	EscalateAfterSec   int      `json:"escalate_after_sec,omitempty"`
	EscalateChannelIDs []string `json:"escalate_channel_ids,omitempty"`
}

// ---- Silences ----

type NotifySilenceInfo struct {
	ID        string              `json:"id"`
	Matchers  []NotifyMatcherSpec `json:"matchers"`
	StartsAt  int64               `json:"starts_at"`
	EndsAt    int64               `json:"ends_at"`
	Comment   string              `json:"comment,omitempty"`
	CreatedBy string              `json:"created_by"`
	CreatedAt int64               `json:"created_at"`
	UpdatedAt int64               `json:"updated_at"`
}

type NotifySilenceCreateParams struct {
	Matchers []NotifyMatcherSpec `json:"matchers"`
	StartsAt int64               `json:"starts_at,omitempty"`
	EndsAt   int64               `json:"ends_at"`
	Comment  string              `json:"comment,omitempty"`
}

type NotifySilenceUpdateParams struct {
	ID       string               `json:"id"`
	Matchers *[]NotifyMatcherSpec `json:"matchers,omitempty"`
	StartsAt *int64               `json:"starts_at,omitempty"`
	EndsAt   *int64               `json:"ends_at,omitempty"`
	Comment  *string              `json:"comment,omitempty"`
}

type NotifySilenceIDParams struct {
	ID string `json:"id"`
}

type NotifySilenceListResult struct {
	Silences []NotifySilenceInfo `json:"silences"`
}

// ---- Inhibit Rules ----

type NotifyInhibitInfo struct {
	ID             string              `json:"id"`
	Name           string              `json:"name"`
	Enabled        bool                `json:"enabled"`
	SourceMatchers []NotifyMatcherSpec `json:"source_matchers"`
	TargetMatchers []NotifyMatcherSpec `json:"target_matchers"`
	EqualLabels    []string            `json:"equal_labels,omitempty"`
	CreatedAt      int64               `json:"created_at"`
	UpdatedAt      int64               `json:"updated_at"`
}

type NotifyInhibitCreateParams struct {
	Name           string              `json:"name"`
	Enabled        *bool               `json:"enabled,omitempty"`
	SourceMatchers []NotifyMatcherSpec `json:"source_matchers"`
	TargetMatchers []NotifyMatcherSpec `json:"target_matchers"`
	EqualLabels    []string            `json:"equal_labels,omitempty"`
}

type NotifyInhibitUpdateParams struct {
	ID             string               `json:"id"`
	Name           *string              `json:"name,omitempty"`
	Enabled        *bool                `json:"enabled,omitempty"`
	SourceMatchers *[]NotifyMatcherSpec `json:"source_matchers,omitempty"`
	TargetMatchers *[]NotifyMatcherSpec `json:"target_matchers,omitempty"`
	EqualLabels    *[]string            `json:"equal_labels,omitempty"`
}

type NotifyInhibitIDParams struct {
	ID string `json:"id"`
}

type NotifyInhibitListResult struct {
	Rules []NotifyInhibitInfo `json:"rules"`
}

// ---- DLQ & Delivery Inspection ----

type NotifyDeliveryInfo struct {
	ID            string `json:"id"`
	ChannelID     string `json:"channel_id"`
	SignalID      string `json:"signal_id"`
	GroupKey      string `json:"group_key"`
	State         string `json:"state"`
	Attempt       int    `json:"attempt"`
	NextAttemptAt int64  `json:"next_attempt_at"`
	LastError     string `json:"last_error,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	UpdatedAt     int64  `json:"updated_at"`
}

type NotifyDeliveryAttemptInfo struct {
	ID         string `json:"id"`
	DeliveryID string `json:"delivery_id"`
	Attempt    int    `json:"attempt"`
	Outcome    string `json:"outcome"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
	LatencyMS  int64  `json:"latency_ms"`
	At         int64  `json:"at"`
}

type NotifyDeliveryListParams struct {
	State     string `json:"state,omitempty"`
	ChannelID string `json:"channel_id,omitempty"`
	GroupKey  string `json:"group_key,omitempty"`
	Topic     string `json:"topic,omitempty"`
	// Cursor is an opaque composite cursor ("<created_at>:<id>") ordered by (created_at DESC, id DESC).
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type NotifyDeliveryListResult struct {
	Deliveries []NotifyDeliveryInfo `json:"deliveries"`
	NextCursor string               `json:"next_cursor,omitempty"`
}

type NotifyDeliveryIDParams struct {
	ID string `json:"id"`
}

type NotifyDeliveryGetResult struct {
	Delivery NotifyDeliveryInfo          `json:"delivery"`
	Attempts []NotifyDeliveryAttemptInfo `json:"attempts"`
}

type NotifyDeliveryBatchParams struct {
	IDs    []string `json:"ids"`
	Reason string   `json:"reason,omitempty"`
}

type NotifyDeliveryBatchOutcome struct {
	ID     string `json:"id"`
	Status string `json:"status"` // replayed | discarded | skipped | error
	Reason string `json:"reason,omitempty"`
}

type NotifyDeliveryBatchResult struct {
	Outcomes []NotifyDeliveryBatchOutcome `json:"outcomes"`
}
