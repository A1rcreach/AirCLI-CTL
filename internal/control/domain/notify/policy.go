package notify

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/matcher"
)

// MaxDLQBatchSize caps batch replay and discard operations.
const MaxDLQBatchSize = 100

// Route matches alert labels to one or more channels with grouping and optional
// one-tier escalation parameters.
type Route struct {
	ID                 string
	Name               string
	Priority           int
	Enabled            bool
	Matchers           []matcher.Spec
	ChannelIDs         []string
	ContinueChain      bool
	GroupBy            []string
	GroupWaitSec       int
	RepeatIntervalSec  int
	EscalateAfterSec   int
	EscalateChannelIDs []string
	CreatedAt          int64
	UpdatedAt          int64
}

// Validate checks a Route's syntax, matcher compilation, and duration bounds.
func (r Route) Validate() error {
	if err := ValidateChannelName(r.Name); err != nil {
		return fmt.Errorf("route name: %w", err)
	}
	if _, err := matcher.CompileAll(r.Matchers); err != nil {
		return err
	}
	if len(r.ChannelIDs) == 0 {
		return errors.New("route requires at least one channel_id")
	}
	if r.GroupWaitSec < 0 || r.GroupWaitSec > 3600 {
		return errors.New("group_wait_sec must be 0..3600")
	}
	if r.RepeatIntervalSec < 0 || r.RepeatIntervalSec > 86400*7 {
		return errors.New("repeat_interval_sec must be 0..604800")
	}
	if r.EscalateAfterSec < 0 || r.EscalateAfterSec > 86400*7 {
		return errors.New("escalate_after_sec must be 0..604800")
	}
	if r.EscalateAfterSec > 0 && len(r.EscalateChannelIDs) == 0 {
		return errors.New("escalate_after_sec > 0 requires escalate_channel_ids")
	}
	if len(r.EscalateChannelIDs) > 0 && r.EscalateAfterSec <= 0 {
		return errors.New("escalate_channel_ids requires escalate_after_sec > 0")
	}
	return nil
}

// Silence suppresses deliveries matching Matchers within [StartsAt, EndsAt).
type Silence struct {
	ID        string
	Matchers  []matcher.Spec
	StartsAt  int64
	EndsAt    int64
	Comment   string
	CreatedBy string
	CreatedAt int64
	UpdatedAt int64
}

// Validate checks a Silence's matchers and time window.
func (s Silence) Validate() error {
	if len(s.Matchers) == 0 {
		return errors.New("silence requires at least one matcher")
	}
	if _, err := matcher.CompileAll(s.Matchers); err != nil {
		return err
	}
	if s.EndsAt <= s.StartsAt {
		return errors.New("silence ends_at must be after starts_at")
	}
	return nil
}

// InhibitRule suppresses target alerts when a matching active source alert shares EqualLabels.
type InhibitRule struct {
	ID             string
	Name           string
	Enabled        bool
	SourceMatchers []matcher.Spec
	TargetMatchers []matcher.Spec
	EqualLabels    []string
	CreatedAt      int64
	UpdatedAt      int64
}

// Validate checks an InhibitRule's name and matcher compilation.
func (r InhibitRule) Validate() error {
	if err := ValidateChannelName(r.Name); err != nil {
		return fmt.Errorf("inhibit rule name: %w", err)
	}
	if len(r.SourceMatchers) == 0 || len(r.TargetMatchers) == 0 {
		return errors.New("inhibit rule requires both source_matchers and target_matchers")
	}
	if _, err := matcher.CompileAll(r.SourceMatchers); err != nil {
		return fmt.Errorf("source_matchers: %w", err)
	}
	if _, err := matcher.CompileAll(r.TargetMatchers); err != nil {
		return fmt.Errorf("target_matchers: %w", err)
	}
	return nil
}

// ActiveSource is a live firing signal considered as a potential inhibition source.
type ActiveSource struct {
	Fingerprint string
	Labels      matcher.Labels
}

type compiledSilence struct {
	raw      Silence
	matchers []matcher.Matcher
}

type compiledInhibit struct {
	raw     InhibitRule
	sources []matcher.Matcher
	targets []matcher.Matcher
}

// PolicySet is a pure, precompiled, immutable snapshot of routes, silences, and
// inhibit rules ready for deterministic evaluation.
type PolicySet struct {
	routeRules []matcher.Rule[Route]
	silences   []compiledSilence
	inhibits   []compiledInhibit
}

// CompilePolicySet compiles enabled routes (sorted by priority ASC, id ASC),
// silences, and enabled inhibit rules into a PolicySet.
func CompilePolicySet(routes []Route, silences []Silence, inhibits []InhibitRule) (*PolicySet, error) {
	sortedRoutes := make([]Route, 0, len(routes))
	for _, r := range routes {
		if r.Enabled {
			sortedRoutes = append(sortedRoutes, r)
		}
	}
	sort.Slice(sortedRoutes, func(i, j int) bool {
		if sortedRoutes[i].Priority != sortedRoutes[j].Priority {
			return sortedRoutes[i].Priority < sortedRoutes[j].Priority
		}
		return sortedRoutes[i].ID < sortedRoutes[j].ID
	})

	routeRules := make([]matcher.Rule[Route], 0, len(sortedRoutes))
	for _, r := range sortedRoutes {
		ms, err := matcher.CompileAll(r.Matchers)
		if err != nil {
			return nil, fmt.Errorf("route %s: %w", r.ID, err)
		}
		routeRules = append(routeRules, matcher.Rule[Route]{
			Matchers: ms,
			Value:    r,
		})
	}

	cs := make([]compiledSilence, 0, len(silences))
	for _, s := range silences {
		ms, err := matcher.CompileAll(s.Matchers)
		if err != nil {
			return nil, fmt.Errorf("silence %s: %w", s.ID, err)
		}
		cs = append(cs, compiledSilence{raw: s, matchers: ms})
	}

	ci := make([]compiledInhibit, 0, len(inhibits))
	for _, inh := range inhibits {
		if !inh.Enabled {
			continue
		}
		sm, err := matcher.CompileAll(inh.SourceMatchers)
		if err != nil {
			return nil, fmt.Errorf("inhibit %s source: %w", inh.ID, err)
		}
		tm, err := matcher.CompileAll(inh.TargetMatchers)
		if err != nil {
			return nil, fmt.Errorf("inhibit %s target: %w", inh.ID, err)
		}
		ci = append(ci, compiledInhibit{raw: inh, sources: sm, targets: tm})
	}

	return &PolicySet{
		routeRules: routeRules,
		silences:   cs,
		inhibits:   ci,
	}, nil
}

// PolicyDecision is the deterministic trace produced by PolicySet.Evaluate.
type PolicyDecision struct {
	MatchedRouteIDs    []string
	ChannelIDs         []string
	GroupKey           string
	GroupWaitSec       int
	RepeatIntervalSec  int
	EscalateAfterSec   int
	EscalateChannelIDs []string
	Silenced           bool
	SilenceID          string
	Inhibited          bool
	InhibitRuleID      string
	InhibitSourceFP    string
}

// EvaluateRoutes resolves matching routes in priority order, honoring ContinueChain.
// When no route matches, MatchedRouteIDs and ChannelIDs are empty (no silent fan-out).
func (p *PolicySet) EvaluateRoutes(labels matcher.Labels) []Route {
	allMatches := matcher.Evaluate(p.routeRules, labels, matcher.AllMatch)
	if len(allMatches) == 0 {
		return nil
	}
	var out []Route
	for _, r := range allMatches {
		out = append(out, r)
		if !r.ContinueChain {
			break
		}
	}
	return out
}

// IsSilenced reports whether labels fall inside an active silence window [starts_at, ends_at).
func (p *PolicySet) IsSilenced(labels matcher.Labels, now int64) (string, bool) {
	for _, s := range p.silences {
		if now < s.raw.StartsAt || now >= s.raw.EndsAt {
			continue
		}
		if matcher.MatchesAll(s.matchers, labels) {
			return s.raw.ID, true
		}
	}
	return "", false
}

// IsInhibited reports whether a target alert is suppressed by any active firing source.
func (p *PolicySet) IsInhibited(targetFP string, targetLabels matcher.Labels, sources []ActiveSource) (ruleID, sourceFP string, inhibited bool) {
	for _, inh := range p.inhibits {
		if !matcher.MatchesAll(inh.targets, targetLabels) {
			continue
		}
		for _, src := range sources {
			if targetFP != "" && src.Fingerprint == targetFP {
				continue // a signal never inhibits itself
			}
			if !matcher.MatchesAll(inh.sources, src.Labels) {
				continue
			}
			if equalLabelsMatch(inh.raw.EqualLabels, src.Labels, targetLabels) {
				return inh.raw.ID, src.Fingerprint, true
			}
		}
	}
	return "", "", false
}

func equalLabelsMatch(keys []string, src, dst matcher.Labels) bool {
	for _, k := range keys {
		sv, sok := src[k]
		dv, dok := dst[k]
		if !sok || !dok || sv != dv {
			return false
		}
	}
	return true
}

// ComputeGroupKey builds a stable group key from groupBy labels (falling back to fallbackFP).
func ComputeGroupKey(groupBy []string, labels matcher.Labels, fallbackFP string) string {
	if len(groupBy) == 0 {
		return fallbackFP
	}
	keys := slices.Clone(groupBy)
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+labels[k])
	}
	return strings.Join(parts, ",")
}

// Evaluate produces the full routing, silence, inhibition, grouping, and escalation decision.
func (p *PolicySet) Evaluate(targetFP string, labels matcher.Labels, sources []ActiveSource, now int64) PolicyDecision {
	dec := PolicyDecision{
		MatchedRouteIDs:    []string{},
		ChannelIDs:         []string{},
		EscalateChannelIDs: []string{},
	}
	matched := p.EvaluateRoutes(labels)
	seenCh := map[string]bool{}
	seenEsc := map[string]bool{}

	for i, r := range matched {
		dec.MatchedRouteIDs = append(dec.MatchedRouteIDs, r.ID)
		for _, chID := range r.ChannelIDs {
			if !seenCh[chID] {
				seenCh[chID] = true
				dec.ChannelIDs = append(dec.ChannelIDs, chID)
			}
		}
		if i == 0 {
			dec.GroupKey = ComputeGroupKey(r.GroupBy, labels, targetFP)
			dec.GroupWaitSec = r.GroupWaitSec
			dec.RepeatIntervalSec = r.RepeatIntervalSec
		}
		if r.EscalateAfterSec > 0 && len(r.EscalateChannelIDs) > 0 {
			if dec.EscalateAfterSec == 0 || r.EscalateAfterSec < dec.EscalateAfterSec {
				dec.EscalateAfterSec = r.EscalateAfterSec
			}
			for _, ech := range r.EscalateChannelIDs {
				if !seenEsc[ech] {
					seenEsc[ech] = true
					dec.EscalateChannelIDs = append(dec.EscalateChannelIDs, ech)
				}
			}
		}
	}
	if dec.GroupKey == "" {
		dec.GroupKey = targetFP
	}
	if sid, ok := p.IsSilenced(labels, now); ok {
		dec.Silenced = true
		dec.SilenceID = sid
	}
	if rid, sfp, ok := p.IsInhibited(targetFP, labels, sources); ok {
		dec.Inhibited = true
		dec.InhibitRuleID = rid
		dec.InhibitSourceFP = sfp
	}
	return dec
}
