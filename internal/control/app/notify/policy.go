package notify

import (
	"maps"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/matcher"
)

func specsFromAPI(in []api.NotifyMatcherSpec) []matcher.Spec {
	out := make([]matcher.Spec, 0, len(in))
	for _, s := range in {
		out = append(out, matcher.Spec{Name: s.Name, Op: matcher.Op(s.Op), Value: s.Pattern})
	}
	return out
}

func specsToAPI(in []matcher.Spec) []api.NotifyMatcherSpec {
	out := make([]api.NotifyMatcherSpec, 0, len(in))
	for _, s := range in {
		out = append(out, api.NotifyMatcherSpec{Name: s.Name, Op: string(s.Op), Pattern: s.Value})
	}
	return out
}

func routeToAPI(r dn.Route) api.NotifyRouteInfo {
	return api.NotifyRouteInfo{
		ID:                 r.ID,
		Name:               r.Name,
		Priority:           r.Priority,
		Enabled:            r.Enabled,
		Matchers:           specsToAPI(r.Matchers),
		ChannelIDs:         r.ChannelIDs,
		ContinueChain:      r.ContinueChain,
		GroupBy:            r.GroupBy,
		GroupWaitSec:       r.GroupWaitSec,
		RepeatIntervalSec:  r.RepeatIntervalSec,
		EscalateAfterSec:   r.EscalateAfterSec,
		EscalateChannelIDs: r.EscalateChannelIDs,
		CreatedAt:          r.CreatedAt,
		UpdatedAt:          r.UpdatedAt,
	}
}

func silenceToAPI(s dn.Silence) api.NotifySilenceInfo {
	return api.NotifySilenceInfo{
		ID:        s.ID,
		Matchers:  specsToAPI(s.Matchers),
		StartsAt:  s.StartsAt,
		EndsAt:    s.EndsAt,
		Comment:   s.Comment,
		CreatedBy: s.CreatedBy,
		CreatedAt: s.CreatedAt,
		UpdatedAt: s.UpdatedAt,
	}
}

func inhibitToAPI(r dn.InhibitRule) api.NotifyInhibitInfo {
	return api.NotifyInhibitInfo{
		ID:             r.ID,
		Name:           r.Name,
		Enabled:        r.Enabled,
		SourceMatchers: specsToAPI(r.SourceMatchers),
		TargetMatchers: specsToAPI(r.TargetMatchers),
		EqualLabels:    r.EqualLabels,
		CreatedAt:      r.CreatedAt,
		UpdatedAt:      r.UpdatedAt,
	}
}

func loadPolicySet(tx Repo) (*dn.PolicySet, []dn.ActiveSource, error) {
	routes, err := tx.ListRoutes()
	if err != nil {
		return nil, nil, err
	}
	silences, err := tx.ListSilences()
	if err != nil {
		return nil, nil, err
	}
	inhibits, err := tx.ListInhibitRules()
	if err != nil {
		return nil, nil, err
	}
	ps, err := dn.CompilePolicySet(routes, silences, inhibits)
	if err != nil {
		return nil, nil, err
	}
	activeSigs, err := tx.ListActiveSignals()
	if err != nil {
		return nil, nil, err
	}
	sources := make([]dn.ActiveSource, 0, len(activeSigs))
	for _, s := range activeSigs {
		sources = append(sources, dn.ActiveSource{
			Fingerprint: s.Fingerprint,
			Labels:      signalLabels(s),
		})
	}
	return ps, sources, nil
}

func signalLabels(s dn.SignalRecord) matcher.Labels {
	l := matcher.Labels{}
	maps.Copy(l, s.Labels)
	if s.Topic != "" {
		l["topic"] = s.Topic
	}
	if s.Severity != "" {
		l["severity"] = string(s.Severity)
	}
	if s.NodeID != "" {
		l["node_id"] = s.NodeID
	}
	if s.Origin != "" {
		l["origin"] = string(s.Origin)
	}
	if s.Subject != "" {
		l["subject"] = s.Subject
	}
	return l
}

func verifyChannelsExist(tx Repo, ids []string) error {
	for _, id := range ids {
		if _, ok, err := tx.GetChannel(id); err != nil {
			return err
		} else if !ok {
			return fault.New(fault.NotFound, "channel %q not found", id)
		}
	}
	return nil
}

// ---- Route CRUD & Preview ----

func (m *Module) routeCreate(c module.TypedCall[api.NotifyRouteCreateParams]) (any, error) {
	p := c.Params
	now := m.Env.Now().Unix()
	enabled := true
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	r := dn.Route{
		ID:                 m.newID(),
		Name:               strings.TrimSpace(p.Name),
		Priority:           p.Priority,
		Enabled:            enabled,
		Matchers:           specsFromAPI(p.Matchers),
		ChannelIDs:         p.ChannelIDs,
		ContinueChain:      p.ContinueChain,
		GroupBy:            p.GroupBy,
		GroupWaitSec:       p.GroupWaitSec,
		RepeatIntervalSec:  p.RepeatIntervalSec,
		EscalateAfterSec:   p.EscalateAfterSec,
		EscalateChannelIDs: p.EscalateChannelIDs,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
	if err := r.Validate(); err != nil {
		return nil, fault.New(fault.Invalid, "%s", err.Error())
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if err := verifyChannelsExist(tx, r.ChannelIDs); err != nil {
			return err
		}
		if err := verifyChannelsExist(tx, r.EscalateChannelIDs); err != nil {
			return err
		}
		return tx.CreateRoute(r)
	}); err != nil {
		return nil, err
	}
	return routeToAPI(r), nil
}

func (m *Module) routeList(c module.TypedCall[api.Empty]) (any, error) {
	var routes []dn.Route
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		routes, err = tx.ListRoutes()
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.NotifyRouteInfo, 0, len(routes))
	for _, r := range routes {
		out = append(out, routeToAPI(r))
	}
	return api.NotifyRouteListResult{Routes: out}, nil
}

func (m *Module) routeGet(c module.TypedCall[api.NotifyRouteIDParams]) (any, error) {
	p := c.Params
	var r dn.Route
	var ok bool
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		r, ok, err = tx.GetRoute(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "route %q not found", p.ID)
	}
	return routeToAPI(r), nil
}

func (m *Module) routeUpdate(c module.TypedCall[api.NotifyRouteUpdateParams]) (any, error) {
	p := c.Params
	var updated dn.Route
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		r, ok, err := tx.GetRoute(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "route %q not found", p.ID)
		}
		if p.Name != nil {
			r.Name = strings.TrimSpace(*p.Name)
		}
		if p.Priority != nil {
			r.Priority = *p.Priority
		}
		if p.Enabled != nil {
			r.Enabled = *p.Enabled
		}
		if p.Matchers != nil {
			r.Matchers = specsFromAPI(*p.Matchers)
		}
		if p.ChannelIDs != nil {
			r.ChannelIDs = *p.ChannelIDs
		}
		if p.ContinueChain != nil {
			r.ContinueChain = *p.ContinueChain
		}
		if p.GroupBy != nil {
			r.GroupBy = *p.GroupBy
		}
		if p.GroupWaitSec != nil {
			r.GroupWaitSec = *p.GroupWaitSec
		}
		if p.RepeatIntervalSec != nil {
			r.RepeatIntervalSec = *p.RepeatIntervalSec
		}
		if p.EscalateAfterSec != nil {
			r.EscalateAfterSec = *p.EscalateAfterSec
		}
		if p.EscalateChannelIDs != nil {
			r.EscalateChannelIDs = *p.EscalateChannelIDs
		}
		r.UpdatedAt = m.Env.Now().Unix()
		if err := r.Validate(); err != nil {
			return fault.New(fault.Invalid, "%s", err.Error())
		}
		if err := verifyChannelsExist(tx, r.ChannelIDs); err != nil {
			return err
		}
		if err := verifyChannelsExist(tx, r.EscalateChannelIDs); err != nil {
			return err
		}
		if err := tx.UpdateRoute(r); err != nil {
			return err
		}
		updated = r
		return nil
	}); err != nil {
		return nil, err
	}
	return routeToAPI(updated), nil
}

func (m *Module) routeDelete(c module.TypedCall[api.NotifyRouteIDParams]) (any, error) {
	p := c.Params
	var deleted bool
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		var err error
		deleted, err = tx.DeleteRoute(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !deleted {
		return nil, fault.New(fault.NotFound, "route %q not found", p.ID)
	}
	return api.OpResult{}, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (m *Module) routePreview(c module.TypedCall[api.NotifyRoutePreviewParams]) (any, error) {
	p := c.Params
	now := m.Env.Now().Unix()
	var dec dn.PolicyDecision
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		ps, sources, err := loadPolicySet(tx)
		if err != nil {
			return err
		}
		dec = ps.Evaluate(p.Fingerprint, matcher.Labels(p.Labels), sources, now)
		return nil
	}); err != nil {
		return nil, err
	}
	return api.NotifyRoutePreviewResult{
		MatchedRouteIDs:    nonNilStrings(dec.MatchedRouteIDs),
		ChannelIDs:         nonNilStrings(dec.ChannelIDs),
		GroupKey:           dec.GroupKey,
		GroupWaitSec:       dec.GroupWaitSec,
		RepeatIntervalSec:  dec.RepeatIntervalSec,
		Silenced:           dec.Silenced,
		SilenceID:          dec.SilenceID,
		Inhibited:          dec.Inhibited,
		InhibitRuleID:      dec.InhibitRuleID,
		InhibitSourceFP:    dec.InhibitSourceFP,
		EscalateAfterSec:   dec.EscalateAfterSec,
		EscalateChannelIDs: nonNilStrings(dec.EscalateChannelIDs),
	}, nil
}

// ---- Silence CRUD ----

func (m *Module) silenceCreate(c module.TypedCall[api.NotifySilenceCreateParams]) (any, error) {
	p := c.Params
	now := m.Env.Now().Unix()
	starts := p.StartsAt
	if starts <= 0 {
		starts = now
	}
	s := dn.Silence{
		ID:        m.newID(),
		Matchers:  specsFromAPI(p.Matchers),
		StartsAt:  starts,
		EndsAt:    p.EndsAt,
		Comment:   strings.TrimSpace(p.Comment),
		CreatedBy: c.Caller.User,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.Validate(); err != nil {
		return nil, fault.New(fault.Invalid, "%s", err.Error())
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		return tx.CreateSilence(s)
	}); err != nil {
		return nil, err
	}
	return silenceToAPI(s), nil
}

func (m *Module) silenceList(c module.TypedCall[api.Empty]) (any, error) {
	var list []dn.Silence
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		list, err = tx.ListSilences()
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.NotifySilenceInfo, 0, len(list))
	for _, s := range list {
		out = append(out, silenceToAPI(s))
	}
	return api.NotifySilenceListResult{Silences: out}, nil
}

func (m *Module) silenceGet(c module.TypedCall[api.NotifySilenceIDParams]) (any, error) {
	p := c.Params
	var s dn.Silence
	var ok bool
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		s, ok, err = tx.GetSilence(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "silence %q not found", p.ID)
	}
	return silenceToAPI(s), nil
}

func (m *Module) silenceUpdate(c module.TypedCall[api.NotifySilenceUpdateParams]) (any, error) {
	p := c.Params
	var updated dn.Silence
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		s, ok, err := tx.GetSilence(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "silence %q not found", p.ID)
		}
		if p.Matchers != nil {
			s.Matchers = specsFromAPI(*p.Matchers)
		}
		if p.StartsAt != nil {
			s.StartsAt = *p.StartsAt
		}
		if p.EndsAt != nil {
			s.EndsAt = *p.EndsAt
		}
		if p.Comment != nil {
			s.Comment = strings.TrimSpace(*p.Comment)
		}
		s.UpdatedAt = m.Env.Now().Unix()
		if err := s.Validate(); err != nil {
			return fault.New(fault.Invalid, "%s", err.Error())
		}
		if err := tx.UpdateSilence(s); err != nil {
			return err
		}
		updated = s
		return nil
	}); err != nil {
		return nil, err
	}
	return silenceToAPI(updated), nil
}

func (m *Module) silenceDelete(c module.TypedCall[api.NotifySilenceIDParams]) (any, error) {
	p := c.Params
	var deleted bool
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		var err error
		deleted, err = tx.DeleteSilence(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !deleted {
		return nil, fault.New(fault.NotFound, "silence %q not found", p.ID)
	}
	return api.OpResult{}, nil
}

// ---- Inhibit Rule CRUD ----

func (m *Module) inhibitCreate(c module.TypedCall[api.NotifyInhibitCreateParams]) (any, error) {
	p := c.Params
	now := m.Env.Now().Unix()
	enabled := true
	if p.Enabled != nil {
		enabled = *p.Enabled
	}
	r := dn.InhibitRule{
		ID:             m.newID(),
		Name:           strings.TrimSpace(p.Name),
		Enabled:        enabled,
		SourceMatchers: specsFromAPI(p.SourceMatchers),
		TargetMatchers: specsFromAPI(p.TargetMatchers),
		EqualLabels:    p.EqualLabels,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := r.Validate(); err != nil {
		return nil, fault.New(fault.Invalid, "%s", err.Error())
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		return tx.CreateInhibitRule(r)
	}); err != nil {
		return nil, err
	}
	return inhibitToAPI(r), nil
}

func (m *Module) inhibitList(c module.TypedCall[api.Empty]) (any, error) {
	var list []dn.InhibitRule
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		list, err = tx.ListInhibitRules()
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.NotifyInhibitInfo, 0, len(list))
	for _, r := range list {
		out = append(out, inhibitToAPI(r))
	}
	return api.NotifyInhibitListResult{Rules: out}, nil
}

func (m *Module) inhibitGet(c module.TypedCall[api.NotifyInhibitIDParams]) (any, error) {
	p := c.Params
	var r dn.InhibitRule
	var ok bool
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		var err error
		r, ok, err = tx.GetInhibitRule(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !ok {
		return nil, fault.New(fault.NotFound, "inhibit rule %q not found", p.ID)
	}
	return inhibitToAPI(r), nil
}

func (m *Module) inhibitUpdate(c module.TypedCall[api.NotifyInhibitUpdateParams]) (any, error) {
	p := c.Params
	var updated dn.InhibitRule
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		r, ok, err := tx.GetInhibitRule(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "inhibit rule %q not found", p.ID)
		}
		if p.Name != nil {
			r.Name = strings.TrimSpace(*p.Name)
		}
		if p.Enabled != nil {
			r.Enabled = *p.Enabled
		}
		if p.SourceMatchers != nil {
			r.SourceMatchers = specsFromAPI(*p.SourceMatchers)
		}
		if p.TargetMatchers != nil {
			r.TargetMatchers = specsFromAPI(*p.TargetMatchers)
		}
		if p.EqualLabels != nil {
			r.EqualLabels = *p.EqualLabels
		}
		r.UpdatedAt = m.Env.Now().Unix()
		if err := r.Validate(); err != nil {
			return fault.New(fault.Invalid, "%s", err.Error())
		}
		if err := tx.UpdateInhibitRule(r); err != nil {
			return err
		}
		updated = r
		return nil
	}); err != nil {
		return nil, err
	}
	return inhibitToAPI(updated), nil
}

func (m *Module) inhibitDelete(c module.TypedCall[api.NotifyInhibitIDParams]) (any, error) {
	p := c.Params
	var deleted bool
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		var err error
		deleted, err = tx.DeleteInhibitRule(p.ID)
		return err
	}); err != nil {
		return nil, err
	}
	if !deleted {
		return nil, fault.New(fault.NotFound, "inhibit rule %q not found", p.ID)
	}
	return api.OpResult{}, nil
}

// routeAndEnqueueLocked evaluates PolicySet for rec inside a Store.Write tx,
// creates/updates its group, arms one-tier escalation when configured, and
// enqueues outbound deliveries for matched enabled channels.
func (m *Module) routeAndEnqueueLocked(tx Repo, rec dn.SignalRecord, defaultGroupKey string, now int64) ([]string, error) {
	ps, sources, err := loadPolicySet(tx)
	if err != nil {
		return nil, err
	}
	dec := ps.Evaluate(rec.Fingerprint, signalLabels(rec), sources, now)
	if len(dec.ChannelIDs) == 0 || dec.Silenced || dec.Inhibited {
		return nil, nil
	}
	groupKey := dec.GroupKey
	if groupKey == "" {
		groupKey = defaultGroupKey
	}
	waitSec := dec.GroupWaitSec
	if waitSec == 0 && m.GroupWait > 0 {
		waitSec = int(m.GroupWait.Seconds())
	}
	waitUntil := now + int64(waitSec)
	if groupKey != "" {
		if _, err := tx.UpsertGroup(groupKey, waitUntil, int64(dec.RepeatIntervalSec), now); err != nil {
			return nil, err
		}
		if dec.EscalateAfterSec > 0 && len(dec.EscalateChannelIDs) > 0 {
			if err := tx.ArmGroupEscalation(groupKey, rec.ID, now+int64(dec.EscalateAfterSec), dec.EscalateChannelIDs, now); err != nil {
				return nil, err
			}
		}
	}
	var ids []string
	for _, chID := range dec.ChannelIDs {
		ch, ok, err := tx.GetChannel(chID)
		if err != nil {
			return nil, err
		}
		if !ok || !ch.Enabled {
			continue
		}
		del := dn.DeliveryRecord{
			ID:            m.newID(),
			ChannelID:     ch.ID,
			SignalID:      rec.ID,
			GroupKey:      groupKey,
			State:         dn.DeliveryQueued,
			NextAttemptAt: waitUntil,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
		if err := tx.EnqueueDelivery(del); err != nil {
			return nil, err
		}
		ids = append(ids, del.ID)
	}
	return ids, nil
}
