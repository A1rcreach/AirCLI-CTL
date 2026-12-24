package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func parseCredentialStdin(kind, raw string) json.RawMessage {
	if raw == "" {
		return nil
	}
	if strings.HasPrefix(raw, "{") && json.Valid([]byte(raw)) {
		return json.RawMessage(raw)
	}
	switch kind {
	case "slack":
		b, _ := json.Marshal(map[string]string{"webhook_url": raw})
		return b
	case "telegram":
		b, _ := json.Marshal(map[string]string{"bot_token": raw})
		return b
	case "smtp":
		b, _ := json.Marshal(map[string]string{"password": raw})
		return b
	default:
		b, _ := json.Marshal(map[string]string{"signing_secret": raw})
		return b
	}
}

func parseMatcherSpecs(raw string) ([]api.NotifyMatcherSpec, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []api.NotifyMatcherSpec
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("invalid matchers JSON: %w", err)
	}
	return out, nil
}

func (e *env) notifyRouteCmd() *cobra.Command {
	var cp api.NotifyRouteCreateParams
	var matchersJSON string
	create := &cobra.Command{Use: "create", Short: "create a notification route", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ms, err := parseMatcherSpecs(matchersJSON)
			if err != nil {
				return err
			}
			cp.Matchers = ms
			if err := e.confirm("cli.confirm.notify.route.create", map[string]string{"name": cp.Name}); err != nil {
				return err
			}
			var r api.NotifyRouteInfo
			return e.call(api.OpNotifyRouteCreate, cp, &r, func() {
				fmt.Fprintf(e.out, "%s	%s	priority=%d\n", r.ID, r.Name, r.Priority)
			})
		}}
	create.Flags().StringVar(&cp.Name, "name", "", "route name")
	create.Flags().IntVar(&cp.Priority, "priority", 100, "route priority (lower matches first)")
	create.Flags().StringVar(&matchersJSON, "matchers", "[]", "matchers JSON array")
	create.Flags().StringSliceVar(&cp.ChannelIDs, "channel", nil, "target channel IDs")
	create.Flags().BoolVar(&cp.ContinueChain, "continue", false, "continue evaluating lower-priority routes")
	create.Flags().StringSliceVar(&cp.GroupBy, "group-by", nil, "group_by label names")
	create.Flags().IntVar(&cp.GroupWaitSec, "group-wait", 0, "group wait seconds")
	create.Flags().IntVar(&cp.RepeatIntervalSec, "repeat-interval", 0, "repeat interval seconds")
	create.Flags().IntVar(&cp.EscalateAfterSec, "escalate-after", 0, "one-tier escalation delay seconds")
	create.Flags().StringSliceVar(&cp.EscalateChannelIDs, "escalate-channel", nil, "escalation channel IDs")

	list := &cobra.Command{Use: "list", Short: "list notification routes", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifyRouteListResult
			return e.call(api.OpNotifyRouteList, api.Empty{}, &r, func() {
				for _, rt := range r.Routes {
					fmt.Fprintf(e.out, "%s	%s	priority=%d	enabled=%v	channels=%d\n", rt.ID, rt.Name, rt.Priority, rt.Enabled, len(rt.ChannelIDs))
				}
			})
		}}

	get := &cobra.Command{Use: "get ID", Short: "show one notification route", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NotifyRouteInfo
			return e.call(api.OpNotifyRouteGet, api.NotifyRouteIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "%s	%s	priority=%d	enabled=%v\n", r.ID, r.Name, r.Priority, r.Enabled)
			})
		}}

	var upName, upMatchersJSON string
	var upPriority int
	var upEnabled, upContinue bool
	update := &cobra.Command{Use: "update ID", Short: "update a notification route", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			p := api.NotifyRouteUpdateParams{ID: a[0]}
			if cmd.Flags().Changed("name") {
				p.Name = &upName
			}
			if cmd.Flags().Changed("priority") {
				p.Priority = &upPriority
			}
			if cmd.Flags().Changed("enabled") {
				p.Enabled = &upEnabled
			}
			if cmd.Flags().Changed("continue") {
				p.ContinueChain = &upContinue
			}
			if cmd.Flags().Changed("matchers") {
				ms, err := parseMatcherSpecs(upMatchersJSON)
				if err != nil {
					return err
				}
				p.Matchers = &ms
			}
			if err := e.confirm("cli.confirm.notify.route.update", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.NotifyRouteInfo
			return e.call(api.OpNotifyRouteUpdate, p, &r, func() {
				fmt.Fprintf(e.out, "%s	%s	priority=%d\n", r.ID, r.Name, r.Priority)
			})
		}}
	update.Flags().StringVar(&upName, "name", "", "new route name")
	update.Flags().IntVar(&upPriority, "priority", 0, "new priority")
	update.Flags().BoolVar(&upEnabled, "enabled", true, "enable or disable route")
	update.Flags().BoolVar(&upContinue, "continue", false, "continue chain")
	update.Flags().StringVar(&upMatchersJSON, "matchers", "", "new matchers JSON")

	del := &cobra.Command{Use: "delete ID", Short: "delete a notification route", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.notify.route.delete", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.OpResult
			return e.call(api.OpNotifyRouteDelete, api.NotifyRouteIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintln(e.out, "deleted")
			})
		}}

	var prevLabelsJSON, prevFP string
	preview := &cobra.Command{Use: "preview", Short: "preview routing, silence, and inhibition for labels", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			labels := map[string]string{}
			if strings.TrimSpace(prevLabelsJSON) != "" {
				if err := json.Unmarshal([]byte(prevLabelsJSON), &labels); err != nil {
					return err
				}
			}
			var r api.NotifyRoutePreviewResult
			return e.call(api.OpNotifyRoutePreview, api.NotifyRoutePreviewParams{Labels: labels, Fingerprint: prevFP}, &r, func() {
				fmt.Fprintf(e.out, "routes=%v channels=%v silenced=%v inhibited=%v group=%s\n", r.MatchedRouteIDs, r.ChannelIDs, r.Silenced, r.Inhibited, r.GroupKey)
			})
		}}
	preview.Flags().StringVar(&prevLabelsJSON, "labels", "{}", "labels JSON object")
	preview.Flags().StringVar(&prevFP, "fingerprint", "", "optional signal fingerprint")

	return group("route", "manage notification routing rules", create, list, get, update, del, preview)
}

func (e *env) notifySilenceCmd() *cobra.Command {
	var cp api.NotifySilenceCreateParams
	var matchersJSON string
	create := &cobra.Command{Use: "create", Short: "create a notification silence", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			ms, err := parseMatcherSpecs(matchersJSON)
			if err != nil {
				return err
			}
			cp.Matchers = ms
			if err := e.confirm("cli.confirm.notify.silence.create", nil); err != nil {
				return err
			}
			var r api.NotifySilenceInfo
			return e.call(api.OpNotifySilenceCreate, cp, &r, func() {
				fmt.Fprintf(e.out, "%s	%d..%d	%s\n", r.ID, r.StartsAt, r.EndsAt, r.Comment)
			})
		}}
	create.Flags().StringVar(&matchersJSON, "matchers", "[]", "matchers JSON array")
	create.Flags().Int64Var(&cp.StartsAt, "starts-at", 0, "start unix timestamp (default now)")
	create.Flags().Int64Var(&cp.EndsAt, "ends-at", 0, "end unix timestamp")
	create.Flags().StringVar(&cp.Comment, "comment", "", "silence comment")

	list := &cobra.Command{Use: "list", Short: "list notification silences", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifySilenceListResult
			return e.call(api.OpNotifySilenceList, api.Empty{}, &r, func() {
				for _, s := range r.Silences {
					fmt.Fprintf(e.out, "%s	%d..%d	%s\n", s.ID, s.StartsAt, s.EndsAt, s.Comment)
				}
			})
		}}

	get := &cobra.Command{Use: "get ID", Short: "show one notification silence", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NotifySilenceInfo
			return e.call(api.OpNotifySilenceGet, api.NotifySilenceIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "%s	%d..%d	%s\n", r.ID, r.StartsAt, r.EndsAt, r.Comment)
			})
		}}

	var upEnds int64
	var upComment string
	update := &cobra.Command{Use: "update ID", Short: "update a notification silence", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			p := api.NotifySilenceUpdateParams{ID: a[0]}
			if cmd.Flags().Changed("ends-at") {
				p.EndsAt = &upEnds
			}
			if cmd.Flags().Changed("comment") {
				p.Comment = &upComment
			}
			if err := e.confirm("cli.confirm.notify.silence.update", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.NotifySilenceInfo
			return e.call(api.OpNotifySilenceUpdate, p, &r, func() {
				fmt.Fprintf(e.out, "%s	%d..%d\n", r.ID, r.StartsAt, r.EndsAt)
			})
		}}
	update.Flags().Int64Var(&upEnds, "ends-at", 0, "new end unix timestamp")
	update.Flags().StringVar(&upComment, "comment", "", "new comment")

	del := &cobra.Command{Use: "delete ID", Short: "delete a notification silence", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.notify.silence.delete", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.OpResult
			return e.call(api.OpNotifySilenceDelete, api.NotifySilenceIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintln(e.out, "deleted")
			})
		}}

	return group("silence", "manage notification silences", create, list, get, update, del)
}

func (e *env) notifyInhibitCmd() *cobra.Command {
	var cp api.NotifyInhibitCreateParams
	var srcJSON, dstJSON string
	create := &cobra.Command{Use: "create", Short: "create a notification inhibit rule", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			sm, err := parseMatcherSpecs(srcJSON)
			if err != nil {
				return err
			}
			tm, err := parseMatcherSpecs(dstJSON)
			if err != nil {
				return err
			}
			cp.SourceMatchers = sm
			cp.TargetMatchers = tm
			if err := e.confirm("cli.confirm.notify.inhibit.create", map[string]string{"name": cp.Name}); err != nil {
				return err
			}
			var r api.NotifyInhibitInfo
			return e.call(api.OpNotifyInhibitCreate, cp, &r, func() {
				fmt.Fprintf(e.out, "%s	%s\n", r.ID, r.Name)
			})
		}}
	create.Flags().StringVar(&cp.Name, "name", "", "inhibit rule name")
	create.Flags().StringVar(&srcJSON, "source-matchers", "[]", "source matchers JSON")
	create.Flags().StringVar(&dstJSON, "target-matchers", "[]", "target matchers JSON")
	create.Flags().StringSliceVar(&cp.EqualLabels, "equal", nil, "equal label names")

	list := &cobra.Command{Use: "list", Short: "list notification inhibit rules", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifyInhibitListResult
			return e.call(api.OpNotifyInhibitList, api.Empty{}, &r, func() {
				for _, rule := range r.Rules {
					fmt.Fprintf(e.out, "%s	%s	enabled=%v\n", rule.ID, rule.Name, rule.Enabled)
				}
			})
		}}

	get := &cobra.Command{Use: "get ID", Short: "show one notification inhibit rule", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NotifyInhibitInfo
			return e.call(api.OpNotifyInhibitGet, api.NotifyInhibitIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "%s	%s	enabled=%v\n", r.ID, r.Name, r.Enabled)
			})
		}}

	var upName string
	var upEnabled bool
	update := &cobra.Command{Use: "update ID", Short: "update a notification inhibit rule", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, a []string) error {
			p := api.NotifyInhibitUpdateParams{ID: a[0]}
			if cmd.Flags().Changed("name") {
				p.Name = &upName
			}
			if cmd.Flags().Changed("enabled") {
				p.Enabled = &upEnabled
			}
			if err := e.confirm("cli.confirm.notify.inhibit.update", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.NotifyInhibitInfo
			return e.call(api.OpNotifyInhibitUpdate, p, &r, func() {
				fmt.Fprintf(e.out, "%s	%s\n", r.ID, r.Name)
			})
		}}
	update.Flags().StringVar(&upName, "name", "", "new name")
	update.Flags().BoolVar(&upEnabled, "enabled", true, "enable or disable rule")

	del := &cobra.Command{Use: "delete ID", Short: "delete a notification inhibit rule", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.notify.inhibit.delete", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.OpResult
			return e.call(api.OpNotifyInhibitDelete, api.NotifyInhibitIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintln(e.out, "deleted")
			})
		}}

	return group("inhibit", "manage notification inhibit rules", create, list, get, update, del)
}

func (e *env) notifyDeliveryCmd() *cobra.Command {
	var lp api.NotifyDeliveryListParams
	list := &cobra.Command{Use: "list", Short: "list notification deliveries (outbox & DLQ)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifyDeliveryListResult
			return e.call(api.OpNotifyDeliveryList, lp, &r, func() {
				for _, d := range r.Deliveries {
					fmt.Fprintf(e.out, "%s	%s	%s	attempt=%d	%s\n", d.ID, d.State, d.ChannelID, d.Attempt, d.LastError)
				}
			})
		}}
	list.Flags().StringVar(&lp.State, "state", "", "filter by state (queued|leased|sent|failed|dead|cancelled)")
	list.Flags().StringVar(&lp.ChannelID, "channel", "", "filter by channel ID")
	list.Flags().StringVar(&lp.GroupKey, "group", "", "filter by group key")
	list.Flags().StringVar(&lp.Topic, "topic", "", "filter by signal topic")
	list.Flags().StringVar(&lp.Cursor, "cursor", "", "pagination cursor")
	list.Flags().IntVar(&lp.Limit, "limit", 50, "page size")

	get := &cobra.Command{Use: "get ID", Short: "show delivery detail and attempt timeline", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NotifyDeliveryGetResult
			return e.call(api.OpNotifyDeliveryGet, api.NotifyDeliveryIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "%s	%s	attempts=%d\n", r.Delivery.ID, r.Delivery.State, len(r.Attempts))
			})
		}}

	replay := &cobra.Command{Use: "replay ID...", Short: "replay dead-lettered deliveries (max 100)", Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.notify.delivery.replay", map[string]string{"n": fmt.Sprint(len(a))}); err != nil {
				return err
			}
			var r api.NotifyDeliveryBatchResult
			return e.call(api.OpNotifyDeliveryReplay, api.NotifyDeliveryBatchParams{IDs: a}, &r, func() {
				for _, o := range r.Outcomes {
					fmt.Fprintf(e.out, "%s	%s	%s\n", o.ID, o.Status, o.Reason)
				}
			})
		}}

	var discReason string
	discard := &cobra.Command{Use: "discard ID...", Short: "discard dead or queued deliveries (max 100)", Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.notify.delivery.discard", map[string]string{"n": fmt.Sprint(len(a))}); err != nil {
				return err
			}
			var r api.NotifyDeliveryBatchResult
			return e.call(api.OpNotifyDeliveryDiscard, api.NotifyDeliveryBatchParams{IDs: a, Reason: discReason}, &r, func() {
				for _, o := range r.Outcomes {
					fmt.Fprintf(e.out, "%s	%s	%s\n", o.ID, o.Status, o.Reason)
				}
			})
		}}
	discard.Flags().StringVar(&discReason, "reason", "", "discard reason")

	return group("delivery", "inspect and govern notification deliveries and DLQ", list, get, replay, discard)
}
