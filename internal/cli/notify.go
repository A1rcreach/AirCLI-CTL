package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func ids(args []string) ([]int64, error) {
	out := make([]int64, 0, len(args))
	for _, a := range args {
		n, err := strconv.ParseInt(a, 10, 64)
		if err != nil || n <= 0 {
			return nil, usagek("cli.usage.notify_id", map[string]string{"id": a})
		}
		out = append(out, n)
	}
	return out, nil
}

// text renders a backend text in the reader's language.
func (e *env) text(t api.Text) string {
	if t.Key == "" {
		return ""
	}
	return e.cat.T(t.Key, t.Args)
}

// title is a notification's title in the reader's language.
func (e *env) title(n api.NotificationInfo) string { return e.text(n.Title) }

func (e *env) notifyCmd() *cobra.Command {
	var p api.NotifyListParams
	list := &cobra.Command{Use: "list", Short: "your notifications, newest first", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifyListResult
			return e.call(api.OpNotifyList, p, &r, func() {
				var rows [][]string
				for _, n := range r.Notifications {
					mark := "*"
					if n.Read {
						mark = " "
					}
					count := ""
					if n.Count > 1 {
						count = e.cat.T("cli.notify.count.repeat", map[string]string{"n": strconv.Itoa(n.Count)})
					}
					rows = append(rows, []string{mark + strconv.FormatInt(n.ID, 10), n.Severity, n.Topic, e.title(n) + count,
						time.Unix(n.LastAt, 0).Format(time.DateTime)})
				}
				e.table("cli.table.notify", rows)
			})
		}}
	list.Flags().BoolVar(&p.UnreadOnly, "unread", false, "only unread")
	list.Flags().StringVar(&p.Topic, "topic", "", "only this topic")
	list.Flags().StringVar(&p.Severity, "severity", "", "only this severity (info|warn|error)")
	list.Flags().IntVar(&p.Limit, "limit", 0, "page size (default 50, at most 200)")
	list.Flags().Int64Var(&p.BeforeID, "before", 0, "page: ids below this one")
	var all bool
	read := &cobra.Command{Use: "read ID...|--all", Short: "mark notifications read",
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NotifyMarkResult
			done := func() {
				fmt.Fprintln(e.out, e.cat.T("cli.notify.marked_read", map[string]string{"n": strconv.FormatInt(r.Changed, 10)}))
			}
			if all {
				if len(a) > 0 {
					return usagek("cli.usage.notify_ids_all", nil)
				}
				return e.call(api.OpNotifyReadAll, api.Empty{}, &r, done)
			}
			n, err := ids(a)
			if err != nil {
				return err
			}
			if len(n) == 0 {
				return usagek("cli.usage.notify_ids", nil)
			}
			return e.call(api.OpNotifyRead, api.NotifyIDsParams{IDs: n}, &r, done)
		}}
	read.Flags().BoolVar(&all, "all", false, "mark everything read")
	unread := &cobra.Command{Use: "unread ID...", Short: "mark notifications unread", Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			n, err := ids(a)
			if err != nil {
				return err
			}
			var r api.NotifyMarkResult
			return e.call(api.OpNotifyUnread, api.NotifyIDsParams{IDs: n}, &r, func() {
				fmt.Fprintln(e.out, e.cat.T("cli.notify.marked_unread", map[string]string{"n": strconv.FormatInt(r.Changed, 10)}))
			})
		}}
	count := &cobra.Command{Use: "count", Short: "how many notifications (and unread)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifyCountResult
			return e.call(api.OpNotifyCount, api.Empty{}, &r, func() {
				fmt.Fprintln(e.out, e.cat.T("cli.notify.count", map[string]string{"unread": strconv.FormatInt(int64(r.Unread), 10), "total": strconv.FormatInt(int64(r.Total), 10)}))
			})
		}}
	// channel subcommands
	var cp api.NotifyChannelCreateParams
	var cpConfigJSON string
	var credStdin bool
	chCreate := &cobra.Command{Use: "create", Short: "create a notification delivery channel", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if err := e.confirm("cli.confirm.notify.channel.create", map[string]string{"name": cp.Name}); err != nil {
				return err
			}
			if strings.TrimSpace(cpConfigJSON) != "" {
				cp.Config = json.RawMessage(cpConfigJSON)
			}
			if credStdin {
				b, err := io.ReadAll(io.LimitReader(e.in, 8192))
				if err != nil {
					return err
				}
				cp.Secret, cp.SigningSecret = parseCredentialStdin(cp.Kind, strings.TrimSpace(string(b)))
			}
			var r api.NotifyChannelInfo
			return e.call(api.OpNotifyChannelCreate, cp, &r, func() {
				fmt.Fprintf(e.out, "%s %s (%s)\n", r.ID, r.Name, r.Kind)
			})
		}}
	chCreate.Flags().StringVar(&cp.Name, "name", "", "channel name")
	chCreate.Flags().StringVar(&cp.Kind, "kind", "webhook", "channel kind (webhook|slack|telegram|smtp)")
	chCreate.Flags().StringVar(&cp.URL, "url", "", "webhook URL")
	chCreate.Flags().StringVar(&cp.Locale, "locale", "", "message locale (en|zh-CN)")
	chCreate.Flags().StringVar(&cpConfigJSON, "config-json", "", "channel config JSON (non-secret fields)")
	chCreate.Flags().BoolVar(&cp.Disabled, "disabled", false, "create channel disabled")
	chCreate.Flags().BoolVar(&credStdin, "credential-stdin", false, "read channel secret JSON or value from stdin")

	chList := &cobra.Command{Use: "list", Short: "list notification delivery channels", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifyChannelListResult
			return e.call(api.OpNotifyChannelList, api.Empty{}, &r, func() {
				for _, ch := range r.Channels {
					fmt.Fprintf(e.out, "%s\t%s\t%s\tenabled=%v\tsecret=%v\n", ch.ID, ch.Name, ch.Kind, ch.Enabled, ch.HasSecret)
				}
			})
		}}

	chGet := &cobra.Command{Use: "get ID", Short: "show one notification delivery channel", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.NotifyChannelInfo
			return e.call(api.OpNotifyChannelGet, api.NotifyChannelIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "%s\t%s\t%s\tenabled=%v\tsecret=%v\turl=%s\n", r.ID, r.Name, r.Kind, r.Enabled, r.HasSecret, r.URL)
			})
		}}

	var up api.NotifyChannelUpdateParams
	var upConfigJSON string
	var upKindHint string
	var upCredStdin bool
	chUpdate := &cobra.Command{Use: "update ID", Short: "update a notification delivery channel", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			up.ID = a[0]
			if err := e.confirm("cli.confirm.notify.channel.update", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			if strings.TrimSpace(upConfigJSON) != "" {
				up.Config = json.RawMessage(upConfigJSON)
			}
			if upCredStdin {
				b, err := io.ReadAll(io.LimitReader(e.in, 8192))
				if err != nil {
					return err
				}
				up.Secret, up.SigningSecret = parseCredentialStdin(upKindHint, strings.TrimSpace(string(b)))
			}
			var r api.NotifyChannelInfo
			return e.call(api.OpNotifyChannelUpdate, up, &r, func() {
				fmt.Fprintf(e.out, "%s %s (%s)\n", r.ID, r.Name, r.Kind)
			})
		}}
	chUpdate.Flags().StringVar(&up.Name, "name", "", "new channel name")
	chUpdate.Flags().StringVar(&up.State, "state", "", "enabled|disabled")
	chUpdate.Flags().StringVar(&up.URL, "url", "", "new webhook URL")
	chUpdate.Flags().StringVar(&up.Locale, "locale", "", "message locale (en|zh-CN)")
	chUpdate.Flags().StringVar(&upConfigJSON, "config-json", "", "new channel config JSON")
	chUpdate.Flags().StringVar(&upKindHint, "kind", "", "channel kind hint when passing raw stdin secret")
	chUpdate.Flags().BoolVar(&upCredStdin, "credential-stdin", false, "read new secret JSON or value from stdin")

	chDelete := &cobra.Command{Use: "delete ID", Short: "delete a notification delivery channel", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.notify.channel.delete", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.OpResult
			return e.call(api.OpNotifyChannelDelete, api.NotifyChannelIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintln(e.out, "deleted")
			})
		}}

	chTest := &cobra.Command{Use: "test ID", Short: "send a test notification to a channel", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.notify.channel.test", map[string]string{"id": a[0]}); err != nil {
				return err
			}
			var r api.NotifyChannelTestResult
			return e.call(api.OpNotifyChannelTest, api.NotifyChannelIDParams{ID: a[0]}, &r, func() {
				fmt.Fprintf(e.out, "ok=%v status=%d latency_ms=%d %s\n", r.OK, r.StatusCode, r.LatencyMS, r.Error)
			})
		}}

	channelGrp := group("channel", "manage outbound notification channels", chCreate, chList, chGet, chUpdate, chDelete, chTest)

	pipeStatus := &cobra.Command{Use: "status", Short: "show notification delivery pipeline status", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifyPipelineStatusResult
			return e.call(api.OpNotifyPipelineStatus, api.Empty{}, &r, func() {
				fmt.Fprintf(e.out, "active_signals=%d dead=%d\n", r.ActiveSignals, r.DeadCount)
			})
		}}
	pipeGrp := group("pipeline", "inspect notification delivery pipeline", pipeStatus)

	return group("notify", "your notification inbox", list, read, unread, count, channelGrp, e.notifyRouteCmd(), e.notifySilenceCmd(), e.notifyInhibitCmd(), e.notifyDeliveryCmd(), pipeGrp)
}
