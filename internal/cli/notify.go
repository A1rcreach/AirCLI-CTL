package cli

import (
	"fmt"
	"strconv"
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
	return group("notify", "your notification inbox", list, read, unread, count)
}
