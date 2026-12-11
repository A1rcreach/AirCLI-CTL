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
			return nil, usagef("bad notification id %q", a)
		}
		out = append(out, n)
	}
	return out, nil
}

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
						count = fmt.Sprintf(" (x%d)", n.Count)
					}
					rows = append(rows, []string{mark + strconv.FormatInt(n.ID, 10), n.Severity, n.Topic, n.Title + count,
						time.Unix(n.LastAt, 0).Format(time.DateTime)})
				}
				e.table("ID\tSEV\tTOPIC\tTITLE\tLAST", rows)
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
			done := func() { fmt.Fprintf(e.out, "%d marked read\n", r.Changed) }
			if all {
				if len(a) > 0 {
					return usagef("give ids or --all, not both")
				}
				return e.call(api.OpNotifyMarkAllRead, api.Empty{}, &r, done)
			}
			n, err := ids(a)
			if err != nil {
				return err
			}
			if len(n) == 0 {
				return usagef("give notification ids or --all")
			}
			return e.call(api.OpNotifyMarkRead, api.NotifyIDsParams{IDs: n}, &r, done)
		}}
	read.Flags().BoolVar(&all, "all", false, "mark everything read")
	unread := &cobra.Command{Use: "unread ID...", Short: "mark notifications unread", Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			n, err := ids(a)
			if err != nil {
				return err
			}
			var r api.NotifyMarkResult
			return e.call(api.OpNotifyMarkUnread, api.NotifyIDsParams{IDs: n}, &r, func() { fmt.Fprintf(e.out, "%d marked unread\n", r.Changed) })
		}}
	count := &cobra.Command{Use: "count", Short: "how many notifications (and unread)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.NotifyCountResult
			return e.call(api.OpNotifyCount, api.Empty{}, &r, func() { fmt.Fprintf(e.out, "%d unread of %d\n", r.Unread, r.Total) })
		}}
	return group("notify", "your notification inbox", list, read, unread, count)
}
