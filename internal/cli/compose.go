package cli

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func (e *env) printConfigHistory(r api.ConfigHistoryResult) {
	for _, v := range r.Versions {
		digest := v.SHA256
		if len(digest) > 12 {
			digest = digest[:12]
		}
		e.say("cli.status.compose.history", map[string]string{
			"version": strconv.Itoa(v.Revision),
			"at":      time.Unix(v.CreatedAt, 0).Format(time.DateTime),
			"path":    v.Path,
			"size":    strconv.Itoa(v.Size),
			"source":  v.Source,
			"author":  v.Author,
			"digest":  digest,
			"note":    v.Note,
		})
	}
}

func (e *env) printConfigDiffPlan(r api.ConfigDiffPlan) {
	fmt.Fprintf(e.out, "domain=%s target=%s expected_revision=%d risk=%s changed=%v (+%d/-%d)\n",
		r.Domain, r.Target, r.ExpectedRevision, r.RiskLevel, r.Changed, r.Added, r.Removed)
	for _, iss := range r.Issues {
		fmt.Fprintf(e.out, "[%s] %s: %s\n", iss.Severity, iss.Code, iss.Message)
	}
	if r.UnifiedDiff != "" {
		fmt.Fprint(e.out, r.UnifiedDiff)
	}
}

// serviceCompose is the compose file versions of a compose project service.
func (e *env) serviceCompose() *cobra.Command {
	var histLimit, histBefore int
	var histPath string
	history := &cobra.Command{Use: "history NAME", Short: "recorded versions of the project's compose files", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ConfigHistoryResult
			return e.call(api.OpServiceComposeHistory, api.ServiceConfigHistoryParams{
				Name: a[0], Path: histPath, BeforeRevision: histBefore, Limit: histLimit,
			}, &r, func() { e.printConfigHistory(r) })
		}}
	history.Flags().StringVar(&histPath, "path", "", "filter by compose file path")
	history.Flags().IntVar(&histBefore, "before-revision", 0, "cursor: list revisions strictly older than this")
	history.Flags().IntVar(&histLimit, "limit", 0, "maximum revisions to return")

	show := &cobra.Command{Use: "show NAME [VERSION]", Short: "the text of a version (default: the newest)", Args: cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, a []string) error {
			p := api.ServiceConfigShowParams{Name: a[0]}
			if len(a) == 2 {
				n, err := strconv.Atoi(a[1])
				if err != nil || n < 1 {
					return usagek("cli.usage.compose_version", map[string]string{"value": a[1]})
				}
				p.Revision = n
			}
			var r api.ConfigVersionResult
			return e.call(api.OpServiceComposeShow, p, &r, func() {
				e.say("cli.status.compose.version", map[string]string{"version": strconv.Itoa(r.Revision), "path": r.Path, "source": r.Source, "author": r.Author, "text": r.Text})
			})
		}}

	var importNote string
	imp := e.yesFlag(&cobra.Command{Use: "import NAME", Short: "record the project's files as they are on the machine", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm("cli.confirm.service.compose.import", map[string]string{"name": a[0]}); err != nil {
				return err
			}
			var r api.ComposeImportResult
			return e.call(api.OpServiceComposeImport, api.ComposeImportParams{Name: a[0], Note: importNote}, &r, func() {
				for _, v := range r.Recorded {
					e.say("cli.status.compose.recorded", map[string]string{"path": v.Path, "version": strconv.Itoa(v.Revision)})
				}
				for _, p := range r.Unchanged {
					e.say("cli.status.compose.unchanged", map[string]string{"path": p})
				}
				for _, p := range r.Missing {
					e.say("cli.status.compose.missing", map[string]string{"path": p})
				}
			})
		}})
	imp.Flags().StringVar(&importNote, "note", "", "what this version is")

	var prevFile, prevPath string
	preview := &cobra.Command{Use: "preview NAME", Short: "dry-run diff plan for a proposed compose file edit", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			text, err := os.ReadFile(prevFile)
			if err != nil {
				return err
			}
			var r api.ConfigDiffPlan
			return e.call(api.OpServiceComposePreview, api.ComposePreviewParams{Name: a[0], Path: prevPath, Text: string(text)}, &r, func() {
				e.printConfigDiffPlan(r)
			})
		}}
	preview.Flags().StringVar(&prevFile, "file", "", "local file with the proposed text")
	preview.Flags().StringVar(&prevPath, "path", "", "the project's file to preview")
	_ = preview.MarkFlagRequired("file")
	_ = preview.MarkFlagRequired("path")

	var file, path, note, expectSHA string
	var expect int
	set := e.yesFlag(&cobra.Command{Use: "set NAME", Short: "write a compose file of an adopted project and record it", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			text, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			return e.write(api.OpServiceComposeSet, api.ComposeSetParams{Name: a[0], Path: path, Text: string(text), ExpectRevision: expect, ExpectSHA256: expectSHA, Note: note},
				"cli.confirm.service.compose.set", map[string]string{"path": path, "name": a[0]})
		}})
	set.Flags().StringVar(&file, "file", "", "local file with the new text")
	set.Flags().StringVar(&path, "path", "", "the project's file to write (service compose history)")
	set.Flags().IntVar(&expect, "expect-version", 0, "the newest revision of the file you read (0: none recorded)")
	set.Flags().StringVar(&expectSHA, "expect-sha256", "", "optional sha256 digest of the expected revision")
	set.Flags().StringVar(&note, "note", "", "what this version is")
	_ = set.MarkFlagRequired("file")
	_ = set.MarkFlagRequired("path")
	return group("compose", "compose project files, versioned", history, show, imp, preview, set)
}

// attachUnitVersionCommands attaches systemd_unit history, show, preview, and
// apply subcommands to the "service unit" command.
func (e *env) attachUnitVersionCommands(unit *cobra.Command) {
	var histLimit, histBefore int
	history := &cobra.Command{Use: "history NAME", Short: "recorded immutable systemd unit revisions", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ConfigHistoryResult
			return e.call(api.OpServiceUnitHistory, api.ServiceConfigHistoryParams{
				Name: a[0], BeforeRevision: histBefore, Limit: histLimit,
			}, &r, func() { e.printConfigHistory(r) })
		}}
	history.Flags().IntVar(&histBefore, "before-revision", 0, "cursor: list revisions strictly older than this")
	history.Flags().IntVar(&histLimit, "limit", 0, "maximum revisions to return")

	show := &cobra.Command{Use: "show NAME [REVISION]", Short: "sanitized text of one systemd unit revision (default: newest)", Args: cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, a []string) error {
			p := api.ServiceConfigShowParams{Name: a[0]}
			if len(a) == 2 {
				n, err := strconv.Atoi(a[1])
				if err != nil || n < 1 {
					return usagek("cli.usage.compose_version", map[string]string{"value": a[1]})
				}
				p.Revision = n
			}
			var r api.ConfigVersionResult
			return e.call(api.OpServiceUnitShow, p, &r, func() {
				e.say("cli.status.compose.version", map[string]string{"version": strconv.Itoa(r.Revision), "path": r.Path, "source": r.Source, "author": r.Author, "text": r.Text})
			})
		}}

	var rbRev int
	preview := &cobra.Command{Use: "preview NAME", Short: "dry-run diff plan for a service's systemd unit drop-in", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ConfigDiffPlan
			return e.call(api.OpServiceUnitPreview, api.UnitPreviewParams{Name: a[0], RollbackRevision: rbRev}, &r, func() {
				e.printConfigDiffPlan(r)
			})
		}}
	preview.Flags().IntVar(&rbRev, "rollback-revision", 0, "preview diff against a historical revision")

	var expectRev int
	var expectSHA, note string
	apply := e.yesFlag(&cobra.Command{Use: "apply NAME", Short: "apply rendered systemd unit drop-in with optimistic locking (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpServiceUnitApply, api.UnitApplyParams{
				Name: a[0], ExpectRevision: expectRev, ExpectSHA256: expectSHA, Note: note,
			}, "cli.confirm.service.compose.set", map[string]string{"path": a[0], "name": a[0]})
		}})
	apply.Flags().IntVar(&expectRev, "expect-revision", 0, "expected latest systemd_unit revision")
	apply.Flags().StringVar(&expectSHA, "expect-sha256", "", "optional sha256 digest of expected revision")
	apply.Flags().StringVar(&note, "note", "", "audit note for this revision")

	unit.AddCommand(history, show, preview, apply)
}
