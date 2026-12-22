package cli

import (
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// serviceCompose is the compose file versions of a compose project service.
func (e *env) serviceCompose() *cobra.Command {
	history := &cobra.Command{Use: "history NAME", Short: "recorded versions of the project's compose files", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ComposeHistoryResult
			return e.call(api.OpServiceComposeHistory, api.NameParams{Name: a[0]}, &r, func() {
				for _, v := range r.Versions {
					e.say("cli.status.compose.history", map[string]string{"version": strconv.Itoa(v.Version), "at": time.Unix(v.CreatedAt, 0).Format(time.DateTime), "path": v.Path, "size": strconv.Itoa(v.Size), "source": v.Source, "author": v.Author, "digest": v.SHA256[:12], "note": v.Note})
				}
			})
		}}
	show := &cobra.Command{Use: "show NAME [VERSION]", Short: "the text of a version (default: the newest)", Args: cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, a []string) error {
			p := api.ComposeShowParams{Name: a[0]}
			if len(a) == 2 {
				n, err := strconv.Atoi(a[1])
				if err != nil || n < 1 {
					return usagek("cli.usage.compose_version", map[string]string{"value": a[1]})
				}
				p.Version = n
			}
			var r api.ComposeVersionResult
			return e.call(api.OpServiceComposeShow, p, &r, func() {
				e.say("cli.status.compose.version", map[string]string{"version": strconv.Itoa(r.Version), "path": r.Path, "source": r.Source, "author": r.Author, "text": r.Text})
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
					e.say("cli.status.compose.recorded", map[string]string{"path": v.Path, "version": strconv.Itoa(v.Version)})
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
	var file, path, note string
	var expect int
	set := e.yesFlag(&cobra.Command{Use: "set NAME", Short: "write a compose file of an adopted project and record it", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			text, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			return e.write(api.OpServiceComposeSet, api.ComposeSetParams{Name: a[0], Path: path, Text: string(text), ExpectVersion: expect, Note: note},
				"cli.confirm.service.compose.set", map[string]string{"path": path, "name": a[0]})
		}})
	set.Flags().StringVar(&file, "file", "", "local file with the new text")
	set.Flags().StringVar(&path, "path", "", "the project's file to write (service compose history)")
	set.Flags().IntVar(&expect, "expect-version", 0, "the newest version of the file you read (0: none recorded)")
	set.Flags().StringVar(&note, "note", "", "what this version is")
	_ = set.MarkFlagRequired("file")
	_ = set.MarkFlagRequired("path")
	return group("compose", "compose project files, versioned", history, show, imp, set)
}
