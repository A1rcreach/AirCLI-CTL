package cli

import (
	"fmt"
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
					fmt.Fprintf(e.out, "%d\t%s\t%s\t%d bytes\t%s %s\t%s\t%s\n", v.Version, time.Unix(v.CreatedAt, 0).Format(time.DateTime),
						v.Path, v.Size, v.Source, v.Author, v.SHA256[:12], v.Note)
				}
			})
		}}
	show := &cobra.Command{Use: "show NAME [VERSION]", Short: "the text of a version (default: the newest)", Args: cobra.RangeArgs(1, 2),
		RunE: func(_ *cobra.Command, a []string) error {
			p := api.ComposeShowParams{Name: a[0]}
			if len(a) == 2 {
				n, err := strconv.Atoi(a[1])
				if err != nil || n < 1 {
					return fmt.Errorf("VERSION is a number from 1: %q", a[1])
				}
				p.Version = n
			}
			var r api.ComposeVersionResult
			return e.call(api.OpServiceComposeShow, p, &r, func() {
				fmt.Fprintf(e.out, "# version %d of %s (%s by %s)\n%s", r.Version, r.Path, r.Source, r.Author, r.Text)
			})
		}}
	var importNote string
	imp := e.yesFlag(&cobra.Command{Use: "import NAME", Short: "record the project's files as they are on the machine", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			if err := e.confirm(fmt.Sprintf("record the compose files of service %s?", a[0])); err != nil {
				return err
			}
			var r api.ComposeImportResult
			return e.call(api.OpServiceComposeImport, api.ComposeImportParams{Name: a[0], Note: importNote}, &r, func() {
				for _, v := range r.Recorded {
					fmt.Fprintf(e.out, "recorded %s as version %d\n", v.Path, v.Version)
				}
				for _, p := range r.Unchanged {
					fmt.Fprintf(e.out, "unchanged %s\n", p)
				}
				for _, p := range r.Missing {
					fmt.Fprintf(e.out, "missing %s\n", p)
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
				fmt.Sprintf("write %s of service %s (the project runs it when brought up again)?", path, a[0]))
		}})
	set.Flags().StringVar(&file, "file", "", "local file with the new text")
	set.Flags().StringVar(&path, "path", "", "the project's file to write (service compose history)")
	set.Flags().IntVar(&expect, "expect-version", 0, "the newest version of the file you read (0: none recorded)")
	set.Flags().StringVar(&note, "note", "", "what this version is")
	_ = set.MarkFlagRequired("file")
	_ = set.MarkFlagRequired("path")
	return group("compose", "compose project files, versioned", history, show, imp, set)
}
