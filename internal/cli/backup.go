package cli

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// serviceBackup archives a service: a systemd service's directory, a
// docker service's container configuration with the data of its mounts.
func (e *env) serviceBackup() *cobra.Command {
	var mounts []string
	c := e.yesFlag(&cobra.Command{Use: "backup NAME", Short: "archive the service (a systemd service's directory; a container's configuration and mount data)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpServiceBackup, api.ServiceBackupParams{Name: a[0], Mounts: mounts}, "cli.confirm.service.backup", map[string]string{"name": a[0]})
		}})
	c.Flags().StringArrayVar(&mounts, "mount", nil, "docker: a container path (mount target) to keep (repeatable; default every bind and volume mount)")
	return c
}

// serviceRestore puts an archive's mount data back into a container.
func (e *env) serviceRestore() *cobra.Command {
	var mounts []string
	c := e.yesFlag(&cobra.Command{Use: "restore NAME ARCHIVE", Short: "put an archive's mount data back into a docker service's container (admin, final)", Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpServiceRestore, api.ServiceRestoreParams{Name: a[0], Archive: a[1], Mounts: mounts},
				"cli.confirm.service.restore", map[string]string{"archive": a[1], "name": a[0]})
		}})
	c.Flags().StringArrayVar(&mounts, "mount", nil, "a container path of the archive to restore (repeatable; default all it holds)")
	return c
}

// serviceTemplate lists the built-in templates; with an ID it prints that
// template's contract (service create NAME --from-file takes it).
func (e *env) serviceTemplate() *cobra.Command {
	list := &cobra.Command{Use: "list [ID]", Short: "built-in templates of managed containers (with ID: its contract as JSON)", Args: cobra.MaximumNArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ServiceTemplateListResult
			return e.call(api.OpServiceTemplateList, api.Empty{}, &r, func() {
				if len(a) == 1 {
					for _, t := range r.Templates {
						if t.ID == a[0] {
							b, _ := json.MarshalIndent(t.Spec, "", "  ")
							fmt.Fprintf(e.out, "%s\n", b)
							return
						}
					}
					e.say("cli.status.template.none", map[string]string{"id": a[0]})
					return
				}
				var rows [][]string
				for _, t := range r.Templates {
					img := ""
					if d := t.Spec.Runtime.Docker; d != nil {
						img = d.Image
					}
					rows = append(rows, []string{t.ID, img, t.Description})
				}
				e.table("cli.table.template", rows)
			})
		}}
	return group("template", "built-in templates of managed containers", list)
}
