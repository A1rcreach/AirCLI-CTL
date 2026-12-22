package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// extCmd is the commands of one scope's extensions, generated from the
// operation contract (api.Extensions): <scope> ext <runtime> <name…>,
// the extension's dotted name as subcommands (its operation is the
// path). A service-scope command takes the service; any other params are
// one JSON object (--params). A read prints its result as JSON, a write
// asks first.
func (e *env) extCmd(scope api.ExtScope, extra ...*cobra.Command) *cobra.Command {
	runtimes := map[string]*cobra.Command{}
	var order []string
	for _, d := range api.Extensions {
		if d.PlanOnly || d.Scope != scope {
			continue
		}
		rt, ok := runtimes[d.Runtime]
		if !ok {
			rt = group(d.Runtime, "the "+d.Runtime+" runtime's own operations")
			runtimes[d.Runtime] = rt
			order = append(order, d.Runtime)
		}
		parent, parts := rt, strings.Split(d.Name, ".")
		for _, p := range parts[:len(parts)-1] {
			next := find(parent, p)
			if next == nil {
				next = group(p, d.Runtime+" "+p)
				parent.AddCommand(next)
			}
			parent = next
		}
		if d.Session {
			parent.AddCommand(e.execCmd(d, parts[len(parts)-1]))
			continue
		}
		parent.AddCommand(e.extLeaf(d, parts[len(parts)-1]))
	}
	children := append([]*cobra.Command{}, extra...)
	for _, rt := range order {
		children = append(children, runtimes[rt])
	}
	return group("ext", "runtime-specific operations", children...)
}

func find(c *cobra.Command, name string) *cobra.Command {
	for _, s := range c.Commands() {
		if s.Name() == name {
			return s
		}
	}
	return nil
}

func (e *env) extLeaf(d api.ExtDescriptor, use string) *cobra.Command {
	var raw string
	args := cobra.NoArgs
	if d.Scope == api.ExtScopeService {
		use += " NAME"
		args = cobra.ExactArgs(1)
	}
	c := &cobra.Command{Use: use, Short: d.Runtime + " " + d.Name, Args: args,
		RunE: func(_ *cobra.Command, a []string) error {
			params := map[string]any{}
			if raw != "" {
				if err := json.Unmarshal([]byte(raw), &params); err != nil {
					return usagek("cli.usage.params_json", nil)
				}
			}
			subject := d.Runtime
			if len(a) == 1 {
				params["name"], subject = a[0], a[0]
			}
			if !d.Write() {
				return e.call(d.Op(), params, nil, nil)
			}
			return e.write(d.Op(), params, "cli.confirm.ext", map[string]string{"runtime": d.Runtime, "name": d.Name, "subject": subject})
		}}
	c.Flags().StringVar(&raw, "params", "", "the extension's other params as one JSON object")
	if d.Write() {
		e.yesFlag(c)
	}
	return c
}

// extTaskCmd reads a long extension task by its receipt.
func (e *env) extTaskCmd() *cobra.Command {
	return &cobra.Command{Use: "task OPID", Short: "a long task's state and log (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			var r api.ExtTaskResult
			return e.call(api.OpRuntimeExtTask, api.ExtTaskParams{OpID: a[0]}, &r, func() {
				e.say("cli.status.ext.task", map[string]string{"state": r.State, "error": r.Error})
				for _, l := range r.Log {
					fmt.Fprintln(e.out, l)
				}
			})
		}}
}
