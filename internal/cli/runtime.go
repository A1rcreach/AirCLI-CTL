package cli

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func (e *env) runtimeCmd() *cobra.Command {
	list := &cobra.Command{Use: "list", Short: "every runtime's availability", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.RuntimeListResult
			return e.call(api.OpRuntimeList, api.Empty{}, &r, func() {
				kinds := make([]string, 0, len(r.Runtimes))
				for k := range r.Runtimes {
					kinds = append(kinds, k)
				}
				sort.Strings(kinds)
				var rows [][]string
				for _, k := range kinds {
					s := r.Runtimes[k]
					rows = append(rows, []string{k, s.State, s.Version, s.Endpoint, s.Reason})
				}
				e.table("RUNTIME\tSTATE\tVERSION\tENDPOINT\tREASON", rows)
			})
		}}
	start := e.yesFlag(&cobra.Command{Use: "start RUNTIME", Short: "start a stopped runtime's engine (admin)", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, a []string) error {
			return e.write(api.OpRuntimeStart, api.RuntimeStartParams{Runtime: a[0]}, fmt.Sprintf("start the %s runtime?", a[0]))
		}})
	inventory := &cobra.Command{Use: "inventory", Short: "the engine's images, networks and volumes (admin)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			var r api.DockerInventory
			return e.call(api.OpRuntimeDockerInventory, api.Empty{}, &r, func() { e.renderInventory(r) })
		}}
	return group("runtime", "service runtimes (systemd, docker)", list, start,
		group("docker", "the Docker engine beside containers (read-only)", inventory),
		e.extCmd(api.ExtScopeRuntime, e.extTaskCmd()))
}

func (e *env) renderInventory(r api.DockerInventory) {
	var rows [][]string
	for _, i := range r.Images {
		rows = append(rows, []string{shortID(i.ID), strings.Join(i.Tags, ","), fmt.Sprint(i.Size), time.Unix(i.Created, 0).UTC().Format(time.RFC3339)})
	}
	e.table("IMAGE	TAGS	SIZE	CREATED", rows)
	rows = nil
	for _, n := range r.Networks {
		var pools []string
		for _, s := range n.Subnets {
			pools = append(pools, s.Subnet)
		}
		rows = append(rows, []string{shortID(n.ID), n.Name, n.Driver, n.Scope, strings.Join(pools, ","), created(n.CreatedAt), usedBy(n.Users)})
	}
	fmt.Fprintln(e.out)
	e.table("NETWORK	NAME	DRIVER	SCOPE	SUBNETS	CREATED	USED BY", rows)
	rows = nil
	for _, v := range r.Volumes {
		rows = append(rows, []string{v.Name, v.Driver, created(v.CreatedAt), usedBy(v.Users), v.Mountpoint})
	}
	fmt.Fprintln(e.out)
	e.table("VOLUME	DRIVER	CREATED	USED BY	MOUNTPOINT", rows)
}

// created is a creation time (unix seconds; 0 = the engine did not say).
func created(at int64) string {
	if at == 0 {
		return "-"
	}
	return time.Unix(at, 0).UTC().Format(time.RFC3339)
}

// usedBy lists the containers that use an object ("-" when none).
func usedBy(users []string) string {
	if len(users) == 0 {
		return "-"
	}
	return strings.Join(users, ",")
}

// shortID is a Docker ID's first 12 hex digits (without "sha256:").
func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func mountString(m api.DockerMount) string {
	mode := "ro"
	if m.RW {
		mode = "rw"
	}
	return fmt.Sprintf("%s %s -> %s (%s)", m.Type, m.Source, m.Destination, mode)
}
