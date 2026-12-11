// Package docker reports running containers via the docker CLI.
package docker

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sys/execx"
)

// CLI implements port.Containers.
type CLI struct{ Binary string }

// Running returns the names of running containers (empty without docker).
func (c *CLI) Running(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	if _, err := os.Stat(c.Binary); err != nil {
		return out, nil
	}
	res, err := execx.Run(ctx, []string{c.Binary, "ps", "--format", "{{.Names}}"}, execx.Options{Timeout: 20 * time.Second})
	if err != nil {
		return out, err
	}
	for _, n := range strings.Fields(string(res.Stdout)) {
		out[n] = true
	}
	return out, nil
}

// Mounts returns the bind sources of a container (empty without docker).
func (c *CLI) Mounts(ctx context.Context, container string) ([]string, error) {
	if _, err := os.Stat(c.Binary); err != nil {
		return nil, nil
	}
	res, err := execx.Run(ctx, []string{c.Binary, "inspect", "--format", "{{range .Mounts}}{{if eq .Type \"bind\"}}{{.Source}}\n{{end}}{{end}}", "--", container},
		execx.Options{Timeout: 20 * time.Second})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(res.Stdout), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, nil
}
