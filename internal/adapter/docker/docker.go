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
