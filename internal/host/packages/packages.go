// Package packages reports package installation state.
package packages

import (
	"context"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
)

// Query implements spi.Packages with dpkg-query.
type Query struct{ Binary string }

// Installed reports whether pkg is fully installed.
func (q *Query) Installed(ctx context.Context, pkg string) (bool, error) {
	res, err := execx.Run(ctx, []string{q.Binary, "-W", "-f=${Status}", "--", pkg}, execx.Options{Timeout: 30 * time.Second})
	if err != nil {
		if res.Code == 1 {
			return false, nil
		}
		return false, err
	}
	return strings.TrimSpace(string(res.Stdout)) == "install ok installed", nil
}
