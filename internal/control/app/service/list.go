package service

import (
	"context"

	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

// List returns every service record (history sampling and similar readers).
func (m *Module) List(ctx context.Context) ([]svc.Record, error) {
	recs, _, err := m.records(ctx)
	return recs, err
}
