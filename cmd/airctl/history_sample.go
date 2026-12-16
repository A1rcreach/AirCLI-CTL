package main

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/service"
)

// historySampler collects live stats for control-plane history sampling.
type historySampler struct{ services *service.Module }

func (h historySampler) Stats(ctx context.Context, name string) (api.Sample, error) {
	if h.services == nil || h.services.Machine == nil {
		return api.Sample{}, nil
	}
	return h.services.Machine.Stats(ctx, api.StateStatsParams{Service: name})
}
