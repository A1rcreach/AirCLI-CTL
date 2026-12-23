package x

import "github.com/A1rcreach/AirCLI-CTL/internal/api"

type call struct{ Params any }

func handle(c *call) string {
	return c.Params.(*api.NameParams).Name
}
