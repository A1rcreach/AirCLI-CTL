package module

import (
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// FieldsAPI converts an engine FieldSet to the wire FieldSet.
func FieldsAPI(f schema.FieldSet) api.FieldSet {
	if f.All {
		return api.AllFields()
	}
	if len(f.List) == 0 {
		return api.NoFields()
	}
	return api.FieldSet{List: slices.Clone(f.List)}
}

// FieldsSchema converts a wire FieldSet to the engine FieldSet.
func FieldsSchema(f api.FieldSet) schema.FieldSet {
	if f.All {
		return schema.AllFields()
	}
	if len(f.List) == 0 {
		return schema.NoFields()
	}
	return schema.FieldSet{List: slices.Clone(f.List)}
}
