package module

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// FieldsAPI converts an engine FieldSet to the wire FieldSet.
func FieldsAPI(f schema.FieldSet) api.FieldSet {
	if f.IsAll() {
		return api.AllFields()
	}
	names := f.Names()
	if len(names) == 0 {
		return api.NoFields()
	}
	return api.FieldSet{List: names}
}

// FieldsSchema converts a wire FieldSet to the engine FieldSet.
func FieldsSchema(f api.FieldSet) schema.FieldSet {
	if f.All {
		return schema.AllFields()
	}
	if len(f.List) == 0 {
		return schema.NoFields()
	}
	return schema.SomeFields(f.List...)
}
