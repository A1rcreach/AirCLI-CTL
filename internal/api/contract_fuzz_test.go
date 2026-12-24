package api

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

func FuzzContractRequestJSON(f *testing.F) {
	f.Add([]byte(`{"id":"r1","op":"service.list","params":{}}`))
	f.Add([]byte(`{"id":"r2","op":"backup.target.create","params":{"name":"t","kind":"filesystem"}}`))
	f.Add([]byte(`{"id":"","op":"unknown.op","params":null}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{bad`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		var req Request
		if err := jsonstrict.Decode(data, &req); err != nil {
			return
		}
		if spec, ok := Ops[req.Op]; ok && spec.New != nil && len(req.Params) > 0 {
			dst := spec.New()
			_ = jsonstrict.Decode(req.Params, dst)
		}
	})
}
