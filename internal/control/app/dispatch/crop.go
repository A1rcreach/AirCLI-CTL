package dispatch

import (
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/air-kit/go/authz/schema"
)

// crop keeps only the fields allowed by fs.
// Fails closed: any marshal/unmarshal failure or unexpected JSON shape returns
// an error rather than leaking uncropped data.
func crop(res any, fs schema.FieldSet) (json.RawMessage, error) {
	if fs.IsAll() {
		raw, err := json.Marshal(res)
		if err != nil {
			return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.internal"), fmt.Sprintf("encode result: %v", err))
		}
		return raw, nil
	}
	if res == nil {
		return json.RawMessage("null"), nil
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.crop_marshal_failed_v", "value", fmt.Sprint(err)), fmt.Sprintf("crop marshal failed: %v", err))
	}
	return cropRaw(raw, fs)
}

// cropRaw projects a raw JSON payload down to the fields allowed by fs.
// Fails closed on malformed JSON or unsupported root value types.
func cropRaw(raw json.RawMessage, fs schema.FieldSet) (json.RawMessage, error) {
	if fs.IsAll() {
		return raw, nil
	}
	if len(raw) == 0 {
		return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.crop_empty_response_payload"), "crop: empty response payload")
	}
	names := fs.Names()
	keep := make(map[string]struct{}, len(names))
	for _, f := range names {
		keep[f] = struct{}{}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err == nil && obj != nil {
		for k := range obj {
			if _, ok := keep[k]; !ok {
				delete(obj, k)
			}
		}
		out, err := json.Marshal(obj)
		if err != nil {
			return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.crop_encode_object_v", "value", fmt.Sprint(err)), fmt.Sprintf("crop encode object: %v", err))
		}
		return out, nil
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err == nil && arr != nil {
		out := make([]json.RawMessage, len(arr))
		for i, item := range arr {
			cropped, err := cropRaw(item, fs)
			if err != nil {
				return nil, err
			}
			out[i] = cropped
		}
		b, err := json.Marshal(out)
		if err != nil {
			return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.crop_encode_array_v", "value", fmt.Sprint(err)), fmt.Sprintf("crop encode array: %v", err))
		}
		return b, nil
	}
	if string(raw) == "null" {
		return raw, nil
	}
	return nil, api.ErrorText(api.CodeInternal, api.Detail("err.detail.ctl.crop_unsupported_response_shape"), "crop: unsupported response shape")
}
