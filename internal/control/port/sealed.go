package port

import "encoding/json"

// SealJSON marshals v as JSON and seals it under b with s.
func SealJSON[T any](s Sealer, b Binding, v T) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return s.Seal(b, raw)
}

// OpenJSON opens sealed bytes under b with s and unmarshals JSON into T.
func OpenJSON[T any](s Sealer, b Binding, sealed []byte) (out T, err error) {
	raw, err := s.Open(b, sealed)
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	return out, err
}
