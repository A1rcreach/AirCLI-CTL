package api

import (
	"encoding/json"
	"fmt"
)

// requestDocument is the canonical bytes hashed and, for a sensitive
// operation, stored. Params is the projection, or null when it cannot be made.
type requestDocument struct {
	Op     Op  `json:"op"`
	Params any `json:"params"`
}

// RedactParams applies the one generated audit projection for a sensitive
// operation. Non-sensitive params are returned unchanged.
func RedactParams(op Op, params any) (any, error) {
	spec, ok := Ops[op]
	if !ok || !spec.Sensitive {
		return params, nil
	}
	return redactSensitiveGenerated(op, params)
}

// Document is the one audit projection of a request. Sensitive operations
// yield the canonical JSON body (callers hash those bytes and save the
// body on the intent) and clear the raw params. A projection failure still
// returns the null-params document and clears the raw params; callers
// audit that document and refuse the request. Non-sensitive operations
// return a nil body: callers hash the original frame themselves.
func Document(op Op, raw json.RawMessage, params any) (body []byte, err error) {
	spec, ok := Ops[op]
	if !ok || !spec.Sensitive {
		return nil, nil
	}
	defer clear(raw)
	projected, err := RedactParams(op, params)
	env := requestDocument{Op: op}
	if err == nil {
		env.Params = projected
	}
	var merr error
	body, merr = json.Marshal(env)
	if merr != nil {
		if err == nil {
			err = merr
		}
		return nil, err
	}
	return body, err
}

func invalidRedactionType(op Op, want string, got any) error {
	return fmt.Errorf("sensitive operation %s has params %T, want *%s", op, got, want)
}
