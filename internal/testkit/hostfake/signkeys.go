package hostfake

import "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/signkey"

// SigningKeys draws real key pairs (key generation is fast and has no
// side effects; there is nothing to fake).
type SigningKeys = signkey.Generator
