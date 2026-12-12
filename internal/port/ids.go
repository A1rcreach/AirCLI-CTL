package port

// IDs generates identifiers: request ids, journal operation ids, plan ids,
// scratch names, one-time tokens. Nothing else builds random identifiers
// (archtest rule ids); the composition root injects the crypto/rand
// adapter, tests a deterministic fake.
type IDs interface {
	// New returns a fresh identifier that sorts by creation time:
	// "20261211T194200-0123456789abcdef" (UTC second, 64 random bits).
	New() string
	// Token returns an unguessable capability: 256 random bits as 64 hex
	// digits (one-time login links, session cookies).
	Token() string
	// Secret returns n random bytes for a value the caller seals at once
	// (cred.seal generate); the caller clears them.
	Secret(n int) []byte
}
