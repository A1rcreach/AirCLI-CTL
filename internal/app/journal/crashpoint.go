package journal

// Staged is the crash point for material a use case creates before its
// operation is journaled (for example a generated key pair); such
// material must be removed by the module's startup sweep.
const Staged = "staged"

// Crashpoint marks a module-level crash point (crash-test binaries only).
func Crashpoint(typ, state string) { crashpoint(typ, state) }
