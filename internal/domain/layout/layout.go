// Package layout names every path and mode of the airctl tree.
//
//	<root>                         root:root  0755
//	<root>/<kind>                  root:ops   3770  (sticky: members cannot replace others' entries)
//	<root>/<kind>/<name>           root:ops   2770  service directory (ReadWritePaths)
//	<root>/backups                 root:ops   2750
//	<root>/backups/<name>          root:ops   2750  archives root:ops 0640
//	<root>/.airctl                 root:root  0755
//	<root>/.airctl/bin             root:root  0755  airctl-<release> 0755
//	<root>/.airctl/state           root:root  0700  airctl.db (0600), journal/, keys/, secrets/, creds/, scratch/, releases/
//	<root>/.airctl/control         root:root  0751  (others may traverse)
//	<root>/.airctl/control/data    <ctl>:<ctl> 0700  ctl.db (0600)
//	<root>/.airctl/control/channels root:<ctl> 0750  connection certificate bundles
//
// /usr/local/bin/airctl is a single-level stable link to .airctl/bin/airctl-<release>.
// airctl units ExecStart the version file directly. CredExec may use the stable link.
package layout

import "path"

// Modes.
const (
	RootMode             = 0o755
	KindMode             = 0o3770
	ServiceMode          = 0o2770
	ServiceSubMode       = 0o2770
	BackupsMode          = 0o2750
	ArchiveMode          = 0o640
	AirctlMode           = 0o755
	BinMode              = 0o755
	StateMode            = 0o700
	ControlMode          = 0o751
	ControlDataMode      = 0o700
	ControlChannelsMode  = 0o750
	PrivateFileMode      = 0o600
	BinaryFileMode       = 0o755
)

// Stable link and legacy paths (not under Root).
const (
	BinLink     = "/usr/local/bin/airctl"
	LegacyLibDir = "/usr/local/lib/airctl" // refused when present; binaries live under .airctl/bin
)

// Layout resolves paths below Root.
type Layout struct{ Root string }

// Airctl is the root-owned control directory (.airctl).
func (l Layout) Airctl() string { return path.Join(l.Root, ".airctl") }

// Bin holds versioned airctl binaries.
func (l Layout) Bin() string { return path.Join(l.Airctl(), "bin") }

// Binary is the immutable release file airctl-<release>.
func (l Layout) Binary(release string) string {
	return path.Join(l.Bin(), "airctl-"+release)
}

// State is the root-only host-agent state directory.
func (l Layout) State() string { return path.Join(l.Airctl(), "state") }

// Control is the control-service tree (traversable).
func (l Layout) Control() string { return path.Join(l.Airctl(), "control") }

// ControlData holds ctl.db (control-service account only).
func (l Layout) ControlData() string { return path.Join(l.Control(), "data") }

// ControlChannels holds connection certificate bundles.
func (l Layout) ControlChannels() string { return path.Join(l.Control(), "channels") }

// ControlDB is the control service SQLite database.
func (l Layout) ControlDB() string { return path.Join(l.ControlData(), "ctl.db") }

// LinkCA holds the host agent's link CA (app/linkca).
func (l Layout) LinkCA() string { return path.Join(l.State(), "linkca") }

// Certs holds a directory per site certificate (sealed key, chain).
func (l Layout) Certs() string { return path.Join(l.State(), "certs") }

// DB is the host-agent SQLite database.
func (l Layout) DB() string { return path.Join(l.State(), "airctl.db") }

// OpBackups holds per-operation undo material.
func (l Layout) OpBackups() string { return path.Join(l.State(), "journal") }

// Keys holds generated private keys (root only).
func (l Layout) Keys() string { return path.Join(l.State(), "generated-keys") }

// Secrets holds the encrypted secret versions (<name>/<v>.cred).
func (l Layout) Secrets() string { return path.Join(l.State(), "secrets") }

// Creds holds the credentials the host agent sealed (cred.seal):
// <owner>/<name>.cred.
func (l Layout) Creds() string { return path.Join(l.State(), "creds") }

// CredFile is the sealed credential <name> of <owner>.
func (l Layout) CredFile(owner, name string) string {
	return path.Join(l.Creds(), owner, name+".cred")
}

// Scratch is a root-only scratch directory.
func (l Layout) Scratch() string { return path.Join(l.State(), "scratch") }

// Releases holds installation snapshots.
func (l Layout) Releases() string { return path.Join(l.State(), "releases") }

// Archives is the service archive directory.
func (l Layout) Archives() string { return path.Join(l.Root, "backups") }

// Kind returns <root>/<kind>.
func (l Layout) Kind(kind string) string { return path.Join(l.Root, kind) }

// LegacySystem is the pre-.airctl directory name. Install refuses when it exists.
func (l Layout) LegacySystem() string { return path.Join(l.Root, ".system") }

// OwnName is the top-level airctl directory under Root.
const OwnName = ".airctl"

// LegacyOwnName is the old top-level name.
const LegacyOwnName = ".system"
