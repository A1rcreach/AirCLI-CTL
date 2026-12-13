// Package layout names every path and mode of the airctl tree.
//
//	<root>                 root:ops   3771  (setgid, sticky; others may traverse)
//	<root>/<kind>          root:ops   3770  (sticky: members cannot replace others' entries)
//	<root>/<kind>/<name>   root:ops   2770  service directory (ReadWritePaths)
//	<root>/backups         root:ops   2750
//	<root>/backups/<name>  root:ops   2750  archives root:ops 0640
//	<root>/.system         root:root  0755
//	<root>/.system/state   root:root  0700  airctl.db (0600), backups/, unit-backups/, keys/, secrets/, creds/, scratch/
package layout

import "path"

// Modes.
const (
	RootMode        = 0o3771
	KindMode        = 0o3770
	ServiceMode     = 0o2770
	ServiceSubMode  = 0o2770
	BackupsMode     = 0o2750
	ArchiveMode     = 0o640
	SystemMode      = 0o755
	StateMode       = 0o700
	DBMode          = 0o600
	PrivateFileMode = 0o600
)

// Layout resolves paths below Root.
type Layout struct{ Root string }

// System is the root-owned control directory.
func (l Layout) System() string { return path.Join(l.Root, ".system") }

// State is the root-only state directory.
func (l Layout) State() string { return path.Join(l.System(), "state") }

// LinkCA holds the daemon's link CA (app/linkca).
func (l Layout) LinkCA() string { return path.Join(l.State(), "linkca") }

// GatewaySites is the site blocks of the gateway as the CTL service last
// applied them (proxy.apply; no secret): the daemon composes and loads
// them, the file the gateway starts from holds none.
func (l Layout) GatewaySites() string { return path.Join(l.State(), "gateway-sites.caddy") }

// Certs holds a directory per site certificate (sealed key, chain).
func (l Layout) Certs() string { return path.Join(l.State(), "certs") }

// DB is the SQLite database.
func (l Layout) DB() string { return path.Join(l.State(), "airctl.db") }

// OpBackups holds per-operation undo material.
func (l Layout) OpBackups() string { return path.Join(l.State(), "journal") }

// Keys holds generated private keys (root only).
func (l Layout) Keys() string { return path.Join(l.State(), "generated-keys") }

// Secrets holds the encrypted secret versions (<name>/<v>.cred).
func (l Layout) Secrets() string { return path.Join(l.State(), "secrets") }

// Creds holds the credentials the daemon sealed (cred.seal):
// <owner>/<name>.cred.
func (l Layout) Creds() string { return path.Join(l.State(), "creds") }

// CredFile is the sealed credential <name> of <owner>.
func (l Layout) CredFile(owner, name string) string {
	return path.Join(l.Creds(), owner, name+".cred")
}

// Scratch is a root-only scratch directory.
func (l Layout) Scratch() string { return path.Join(l.State(), "scratch") }

// Archives is the service archive directory.
func (l Layout) Archives() string { return path.Join(l.Root, "backups") }

// Kind returns <root>/<kind>.
func (l Layout) Kind(kind string) string { return path.Join(l.Root, kind) }
