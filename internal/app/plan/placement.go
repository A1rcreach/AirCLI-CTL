package plan

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Placement places the certificates the gateway's sites reference and
// loads the sites (refactor-plan D-13, T-82). The plaintext key exists
// only in the gateway's runtime directory (tmpfs) while it runs:
// certs/ (0700) holds <name>-<id>.key (PKCS#8 PEM) and .crt (0600), owned by the
// gateway account, where id names the sealed key and chain, so a renewed
// or replaced certificate is a new pair of files. Order: every
// referenced certificate is read first (one missing: nothing is written
// or loaded, the gateway keeps what it runs); the new files are written;
// the composed configuration is loaded; only after the load succeeded
// the files no longer referenced go. One placement runs at a time.
type Placement struct {
	Spec      *machine.Gateway
	Runtime   port.GatewayRuntime
	Files     port.Files
	Creds     port.Creds
	Layout    layout.Layout
	Directory port.Directory
	// Units reports the gateway's state and follows it (the loop, Run).
	Units port.UnitObserver
	Log   *slog.Logger
	// Events and Notify report the loop's failures and recovery.
	Events event.Publisher
	Notify module.Notifier
	// Debounce overrides PlacementDebounce (tests).
	Debounce time.Duration

	mu        sync.Mutex // one placement at a time; guards the fields below
	placedPID uint32     // the gateway process the last successful placement loaded
	backoff   time.Duration
	failing   bool // the loop's last pass failed
	once      sync.Once
	trigger   chan struct{}
}

// Sites is the site blocks last applied (nil: none yet).
func (p *Placement) Sites() ([]byte, error) {
	b, _, err := p.Files.ReadFile(p.Layout.GatewaySites(), maxSites)
	if notExist(err) {
		return nil, nil
	}
	return b, err
}

// maxSites bounds the stored site blocks read back.
const maxSites = 1<<20 + 4096

// placed is one certificate read for placement.
type placed struct {
	name, base   string
	cipher, cert []byte
}

// Place places what sites reference and loads them; on success it notes
// the gateway process that got the load: the main PID read before it (a
// process started meanwhile has another PID, so its own active signal
// still gets a placement).
func (p *Placement) Place(ctx context.Context, sites []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	st, err := p.Units.Status(ctx, p.Spec.Unit)
	if err != nil {
		return err
	}
	if err := p.place(ctx, sites); err != nil {
		return err
	}
	p.placedPID = st.MainPID
	if p.failing {
		// placed by proxy.apply while the loop is failing: the loop
		// places again at once and reports the recovery
		p.backoff = 0
		p.Trigger()
	}
	return nil
}

func (p *Placement) place(ctx context.Context, sites []byte) error {
	names, err := machine.CheckGatewaySites(string(sites))
	if err != nil {
		return fault.New(fault.Invalid, "the gateway's sites: %v", err)
	}
	dir := p.Spec.CertDir()
	var certs []placed
	for _, n := range names {
		d := path.Join(p.Layout.Certs(), n)
		cipher, err := p.read(path.Join(d, certKey))
		if err != nil {
			return err
		}
		chain, err := p.read(path.Join(d, certChain))
		if err != nil {
			return err
		}
		if cipher == nil || chain == nil {
			return fault.New(fault.NotFound, "certificate %s, which the gateway's sites reference, is not installed in the daemon (cert import or cert acme first): nothing was placed or loaded", n)
		}
		h := sha256.New()
		h.Write(cipher)
		h.Write(chain)
		certs = append(certs, placed{name: n, base: path.Join(dir, n+"-"+hex.EncodeToString(h.Sum(nil))[:16]), cipher: cipher, cert: chain})
	}
	u, err := p.Directory.User(p.Spec.User)
	if err != nil {
		return fault.New(fault.Unsafe, "gateway account %s: %v", p.Spec.User, err)
	}
	if err := p.Files.EnsureDir(dir, 0o700, int(u.UID), int(u.GID)); err != nil {
		return err
	}
	if err := p.Files.SetOwnerMode(dir, 0o700, int(u.UID), int(u.GID)); err != nil {
		return err
	}
	old, err := p.Files.List(dir)
	if err != nil {
		return err
	}
	bases := map[string]string{}
	keep := map[string]bool{}
	var wrote []string
	undo := func() {
		for _, f := range wrote {
			_ = p.Files.Remove(f)
		}
	}
	for _, c := range certs {
		bases[c.name] = c.base
		keep[path.Base(c.base)+".key"], keep[path.Base(c.base)+".crt"] = true, true
		if ok, err := p.Files.Exists(c.base + ".key"); err != nil || ok {
			if err != nil {
				undo()
				return err
			}
			continue
		}
		key, err := p.Creds.Open(ctx, c.cipher)
		if err != nil {
			undo()
			return fault.New(fault.Unsafe, "the key of certificate %s does not decrypt: %v", c.name, err)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
		clear(key)
		err = p.Files.WriteFile(c.base+".key", keyPEM, 0o600, int(u.UID), int(u.GID))
		clear(keyPEM)
		if err == nil {
			wrote = append(wrote, c.base+".key")
			err = p.Files.WriteFile(c.base+".crt", c.cert, 0o600, int(u.UID), int(u.GID))
		}
		if err != nil {
			undo()
			return err
		}
		wrote = append(wrote, c.base+".crt")
	}
	conf, err := p.Runtime.Compose(sites, bases)
	if err == nil {
		err = p.Runtime.Load(ctx, conf)
	}
	if err != nil {
		undo()
		return err
	}
	for _, f := range old {
		if !keep[f] && (strings.HasSuffix(f, ".key") || strings.HasSuffix(f, ".crt")) {
			if err := p.Files.Remove(path.Join(dir, f)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Clear removes every placed certificate file; a running gateway loads
// its startup file (no site) first, so nothing it runs names them.
func (p *Placement) Clear(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	st, err := p.Units.Status(ctx, p.Spec.Unit)
	if err != nil {
		return err
	}
	if st.ActiveState == "active" || st.ActiveState == "reloading" {
		if err := p.Runtime.Load(ctx, p.Runtime.Startup()); err != nil {
			return err
		}
	}
	dir := p.Spec.CertDir()
	files, err := p.Files.List(dir)
	if errors.Is(err, fault.NotFound) || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := p.Files.Remove(path.Join(dir, f)); err != nil {
			return err
		}
	}
	p.placedPID = 0
	return nil
}

// Installed is told of an installed certificate: one the applied sites
// reference is placed again (Trigger).
func (p *Placement) Installed(name string) {
	if used, err := p.References(name); err == nil && used {
		p.Trigger()
	}
}

// References reports whether the applied sites reference certificate name.
func (p *Placement) References(name string) (bool, error) {
	sites, err := p.Sites()
	if err != nil || sites == nil {
		return false, err
	}
	names, err := machine.CheckGatewaySites(string(sites))
	if err != nil {
		return false, err
	}
	for _, n := range names {
		if n == name {
			return true, nil
		}
	}
	return false, nil
}

func (p *Placement) read(f string) ([]byte, error) {
	ok, err := p.Files.Exists(f)
	if err != nil || !ok {
		return nil, err
	}
	b, _, err := p.Files.ReadFile(f, maxCertFile)
	return b, err
}
