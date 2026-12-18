// Package sso implements the isolated business Single Sign-On domain for
// hosted services and Caddy forward_auth. SSO accounts and tickets are
// strictly separated from the control-plane identity domain.
package sso

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dsso "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Repo is the persistence port owned by the SSO module.
type Repo = port.SSORepo

var ticketKeyBinding = port.Binding{Table: "sso_keys", Row: "ticket", Purpose: "sso-ticket-key"}

// Module implements business SSO authentication, forward-auth ticket
// issuance/verification, and admin-managed SSO user directory operations.
type Module struct {
	Env        module.Env
	Store      port.UnitOfWork[Repo]
	Passwords  port.Passwords
	Sealer     port.Sealer
	SessionTTL time.Duration
	TicketTTL  time.Duration
}

type idReader struct {
	ids interface{ Secret(int) []byte }
}

func (r idReader) Read(p []byte) (int, error) {
	b := r.ids.Secret(len(p))
	copy(p, b)
	return len(p), nil
}

func (m *Module) sessionTTL() time.Duration {
	if m.SessionTTL > 0 {
		return m.SessionTTL
	}
	return 12 * time.Hour
}

func (m *Module) ticketTTL() time.Duration {
	if m.TicketTTL > 0 {
		return m.TicketTTL
	}
	return 5 * time.Minute
}

func (m *Module) now() int64 { return m.Env.Clock.Now().Unix() }

// CreateAccount creates or updates a business SSO user (control-plane admin action).
func (m *Module) CreateAccount(ctx context.Context, username, displayName, email, password string, groups []string) (dsso.Account, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return dsso.Account{}, fault.New(fault.Invalid, "username and password required")
	}
	hash, err := m.Passwords.Hash(password)
	if err != nil {
		return dsso.Account{}, err
	}
	now := m.now()
	var out dsso.Account
	err = m.Store.Write(ctx, func(r Repo) error {
		cur, exists, err := r.SSOAccountGet(username)
		if err != nil {
			return err
		}
		created := now
		if exists {
			created = cur.CreatedAt
		}
		out = dsso.Account{
			Username:     username,
			DisplayName:  displayName,
			Email:        email,
			Groups:       append([]string{}, groups...),
			PasswordHash: hash,
			CreatedAt:    created,
			UpdatedAt:    now,
		}
		return r.SSOAccountPut(out)
	})
	return out, err
}

// SetGroups updates an SSO user's group memberships.
func (m *Module) SetGroups(ctx context.Context, username string, groups []string) error {
	return m.Store.Write(ctx, func(r Repo) error {
		a, ok, err := r.SSOAccountGet(username)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "sso account %s not found", username)
		}
		a.Groups = append([]string{}, groups...)
		a.UpdatedAt = m.now()
		return r.SSOAccountPut(a)
	})
}

// ListAccounts returns all SSO users.
func (m *Module) ListAccounts(ctx context.Context) ([]dsso.Account, error) {
	var out []dsso.Account
	err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		out, err = r.SSOAccountList()
		return err
	})
	return out, err
}

// DeleteAccount removes an SSO user and cascades its sessions.
func (m *Module) DeleteAccount(ctx context.Context, username string) error {
	return m.Store.Write(ctx, func(r Repo) error {
		return r.SSOAccountDelete(username)
	})
}

// Login authenticates an SSO user and returns an opaque session token.
func (m *Module) Login(ctx context.Context, username, password string) (string, dsso.Account, error) {
	var acct dsso.Account
	if err := m.Store.Read(ctx, func(r Repo) error {
		a, ok, err := r.SSOAccountGet(username)
		if err != nil {
			return err
		}
		if !ok || a.Disabled {
			return fault.New(fault.Denied, "invalid credentials")
		}
		acct = a
		return nil
	}); err != nil {
		return "", dsso.Account{}, err
	}
	if !m.Passwords.Verify(acct.PasswordHash, password) {
		return "", dsso.Account{}, fault.New(fault.Denied, "invalid credentials")
	}
	token := hex.EncodeToString(m.Env.IDs.Secret(32))
	now := m.now()
	sess := dsso.Session{
		IDHash:    sha256hex.Sum([]byte(token)),
		Username:  acct.Username,
		Groups:    append([]string{}, acct.Groups...),
		ExpiresAt: now + int64(m.sessionTTL().Seconds()),
		CreatedAt: now,
	}
	if err := m.Store.Write(ctx, func(r Repo) error { return r.SSOSessionPut(sess) }); err != nil {
		return "", dsso.Account{}, err
	}
	return token, acct, nil
}

// Logout revokes an SSO session token.
func (m *Module) Logout(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	return m.Store.Write(ctx, func(r Repo) error {
		return r.SSOSessionDelete(sha256hex.Sum([]byte(token)))
	})
}

// Authenticate validates an SSO session token and returns its active session.
func (m *Module) Authenticate(ctx context.Context, token string) (dsso.Session, error) {
	if token == "" {
		return dsso.Session{}, fault.New(fault.Denied, "sso session required")
	}
	now := m.now()
	var sess dsso.Session
	err := m.Store.Read(ctx, func(r Repo) error {
		s, ok, err := r.SSOSessionGet(sha256hex.Sum([]byte(token)))
		if err != nil {
			return err
		}
		if !ok || s.ExpiresAt <= now {
			return fault.New(fault.Denied, "sso session expired")
		}
		a, aok, err := r.SSOAccountGet(s.Username)
		if err != nil {
			return err
		}
		if !aok || a.Disabled {
			return fault.New(fault.Denied, "sso account disabled")
		}
		s.Groups = a.Groups
		sess = s
		return nil
	})
	return sess, err
}

func (m *Module) ensureTicketKey(ctx context.Context) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	var pub, privSealed []byte
	var ok bool
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		pub, privSealed, ok, err = r.SSOKeyGet()
		return err
	}); err != nil {
		return nil, nil, err
	}
	if ok {
		priv, err := m.Sealer.Open(ticketKeyBinding, privSealed)
		if err != nil {
			return nil, nil, err
		}
		return ed25519.PublicKey(pub), ed25519.PrivateKey(priv), nil
	}
	genPub, genPriv, err := platsign.Generate(idReader{m.Env.IDs})
	if err != nil {
		return nil, nil, err
	}
	sealed, err := m.Sealer.Seal(ticketKeyBinding, genPriv)
	if err != nil {
		return nil, nil, err
	}
	if err := m.Store.Write(ctx, func(r Repo) error {
		return r.SSOKeyPut(genPub, sealed)
	}); err != nil {
		return nil, nil, err
	}
	return ed25519.PublicKey(genPub), ed25519.PrivateKey(genPriv), nil
}

// IssueTicket mints a short-lived Ed25519-signed forward-auth ticket for a valid SSO session.
func (m *Module) IssueTicket(ctx context.Context, sessionToken string) (string, error) {
	sess, err := m.Authenticate(ctx, sessionToken)
	if err != nil {
		return "", err
	}
	_, priv, err := m.ensureTicketKey(ctx)
	if err != nil {
		return "", err
	}
	return dsso.SignTicket(priv, sess.Username, sess.Groups, m.ticketTTL(), m.now())
}

// VerifyForwardAuth verifies either a signed Ed25519 ticket (offline) or an active
// SSO session cookie, optionally requiring membership in at least one of requiredGroups.
func (m *Module) VerifyForwardAuth(ctx context.Context, sessionToken, ticketToken string, requiredGroups []string) (dsso.Ticket, error) {
	var t dsso.Ticket
	if ticketToken != "" {
		var pub []byte
		var ok bool
		if err := m.Store.Read(ctx, func(r Repo) error {
			var err error
			pub, _, ok, err = r.SSOKeyGet()
			return err
		}); err != nil {
			return dsso.Ticket{}, err
		}
		if ok {
			if verified, err := dsso.VerifyTicket(ed25519.PublicKey(pub), ticketToken, m.now()); err == nil {
				t = verified
			}
		}
	}
	if t.Sub == "" && sessionToken != "" {
		sess, err := m.Authenticate(ctx, sessionToken)
		if err != nil {
			return dsso.Ticket{}, err
		}
		t = dsso.Ticket{Sub: sess.Username, Groups: sess.Groups, Aud: dsso.TicketAudience, ExpUnix: sess.ExpiresAt}
	}
	if t.Sub == "" {
		return dsso.Ticket{}, fault.New(fault.Denied, "sso authentication required")
	}
	if len(requiredGroups) > 0 {
		allowed := false
		for _, g := range t.Groups {
			if slices.Contains(requiredGroups, g) {
				allowed = true
				break
			}
		}
		if !allowed {
			return dsso.Ticket{}, fault.New(fault.Denied, "sso group membership required")
		}
	}
	return t, nil
}
