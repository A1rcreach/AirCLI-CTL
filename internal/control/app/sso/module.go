// Package sso implements the isolated business Single Sign-On domain for
// hosted services, Caddy forward_auth, and minimal OIDC (Authorization Code + PKCE).
// SSO accounts, sessions, and tokens are strictly isolated from the control-plane
// identity domain and never grant control-plane access.
package sso

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
	dsso "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Repo is the persistence port owned by the SSO module.
type Repo = port.SSORepo

const (
	// MinPassword is the minimum password length for business SSO users.
	MinPassword = 12
	maxFailures = 5
	lockSeconds = 300
	keyGraceSec = 24 * 3600
)

type cachedTicketKey struct {
	id        string
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	retiredAt int64
}

// Module implements business SSO authentication, forward-auth ticket
// issuance/verification, admin-managed SSO user directory operations, and
// the isolated OIDC IdP.
type Module struct {
	Env        module.Env
	Store      port.UnitOfWork[Repo]
	Passwords  port.Passwords
	Sealer     port.Sealer
	KeyGen     port.SigningKeys
	Issuer     string
	Decoy      string
	SessionTTL time.Duration
	TicketTTL  time.Duration
	Values     SettingReader

	keyMu      sync.RWMutex
	ticketKeys []cachedTicketKey

	oidcMu   sync.Mutex
	oidcKeys map[string]oidc.Key
}

// Name is the module name.
func (m *Module) Name() string { return "sso" }

// Ops returns the control-plane administrative operations for managing the
// isolated SSO user directory, sessions, signing keys, and OIDC clients.
func (m *Module) Ops() []module.OpDef {
	kind := module.Kind(module.System)
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpSSOAccountCreate, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: kind}, m.opAccountCreate),
		module.Typed(module.OpDef{Op: api.OpSSOAccountList, Meta: auth, Effect: module.Read, Resource: kind}, m.opAccountList),
		module.Typed(module.OpDef{Op: api.OpSSOAccountDelete, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.opAccountDelete),
		module.Typed(module.OpDef{Op: api.OpSSOAccountGroupsSet, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: kind}, m.opAccountGroupsSet),
		module.Typed(module.OpDef{Op: api.OpSSOSessionList, Meta: auth, Effect: module.Read, Resource: kind}, m.opSessionList),
		module.Typed(module.OpDef{Op: api.OpSSOSessionRevoke, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: kind}, m.opSessionRevoke),
		module.Typed(module.OpDef{Op: api.OpSSOKeyRotate, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.opKeyRotate),
		module.Typed(module.OpDef{Op: api.OpSSOOIDCClientList, Meta: auth, Effect: module.Read, Resource: kind}, m.opOIDCClientList),
		module.Typed(module.OpDef{Op: api.OpSSOOIDCClientCreate, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.opOIDCClientCreate),
		module.Typed(module.OpDef{Op: api.OpSSOOIDCClientDelete, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.opOIDCClientDelete),
		module.Typed(module.OpDef{Op: api.OpSSOOIDCKeyList, Meta: auth, Effect: module.Read, Resource: kind}, m.opOIDCKeyList),
		module.Typed(module.OpDef{Op: api.OpSSOOIDCKeyRotate, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind}, m.opOIDCKeyRotate),
	}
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

// Run periodically sweeps expired SSO sessions and OIDC authorization codes.
func (m *Module) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = m.Sweep(ctx)
		}
	}
}

// Sweep removes expired SSO sessions and OIDC codes.
func (m *Module) Sweep(ctx context.Context) error {
	now := m.now()
	return m.Store.Write(ctx, func(r Repo) error {
		if _, err := r.SSOSessionSweep(now); err != nil {
			return err
		}
		_, err := r.PruneSSOOIDC(now, m.graceSeconds(ctx))
		return err
	})
}

// CreateAccount creates a new business SSO user (returns fault.Conflict if it already exists).
func (m *Module) CreateAccount(ctx context.Context, username, displayName, email, password string, groups []string) (dsso.Account, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return dsso.Account{}, fault.User(fault.Invalid, "err.detail.sso.username_required", nil, "username required")
	}
	if len(password) < MinPassword {
		return dsso.Account{}, fault.User(fault.Invalid, "err.detail.identity.password_must_be_at_least_characters", map[string]string{"least": fmt.Sprint(MinPassword)}, "password must be at least %d characters", MinPassword)
	}
	hash, err := m.Passwords.Hash(password)
	if err != nil {
		return dsso.Account{}, err
	}
	now := m.now()
	var out dsso.Account
	err = m.Store.Write(ctx, func(r Repo) error {
		if _, exists, err := r.SSOAccountGet(username); err != nil {
			return err
		} else if exists {
			return fault.User(fault.Conflict, "err.detail.sso.account_already_exists", map[string]string{"account": fmt.Sprint(username)}, "sso account %s already exists", username)
		}
		out = dsso.Account{
			Username:     username,
			DisplayName:  displayName,
			Email:        email,
			Groups:       append([]string{}, groups...),
			PasswordHash: hash,
			CreatedAt:    now,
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
			return fault.User(fault.NotFound, "err.detail.sso.account_not_found", map[string]string{"account": fmt.Sprint(username)}, "sso account %s not found", username)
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

// Login authenticates an SSO user with constant-time decoy verification and lockout.
func (m *Module) Login(ctx context.Context, username, password string) (string, dsso.Account, error) {
	now := m.now()
	var acct dsso.Account
	var found bool
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		acct, found, err = r.SSOAccountGet(strings.TrimSpace(username))
		return err
	}); err != nil {
		return "", dsso.Account{}, err
	}
	if !found || acct.Disabled || acct.PasswordHash == "" {
		if m.Decoy != "" {
			_ = m.Passwords.Verify(m.Decoy, password)
		}
		return "", dsso.Account{}, fault.User(fault.Denied, "err.detail.sso.invalid_credentials", nil, "invalid credentials")
	}
	if acct.LockedUntil > now {
		_ = m.Passwords.Verify(acct.PasswordHash, password)
		return "", dsso.Account{}, fault.User(fault.Denied, "err.detail.sso.invalid_credentials", nil, "invalid credentials")
	}
	if !m.Passwords.Verify(acct.PasswordHash, password) {
		_ = m.Store.Write(ctx, func(r Repo) error {
			cur, ok, err := r.SSOAccountGet(acct.Username)
			if err != nil || !ok {
				return err
			}
			cur.Failures++
			if cur.Failures >= maxFailures {
				cur.LockedUntil = now + lockSeconds
			}
			cur.UpdatedAt = now
			return r.SSOAccountPut(cur)
		})
		return "", dsso.Account{}, fault.User(fault.Denied, "err.detail.sso.invalid_credentials", nil, "invalid credentials")
	}
	if acct.Failures > 0 || acct.LockedUntil > 0 {
		_ = m.Store.Write(ctx, func(r Repo) error {
			cur, ok, err := r.SSOAccountGet(acct.Username)
			if err != nil || !ok {
				return err
			}
			cur.Failures = 0
			cur.LockedUntil = 0
			cur.UpdatedAt = now
			return r.SSOAccountPut(cur)
		})
	}
	token := hex.EncodeToString(m.Env.IDs.Secret(32))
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
		return dsso.Session{}, fault.User(fault.Denied, "err.detail.sso.session_required", nil, "sso session required")
	}
	now := m.now()
	var sess dsso.Session
	err := m.Store.Read(ctx, func(r Repo) error {
		s, ok, err := r.SSOSessionGet(sha256hex.Sum([]byte(token)))
		if err != nil {
			return err
		}
		if !ok || s.ExpiresAt <= now {
			return fault.User(fault.Denied, "err.detail.sso.session_expired", nil, "sso session expired")
		}
		a, aok, err := r.SSOAccountGet(s.Username)
		if err != nil {
			return err
		}
		if !aok || a.Disabled {
			return fault.User(fault.Denied, "err.detail.sso.account_disabled", nil, "sso account disabled")
		}
		s.Groups = a.Groups
		sess = s
		return nil
	})
	return sess, err
}

func ticketBinding(id string) port.Binding {
	return port.Binding{Table: "sso_keys", Row: id, Purpose: "sso-ticket-key"}
}

func (m *Module) loadTicketKeys(ctx context.Context) ([]cachedTicketKey, error) {
	m.keyMu.RLock()
	if len(m.ticketKeys) > 0 {
		out := append([]cachedTicketKey(nil), m.ticketKeys...)
		m.keyMu.RUnlock()
		return out, nil
	}
	m.keyMu.RUnlock()

	var rows []port.SSOKey
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		rows, err = r.SSOKeyList()
		return err
	}); err != nil {
		return nil, err
	}
	now := m.now()
	var loaded []cachedTicketKey
	for _, row := range rows {
		if row.RetiredAt > 0 && row.RetiredAt+keyGraceSec <= now {
			continue
		}
		priv, err := m.Sealer.Open(ticketBinding(row.ID), row.PrivSealed)
		if err != nil {
			continue
		}
		loaded = append(loaded, cachedTicketKey{
			id:        row.ID,
			pub:       ed25519.PublicKey(row.Pub),
			priv:      ed25519.PrivateKey(priv),
			retiredAt: row.RetiredAt,
		})
	}
	m.keyMu.Lock()
	m.ticketKeys = loaded
	m.keyMu.Unlock()
	return loaded, nil
}

func (m *Module) ensureActiveTicketKey(ctx context.Context) (cachedTicketKey, error) {
	keys, err := m.loadTicketKeys(ctx)
	if err != nil {
		return cachedTicketKey{}, err
	}
	for _, k := range keys {
		if k.retiredAt == 0 {
			return k, nil
		}
	}
	return m.rotateTicketKeyLocked(ctx)
}

// RotateTicketKey retires the current Ed25519 ticket signing key and creates a new one.
func (m *Module) RotateTicketKey(ctx context.Context) (string, error) {
	k, err := m.rotateTicketKeyLocked(ctx)
	return k.id, err
}

func (m *Module) rotateTicketKeyLocked(ctx context.Context) (cachedTicketKey, error) {
	genPub, genPriv, err := platsign.Generate(idReader{m.Env.IDs})
	if err != nil {
		return cachedTicketKey{}, err
	}
	kid := m.Env.IDs.New()
	sealed, err := m.Sealer.Seal(ticketBinding(kid), genPriv)
	if err != nil {
		return cachedTicketKey{}, err
	}
	now := m.now()
	if err := m.Store.Write(ctx, func(r Repo) error {
		existing, err := r.SSOKeyList()
		if err != nil {
			return err
		}
		for _, k := range existing {
			if k.RetiredAt == 0 {
				if err := r.SSOKeyRetire(k.ID, now); err != nil {
					return err
				}
			}
		}
		return r.SSOKeyPut(port.SSOKey{ID: kid, Pub: genPub, PrivSealed: sealed, CreatedAt: now})
	}); err != nil {
		return cachedTicketKey{}, err
	}
	m.keyMu.Lock()
	m.ticketKeys = nil
	m.keyMu.Unlock()
	return cachedTicketKey{id: kid, pub: ed25519.PublicKey(genPub), priv: ed25519.PrivateKey(genPriv)}, nil
}

// PublicTicketKeys returns live Ed25519 public keys for Hub->Spoke offline verification sync.
func (m *Module) PublicTicketKeys(ctx context.Context) ([]port.SSOVerifyKey, error) {
	if _, err := m.ensureActiveTicketKey(ctx); err != nil {
		return nil, err
	}
	keys, err := m.loadTicketKeys(ctx)
	if err != nil {
		return nil, err
	}
	now := m.now()
	out := make([]port.SSOVerifyKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, port.SSOVerifyKey{ID: k.id, Pub: k.pub, UpdatedAt: now})
	}
	return out, nil
}

// SyncVerifyKeys stores Hub-synced public keys on a Spoke for offline forward-auth.
func (m *Module) SyncVerifyKeys(ctx context.Context, keys []port.SSOVerifyKey) error {
	return m.Store.Write(ctx, func(r Repo) error {
		return r.SSOVerifyKeyReplaceAll(keys)
	})
}

// IssueTicket mints a short-lived Ed25519-signed forward-auth ticket for a valid SSO session.
func (m *Module) IssueTicket(ctx context.Context, sessionToken string) (string, error) {
	sess, err := m.Authenticate(ctx, sessionToken)
	if err != nil {
		return "", err
	}
	var email string
	_ = m.Store.Read(ctx, func(r Repo) error {
		if a, ok, err := r.SSOAccountGet(sess.Username); err == nil && ok {
			email = a.Email
		}
		return nil
	})
	k, err := m.ensureActiveTicketKey(ctx)
	if err != nil {
		return "", err
	}
	return dsso.SignTicketWithKey(k.priv, k.id, sess.Username, email, sess.Groups, m.ticketTTL(), m.now())
}

// ErrGroupDenied indicates the user is authenticated but lacks required group membership (HTTP 403).
var ErrGroupDenied = fault.User(fault.Denied, "err.detail.sso.group_membership_required", nil, "sso group membership required")

// VerifyForwardAuth verifies either a signed Ed25519 ticket (offline, using local or
// Hub-synced keys) or an active SSO session cookie, optionally requiring membership in
// at least one of requiredGroups.
func (m *Module) VerifyForwardAuth(ctx context.Context, sessionToken, ticketToken string, requiredGroups []string) (dsso.Ticket, error) {
	var t dsso.Ticket
	now := m.now()
	if ticketToken != "" {
		var pubs [][]byte
		if keys, err := m.loadTicketKeys(ctx); err == nil {
			for _, k := range keys {
				pubs = append(pubs, k.pub)
			}
		}
		if len(pubs) == 0 {
			_ = m.Store.Read(ctx, func(r Repo) error {
				vks, err := r.SSOVerifyKeyList()
				if err != nil {
					return err
				}
				for _, vk := range vks {
					pubs = append(pubs, vk.Pub)
				}
				return nil
			})
		}
		for _, pub := range pubs {
			if verified, err := dsso.VerifyTicket(ed25519.PublicKey(pub), ticketToken, now); err == nil {
				t = verified
				break
			}
		}
	}
	if t.Sub == "" && sessionToken != "" {
		sess, err := m.Authenticate(ctx, sessionToken)
		if err != nil {
			return dsso.Ticket{}, err
		}
		var email string
		_ = m.Store.Read(ctx, func(r Repo) error {
			if a, ok, err := r.SSOAccountGet(sess.Username); err == nil && ok {
				email = a.Email
			}
			return nil
		})
		t = dsso.Ticket{Sub: sess.Username, Email: email, Groups: sess.Groups, Aud: dsso.TicketAudience, ExpUnix: sess.ExpiresAt}
	}
	if t.Sub == "" {
		return dsso.Ticket{}, fault.User(fault.Denied, "err.detail.sso.authentication_required", nil, "sso authentication required")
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
			return dsso.Ticket{}, ErrGroupDenied
		}
	}
	return t, nil
}

// ---- control-plane admin Op handlers ----

func (m *Module) opAccountCreate(c module.TypedCall[api.SSOAccountCreateParams]) (any, error) {
	p := c.Params
	acct, err := m.CreateAccount(c.Ctx, p.Username, p.DisplayName, p.Email, p.Password, p.Groups)
	if err != nil {
		return nil, err
	}
	return toAccountInfo(acct), nil
}

func (m *Module) opAccountList(c module.TypedCall[api.Empty]) (any, error) {
	list, err := m.ListAccounts(c.Ctx)
	if err != nil {
		return nil, err
	}
	out := make([]api.SSOAccountInfo, 0, len(list))
	for _, a := range list {
		out = append(out, toAccountInfo(a))
	}
	return out, nil
}

func (m *Module) opAccountDelete(c module.TypedCall[api.NameParams]) (any, error) {
	p := c.Params
	if err := m.DeleteAccount(c.Ctx, p.Name); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.sso.account_deleted", "name", p.Name)}, nil
}

func (m *Module) opAccountGroupsSet(c module.TypedCall[api.SSOAccountGroupsSetParams]) (any, error) {
	p := c.Params
	if err := m.SetGroups(c.Ctx, p.Username, p.Groups); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.sso.groups_updated", "user", p.Username)}, nil
}

func (m *Module) opSessionList(c module.TypedCall[api.Empty]) (any, error) {
	now := m.now()
	var list []dsso.Session
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		list, err = r.SSOSessionList()
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.SSOSessionInfo, 0, len(list))
	for _, s := range list {
		if s.ExpiresAt <= now {
			continue
		}
		out = append(out, api.SSOSessionInfo{
			IDHash: s.IDHash, Username: s.Username, Groups: s.Groups, ExpiresAt: s.ExpiresAt, CreatedAt: s.CreatedAt,
		})
	}
	return out, nil
}

func (m *Module) opSessionRevoke(c module.TypedCall[api.SSOSessionRevokeParams]) (any, error) {
	p := c.Params
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.SSOSessionDelete(p.IDHash) }); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.sso.session_revoked")}, nil
}

func (m *Module) opKeyRotate(c module.TypedCall[api.Empty]) (any, error) {
	kid, err := m.RotateTicketKey(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.SSOKeyRotateResult{KeyID: kid}, nil
}

func toAccountInfo(a dsso.Account) api.SSOAccountInfo {
	return api.SSOAccountInfo{
		Username:    a.Username,
		DisplayName: a.DisplayName,
		Email:       a.Email,
		Groups:      append([]string{}, a.Groups...),
		Disabled:    a.Disabled,
		CreatedAt:   a.CreatedAt,
		UpdatedAt:   a.UpdatedAt,
	}
}
