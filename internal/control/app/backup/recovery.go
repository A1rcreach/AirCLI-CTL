package backup

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

const (
	pendingKeyTTL  = 15 * time.Minute
	maxPendingKeys = 16
)

type pendingRecoveryKey struct {
	id          string
	pub         []byte
	fingerprint string
	confirmCode string
	isRotate    bool
	createdBy   string
	createdAt   int64
}

// pendingKeyStore is the bounded, TTL-pruned concurrency domain for in-flight
// recovery key initialization and rotation ceremonies.
type pendingKeyStore struct {
	mu   sync.Mutex
	keys map[string]pendingRecoveryKey
}

func (s *pendingKeyStore) pruneLocked(nowUnix int64) {
	ttl := int64(pendingKeyTTL.Seconds())
	for k, v := range s.keys {
		if nowUnix-v.createdAt > ttl {
			delete(s.keys, k)
		}
	}
	for len(s.keys) >= maxPendingKeys {
		var oldestKey string
		var oldestTS int64
		for k, v := range s.keys {
			if oldestKey == "" || v.createdAt < oldestTS {
				oldestKey = k
				oldestTS = v.createdAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.keys, oldestKey)
	}
}

func (s *pendingKeyStore) put(pendingID string, entry pendingRecoveryKey, nowUnix int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = map[string]pendingRecoveryKey{}
	}
	s.pruneLocked(nowUnix)
	s.keys[pendingID] = entry
}

func (s *pendingKeyStore) get(pendingID string, nowUnix int64) (pendingRecoveryKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(nowUnix)
	v, ok := s.keys[pendingID]
	return v, ok
}

func (s *pendingKeyStore) delete(pendingID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, pendingID)
}

func (s *pendingKeyStore) countAndHas(pendingID string) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.keys[pendingID]
	return len(s.keys), ok
}

// recoveryService owns recovery-key status, init/rotate ceremonies, and
// confirmation. It has no access to scheduler, spokes, or blob stores.
type recoveryService struct {
	store    port.UnitOfWork[port.BackupRepo]
	clock    clock.Clock
	ids      ids.IDs
	recCodec port.RecoveryKeyCodec
	pending  *pendingKeyStore
}

func (s recoveryService) status(c module.TypedCall[api.Empty]) (any, error) {
	ctx := c.Ctx
	var keys []dbackup.RecoveryKey
	counts := map[string]int{}
	if err := s.store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		keys, err = r.ListRecoveryKeys()
		if err != nil {
			return err
		}
		for _, k := range keys {
			n, err := r.CountSnapshotsByRecoveryFP(k.Fingerprint)
			if err != nil {
				return err
			}
			counts[k.Fingerprint] = n
		}
		return nil
	}); err != nil {
		return nil, err
	}
	out := make([]api.BackupRecoveryKeyInfo, 0, len(keys))
	var active *api.BackupRecoveryKeyInfo
	for _, k := range keys {
		info := api.BackupRecoveryKeyInfo{
			ID:            k.ID,
			Fingerprint:   k.Fingerprint,
			Active:        k.Active,
			SnapshotCount: counts[k.Fingerprint],
			CreatedBy:     k.CreatedBy,
			CreatedAt:     k.CreatedAt,
			RetiredAt:     k.RetiredAt,
		}
		out = append(out, info)
		if k.Active {
			cp := info
			active = &cp
		}
	}
	return api.BackupRecoveryKeyStatusResult{Active: active, Keys: out}, nil
}

func (s recoveryService) init(c module.TypedCall[api.BackupRecoveryKeyInitParams]) (any, error) {
	return s.startCeremony(c.Ctx, c, false)
}

func (s recoveryService) rotate(c module.TypedCall[api.BackupRecoveryKeyInitParams]) (any, error) {
	return s.startCeremony(c.Ctx, c, true)
}

func (s recoveryService) startCeremony(ctx context.Context, c module.TypedCall[api.BackupRecoveryKeyInitParams], isRotate bool) (any, error) {
	p := c.Params
	var active dbackup.RecoveryKey
	var hasActive bool
	var prevSnaps int
	if err := s.store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		active, hasActive, err = r.ActiveRecoveryKey()
		if err != nil {
			return err
		}
		if hasActive {
			prevSnaps, err = r.CountSnapshotsByRecoveryFP(active.Fingerprint)
		}
		return err
	}); err != nil {
		return nil, err
	}
	if !isRotate && hasActive {
		return nil, fault.New(fault.Conflict, "an active recovery key already exists; use rotate")
	}
	if isRotate && !hasActive {
		return nil, fault.New(fault.NotFound, "no active recovery key to rotate; use init")
	}

	var pub []byte
	var fp, carrier string
	if strings.TrimSpace(p.PubX25519B64) != "" {
		rawPub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(p.PubX25519B64))
		if err != nil || len(rawPub) != 32 {
			return nil, fault.New(fault.Invalid, "pub_x25519_b64 must decode to 32 bytes")
		}
		pub = rawPub
		if s.recCodec == nil {
			return nil, fault.New(fault.Internal, "recovery key codec not configured")
		}
		fp = fingerprintPub(pub)
	} else {
		if s.recCodec == nil {
			return nil, fault.New(fault.Internal, "recovery key codec not configured")
		}
		if p.Format != "bech32" && p.Format != "mnemonic" {
			return nil, fault.New(fault.Invalid, "format must be 'bech32' or 'mnemonic'")
		}
		seed, gpub, gfp, err := s.recCodec.Generate()
		if err != nil {
			return nil, err
		}
		defer clear(seed)
		if p.Format == "bech32" {
			carrier, err = s.recCodec.EncodeBech32(seed)
		} else {
			carrier, err = s.recCodec.EncodeMnemonic(seed)
		}
		if err != nil {
			return nil, err
		}
		pub, fp = gpub, gfp
	}

	pendingID := s.ids.New()
	confirmCode := fp[len(fp)-8:]
	nowUnix := s.clock.Now().Unix()
	s.pending.put(pendingID, pendingRecoveryKey{
		id:          s.ids.New(),
		pub:         pub,
		fingerprint: fp,
		confirmCode: confirmCode,
		isRotate:    isRotate,
		createdBy:   c.Caller.User,
		createdAt:   nowUnix,
	}, nowUnix)

	res := api.BackupRecoveryKeyInitResult{
		PendingID:     pendingID,
		Fingerprint:   fp,
		ConfirmHint:   "enter the last 8 hex characters of the fingerprint",
		Carrier:       carrier,
		PreviousSnaps: prevSnaps,
	}
	if hasActive {
		res.PreviousKeyFP = active.Fingerprint
	}
	return res, nil
}

func (s recoveryService) confirm(c module.TypedCall[api.BackupRecoveryKeyConfirmParams]) (any, error) {
	ctx := c.Ctx
	p := c.Params
	pend, ok := s.pending.get(p.PendingID, s.clock.Now().Unix())
	if !ok {
		return nil, fault.New(fault.NotFound, "pending recovery key ceremony %q not found", p.PendingID)
	}
	if !strings.EqualFold(strings.TrimSpace(p.Code), pend.confirmCode) {
		return nil, fault.New(fault.Invalid, "recovery key confirmation code does not match")
	}

	now := s.clock.Now().Unix()
	rk := dbackup.RecoveryKey{
		ID:          pend.id,
		Fingerprint: pend.fingerprint,
		PubX25519:   pend.pub,
		Active:      true,
		CreatedBy:   pend.createdBy,
		CreatedAt:   now,
	}
	if err := s.store.Write(ctx, func(r port.BackupRepo) error {
		if pend.isRotate {
			if err := r.RetireActiveRecoveryKeys(now); err != nil {
				return err
			}
		}
		return r.InsertRecoveryKey(rk)
	}); err != nil {
		return nil, err
	}

	s.pending.delete(p.PendingID)

	return api.BackupRecoveryKeyInfo{
		ID:          rk.ID,
		Fingerprint: rk.Fingerprint,
		Active:      true,
		CreatedBy:   rk.CreatedBy,
		CreatedAt:   rk.CreatedAt,
	}, nil
}
