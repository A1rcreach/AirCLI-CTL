package backup

import "sync"

type pendingRecoveryKey struct {
	id          string
	pub         []byte
	fingerprint string
	confirmCode string
	isRotate    bool
	createdBy   string
	createdAt   int64
}

// pendingKeyStore guards in-flight recovery key ceremonies with its own mutex.
// Never acquired while holding schedulerState.mu or spokeRegistry.mu.
type pendingKeyStore struct {
	mu   sync.Mutex
	keys map[string]pendingRecoveryKey
}

func (s *pendingKeyStore) put(pendingID string, k pendingRecoveryKey, nowUnix int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys == nil {
		s.keys = map[string]pendingRecoveryKey{}
	}
	s.pruneLocked(nowUnix, true)
	s.keys[pendingID] = k
}

func (s *pendingKeyStore) get(pendingID string, nowUnix int64) (pendingRecoveryKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(nowUnix, false)
	k, ok := s.keys[pendingID]
	return k, ok
}

func (s *pendingKeyStore) delete(pendingID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.keys, pendingID)
}

func (s *pendingKeyStore) countAndHas(id string) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.keys[id]
	return len(s.keys), ok
}

func (s *pendingKeyStore) pruneLocked(nowUnix int64, makeRoom bool) {
	ttlSec := int64(pendingKeyTTL.Seconds())
	for k, v := range s.keys {
		if nowUnix-v.createdAt > ttlSec {
			delete(s.keys, k)
		}
	}
	if !makeRoom {
		return
	}
	for len(s.keys) >= maxPendingKeys {
		var oldestKey string
		var oldestTS int64
		first := true
		for k, v := range s.keys {
			if first || v.createdAt < oldestTS {
				oldestKey = k
				oldestTS = v.createdAt
				first = false
			}
		}
		delete(s.keys, oldestKey)
	}
}
