package jit

import "sync"

// LiveSessions is the process-local registry of transport sessions.
// They do not survive a process restart. Enter/Leave surround a connection
// whose close revokes transport-bound grants.
type LiveSessions struct {
	mu   sync.RWMutex
	live map[string]struct{}
}

// Enter registers a transport session as alive until leave runs (idempotent).
func (s *LiveSessions) Enter(sessionID string) (leave func()) {
	if sessionID == "" || s == nil {
		return func() {}
	}
	s.mu.Lock()
	if s.live == nil {
		s.live = map[string]struct{}{}
	}
	s.live[sessionID] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.live, sessionID)
			s.mu.Unlock()
		})
	}
}

// Has reports whether sessionID is a live transport session.
func (s *LiveSessions) Has(sessionID string) bool {
	if s == nil || sessionID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.live[sessionID]
	return ok
}
