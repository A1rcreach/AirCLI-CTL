package jit

import "sync"

// LiveSessions is the process-local registry of sessions that do not survive
// a process restart. Two kinds exist:
//
//   - transport: Enter/Leave around a connection whose close should revoke
//     transport-bound grants (web session channel; remote without login).
//   - sticky: EnterSticky for local-CLI operator bindings ("cli-op:<user>").
//     Sticky entries outlive short RPC connections on purpose — local CLI
//     has no long session to hang elevation on. They vanish only on process
//     restart so SweepExpired can reclaim operator-bound grants. This is
//     restart-reconcile, not disconnect-revoke.
type LiveSessions struct {
	mu     sync.RWMutex
	live   map[string]struct{}
	sticky map[string]struct{}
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

// EnterSticky registers a local-CLI operator session that survives transport
// Leave. Cleared only by process restart (empty registry).
func (s *LiveSessions) EnterSticky(sessionID string) {
	if sessionID == "" || s == nil {
		return
	}
	s.mu.Lock()
	if s.sticky == nil {
		s.sticky = map[string]struct{}{}
	}
	s.sticky[sessionID] = struct{}{}
	s.mu.Unlock()
}

// Has reports whether sessionID is currently registered (transport or sticky).
func (s *LiveSessions) Has(sessionID string) bool {
	if s == nil || sessionID == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.live[sessionID]; ok {
		return true
	}
	_, ok := s.sticky[sessionID]
	return ok
}
