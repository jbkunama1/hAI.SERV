package panel

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

// Anmeldestufen einer Sitzung.
const (
	stagePassword = "password" // Passwort ok, Code fehlt noch
	stageEnroll   = "enroll"   // Passwort ok, 2FA muss eingerichtet werden
	stageAuth     = "auth"     // vollständig angemeldet
)

// Zeitgrenzen für Sitzungen.
const (
	SessionIdle    = 30 * time.Minute
	SessionMax     = 12 * time.Hour
	PreAuthTimeout = 5 * time.Minute
)

type session struct {
	ID            string
	CSRF          string
	User          string
	Stage         string
	PendingSecret string
	Created       time.Time
	LastSeen      time.Time
}

type sessionStore struct {
	mu   sync.Mutex
	m    map[string]*session
	now  func() time.Time
	used map[string]uint64 // letzter verwendeter TOTP-Zeitschritt je Benutzer
}

func newSessionStore(now func() time.Time) *sessionStore {
	return &sessionStore{m: map[string]*session{}, used: map[string]uint64{}, now: now}
}

func token() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *sessionStore) create(user, stage string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.now()
	ss := &session{ID: token(), CSRF: token(), User: user, Stage: stage, Created: n, LastSeen: n}
	s.m[ss.ID] = ss
	return ss
}

func (s *sessionStore) get(id string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, ok := s.m[id]
	if !ok {
		return nil
	}
	n := s.now()
	limit := SessionIdle
	if ss.Stage != stageAuth {
		limit = PreAuthTimeout
	}
	if n.Sub(ss.LastSeen) > limit || n.Sub(ss.Created) > SessionMax {
		delete(s.m, id)
		return nil
	}
	ss.LastSeen = n
	return ss
}

// upgrade ersetzt die Sitzung durch eine neue ID (Schutz vor Session-Fixation).
func (s *sessionStore) upgrade(old *session, stage string) *session {
	s.mu.Lock()
	delete(s.m, old.ID)
	s.mu.Unlock()
	return s.create(old.User, stage)
}

func (s *sessionStore) delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
}

// useCounter verhindert, dass ein TOTP-Code zweimal benutzt wird.
func (s *sessionStore) useCounter(user string, c uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if last, ok := s.used[user]; ok && c <= last {
		return false
	}
	s.used[user] = c
	return true
}
