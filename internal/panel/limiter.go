package panel

import (
	"sync"
	"time"
)

// Grenzen für Fehlversuche.
const (
	MaxFailures = 5
	LockWindow  = 15 * time.Minute
)

type limiter struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string][]time.Time
}

func newLimiter(now func() time.Time) *limiter {
	return &limiter{now: now, m: map[string][]time.Time{}}
}

func (l *limiter) prune(key string) []time.Time {
	cut := l.now().Add(-LockWindow)
	v := l.m[key][:0]
	for _, t := range l.m[key] {
		if t.After(cut) {
			v = append(v, t)
		}
	}
	l.m[key] = v
	return v
}

// blocked meldet, ob einer der Schlüssel gesperrt ist.
func (l *limiter) blocked(keys ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		if len(l.prune(k)) >= MaxFailures {
			return true
		}
	}
	return false
}

func (l *limiter) fail(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		l.m[k] = append(l.prune(k), l.now())
	}
}

func (l *limiter) reset(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		delete(l.m, k)
	}
}
