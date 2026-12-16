package engine

import (
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Safety stands between the reconciler and every Revert call. It carries
// two protections against a revert storm:
//
//   - a per-resource rate limit: no more than MaxRevertsPerWindow reverts
//     per Window
//   - a circuit breaker per resource: if a resource keeps drifting again
//     right after being reverted, something is fighting drift-guard
//     (another tool, an admin, an attacker). After FightThreshold such
//     fights the breaker opens and the resource stays in alert-only until
//     the daemon is restarted. A human decides, not a loop
type Safety struct {
	cfg    SafetyConfig
	logger *slog.Logger
	now    func() time.Time

	mu         sync.Mutex
	reverts    map[string][]time.Time // successful revert timestamps, within Window
	fights     map[string]int         // consecutive "drifted again right after a revert"
	lastRevert map[string]time.Time
}

// SafetyConfig bounds the safety layer. Zero fields keep the defaults
type SafetyConfig struct {
	MaxRevertsPerWindow int
	Window              time.Duration
	FightThreshold      int
	FightWindow         time.Duration
}

// Defaults for SafetyConfig
const (
	DefaultMaxRevertsPerWindow = 3
	DefaultWindow              = 5 * time.Minute
	DefaultFightThreshold      = 3
	DefaultFightWindow         = 2 * time.Minute
)

// Decision is the safety layer's answer to a revert request
type Decision struct {
	Allowed bool
	Reason  string // empty when allowed
}

// NewSafety returns a Safety layer with zero fields of cfg replaced by
// their defaults
func NewSafety(logger *slog.Logger, cfg SafetyConfig) *Safety {
	if cfg.MaxRevertsPerWindow <= 0 {
		cfg.MaxRevertsPerWindow = DefaultMaxRevertsPerWindow
	}

	if cfg.Window <= 0 {
		cfg.Window = DefaultWindow
	}

	if cfg.FightThreshold <= 0 {
		cfg.FightThreshold = DefaultFightThreshold
	}

	if cfg.FightWindow <= 0 {
		cfg.FightWindow = DefaultFightWindow
	}

	return &Safety{
		cfg:        cfg,
		logger:     logger,
		now:        time.Now,
		reverts:    make(map[string][]time.Time),
		fights:     make(map[string]int),
		lastRevert: make(map[string]time.Time),
	}
}

// Decide reports whether a revert of id may proceed. It must be called
// when drift has just been observed: drift arriving within FightWindow of
// this resource's last revert counts as a fight, and enough fights open
// the breaker
func (s *Safety) Decide(id string) Decision {
	s.mu.Lock()
	defer s.mu.Unlock()

	if n := s.fights[id]; n >= s.cfg.FightThreshold {
		return Decision{Reason: fmt.Sprintf(
			"circuit breaker open for %s: drifted-and-reverted %d times in a row",
			id, n,
		)}
	}

	now := s.now()

	// Drop revert timestamps that fell out of the rate-limit window
	recent := s.reverts[id][:0]
	for _, t := range s.reverts[id] {
		if now.Sub(t) < s.cfg.Window {
			recent = append(recent, t)
		}
	}
	s.reverts[id] = recent

	if len(recent) >= s.cfg.MaxRevertsPerWindow {
		return Decision{Reason: fmt.Sprintf(
			"rate limit for %s: %d reverts in %s",
			id, len(recent), s.cfg.Window,
		)}
	}

	// A revert that did not stick looks like someone else is editing the
	// same state
	if last, ok := s.lastRevert[id]; ok && now.Sub(last) < s.cfg.FightWindow {
		s.fights[id]++
		n := s.fights[id]

		if n == s.cfg.FightThreshold {
			s.logger.Error("circuit breaker OPEN: something keeps undoing the revert, "+
				"stopping automatic reverts until restart",
				"resource", id, "fights", n)
		}
	}

	return Decision{Allowed: true}
}

// RecordRevert notes a successful revert of id
func (s *Safety) RecordRevert(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()

	s.reverts[id] = append(s.reverts[id], now)
	s.lastRevert[id] = now
}
