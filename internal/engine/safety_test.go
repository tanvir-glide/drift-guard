package engine

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/tanvir-glide/drift-guard/internal/config"
)

func testSafety(cfg SafetyConfig) *Safety {
	s := NewSafety(slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)

	// A frozen clock makes window math exact
	now := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }

	return s
}

func TestSafety_RateLimit(t *testing.T) {
	s := testSafety(SafetyConfig{MaxRevertsPerWindow: 2, Window: time.Minute})

	for i := 0; i < 2; i++ {
		if d := s.Decide("r"); !d.Allowed {
			t.Fatalf("revert %d refused: %s", i+1, d.Reason)
		}

		s.RecordRevert("r")
	}

	d := s.Decide("r")
	if d.Allowed {
		t.Fatal("revert allowed past the rate limit")
	}

	if d.Reason == "" {
		t.Error("refusal must carry a reason")
	}

	// Another resource has its own budget
	if d := s.Decide("other"); !d.Allowed {
		t.Errorf("other resource refused: %s", d.Reason)
	}
}

func TestSafety_RateLimitWindowExpires(t *testing.T) {
	s := testSafety(SafetyConfig{MaxRevertsPerWindow: 1, Window: time.Minute})

	if d := s.Decide("r"); !d.Allowed {
		t.Fatalf("first revert refused: %s", d.Reason)
	}

	s.RecordRevert("r")

	if d := s.Decide("r"); d.Allowed {
		t.Fatal("revert allowed inside the window")
	}

	// Advance the fake clock past the window
	now := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now.Add(2 * time.Minute) }

	if d := s.Decide("r"); !d.Allowed {
		t.Fatalf("revert refused after the window expired: %s", d.Reason)
	}
}

func TestSafety_CircuitBreaker(t *testing.T) {
	s := testSafety(SafetyConfig{
		MaxRevertsPerWindow: 100,
		FightThreshold:      3,
		FightWindow:         time.Minute,
	})

	// First revert: no prior drift, so no fight yet
	if d := s.Decide("r"); !d.Allowed {
		t.Fatalf("first revert refused: %s", d.Reason)
	}

	s.RecordRevert("r")

	// Drift again within the fight window: fight 1 and 2, still allowed
	for i := 0; i < 2; i++ {
		if d := s.Decide("r"); !d.Allowed {
			t.Fatalf("revert %d refused before threshold: %s", i+2, d.Reason)
		}

		s.RecordRevert("r")
	}

	// Fight 3 crosses the threshold; this decision is still allowed, the
	// breaker opens for the next one
	if d := s.Decide("r"); !d.Allowed {
		t.Fatalf("revert refused at threshold: %s", d.Reason)
	}

	s.RecordRevert("r")

	d := s.Decide("r")
	if d.Allowed {
		t.Fatal("revert allowed while the circuit breaker is open")
	}

	if d.Reason == "" {
		t.Error("refusal must carry a reason")
	}
}

func TestSafety_DriftOutsideFightWindowIsNoFight(t *testing.T) {
	s := testSafety(SafetyConfig{FightThreshold: 1, FightWindow: time.Minute})

	if d := s.Decide("r"); !d.Allowed {
		t.Fatalf("first revert refused: %s", d.Reason)
	}

	s.RecordRevert("r")

	// Advance the clock beyond the fight window: recurring drift is just
	// chronic drift, not a fight
	now := time.Date(2025, 1, 1, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now.Add(2 * time.Minute) }

	if d := s.Decide("r"); !d.Allowed {
		t.Fatalf("revert refused for slow drift: %s", d.Reason)
	}
}

func TestSafety_DefaultsFillZeroConfig(t *testing.T) {
	s := NewSafety(slog.New(slog.NewTextHandler(io.Discard, nil)), SafetyConfig{})

	if s.cfg.MaxRevertsPerWindow != DefaultMaxRevertsPerWindow ||
		s.cfg.Window != DefaultWindow ||
		s.cfg.FightThreshold != DefaultFightThreshold ||
		s.cfg.FightWindow != DefaultFightWindow {
		t.Errorf("zero config did not fill defaults: %+v", s.cfg)
	}
}

func TestReconciler_BreakerRefusesRevert(t *testing.T) {
	logger, buf := newTestLogger()

	safety := NewSafety(logger, SafetyConfig{FightThreshold: 1, FightWindow: time.Minute})

	res := &testFakeResource{id: "r", typ: "t", drift: true}

	// Prime the breaker: a revert happened moments ago and drift came
	// straight back, once. Threshold is 1, so the breaker is open
	safety.Decide("r")
	safety.RecordRevert("r")
	safety.Decide("r")

	rec := NewReconciler(logger, []Resource{res}, Options{
		Modes:  map[string]string{"r": config.ModeEnforce},
		Safety: safety,
	})
	startReconciler(t, rec)

	rec.Enqueue("r")
	waitFor(t, func() bool { return strings.Contains(buf.String(), "REFUSED") })

	// The refusal must reach the audit trail as well
	time.Sleep(50 * time.Millisecond)

	if got := int(res.reverts.Load()); got != 0 {
		t.Errorf("reverts = %d, want 0: the breaker must block Revert", got)
	}
}
