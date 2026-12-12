package proxy

import (
	"testing"
	"time"
)

func testPool(strategy string) *Pool {
	return &Pool{
		Name: "p", Strategy: strategy,
		Members: []*Member{{Key: "127.0.0.1:5071", Weight: 3}, {Key: "127.0.0.1:5072", Weight: 1}},
	}
}

func TestRoundRobinOrder(t *testing.T) {
	p := testPool("round-robin")
	state := NewState()
	for i, want := range []string{"127.0.0.1:5071", "127.0.0.1:5072", "127.0.0.1:5071"} {
		order := p.Order(state)
		if len(order) != 2 || order[0].Key != want {
			t.Fatalf("call %d: order %v, want %s first", i, keys(order), want)
		}
	}
	state.setUp(p.Members[0].Key, false)
	if order := p.Order(state); len(order) != 1 || order[0].Key != p.Members[1].Key {
		t.Fatalf("a down member should be skipped: %v", keys(order))
	}
	state.setUp(p.Members[0].Key, true)
	if order := p.Order(state); len(order) != 2 {
		t.Fatalf("a successful probe should restore the member: %v", keys(order))
	}
}

func TestWeightedOrder(t *testing.T) {
	p := testPool("weighted")
	state := NewState()
	counts := map[string]int{}
	for i := 0; i < 8; i++ {
		order := p.Order(state)
		if len(order) != 2 {
			t.Fatalf("call %d: order %v", i, keys(order))
		}
		counts[order[0].Key]++
	}
	if counts[p.Members[0].Key] != 6 || counts[p.Members[1].Key] != 2 {
		t.Errorf("weighted first choices = %v, want 6:2", counts)
	}
}

func TestPassiveDown(t *testing.T) {
	state := NewState()
	key := "127.0.0.1:5071"
	if !state.PassiveDown(key, time.Hour) {
		t.Error("the first failure should change health")
	}
	if state.PassiveDown(key, time.Hour) {
		t.Error("an already-down member should not change health again")
	}
	if state.Up(key) {
		t.Error("a failed member should be down until its cool-down ends")
	}
	state.setUp(key, true) // a successful OPTIONS probe clears it early
	if !state.Up(key) {
		t.Error("a successful probe should clear a passive failure")
	}
	state.PassiveDown(key, time.Millisecond)
	time.Sleep(2 * time.Millisecond)
	if !state.Up(key) {
		t.Error("the member should be up after the cool-down")
	}
}

func TestPassiveDownSkipsMemberInOrder(t *testing.T) {
	p := testPool("first-available")
	state := NewState()
	state.PassiveDown(p.Members[0].Key, time.Hour)
	order := p.Order(state)
	if len(order) != 1 || order[0].Key != p.Members[1].Key {
		t.Fatalf("passively failed member should be skipped: %v", keys(order))
	}
}

func TestHealthAccept(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		accept map[int]bool
		want   bool
	}{
		{"default accepts any final", 486, nil, true},
		{"default rejects a provisional", 100, nil, false},
		{"200 only accepts 200", 200, map[int]bool{200: true}, true},
		{"200 only rejects 486", 486, map[int]bool{200: true}, false},
		{"accept list can include 503", 503, map[int]bool{200: true, 503: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := healthUp(tc.status, tc.accept); got != tc.want {
				t.Errorf("healthUp(%d, %v) = %v, want %v", tc.status, tc.accept, got, tc.want)
			}
		})
	}
}

// #43: a call whose BYE never reached the leaf must not hold its member's
// least-calls count or its owner entry forever. Sweeping past the maximum call
// age releases it; a call that is still young stays counted.
func TestSweepReleasesStaleCallAndKeepsYoungOne(t *testing.T) {
	s := NewState()
	t0 := time.Now()
	s.callStarted("old", "m1", t0)
	s.callStarted("young", "m1", t0.Add(11*time.Hour))
	if got := s.Calls("m1"); got != 2 {
		t.Fatalf("Calls before sweep = %d, want 2", got)
	}

	if n := s.SweepStale(t0.Add(11*time.Hour + time.Minute)); n != 0 {
		t.Fatalf("sweep at 11h released %d, want 0 (nothing is past 12h yet)", n)
	}
	if n := s.SweepStale(t0.Add(13 * time.Hour)); n != 1 {
		t.Fatalf("sweep at 13h released %d, want 1 (only the call started at t0)", n)
	}
	if got := s.Calls("m1"); got != 1 {
		t.Errorf("Calls after sweep = %d, want 1 (the young call still counts)", got)
	}
	if _, ok := s.owner["old"]; ok {
		t.Errorf("stale owner entry was not removed")
	}
	if len(s.owner) != 1 {
		t.Errorf("owner entries = %d, want 1", len(s.owner))
	}

	// A late BYE for the released call is a no-op: nothing goes negative and the
	// young call is untouched.
	s.CallEnded("old")
	if got := s.Calls("m1"); got != 1 {
		t.Errorf("Calls after late BYE for swept call = %d, want 1", got)
	}
	s.CallEnded("young")
	if got := s.Calls("m1"); got != 0 {
		t.Errorf("Calls after the young call's BYE = %d, want 0", got)
	}
}

// A stale call that was swept must not be counted again if the same Call-ID
// is answered afresh later, and the count must never go below zero.
func TestSweepDoesNotDoubleCount(t *testing.T) {
	s := NewState()
	t0 := time.Now()
	s.callStarted("c1", "m1", t0)
	s.SweepStale(t0.Add(13 * time.Hour))
	s.callStarted("c1", "m1", t0.Add(13*time.Hour))
	if got := s.Calls("m1"); got != 1 {
		t.Errorf("Calls after re-answer of swept Call-ID = %d, want 1", got)
	}
}

func keys(members []*Member) []string {
	out := make([]string, 0, len(members))
	for _, m := range members {
		out = append(out, m.Key)
	}
	return out
}
