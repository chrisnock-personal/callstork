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

func keys(members []*Member) []string {
	out := make([]string, 0, len(members))
	for _, m := range members {
		out = append(out, m.Key)
	}
	return out
}
