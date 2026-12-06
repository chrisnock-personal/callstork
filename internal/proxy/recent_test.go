package proxy

import (
	"fmt"
	"testing"
)

func TestRecentCallsNewestFirstAndLadder(t *testing.T) {
	p := &Proxy{}
	p.startCall(&CallRecord{ID: "a", Number: "1000", Rule: "one"})
	p.callEvent("a", "caller", "leaf", "INVITE", 0, "")
	p.addCallLeg("a", CallLeg{Member: "192.0.2.10:5060", Outcome: "answered", Status: 200})
	p.finishCall("a", "relayed")
	p.startCall(&CallRecord{ID: "b", Number: "2000", Rule: "two"})
	p.finishCall("b", "503")

	got := p.RecentCalls()
	if len(got) != 2 {
		t.Fatalf("RecentCalls() = %d records, want 2", len(got))
	}
	if got[0].ID != "b" || got[1].ID != "a" {
		t.Fatalf("order = %q, %q; want newest first b, a", got[0].ID, got[1].ID)
	}
	if got[1].Result != "answered" {
		t.Errorf("result = %q, want answered (relayed is mapped)", got[1].Result)
	}
	for _, rec := range got {
		if rec.Ladder != nil {
			t.Errorf("RecentCalls() leaked a ladder for %q", rec.ID)
		}
	}
	if len(got[1].Legs) != 1 || got[1].Legs[0].Outcome != "answered" {
		t.Fatalf("legs = %+v, want one answered leg", got[1].Legs)
	}

	rec, ok := p.CallLadder("a")
	if !ok {
		t.Fatal("CallLadder(a) = not found")
	}
	if len(rec.Ladder) != 1 || rec.Ladder[0].Method != "INVITE" {
		t.Fatalf("ladder = %+v, want the INVITE row", rec.Ladder)
	}
	if rec.Ladder[0].AtMs < 0 {
		t.Errorf("AtMs = %d, want a non-negative offset", rec.Ladder[0].AtMs)
	}

	// The returned record is a copy: editing it must not change the store.
	rec.Ladder[0].Method = "BYE"
	again, _ := p.CallLadder("a")
	if again.Ladder[0].Method != "INVITE" {
		t.Error("CallLadder returned the stored slice instead of a copy")
	}
}

func TestRecentCallsRingAndUnknownIDs(t *testing.T) {
	p := &Proxy{}
	for i := 0; i < recentCallLimit+5; i++ {
		p.startCall(&CallRecord{ID: fmt.Sprintf("call-%d", i)})
		p.finishCall(fmt.Sprintf("call-%d", i), "503")
	}
	got := p.RecentCalls()
	if len(got) != recentCallLimit {
		t.Fatalf("RecentCalls() = %d, want %d", len(got), recentCallLimit)
	}
	if got[0].ID != fmt.Sprintf("call-%d", recentCallLimit+4) {
		t.Errorf("newest = %q, want call-%d", got[0].ID, recentCallLimit+4)
	}
	if _, ok := p.CallLadder("call-0"); ok {
		t.Error("CallLadder(call-0) found an evicted record")
	}
	// An event for an unknown or evicted call is ignored, not a panic.
	p.callEvent("missing", "caller", "leaf", "INVITE", 0, "")
	p.addCallLeg("missing", CallLeg{Member: "x"})
	p.finishCall("missing", "503")
	p.callEnded("missing")
}

func TestCallLadderLimit(t *testing.T) {
	p := &Proxy{}
	p.startCall(&CallRecord{ID: "a"})
	for i := 0; i < callLadderLimit+5; i++ {
		p.callEvent("a", "caller", "leaf", "INFO", 0, "")
	}
	rec, _ := p.CallLadder("a")
	if len(rec.Ladder) != callLadderLimit {
		t.Fatalf("ladder = %d rows, want %d", len(rec.Ladder), callLadderLimit)
	}
}

func TestStartCallWithoutID(t *testing.T) {
	p := &Proxy{}
	p.startCall(&CallRecord{ID: ""})
	if got := p.RecentCalls(); len(got) != 0 {
		t.Fatalf("RecentCalls() = %d, want no record for an empty Call-ID", len(got))
	}
}

func TestRecentCallResultFollowsLastLeg(t *testing.T) {
	p := &Proxy{}
	for _, tc := range []struct {
		id, outcome string
		status      int
	}{
		{"busy", "rejected", 486}, {"cancel", "cancelled", 487}, {"ok", "answered", 200},
	} {
		p.startCall(&CallRecord{ID: tc.id, Number: "1000", Rule: "one"})
		p.addCallLeg(tc.id, CallLeg{Member: "192.0.2.10:5060", Outcome: tc.outcome, Status: tc.status})
		p.finishCall(tc.id, "relayed")
	}
	want := map[string]string{"busy": "rejected", "cancel": "cancelled", "ok": "answered"}
	for _, rec := range p.RecentCalls() {
		if rec.Result != want[rec.ID] {
			t.Errorf("%s: result = %q, want %q", rec.ID, rec.Result, want[rec.ID])
		}
	}
}

func TestLateAnswerOutcome(t *testing.T) {
	if got := lateAnswerOutcome(true); got != "cancelled" {
		t.Errorf("after CANCEL: %q, want cancelled", got)
	}
	if got := lateAnswerOutcome(false); got != "late_answer" {
		t.Errorf("abandoned without CANCEL: %q, want late_answer", got)
	}
}

// A member that answers after the caller cancelled: attempt() records the
// leg with the 2xx status and lateAnswerOutcome(true), returns done, and the
// call finishes as "relayed". The call must show cancelled, not failed.
func TestLate2xxAfterCancelShowsCancelled(t *testing.T) {
	p := &Proxy{}
	p.startCall(&CallRecord{ID: "late", Number: "1000", Rule: "one"})
	p.addCallLeg("late", CallLeg{Member: "192.0.2.10:5060", Status: 200, Outcome: lateAnswerOutcome(true)})
	p.finishCall("late", "relayed")
	recs := p.RecentCalls()
	if len(recs) != 1 || recs[0].Result != "cancelled" {
		t.Fatalf("result = %+v, want one call with result cancelled", recs)
	}
	if leg := recs[0].Legs[0]; leg.Status != 200 || leg.Outcome != "cancelled" {
		t.Errorf("leg = %+v, want status 200 and outcome cancelled", leg)
	}
}
