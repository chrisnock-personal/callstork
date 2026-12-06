package proxy

import (
	"time"
)

const (
	// recentCallLimit is how many finished calls the web UI keeps. The store
	// is in memory only: a restart clears it, as it clears the config history.
	recentCallLimit = 50
	// callLadderLimit bounds one call's ladder. Calls are short-lived, so this
	// only matters for a call that is retried or keeps sending in-dialog
	// requests for a long time.
	callLadderLimit = 64
)

// CallLeg is one pool member attempted for a call, with the time spent on it.
// A call tried in order has one leg per member until one answers.
type CallLeg struct {
	Member  string `json:"member"`
	StartMs int64  `json:"start_ms"`
	Ms      int64  `json:"ms"`
	Status  int    `json:"status,omitempty"`
	Outcome string `json:"outcome"`
}

// CallEvent is one row of a call's ladder: a SIP request or response, or a
// note, between two of the three parties. from and to are "caller", "leaf" or
// a member key such as "192.0.2.10:5060".
type CallEvent struct {
	AtMs   int64  `json:"at_ms"`
	From   string `json:"from"`
	To     string `json:"to"`
	Method string `json:"method,omitempty"`
	Status int    `json:"status,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// CallRecord is one call as the web UI shows it. It is deliberately free of
// SIP message bodies and credentials: the ladder names the messages and their
// parties, never their headers.
type CallRecord struct {
	ID      string      `json:"id"`
	Number  string      `json:"number"`
	Caller  string      `json:"caller,omitempty"`
	Peer    string      `json:"peer,omitempty"`
	Rule    string      `json:"rule"`
	Started string      `json:"started"`
	Result  string      `json:"result"`
	Ms      int64       `json:"ms"`
	Legs    []CallLeg   `json:"legs"`
	Ladder  []CallEvent `json:"ladder,omitempty"`

	start time.Time
}

// startCall adds a record when an INVITE matches a rule. Its ladder stays
// live (a BYE may arrive long after the INVITE was answered) until the ring
// drops it.
func (p *Proxy) startCall(rec *CallRecord) {
	if rec.ID == "" {
		return
	}
	rec.start = time.Now()
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	p.recent = append(p.recent, rec)
	if len(p.recent) > recentCallLimit {
		p.recent = append([]*CallRecord(nil), p.recent[len(p.recent)-recentCallLimit:]...)
	}
}

// findCallLocked returns the newest record with id. The caller holds recentMu.
func (p *Proxy) findCallLocked(id string) *CallRecord {
	for i := len(p.recent) - 1; i >= 0; i-- {
		if p.recent[i].ID == id {
			return p.recent[i]
		}
	}
	return nil
}

// callEvent appends one ladder row, stamped with the time since the call
// started. Unknown call IDs are ignored: a request may outlive the ring.
func (p *Proxy) callEvent(id, from, to, method string, status int, detail string) {
	if id == "" {
		return
	}
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	rec := p.findCallLocked(id)
	if rec == nil {
		return
	}
	if len(rec.Ladder) >= callLadderLimit {
		return
	}
	rec.Ladder = append(rec.Ladder, CallEvent{
		AtMs: time.Since(rec.start).Milliseconds(), From: from, To: to,
		Method: method, Status: status, Detail: detail,
	})
}

// addCallLeg appends a completed attempt. The caller fills in StartMs, Ms,
// Status and Outcome.
func (p *Proxy) addCallLeg(id string, leg CallLeg) {
	if id == "" {
		return
	}
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	if rec := p.findCallLocked(id); rec != nil {
		rec.Legs = append(rec.Legs, leg)
	}
}

// finishCall records the setup outcome and how long it took. The record stays
// in the ring so a later BYE can extend Ms to the whole call.
func (p *Proxy) finishCall(id, result string) {
	if id == "" {
		return
	}
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	rec := p.findCallLocked(id)
	if rec == nil {
		return
	}
	if result == "relayed" {
		// A relayed final is not always a 2xx: a busy or cancelled member's
		// 486/487 is relayed too. Report what the last attempt did.
		result = "answered"
		if n := len(rec.Legs); n > 0 && rec.Legs[n-1].Outcome != "" {
			result = rec.Legs[n-1].Outcome
		}
	}
	rec.Result = result
	rec.Ms = time.Since(rec.start).Milliseconds()
}

// callEnded extends an answered call's duration to the BYE. A call that never
// answered keeps its setup result and time.
func (p *Proxy) callEnded(id string) {
	if id == "" {
		return
	}
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	rec := p.findCallLocked(id)
	if rec == nil {
		return
	}
	rec.Ms = time.Since(rec.start).Milliseconds()
}

// RecentCalls returns the stored calls newest first, without ladders: the list
// is for the calls table, and each ladder has its own route.
func (p *Proxy) RecentCalls() []CallRecord {
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	out := make([]CallRecord, 0, len(p.recent))
	for i := len(p.recent) - 1; i >= 0; i-- {
		rec := *p.recent[i]
		rec.Legs = append([]CallLeg(nil), rec.Legs...)
		rec.Ladder = nil
		out = append(out, rec)
	}
	return out
}

// CallLadder returns one stored call with its ladder, or false when the ring
// no longer holds it.
func (p *Proxy) CallLadder(id string) (CallRecord, bool) {
	p.recentMu.Lock()
	defer p.recentMu.Unlock()
	rec := p.findCallLocked(id)
	if rec == nil {
		return CallRecord{}, false
	}
	out := *rec
	out.Legs = append([]CallLeg(nil), rec.Legs...)
	out.Ladder = append([]CallEvent(nil), rec.Ladder...)
	return out, true
}
