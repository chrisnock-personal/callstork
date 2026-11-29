package proxy

import (
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// A 2xx that arrives after the leaf has given up on an attempt is not a call
// the caller can use: it has already got a 487, a 503, or a final error. RFC
// 3261 §14.2 and §6.4 of the design spec require the leaf to answer that 2xx
// itself and close the leg it accidentally created. Remembering the branch of
// each abandoned attempt also stops the RFC 6026 unmatched-response relay from
// passing such an answer on to the caller.
const abandonedTTL = 5 * time.Minute

type abandonedAttempt struct {
	at      time.Time
	inv     *sip.Request // the INVITE we sent to this member
	side    side
	handled bool // ACK and BYE already sent for its late 2xx
}

type abandoned struct {
	mu      sync.Mutex
	entries map[string]*abandonedAttempt // top Via branch of our outbound INVITE
}

func newAbandoned() *abandoned {
	return &abandoned{entries: map[string]*abandonedAttempt{}}
}

func viaBranch(h *sip.ViaHeader) string {
	if h == nil {
		return ""
	}
	v, _ := h.Params.Get("branch")
	return v
}

// mark records an attempt we no longer care about. Later responses on that
// branch must never be relayed to the caller.
func (a *abandoned) mark(branch string, inv *sip.Request, s side) {
	if branch == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, e := range a.entries {
		if now.Sub(e.at) > abandonedTTL {
			delete(a.entries, k)
		}
	}
	a.entries[branch] = &abandonedAttempt{at: now, inv: inv, side: s}
}

// claim reports whether the branch was abandoned and, exactly once, that its
// late 2xx still needs an ACK and a BYE.
func (a *abandoned) claim(branch string) (*abandonedAttempt, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	e, ok := a.entries[branch]
	if !ok || e.handled {
		return e, false
	}
	e.handled = true
	return e, true
}

// has suppresses retransmissions of a late 2xx once we have handled it.
func (a *abandoned) has(branch string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.entries[branch]
	return ok
}

// dialogRequest builds the ACK or BYE the leaf sends itself to close a leg
// created by a late 2xx. It uses the dialog identifiers from that response and
// no Route headers: the leaf inserted the Record-Route entries, so it talks
// straight to the member's Contact.
func dialogRequest(method sip.RequestMethod, res *sip.Response, inv *sip.Request) *sip.Request {
	uri := inv.Recipient
	dest := inv.Destination()
	if c := res.Contact(); c != nil && !c.Address.Wildcard && c.Address.Host != "" {
		uri = c.Address
		dest = hostPort(c.Address)
	}
	req := sip.NewRequest(method, uri)
	req.SetDestination(dest)
	req.SetTransport(inv.Transport())
	seq := uint32(1)
	if cs := res.CSeq(); cs != nil {
		seq = cs.SeqNo
	}
	if method == sip.BYE {
		seq++
	}
	for _, h := range []sip.Header{res.From(), res.To(), res.CallID()} {
		if h != nil {
			req.AppendHeader(sip.HeaderClone(h))
		}
	}
	req.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: method})
	mf := sip.MaxForwardsHeader(70)
	req.AppendHeader(&mf)
	req.SetBody(nil)
	return req
}

// handleLate2xx ACKs the answer and BYEs the leg, in that order. It returns
// false when another response has already done so.
func (p *Proxy) handleLate2xx(s side, res *sip.Response, inv *sip.Request) bool {
	e, fresh := p.late.claim(viaBranch(res.Via()))
	if e != nil && !fresh {
		return false
	}
	if e == nil {
		e = &abandonedAttempt{side: s, inv: inv}
	}
	return p.late2xx(e, res)
}

func (p *Proxy) late2xx(e *abandonedAttempt, res *sip.Response) bool {
	ack := dialogRequest(sip.ACK, res, e.inv)
	if err := e.side.client.WriteRequest(ack, sipgo.ClientRequestAddVia, e.side.laddrOpt()); err != nil {
		p.log.Warn("late 2xx not ACKed", "error", err)
		return false
	}
	bye := dialogRequest(sip.BYE, res, e.inv)
	if err := e.side.client.WriteRequest(bye, sipgo.ClientRequestAddVia, e.side.laddrOpt()); err != nil {
		p.log.Warn("late 2xx leg not BYEd", "error", err)
		return false
	}
	p.log.Info("late 2xx on abandoned attempt: ACK and BYE sent", "call_id", callID(res))
	return true
}
