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

// get returns an abandoned attempt without claiming it. A non-2xx final is
// ACKed but does not consume the claim: a genuine late 2xx on the same branch
// still needs its ACK and BYE.
func (a *abandoned) get(branch string) *abandonedAttempt {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.entries[branch]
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
	// RFC 3261 §17.1.1.3: an ACK for a non-2xx is built like the INVITE it
	// acknowledges, so it keeps that request's Max-Forwards (one less than the
	// caller's). The ACK for a 2xx is a request in the new dialog and starts
	// afresh, as Kamailio's does.
	mf := sip.MaxForwardsHeader(70)
	if method == sip.ACK && !res.IsSuccess() {
		if invMF := inv.MaxForwards(); invMF != nil {
			mf = sip.MaxForwardsHeader(invMF.Val())
		}
	}
	req.AppendHeader(&mf)
	req.SetBody(nil)
	return req
}

// handleLate2xx closes the leg of any final response that arrives on an
// abandoned branch. A non-2xx is ACKed without claiming the attempt, so a
// later 2xx on the same branch can still be closed. It returns false when a
// 2xx has already been claimed by another response.
func (p *Proxy) handleLate2xx(s side, res *sip.Response, inv *sip.Request) bool {
	branch := viaBranch(res.Via())
	if res.IsSuccess() {
		e, fresh := p.late.claim(branch)
		if e != nil && !fresh {
			return false
		}
		if e == nil {
			e = &abandonedAttempt{side: s, inv: inv}
		}
		return p.closeAbandoned(e, res)
	}
	e := p.late.get(branch)
	if e == nil {
		e = &abandonedAttempt{side: s, inv: inv}
	}
	return p.closeAbandoned(e, res)
}

// closeRequests builds the requests that close a leg the leaf has given up on:
// the ACK always, and the BYE only for a 2xx, because only a 2xx created a
// dialog. The ACK is still required for a non-2xx final (RFC 3261 §17.1.1.3);
// without this the 487 that follows a CANCEL on an abandoned branch was BYEd,
// a request for a dialog that never existed.
func closeRequests(res *sip.Response, inv *sip.Request) []*sip.Request {
	requests := []*sip.Request{dialogRequest(sip.ACK, res, inv)}
	if res.IsSuccess() {
		requests = append(requests, dialogRequest(sip.BYE, res, inv))
	}
	return requests
}

// closeAbandoned ACKs the answer and, for a 2xx, BYEs the leg, in that order.
// It returns false when another response has already done so.
func (p *Proxy) closeAbandoned(e *abandonedAttempt, res *sip.Response) bool {
	for _, req := range closeRequests(res, e.inv) {
		if err := e.side.client.WriteRequest(req, sipgo.ClientRequestAddVia, e.side.laddrOpt()); err != nil {
			p.log.Warn("abandoned leg not closed", "method", req.Method, "error", err)
			return false
		}
	}
	if res.IsSuccess() {
		p.log.Info("late 2xx on abandoned attempt: ACK and BYE sent", "call_id", callID(res))
	} else {
		p.log.Info("final response on abandoned attempt: ACK sent",
			"code", res.StatusCode, "call_id", callID(res))
	}
	return true
}
