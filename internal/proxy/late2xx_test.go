package proxy

import (
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
)

const lateInvite = "INVITE sip:07700900999@127.0.0.1:5071 SIP/2.0\r\n" +
	"Via: SIP/2.0/UDP 127.0.0.1:6060;branch=z9hG4bK-late\r\n" +
	"From: <sip:caller@127.0.0.1>;tag=caller-tag\r\n" +
	"To: <sip:07700900999@127.0.0.1>\r\n" +
	"Call-ID: late-2xx-call\r\n" +
	"CSeq: 42 INVITE\r\n" +
	"Max-Forwards: 69\r\n" +
	"Contact: <sip:caller@127.0.0.1:6060>\r\n" +
	"Content-Length: 0\r\n\r\n"

const late200 = "SIP/2.0 200 OK\r\n" +
	"Via: SIP/2.0/UDP 127.0.0.1:6060;branch=z9hG4bK-late;received=127.0.0.1;rport=6060\r\n" +
	"From: <sip:caller@127.0.0.1>;tag=caller-tag\r\n" +
	"To: <sip:07700900999@127.0.0.1>;tag=pbx-tag\r\n" +
	"Call-ID: late-2xx-call\r\n" +
	"CSeq: 42 INVITE\r\n" +
	"Contact: <sip:pbx@127.0.0.1:5071>\r\n" +
	"Record-Route: <sip:127.0.0.1:6060;lr>\r\n" +
	"Content-Length: 0\r\n\r\n"

func parseLateMessages(t *testing.T) (*sip.Request, *sip.Response) {
	t.Helper()
	msg, err := sip.ParseMessage([]byte(lateInvite))
	if err != nil {
		t.Fatalf("parse INVITE: %v", err)
	}
	inv := msg.(*sip.Request)
	msg, err = sip.ParseMessage([]byte(late200))
	if err != nil {
		t.Fatalf("parse 200: %v", err)
	}
	return inv, msg.(*sip.Response)
}

// The leaf's ACK and BYE must belong to the dialog the PBX accidentally
// created: tags and CSeq from the 2xx, RURI from its Contact, no Record-Route
// back to ourselves (we inserted those headers in the INVITE).
func TestDialogRequestForLate2xx(t *testing.T) {
	inv, res := parseLateMessages(t)

	ack := dialogRequest(sip.ACK, res, inv)
	if ack.Method != sip.ACK {
		t.Fatalf("ACK method = %q", ack.Method)
	}
	if got, want := ack.Recipient.String(), "sip:pbx@127.0.0.1:5071"; got != want {
		t.Errorf("ACK Request-URI = %q, want %q", got, want)
	}
	if got, want := ack.Destination(), "127.0.0.1:5071"; got != want {
		t.Errorf("ACK destination = %q, want %q", got, want)
	}
	if got := ack.From().Params.GetOr("tag", ""); got != "caller-tag" {
		t.Errorf("ACK From tag = %q", got)
	}
	if got := ack.To().Params.GetOr("tag", ""); got != "pbx-tag" {
		t.Errorf("ACK To tag = %q", got)
	}
	if cs := ack.CSeq(); cs.SeqNo != 42 || cs.MethodName != sip.ACK {
		t.Errorf("ACK CSeq = %s, want 42 ACK", cs.Value())
	}
	if len(ack.GetHeaders("Route")) != 0 || len(ack.GetHeaders("Record-Route")) != 0 {
		t.Error("ACK must not carry a route set pointing back at the leaf")
	}
	if mf := ack.MaxForwards(); mf == nil || mf.Val() != 70 {
		t.Errorf("ACK Max-Forwards = %v", mf)
	}

	bye := dialogRequest(sip.BYE, res, inv)
	if cs := bye.CSeq(); cs.SeqNo != 43 || cs.MethodName != sip.BYE {
		t.Errorf("BYE CSeq = %s, want 43 BYE", cs.Value())
	}
	if got := bye.To().Params.GetOr("tag", ""); got != "pbx-tag" {
		t.Errorf("BYE To tag = %q", got)
	}
	if got, want := bye.Destination(), "127.0.0.1:5071"; got != want {
		t.Errorf("BYE destination = %q, want %q", got, want)
	}
}

// Without a Contact the leg can only be closed back at the address the
// INVITE was sent to.
func TestDialogRequestWithoutContact(t *testing.T) {
	inv, res := parseLateMessages(t)
	res.RemoveHeader("Contact")
	ack := dialogRequest(sip.ACK, res, inv)
	if got, want := ack.Recipient.String(), inv.Recipient.String(); got != want {
		t.Errorf("ACK Request-URI = %q, want %q", got, want)
	}
	if got, want := ack.Destination(), inv.Destination(); got != want {
		t.Errorf("ACK destination = %q, want %q", got, want)
	}
}

// A late 2xx created a dialog: ACK it and BYE it. A non-2xx (for example the
// 487 after a CANCEL on an abandoned branch) leaves no dialog, so it must only
// be ACKed; BYEing it created a request for a call that never existed.
func TestCloseRequests(t *testing.T) {
	inv, res := parseLateMessages(t)
	if got := closeRequests(res, inv); len(got) != 2 ||
		got[0].Method != sip.ACK || got[1].Method != sip.BYE {
		t.Fatalf("a 2xx should get ACK and BYE, got %v", got)
	}

	msg, err := sip.ParseMessage([]byte(strings.Replace(
		late200, "SIP/2.0 200 OK", "SIP/2.0 487 Request Terminated", 1)))
	if err != nil {
		t.Fatalf("parse 487: %v", err)
	}
	non2xx := msg.(*sip.Response)
	got := closeRequests(non2xx, inv)
	if len(got) != 1 || got[0].Method != sip.ACK {
		t.Fatalf("a non-2xx should get ACK only, got %v", got)
	}
	if mf := got[0].MaxForwards(); mf == nil || mf.Val() != 69 {
		t.Errorf("non-2xx ACK Max-Forwards = %v, want the INVITE's 69", mf)
	}
}

func TestAbandonedBranchIsClaimedOnce(t *testing.T) {
	a := newAbandoned()
	inv, _ := parseLateMessages(t)
	a.mark("z9hG4bK-late", inv, side{})

	e, fresh := a.claim("z9hG4bK-late")
	if e == nil || !fresh {
		t.Fatalf("first claim = %v, %v; want the attempt, fresh", e, fresh)
	}
	if _, fresh := a.claim("z9hG4bK-late"); fresh {
		t.Fatal("a second claim must not send another ACK and BYE")
	}
	if !a.has("z9hG4bK-late") {
		t.Fatal("the branch must stay known so retransmissions are not relayed")
	}
	if a.has("z9hG4bK-other") {
		t.Fatal("an unmarked branch must not be suppressed")
	}
}

func TestAbandonedEntriesExpire(t *testing.T) {
	a := newAbandoned()
	inv, _ := parseLateMessages(t)
	a.mark("old", inv, side{})
	a.entries["old"].at = time.Now().Add(-abandonedTTL - time.Second)
	a.mark("new", inv, side{})
	if a.has("old") {
		t.Error("old abandoned attempts should be pruned")
	}
	if !a.has("new") {
		t.Error("new abandoned attempts must be kept")
	}
}

func TestViaBranch(t *testing.T) {
	_, res := parseLateMessages(t)
	if got, want := viaBranch(res.Via()), "z9hG4bK-late"; got != want {
		t.Errorf("Via branch = %q, want %q", got, want)
	}
	if got := viaBranch(nil); got != "" {
		t.Errorf("nil Via branch = %q", got)
	}
}

// A 487 on an abandoned branch must not consume the one-time close: a genuine
// late 2xx on the same branch still needs its BYE.
func TestNon2xxDoesNotConsumeTheLateClose(t *testing.T) {
	a := newAbandoned()
	inv, _ := parseLateMessages(t)
	a.mark("z9hG4bK-late", inv, side{})
	if e := a.get("z9hG4bK-late"); e == nil {
		t.Fatal("a non-2xx must be able to find the attempt without claiming it")
	}
	if e, fresh := a.claim("z9hG4bK-late"); e == nil || !fresh {
		t.Fatalf("late 2xx claim = %v, %v; want a fresh close", e, fresh)
	}
}
