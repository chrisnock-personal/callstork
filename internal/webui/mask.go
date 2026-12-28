package webui

import (
	"regexp"
	"strings"

	"github.com/chrisnock-personal/callstork/internal/config"
	"github.com/chrisnock-personal/callstork/internal/proxy"
	"github.com/chrisnock-personal/callstork/internal/register"
)

// Editors see numbers in full; everyone else sees them masked, on every read.

var maskedRun = regexp.MustCompile(`•[0-9]{3}`)

// maskUser masks the user part of a SIP URI and leaves the host and port
// readable. A value without "@" is returned unchanged.
func maskUser(uri string) string {
	at := strings.LastIndex(uri, "@")
	if at < 0 {
		return uri
	}
	return maskDigits(uri[:at]) + uri[at:]
}

func maskSnapshot(s proxy.Snapshot) proxy.Snapshot {
	peers := append([]proxy.PeerView(nil), s.Peers...)
	for i, p := range peers {
		if p.Registration != nil {
			reg := *p.Registration
			reg.Username, reg.Registrar = maskDigits(reg.Username), maskUser(reg.Registrar)
			peers[i].Registration = &reg
		}
	}
	rules := append([]proxy.RuleView(nil), s.Rules...)
	for i, r := range rules {
		rules[i].Number, rules[i].FromUser = maskDigits(r.Number), maskDigits(r.FromUser)
		rules[i].Target, rules[i].RequestURI = maskUser(r.Target), maskUser(r.RequestURI)
		headers := append([][2]string(nil), r.AddHeaders...)
		for j := range headers {
			headers[j][1] = maskDigits(headers[j][1])
		}
		rules[i].AddHeaders = headers
	}
	pools := append([]proxy.PoolView(nil), s.Pools...)
	for i, p := range pools {
		members := append([]proxy.MemberView(nil), p.Members...)
		for j := range members {
			members[j].URI = maskUser(members[j].URI)
		}
		pools[i].Members = members
	}
	regs := append([]register.Status(nil), s.Registrations...)
	for i, r := range regs {
		regs[i].Registrar, regs[i].LastError = maskUser(r.Registrar), maskDigits(r.LastError)
	}
	s.Peers, s.Rules, s.Pools, s.Registrations = peers, rules, pools, regs
	return s
}

// maskCall returns a copy of rec; the stored record is not changed. The Call-ID
// stays as it is because the ladder is looked up by it.
func maskCall(rec proxy.CallRecord) proxy.CallRecord {
	rec.Number, rec.Caller = maskDigits(rec.Number), maskDigits(rec.Caller)
	legs := append([]proxy.CallLeg(nil), rec.Legs...)
	for i := range legs {
		legs[i].Member = maskUser(legs[i].Member)
	}
	ladder := append([]proxy.CallEvent(nil), rec.Ladder...)
	for i := range ladder {
		ladder[i].From, ladder[i].To = maskUser(ladder[i].From), maskUser(ladder[i].To)
		ladder[i].Detail = maskDigits(ladder[i].Detail)
	}
	rec.Legs, rec.Ladder = legs, ladder
	return rec
}

func maskHistory(entries []HistoryEntry) []HistoryEntry {
	for i, e := range entries {
		entries[i].Detail = maskDigits(e.Detail)
		diags := append([]config.Diag(nil), e.Diagnostics...)
		for j := range diags {
			diags[j].Msg = maskDigits(diags[j].Msg)
		}
		entries[i].Diagnostics = diags
	}
	return entries
}
