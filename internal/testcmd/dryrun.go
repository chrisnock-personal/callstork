// Package testcmd implements `callstork test`: a packet-free dry run of the
// routing decision, table-driven number tests, and a runner for the wire
// scenarios against this binary.
package testcmd

import (
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"

	"github.com/chrisnock-personal/callstork/internal/config"
	"github.com/chrisnock-personal/callstork/internal/proxy"
	"github.com/chrisnock-personal/callstork/internal/register"
	"github.com/emiago/sipgo/sip"
)

// Options selects the caller and the headers a rule may look at.
type Options struct {
	Number   string // the Request-URI user, as dialled
	Peer     string // peer name, instead of deriving it from From
	From     string // IP or host:port of the caller
	ToHost   string // host in the To header
	FromUser string // user in the From header
	ToUser   string // user in the To header
}

// RuleTrace explains one rule in file order. A matched rule has no reasons;
// the others say which of their terms failed.
type RuleTrace struct {
	Name    string
	Matched bool
	Reasons []string
}

// Decision is the packet-free result of routing one number.
type Decision struct {
	Peer          string
	Source        string
	Number        string
	ToUser        string
	Normalised    string
	StripPlus     bool
	Rules         []RuleTrace
	Rule          string
	Pool          string
	Strategy      string
	RequestURI    string
	Members       []string
	Headers       []string
	Captures      []string
	Registrations []register.Status
}

// CompileForTest loads a config for use without opening sockets. An
// unspecified listen address becomes loopback; no packet is ever sent.
func CompileForTest(path string) (*proxy.Runtime, error) {
	cfg, err := LoadForDryRun(path)
	if err != nil {
		return nil, err
	}
	return proxy.Compile(cfg)
}

// LoadForDryRun reads and checks a config. An unspecified listen address is
// replaced with loopback: the dry run only needs the routing tables.
func LoadForDryRun(path string) (*config.Config, error) {
	cfg, diags, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, fmt.Errorf("%s: invalid config", path)
	}
	var problems []string
	for _, d := range append(diags, config.Check(cfg)...) {
		if d.Severity == config.Error {
			problems = append(problems, d.String())
		}
	}
	if len(problems) != 0 {
		return nil, fmt.Errorf("%s has %d error(s): %s", path, len(problems), strings.Join(problems, "; "))
	}
	for _, s := range []*config.Socket{&cfg.Listen.Peer, &cfg.Listen.LAN} {
		if !s.Address.Set {
			continue
		}
		a, err := netip.ParseAddr(s.Address.V)
		if err == nil && a.IsUnspecified() && !s.Advertise.Set {
			s.Address.V = "127.0.0.1"
		}
	}
	return cfg, nil
}

// Decide runs the same peer, normalisation and rule logic as the proxy, but
// builds no SIP request on the wire. It cross-checks its hand-written trace
// against the proxy's own matcher so the explanation cannot drift.
func Decide(rt *proxy.Runtime, o Options) (*Decision, error) {
	peer, err := selectPeer(rt, o)
	if err != nil {
		return nil, err
	}
	toUser := o.ToUser
	if toUser == "" {
		toUser = o.Number
	}
	number := o.Number
	if peer.MatchToUser {
		number = toUser
	}
	normalised := rt.Normalise(number)
	toHost := o.ToHost
	if toHost == "" {
		toHost = "example.invalid"
	}
	fromUser := o.FromUser
	if fromUser == "" {
		fromUser = "test"
	}
	req := sip.NewRequest(sip.INVITE, sip.Uri{Scheme: "sip", User: o.Number, Host: "example.invalid"})
	req.AppendHeader(&sip.FromHeader{Address: sip.Uri{Scheme: "sip", User: fromUser, Host: "example.invalid"}})
	req.AppendHeader(&sip.ToHeader{Address: sip.Uri{Scheme: "sip", User: toUser, Host: toHost}})

	d := &Decision{
		Peer: peer.Name, Source: o.From, Number: o.Number, ToUser: toUser,
		Normalised: normalised, StripPlus: rt.StripPlus,
		Registrations: proxy.ConfiguredRegistrations(rt),
	}
	var first *proxy.Rule
	var firstCaps []string
	for i := range rt.Rules {
		r := &rt.Rules[i]
		tr := RuleTrace{Name: r.Name}
		if r.Methods != nil && !r.Methods[string(sip.INVITE)] {
			methods := make([]string, 0, len(r.Methods))
			for m := range r.Methods {
				methods = append(methods, m)
			}
			sort.Strings(methods)
			tr.Reasons = append(tr.Reasons, "method INVITE is not in ["+strings.Join(methods, ", ")+"]")
		}
		caps := r.Number.FindStringSubmatch(normalised)
		if caps == nil {
			tr.Reasons = append(tr.Reasons, fmt.Sprintf("number %q does not match /%s/", normalised, r.Number))
		}
		if r.ToHost != nil && (req.To() == nil || !r.ToHost.MatchString(req.To().Address.Host)) {
			tr.Reasons = append(tr.Reasons, fmt.Sprintf("to_host %q does not match /%s/", toHost, r.ToHost))
		}
		if r.FromUser != nil && (req.From() == nil || !r.FromUser.MatchString(req.From().Address.User)) {
			tr.Reasons = append(tr.Reasons, fmt.Sprintf("from_user %q does not match /%s/", fromUser, r.FromUser))
		}
		if len(tr.Reasons) == 0 {
			if first == nil {
				first, firstCaps = r, caps
				tr.Matched = true
			} else {
				tr.Reasons = append(tr.Reasons, fmt.Sprintf("not reached: rule %q matched first", first.Name))
			}
		}
		d.Rules = append(d.Rules, tr)
	}

	matched, matchedCaps := rt.Match(string(sip.INVITE), normalised, req)
	if (first == nil) != (matched == nil) || (first != nil && matched.Name != first.Name) {
		name := "<none>"
		if matched != nil {
			name = matched.Name
		}
		return nil, fmt.Errorf("dry run disagrees with proxy.Match (it chose %q)", name)
	}
	if first == nil {
		return d, nil
	}
	if matchedCaps != nil {
		firstCaps = matchedCaps
	}
	d.Rule = first.Name
	d.Captures = firstCaps
	d.fillAction(first, firstCaps, o.Number)
	return d, nil
}

func selectPeer(rt *proxy.Runtime, o Options) (*proxy.Peer, error) {
	switch {
	case o.Peer != "" && o.From != "":
		return nil, fmt.Errorf("use --peer or --from, not both")
	case o.Peer != "":
		for i := range rt.Peers {
			if rt.Peers[i].Name == o.Peer {
				return &rt.Peers[i], nil
			}
		}
		names := make([]string, 0, len(rt.Peers))
		for _, p := range rt.Peers {
			names = append(names, p.Name)
		}
		return nil, fmt.Errorf("no peer named %q (peers: %s)", o.Peer, strings.Join(names, ", "))
	case o.From != "":
		addr := o.From
		if hp, err := netip.ParseAddrPort(o.From); err == nil {
			addr = hp.Addr().String()
		}
		ip, err := netip.ParseAddr(strings.Trim(addr, "[]"))
		if err != nil {
			return nil, fmt.Errorf("--from %q is not an IP address or host:port", o.From)
		}
		peer := rt.PeerFor(ip)
		if peer == nil {
			return nil, fmt.Errorf("no peer allows source %s (403)", ip)
		}
		return peer, nil
	case len(rt.Peers) == 1:
		return &rt.Peers[0], nil
	default:
		return nil, fmt.Errorf("give --peer name or --from addr to choose one of %d peers", len(rt.Peers))
	}
}

func (d *Decision) fillAction(r *proxy.Rule, caps []string, dialled string) {
	for _, h := range r.AddHeaders {
		d.Headers = append(d.Headers, h[0]+": "+h[1])
	}
	if r.Pool == nil {
		d.RequestURI = proxy.Expand(r.Target, caps, nil)
		return
	}
	d.Pool, d.Strategy = r.Pool.Name, r.Pool.Strategy
	members := r.Pool.Order(proxy.NewState())
	for _, m := range members {
		d.Members = append(d.Members, m.Key)
	}
	if len(members) == 0 {
		d.RequestURI = "(no healthy members: the caller would get 503)"
		return
	}
	uri := r.RequestURI
	if uri == "" {
		uri = "sip:" + dialled + "@${selected_host}:${selected_port}"
	}
	d.RequestURI = proxy.Expand(uri, caps, members[0])
}

// Write prints the decision as a human-readable explanation of every rule.
func (d *Decision) Write(w io.Writer) {
	fmt.Fprintln(w, "callstork test: dry run, no packets sent")
	for _, r := range d.Registrations {
		fmt.Fprintf(w, "registration: peer=%s registrar=%s state=%s\n", r.Peer, r.Registrar, r.State)
	}
	fmt.Fprintf(w, "peer: %s%s\n", d.Peer, sourceSuffix(d.Source))
	fmt.Fprintf(w, "number: %s", d.Number)
	if d.ToUser != d.Number {
		fmt.Fprintf(w, " (to_user: %s)", d.ToUser)
	}
	if d.Normalised != d.Number || d.StripPlus {
		fmt.Fprintf(w, " -> %s (strip_plus=%t)", d.Normalised, d.StripPlus)
	}
	fmt.Fprintln(w)
	for i, r := range d.Rules {
		if r.Matched {
			fmt.Fprintf(w, "rule %d %q: matched\n", i+1, r.Name)
			continue
		}
		fmt.Fprintf(w, "rule %d %q: %s\n", i+1, r.Name, strings.Join(r.Reasons, "; "))
	}
	if d.Rule == "" {
		fmt.Fprintln(w, "action: no rule matched; the caller would get 404")
		return
	}
	if len(d.Captures) > 1 {
		fmt.Fprintf(w, "captures: %s\n", strings.Join(d.Captures[1:], ", "))
	}
	fmt.Fprintf(w, "request_uri: %s\n", d.RequestURI)
	if d.Pool != "" {
		fmt.Fprintf(w, "pool: %s (strategy %s)\n", d.Pool, d.Strategy)
		fmt.Fprintf(w, "members in order: %s\n", strings.Join(d.Members, ", "))
	}
	for _, h := range d.Headers {
		fmt.Fprintf(w, "add_header: %s\n", h)
	}
}

func sourceSuffix(from string) string {
	if from == "" {
		return ""
	}
	return " (source " + from + ")"
}
