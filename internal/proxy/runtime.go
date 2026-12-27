// Package proxy is CallStork's transaction-stateful SIP proxy: it matches
// inbound calls to rules and sends each one to a member of a pool, failing
// over serially, and stays in the signalling path with Record-Route.
package proxy

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/chrisnock-personal/callstork/internal/config"
	"github.com/emiago/sipgo/sip"
)

// Registration is a peer's REGISTER binding, compiled from config.
type Registration struct {
	Registrar     string
	Username      string
	PasswordEnv   string
	Expires       time.Duration
	OutboundProxy string
	ContactUser   string
	Transport     string
}

// Socket is one listening address and what to advertise for it.
type Socket struct {
	Listen    string // ip:port to bind
	Advertise string // ip written into Via and Record-Route
	Port      int
	Transport string // udp, tcp or tls
	CertFile  string // TLS certificate, when Transport is tls
	KeyFile   string // TLS private key, when Transport is tls
}

func (s Socket) hostPort() string { return net.JoinHostPort(s.Advertise, strconv.Itoa(s.Port)) }

// Runtime is a checked config compiled for routing. A new one is built on
// every reload; calls in progress keep the one they started with.
type Runtime struct {
	Peer, LAN        Socket
	DoubleRR         bool
	StripPlus        bool
	StripLeadingZero bool
	MaxForwards      int
	Peers            []Peer
	Rules            []Rule
	Pools            map[string]*Pool
}

type Peer struct {
	Name         string
	Prefixes     []netip.Prefix
	MatchToUser  bool
	Registration *Registration
}

type Rule struct {
	Name          string
	Methods       map[string]bool // nil = every method
	Number        *regexp.Regexp
	ToHost        *regexp.Regexp
	FromUser      *regexp.Regexp
	Pool          *Pool
	Target        string
	RequestURI    string
	AddHeaders    [][2]string
	RemoveHeaders []string // lower-case names
}

type Pool struct {
	Name            string
	Strategy        string
	FailoverOn      map[string]bool
	AttemptTimeout  time.Duration
	SetupDeadline   time.Duration
	RetryAfter      time.Duration
	Passive         bool
	CoolDown        time.Duration
	OptionsInterval time.Duration
	OptionsURI      string
	Accept          map[int]bool // empty = any final response means up
	Members         []*Member
}

type Member struct {
	URI       sip.Uri
	Key       string // host:port, identifies the member across reloads
	Transport string // udp, tcp or tls, from sips: or ;transport=
	Priority  int
	Weight    int
}

const (
	defaultAttempt    = config.DefaultAttemptTimeout
	defaultDeadline   = config.DefaultSetupDeadline
	defaultRetryAfter = 30 * time.Second
	defaultCoolDown   = 30 * time.Second
	defaultOptions    = 30 * time.Second
	defaultMaxFwd     = 70
)

// Compile builds a Runtime from a config that passed config.Check without
// errors. It still returns an error for what the proxy can't do yet.
func Compile(c *config.Config) (*Runtime, error) {
	rt := &Runtime{Pools: map[string]*Pool{}, MaxForwards: defaultMaxFwd}
	d := c.Defaults
	rt.StripPlus = !d.StripPlus.Set || d.StripPlus.V
	rt.StripLeadingZero = d.StripLeadingZero.V
	if d.MaxForwards.Set {
		rt.MaxForwards = d.MaxForwards.V
	}
	var err error
	if rt.Peer, err = socket("peer", c.Listen.Peer); err != nil {
		return nil, err
	}
	if rt.LAN, err = socket("lan", c.Listen.LAN); err != nil {
		return nil, err
	}
	// One socket for both sides: one Record-Route. Two: RFC 5658 pair.
	// A transport change also needs the pair, even on the same address.
	rt.DoubleRR = rt.Peer.Listen != rt.LAN.Listen || rt.Peer.Advertise != rt.LAN.Advertise ||
		rt.Peer.Transport != rt.LAN.Transport

	for _, p := range c.Peers {
		peer := Peer{Name: p.Name.V, MatchToUser: p.MatchField.V == "to_user"}
		for _, a := range p.Allow {
			pfx, err := parsePrefix(a.V)
			if err != nil {
				return nil, fmt.Errorf("peer %q: %w", p.Name.V, err)
			}
			peer.Prefixes = append(peer.Prefixes, pfx)
		}
		if r := p.Register; r != nil {
			var u sip.Uri
			if err := sip.ParseUri(r.Registrar.V, &u); err != nil {
				return nil, fmt.Errorf("peer %q: registrar: %w", p.Name.V, err)
			}
			tr, err := uriTransport(u)
			if err != nil {
				return nil, fmt.Errorf("peer %q: registrar: %w", p.Name.V, err)
			}
			peer.Registration = &Registration{
				Registrar: r.Registrar.V, Username: r.Username.V,
				PasswordEnv: r.PasswordEnv.V, Expires: time.Duration(r.Expires.V) * time.Second,
				OutboundProxy: r.OutboundProxy.V, ContactUser: r.ContactUser.V, Transport: tr,
			}
			// A registrar may deliver calls from its own address even when
			// that address is not in allow. It is an implicit allowed source
			// for this peer; match_field decides which part of the request
			// carries the number.
			if ip, err := netip.ParseAddr(strings.Trim(u.Host, "[]")); err == nil {
				peer.Prefixes = append(peer.Prefixes, netip.PrefixFrom(ip, ip.BitLen()))
			}
		}
		rt.Peers = append(rt.Peers, peer)
	}

	for _, p := range c.Pools {
		pool := &Pool{
			Name: p.Name.V, Strategy: p.Strategy.V, FailoverOn: map[string]bool{},
			AttemptTimeout:  pick(p.AttemptTimeout, d.AttemptTimeout, defaultAttempt),
			SetupDeadline:   pick(p.SetupDeadline, d.SetupDeadline, defaultDeadline),
			RetryAfter:      pick(p.RetryAfter, d.RetryAfter, defaultRetryAfter),
			Passive:         p.Health.Passive.V,
			CoolDown:        pick(p.Health.CoolDown, config.Val[time.Duration]{}, defaultCoolDown),
			OptionsInterval: pick(p.Health.OptionsInterval, config.Val[time.Duration]{}, defaultOptions),
			OptionsURI:      p.Health.OptionsURI.V, Accept: map[int]bool{},
		}
		if len(p.FailoverOn) == 0 {
			pool.FailoverOn = map[string]bool{"transport_error": true, "timeout": true, "5xx": true}
		}
		for _, f := range p.FailoverOn {
			pool.FailoverOn[f.V] = true
		}
		for _, a := range p.Health.Accept {
			pool.Accept[a.V] = true
		}
		for _, m := range p.Members {
			var u sip.Uri
			if err := sip.ParseUri(m.URI.V, &u); err != nil {
				return nil, fmt.Errorf("pool %q: member %q: %w", pool.Name, m.URI.V, err)
			}
			port := u.Port
			if port == 0 {
				port = 5060
			}
			// sipgo keeps the brackets of an IPv6 literal in Uri.Host and adds
			// them again when it prints the URI. Store the bare address so
			// net.JoinHostPort doesn't produce [[::1]]:5071.
			u.Host = strings.Trim(u.Host, "[]")
			transport, err := uriTransport(u)
			if err != nil {
				return nil, fmt.Errorf("pool %q: member %q: %w", pool.Name, m.URI.V, err)
			}
			pool.Members = append(pool.Members, &Member{
				URI: u, Key: net.JoinHostPort(u.Host, strconv.Itoa(port)), Transport: transport,
				Priority: m.Priority.V, Weight: m.Weight.V,
			})
		}
		rt.Pools[pool.Name] = pool
	}

	for _, r := range c.Rules {
		rule := Rule{Name: r.Name.V, Target: r.Target.V, RequestURI: r.RequestURI.V}
		if len(r.Methods) > 0 {
			rule.Methods = map[string]bool{}
			for _, m := range r.Methods {
				rule.Methods[m.V] = true
			}
		}
		if rule.Number, err = regexp.Compile(r.Number.V); err != nil {
			return nil, err
		}
		if r.ToHost.Set {
			rule.ToHost = regexp.MustCompile(r.ToHost.V)
		}
		if r.FromUser.Set {
			rule.FromUser = regexp.MustCompile(r.FromUser.V)
		}
		if r.Pool.Set {
			rule.Pool = rt.Pools[r.Pool.V]
		}
		for _, h := range r.AddHeaders {
			rule.AddHeaders = append(rule.AddHeaders, [2]string{h.Name.V, h.Value.V})
		}
		for _, h := range r.RemoveHeaders {
			rule.RemoveHeaders = append(rule.RemoveHeaders, strings.ToLower(h.V))
		}
		rt.Rules = append(rt.Rules, rule)
	}
	return rt, nil
}

func pick(v, def config.Val[time.Duration], fallback time.Duration) time.Duration {
	switch {
	case v.Set:
		return v.V
	case def.Set:
		return def.V
	}
	return fallback
}

func socket(name string, s config.Socket) (Socket, error) {
	addr, err := netip.ParseAddr(s.Address.V)
	if err != nil {
		return Socket{}, fmt.Errorf("listen.%s.address: %w", name, err)
	}
	adv := s.Advertise.V
	if adv == "" {
		if addr.IsUnspecified() {
			return Socket{}, fmt.Errorf("listen.%s.address is %s: set listen.%s.advertise to the IP other hosts reach it on", name, addr, name)
		}
		adv = addr.String()
	}
	transport := "udp"
	if s.Transport.Set {
		transport = strings.ToLower(s.Transport.V)
	}
	switch transport {
	case "udp", "tcp", "tls":
	default:
		return Socket{}, fmt.Errorf("listen.%s.transport %q must be udp, tcp or tls", name, s.Transport.V)
	}
	if transport == "tls" && (s.CertFile.V == "" || s.KeyFile.V == "") {
		return Socket{}, fmt.Errorf("listen.%s.transport tls needs cert_file and key_file", name)
	}
	return Socket{
		Listen: net.JoinHostPort(addr.String(), strconv.Itoa(s.Port.V)), Advertise: adv,
		Port: s.Port.V, Transport: transport, CertFile: s.CertFile.V, KeyFile: s.KeyFile.V,
	}, nil
}

// uriTransport is the network sipgo should use for a target or pool member.
// sips: means TLS unless ;transport= says otherwise; anything unspecified is
// UDP, which matches the reference's transport and the pre-#10 behaviour.
func uriTransport(u sip.Uri) (string, error) {
	tr := "udp"
	if u.IsEncrypted() {
		tr = "tls"
	}
	param, hasParam := u.UriParams.Get("transport")
	if hasParam {
		tr = strings.ToLower(param)
	}
	switch tr {
	case "udp", "tcp", "tls":
		return tr, nil
	default:
		return "", fmt.Errorf("unsupported transport %q (use udp, tcp or tls)", param)
	}
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// PeerFor returns the first peer whose allow list covers the address.
func (rt *Runtime) PeerFor(ip netip.Addr) *Peer {
	ip = ip.Unmap()
	for i := range rt.Peers {
		for _, p := range rt.Peers[i].Prefixes {
			if p.Contains(ip) {
				return &rt.Peers[i]
			}
		}
	}
	return nil
}

// LANFor reports whether an address is one of our LAN-side addresses or a
// configured pool member. Those are the far ends of a dialog we Record-Routed:
// their in-dialog requests may come back through the leaf. Only literal IP
// members are known here; a member named by hostname is not a source we can
// check without a DNS lookup in the request path.
func (rt *Runtime) LANFor(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, pool := range rt.Pools {
		for _, m := range pool.Members {
			if a, err := netip.ParseAddr(m.URI.Host); err == nil && a.Unmap() == ip {
				return true
			}
		}
	}
	host, _, err := net.SplitHostPort(rt.LAN.Listen)
	if err != nil {
		host = rt.LAN.Listen
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Unmap() == ip {
		return true
	}
	host, _, err = net.SplitHostPort(rt.LAN.Advertise)
	if err != nil {
		host = rt.LAN.Advertise
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Unmap() == ip {
		return true
	}
	return false
}

// IsDialogDest reports whether an in-dialog request may be sent to hostport
// (host:port, as nextHop returns it). The only destinations a dialog we
// Record-Routed legitimately has are a configured pool member (the PBX side)
// or a peer address (the carrier side). Anything else would let a forged
// in-dialog request reach an arbitrary host (#42). Members are matched by their
// configured address, the same host:port that nextHop builds, so a member named
// by hostname works without a DNS lookup. The match ignores case, since
// hostnames do (#47).
func (rt *Runtime) IsDialogDest(hostport string) bool {
	if rt.memberNamed(hostport) != "" {
		return true
	}
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && rt.PeerFor(ip) != nil
}

// Normalise applies strip_plus and strip_leading_zero to a dialled number.
func (rt *Runtime) Normalise(n string) string {
	if rt.StripPlus {
		n = strings.TrimPrefix(n, "+")
	}
	if rt.StripLeadingZero {
		n = strings.TrimPrefix(n, "0")
	}
	return n
}

// Match returns the first rule matching the request, with the number
// pattern's captures.
func (rt *Runtime) Match(method, number string, req *sip.Request) (*Rule, []string) {
	for i := range rt.Rules {
		r := &rt.Rules[i]
		if r.Methods != nil && !r.Methods[method] {
			continue
		}
		caps := r.Number.FindStringSubmatch(number)
		if caps == nil {
			continue
		}
		if r.ToHost != nil && (req.To() == nil || !r.ToHost.MatchString(req.To().Address.Host)) {
			continue
		}
		if r.FromUser != nil && (req.From() == nil || !r.FromUser.MatchString(req.From().Address.User)) {
			continue
		}
		return r, caps
	}
	return nil, nil
}

var templateRE = regexp.MustCompile(`\$\{([^}]*)\}`)

// Expand fills ${n}, ${selected_host} and ${selected_port} in a template.
func Expand(tmpl string, caps []string, m *Member) string {
	return templateRE.ReplaceAllStringFunc(tmpl, func(t string) string {
		name := t[2 : len(t)-1]
		if n, err := strconv.Atoi(name); err == nil {
			if n < len(caps) {
				return caps[n]
			}
			return ""
		}
		if m != nil {
			switch name {
			case "selected_host":
				// SIP URIs need brackets around an IPv6 literal.
				if strings.Contains(m.URI.Host, ":") {
					return "[" + m.URI.Host + "]"
				}
				return m.URI.Host
			case "selected_port":
				port := m.URI.Port
				if port == 0 {
					port = 5060
				}
				return strconv.Itoa(port)
			case "member_host":
				if strings.Contains(m.URI.Host, ":") {
					return "[" + m.URI.Host + "]"
				}
				return m.URI.Host
			}
		}
		return t
	})
}

// Order returns a pool's members in the order to try them, skipping the
// ones health checks have marked down. Rotation state lives in State so it
// survives a config reload.
func (p *Pool) Order(state *State) []*Member {
	return state.order(p)
}

// memberNamed returns the configured address of the pool member that hostport
// names, ignoring case, or "" if none does.
func (rt *Runtime) memberNamed(hostport string) string {
	for _, pool := range rt.Pools {
		for _, m := range pool.Members {
			if hp := hostPort(m.URI); strings.EqualFold(hp, hostport) {
				return hp
			}
		}
	}
	return ""
}

// memberAddrs lists the configured address of every pool member.
func (rt *Runtime) memberAddrs() []string {
	var out []string
	for _, pool := range rt.Pools {
		for _, m := range pool.Members {
			out = append(out, hostPort(m.URI))
		}
	}
	return out
}
