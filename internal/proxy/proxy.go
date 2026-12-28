package proxy

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chrisnock-personal/callstork/internal/config"
	"github.com/chrisnock-personal/callstork/internal/register"
	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

const (
	// RFC 3261 §18.1.1: a UDP request this large should have gone over TCP.
	maxUDPMessage = 1300
	// Timer C (> 3 min): how long a ringing attempt may go unanswered.
	ringingTimeout = 3 * time.Minute
	// RFC 5626 §3.5: a double CRLF on a connected transport is a keep-alive.
	keepAliveInterval = 30 * time.Second
	// How often counted calls older than the maximum call age are released (#43).
	callSweepInterval = 10 * time.Minute
)

// Proxy is one running leaf.
type Proxy struct {
	metrics metrics

	rt    atomic.Pointer[Runtime]
	state *State
	late  *abandoned // branches we gave up on, to swallow their late 2xx
	log   *slog.Logger
	rrKey []byte // signs our Record-Route; fixed for the life of the process

	ua          *sipgo.UserAgent
	srv         *sipgo.Server
	peer, lan   side
	tlsCfg      *tls.Config
	ctx         context.Context
	probeMu     sync.Mutex
	probeCancel context.CancelFunc

	regMu         sync.Mutex
	regCancel     context.CancelFunc
	registrations map[string]register.Status

	// recent is the in-memory call store behind the web UI's calls table. A
	// record stays after its setup outcome so a later BYE can extend it.
	recentMu sync.Mutex
	recent   []*CallRecord
}

// side is one of the leaf's two faces: a client bound to its socket.
type side struct {
	client *sipgo.Client
	laddr  sip.Addr
	sock   Socket
}

// New builds a proxy for a runtime. Nothing listens until Run.
func New(rt *Runtime, log *slog.Logger) (*Proxy, error) {
	p := &Proxy{state: NewState(), late: newAbandoned(), log: log, rrKey: recordRouteKey(log)}
	p.rt.Store(rt)
	tlsCfg, err := tlsConfig(rt)
	if err != nil {
		return nil, err
	}
	p.tlsCfg = tlsCfg
	opts := []sipgo.UserAgentOption{
		sipgo.WithUserAgent("CallStork"),
		sipgo.WithUserAgentTransportLayerOptions(sip.WithTransportLayerConnectionReuse(true)),
		sipgo.WithUserAgentTransactionLayerOptions(
			sip.WithTransactionLayerUnhandledResponseHandler(p.onUnhandledResponse),
		),
	}
	if tlsCfg != nil {
		opts = append(opts, sipgo.WithUserAgenTLSConfig(tlsCfg))
	}
	ua, err := sipgo.NewUA(opts...)
	if err != nil {
		return nil, err
	}
	p.ua = ua
	if p.srv, err = sipgo.NewServer(ua); err != nil {
		return nil, err
	}
	if p.peer, err = newSide(ua, rt.Peer); err != nil {
		return nil, err
	}
	p.lan = p.peer
	if rt.DoubleRR {
		if p.lan, err = newSide(ua, rt.LAN); err != nil {
			return nil, err
		}
	}

	p.srv.OnInvite(p.onInvite)
	p.srv.OnAck(p.onAck)
	p.srv.OnCancel(p.onStrayCancel)
	for _, m := range []sip.RequestMethod{sip.BYE, sip.OPTIONS, sip.UPDATE, sip.INFO, sip.PRACK,
		sip.REFER, sip.NOTIFY, sip.MESSAGE, sip.SUBSCRIBE, sip.PUBLISH, sip.REGISTER} {
		p.srv.OnRequest(m, p.onOther)
	}
	p.srv.OnNoRoute(p.onOther)
	return p, nil
}

// tlsConfig loads the certificate for the TLS sockets. sipgo's user agent has
// one TLS configuration, so two TLS listeners must use the same pair; a mixed
// TLS/UDP or TLS/TCP pair is fine.
func tlsConfig(rt *Runtime) (*tls.Config, error) {
	var sockets []Socket
	for _, s := range []Socket{rt.Peer, rt.LAN} {
		if s.Transport == "tls" {
			sockets = append(sockets, s)
		}
	}
	if len(sockets) == 0 {
		return nil, nil
	}
	for _, s := range sockets[1:] {
		if s.CertFile != sockets[0].CertFile || s.KeyFile != sockets[0].KeyFile {
			return nil, errors.New("listen.peer and listen.lan are both tls: use the same cert_file and key_file")
		}
	}
	cert, err := tls.LoadX509KeyPair(sockets[0].CertFile, sockets[0].KeyFile)
	if err != nil {
		return nil, fmt.Errorf("listen tls certificate: %w", err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

func newSide(ua *sipgo.UserAgent, s Socket) (side, error) {
	host, _, _ := net.SplitHostPort(s.Listen)
	c, err := sipgo.NewClient(ua,
		sipgo.WithClientHostname(s.Advertise),
		sipgo.WithClientPort(s.Port),
		sipgo.WithClientConnectionAddr(s.Listen),
	)
	if err != nil {
		return side{}, err
	}
	return side{client: c, laddr: sip.Addr{IP: net.ParseIP(host), Port: s.Port}, sock: s}, nil
}

// Run listens until ctx is cancelled.
//
// Every SIP socket is bound before registration starts, so a registrar
// cannot be answered on a port that is still being claimed.
func (p *Proxy) Run(ctx context.Context) error {
	p.ctx = ctx
	rt := p.rt.Load()
	listeners := []Socket{rt.Peer}
	if rt.LAN.Listen != rt.Peer.Listen || rt.LAN.Transport != rt.Peer.Transport {
		listeners = append(listeners, rt.LAN)
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	serve := make([]func() error, 0, len(listeners))
	for _, s := range listeners {
		fn, err := p.bind(sctx, s)
		if err != nil {
			return err
		}
		serve = append(serve, fn)
	}
	errc := make(chan error, len(serve))
	for _, fn := range serve {
		go func(fn func() error) { errc <- fn() }(fn)
	}
	p.startProbes(rt)
	p.startRegistrations(rt)
	p.startKeepAlives(ctx)
	p.startCallSweep(ctx)
	p.log.Info("listening", "peer", rt.Peer.Listen+"/"+rt.Peer.Transport,
		"lan", rt.LAN.Listen+"/"+rt.LAN.Transport, "double_record_route", rt.DoubleRR)
	select {
	case <-ctx.Done():
		p.ua.Close()
		return nil
	case err := <-errc:
		p.ua.Close()
		return err
	}
}

// bind opens the socket for s now and returns the function that serves it.
// The socket closes when ctx is done, which also ends the serve function.
func (p *Proxy) bind(ctx context.Context, s Socket) (func() error, error) {
	closeOnDone := func(c io.Closer) {
		go func() {
			<-ctx.Done()
			_ = c.Close()
		}()
	}
	switch s.Transport {
	case "tls":
		l, err := tls.Listen("tcp", s.Listen, p.tlsCfg)
		if err != nil {
			return nil, fmt.Errorf("listen tls %s: %w", s.Listen, err)
		}
		closeOnDone(l)
		return func() error { return p.srv.ServeTLS(l) }, nil
	case "tcp":
		l, err := net.Listen("tcp", s.Listen)
		if err != nil {
			return nil, fmt.Errorf("listen tcp %s: %w", s.Listen, err)
		}
		closeOnDone(l)
		return func() error { return p.srv.ServeTCP(l) }, nil
	default:
		c, err := net.ListenPacket("udp", s.Listen)
		if err != nil {
			return nil, fmt.Errorf("listen udp %s: %w", s.Listen, err)
		}
		closeOnDone(c)
		return func() error { return p.srv.ServeUDP(c) }, nil
	}
}

// Reload swaps in a new runtime. Calls in progress finish with the old one;
// the sockets can't change without a restart.
func (p *Proxy) Reload(rt *Runtime) error {
	old := p.rt.Load()
	if rt.Peer != old.Peer || rt.LAN != old.LAN {
		return errors.New("listen addresses or transports changed: restart to apply them")
	}
	p.rt.Store(rt)
	p.startProbes(rt)
	p.startRegistrations(rt)
	return nil
}

// RegistrationStatuses reports the live state of every configured binding.
// It is safe to call while the proxy is running; nothing here includes a
// password.
func (p *Proxy) RegistrationStatuses() []register.Status {
	p.regMu.Lock()
	defer p.regMu.Unlock()
	out := make([]register.Status, 0, len(p.registrations))
	for _, s := range p.registrations {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Peer < out[j].Peer })
	return out
}

func (p *Proxy) startRegistrations(rt *Runtime) {
	p.regMu.Lock()
	if p.regCancel != nil {
		p.regCancel()
	}
	ctx, cancel := context.WithCancel(p.ctx)
	p.regCancel = cancel
	p.registrations = map[string]register.Status{}
	for _, peer := range rt.Peers {
		if peer.Registration == nil {
			continue
		}
		r := peer.Registration
		name := peer.Name
		p.registrations[name] = register.Status{
			Peer: name, Registrar: r.Registrar, State: "starting",
		}
		cfg := register.Config{
			Peer: name, Registrar: r.Registrar, Username: r.Username,
			PasswordEnv: r.PasswordEnv, Expires: r.Expires,
			OutboundProxy: r.OutboundProxy, ContactUser: r.ContactUser,
			Transport: r.Transport, Hostname: p.peer.sock.Advertise, Laddr: p.peer.laddr,
		}
		client := register.New(cfg, p.peer.client, p.log, func(s register.Status) {
			p.regMu.Lock()
			p.registrations[name] = s
			p.regMu.Unlock()
			// Structured log fields act as the metric: a log-based collector can
			// count state transitions and last errors per peer without a secret.
			p.log.Info("registration state", "metric", "callstork_registration_state",
				"peer", s.Peer, "state", s.State, "registrar", s.Registrar,
				"expires", s.Expires, "error", s.LastError)
		})
		go client.Run(ctx)
	}
	p.regMu.Unlock()
}

// ConfiguredRegistrationsFromConfig describes the bindings in cfg without
// compiling or sending SIP. check uses it: a config can be valid but still
// fail to compile because it needs an advertise address for 0.0.0.0.
func ConfiguredRegistrationsFromConfig(cfg *config.Config) []register.Status {
	out := []register.Status{}
	if cfg == nil {
		return out
	}
	for _, peer := range cfg.Peers {
		if r := peer.Register; r != nil {
			out = append(out, register.Status{
				Peer: peer.Name.V, Registrar: r.Registrar.V,
				State: "configured (run starts the binding)",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Peer < out[j].Peer })
	return out
}

// ConfiguredRegistrations describes the bindings in rt without sending SIP.
// test uses this to expose registration state before run starts.
func ConfiguredRegistrations(rt *Runtime) []register.Status {
	out := []register.Status{}
	for _, peer := range rt.Peers {
		if r := peer.Registration; r != nil {
			out = append(out, register.Status{
				Peer: peer.Name, Registrar: r.Registrar, State: "configured (run starts the binding)",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Peer < out[j].Peer })
	return out
}

func (p *Proxy) startProbes(rt *Runtime) {
	p.probeMu.Lock()
	defer p.probeMu.Unlock()
	if p.probeCancel != nil {
		p.probeCancel()
	}
	ctx, cancel := context.WithCancel(p.ctx)
	p.probeCancel = cancel
	(&prober{client: p.lan.client, laddr: p.lan.laddr, state: p.state, log: p.log}).run(ctx, rt)
}

// startCallSweep releases the call counts of calls whose BYE never arrived,
// once per callSweepInterval.
func (p *Proxy) startCallSweep(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(callSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if n := p.state.SweepStale(now); n > 0 {
					p.log.Info("released stale call counts", "calls", n)
				}
			}
		}
	}()
}

// startKeepAlives sends RFC 5626 double-CRLF pings on pooled TCP/TLS
// connections. sipgo already reuses those connections; this keeps idle ones
// (and any NAT in front of them) alive. The runtime is re-read on every tick
// so a config reload changes the set of members being kept alive.
func (p *Proxy) startKeepAlives(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(keepAliveInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				p.sendKeepAlives(p.rt.Load())
			}
		}
	}()
}

func (p *Proxy) sendKeepAlives(rt *Runtime) {
	seen := map[string]bool{}
	for _, pool := range rt.Pools {
		for _, m := range pool.Members {
			network := m.Transport
			if network != "tcp" && network != "tls" || seen[network+"|"+m.Key] {
				continue
			}
			seen[network+"|"+m.Key] = true
			conn, err := p.ua.TransportLayer().GetConnection(network, m.Key)
			if err != nil {
				continue // nothing pooled for this member yet
			}
			if err := writeKeepAlive(conn); err != nil {
				p.log.Debug("keep-alive failed; dropping connection", "member", m.Key, "error", err)
				if pool := p.ua.TransportLayer().Pool(network); pool != nil {
					pool.Delete(m.Key)
				}
			}
		}
	}
}

// writeKeepAlive writes a bare double CRLF. sipgo's TCP/TLS connections embed
// net.Conn, so they satisfy this small interface even though the public
// Connection type only exposes WriteMsg.
func writeKeepAlive(conn sip.Connection) error {
	writer, ok := conn.(interface{ Write([]byte) (int, error) })
	if !ok {
		return errors.New("connection does not support raw writes")
	}
	_, err := writer.Write([]byte("\r\n\r\n"))
	return err
}

// ---- helpers ----

func respond(tx sip.ServerTransaction, req *sip.Request, code int, reason string, hdrs ...sip.Header) {
	res := sip.NewResponseFromRequest(req, code, reason, nil)
	for _, h := range hdrs {
		res.AppendHeader(h)
	}
	_ = tx.Respond(res)
}

func retryAfter(d time.Duration) sip.Header {
	return sip.NewHeader("Retry-After", strconv.Itoa(int(d.Seconds())))
}

func hostPort(u sip.Uri) string {
	port := u.Port
	if port == 0 {
		port = 5060
	}
	return net.JoinHostPort(strings.Trim(u.Host, "[]"), strconv.Itoa(port))
}

// ours reports whether a URI names one of the leaf's sockets.
func (p *Proxy) ours(u sip.Uri) bool {
	hp := hostPort(u)
	for _, s := range []Socket{p.peer.sock, p.lan.sock} {
		if hp == s.hostPort() || hp == s.Listen {
			return true
		}
	}
	return false
}

// recordRouteKey is the key that signs our Record-Route (#47). It comes from
// CALLSTORK_RECORD_ROUTE_SECRET, so every instance behind the same config
// agrees on it. Unset, a random key is made for this process: dialogs already
// end on restart (call state is in memory), so nothing else is lost.
func recordRouteKey(log *slog.Logger) []byte {
	if s := os.Getenv("CALLSTORK_RECORD_ROUTE_SECRET"); s != "" {
		return []byte(s)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(fmt.Sprintf("record-route key: %v", err))
	}
	log.Warn("CALLSTORK_RECORD_ROUTE_SECRET is not set; using a random key for this process")
	return key
}

// routeSig is the Record-Route signature for a dialog routed to member: an
// HMAC over Call-ID and the member's address. A Route from one dialog can't
// be reused to reach another member, because the signature names the member.
func (p *Proxy) routeSig(callID, member string) string {
	mac := hmac.New(sha256.New, p.rrKey)
	mac.Write([]byte(callID))
	mac.Write([]byte{0})
	mac.Write([]byte(strings.ToLower(member)))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// popRoutes removes the leaf's own Route headers from the top (one, or the
// RFC 5658 pair). It returns each popped Route's signature, empty if none.
func (p *Proxy) popRoutes(req *sip.Request) []string {
	var sigs []string
	for r := req.Route(); r != nil && p.ours(r.Address); r = req.Route() {
		sig, _ := r.Address.UriParams.Get(rrSigParam)
		sigs = append(sigs, sig)
		req.RemoveHeader("Route")
	}
	return sigs
}

// nextHop is the first remaining Route, else the Request-URI.
func nextHop(req *sip.Request) string {
	if r := req.Route(); r != nil {
		return hostPort(r.Address)
	}
	return hostPort(req.Recipient)
}

// sideFor picks the socket to send from: the peer-facing one towards a peer's
// address, the LAN one towards everything else.
func (p *Proxy) sideFor(dest string) side {
	host, _, _ := net.SplitHostPort(dest)
	if ip, err := netip.ParseAddr(host); err == nil && p.rt.Load().PeerFor(ip) != nil {
		return p.peer
	}
	return p.lan
}

func (s side) laddrOpt() sipgo.ClientRequestOption {
	laddr := s.laddr
	return func(_ *sipgo.Client, r *sip.Request) error {
		// For UDP the source port must match the socket that Record-Route
		// advertises. A connected transport cannot bind to a port already in
		// use by its listener, so let the OS pick an ephemeral source port.
		if sip.IsReliable(r.Transport()) {
			r.Laddr = sip.Addr{}
		} else {
			r.Laddr = laddr
		}
		return nil
	}
}

// stripVia removes the leaf's own Via from a response to relay it. The clone
// keeps the address the response arrived on as its destination, so that is
// cleared: the next Via (with received/rport) decides where it goes.
func stripVia(res *sip.Response) *sip.Response {
	out := res.Clone()
	out.RemoveHeader("Via")
	// Set the next hop explicitly. sipgo's fallback builds the address as
	// "host:port" from the Via, which is ambiguous for an IPv6 literal in
	// received=; net.JoinHostPort brackets it correctly.
	out.SetDestination("")
	if v := out.Via(); v != nil {
		host := strings.Trim(v.Host, "[]")
		if received, ok := v.Params.Get("received"); ok && received != "" {
			host = strings.Trim(received, "[]")
		}
		port := v.Port
		if rport, ok := v.Params.Get("rport"); ok && rport != "" {
			if p, err := strconv.Atoi(rport); err == nil {
				port = p
			}
		}
		if port == 0 {
			port = 5060
		}
		out.SetDestination(net.JoinHostPort(host, strconv.Itoa(port)))
	}
	return out
}

// guards applies the checks every request gets. It reports whether to go on.
func (p *Proxy) guards(req *sip.Request, tx sip.ServerTransaction) bool {
	if strings.EqualFold(req.Transport(), "udp") && len(req.String()) > maxUDPMessage {
		if !req.IsAck() {
			respond(tx, req, 513, "Message Too Large")
		}
		return false
	}
	max := p.rt.Load().MaxForwards
	if mf := req.MaxForwards(); mf != nil {
		if mf.Val() == 0 {
			if !req.IsAck() {
				respond(tx, req, 483, "Too Many Hops")
			}
			return false
		}
		if int(mf.Val()) > max {
			v := sip.MaxForwardsHeader(max)
			req.ReplaceHeader(&v)
		}
	} else {
		v := sip.MaxForwardsHeader(max)
		req.AppendHeader(&v)
	}
	return true
}

func decMaxForwards(req *sip.Request) {
	mf := req.MaxForwards()
	if mf == nil || mf.Val() == 0 {
		return
	}
	// sipgo's MaxForwardsHeader clone returns the same pointer, so a cloned
	// request shares this header with the original. Decrementing it in place
	// would also lower the caller's Max-Forwards, and each further attempt
	// would start one hop shorter (the second pool member saw 68). Replace the
	// header instead, leaving the source request untouched.
	v := sip.MaxForwardsHeader(mf.Val() - 1)
	req.ReplaceHeader(&v)
}

func inDialog(req *sip.Request) bool {
	return req.To() != nil && req.To().Params.Has("tag")
}

// routeOutcome is what to do with a request after the leaf's own Route headers
// have been popped.
type routeOutcome int

const (
	relayDialog routeOutcome = iota // a dialog we routed, from a known source
	refusePeer                      // source is neither a peer nor a LAN-side address
	refuseDest                      // destination is neither a pool member nor a peer
	refuseSig                       // our Route isn't signed for this destination (#47)
	noDialog                        // in-dialog, but we didn't Record-Route it
	notAllowed                      // out-of-dialog, not a request for us
)

// rrSigParam is the Record-Route URI parameter that carries the signature.
const rrSigParam = "rrsig"

// dialogRoute is the has_totag() + loose_route() pattern from the reference
// config, with the allowlist applied before relaying. Only a request in a
// dialog we Record-Routed, from a peer or one of our LAN-side addresses, and
// headed for a pool member or a peer, may go out; anything else is answered
// locally and never forwarded.
//
// The destination check stops a forged in-dialog request from reaching an
// arbitrary host (#42). The signature check (#47) stops a forged one from
// reaching a real pool member: every popped Route of ours must carry the
// signature for this Call-ID and the member the request is headed to.
func (p *Proxy) dialogRoute(req *sip.Request, sigs []string) routeOutcome {
	if !inDialog(req) {
		return notAllowed
	}
	if len(sigs) == 0 {
		return noDialog
	}
	host, _, err := net.SplitHostPort(req.Source())
	if err != nil {
		host = req.Source()
	}
	src, err := netip.ParseAddr(host)
	if err != nil {
		return refusePeer
	}
	rt := p.rt.Load()
	if rt.PeerFor(src) == nil && !rt.LANFor(src) {
		return refusePeer
	}
	dest := nextHop(req)
	if !rt.IsDialogDest(dest) {
		return refuseDest
	}
	if !p.routeSigned(rt, callID(req), dest, sigs) {
		return refuseSig
	}
	return relayDialog
}

// routeSigned reports whether every popped Route carries a valid signature for
// dest. A request headed to a pool member must match that member's signature;
// one headed to a peer (the carrier side) may match any member's, since the
// dialog was routed to one of them.
func (p *Proxy) routeSigned(rt *Runtime, callID, dest string, sigs []string) bool {
	var members []string
	if m := rt.memberNamed(dest); m != "" {
		members = []string{m}
	} else {
		members = rt.memberAddrs()
	}
	for _, sig := range sigs {
		ok := false
		for _, m := range members {
			if hmac.Equal([]byte(sig), []byte(p.routeSig(callID, m))) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return len(sigs) > 0
}

// allowDialog relays the request when it passes dialogRoute, otherwise it
// answers it without forwarding. It reports whether the caller may relay.
func (p *Proxy) allowDialog(req *sip.Request, tx sip.ServerTransaction, sigs []string) bool {
	switch p.dialogRoute(req, sigs) {
	case relayDialog:
		return true
	case refusePeer:
		p.log.Info("refused in-dialog request", "from", req.Source(), "method", req.Method,
			"call_id", callID(req))
		respond(tx, req, 403, "Forbidden")
	case refuseDest:
		p.log.Info("refused in-dialog request to unknown destination", "from", req.Source(),
			"to", nextHop(req), "method", req.Method, "call_id", callID(req))
		respond(tx, req, 403, "Forbidden")
	case refuseSig:
		p.log.Info("refused in-dialog request with a bad Record-Route signature", "from", req.Source(),
			"to", nextHop(req), "method", req.Method, "call_id", callID(req))
		respond(tx, req, 403, "Forbidden")
	case noDialog:
		respond(tx, req, 481, "Call/Transaction Does Not Exist")
	case notAllowed:
		respond(tx, req, 405, "Method Not Allowed", sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS"))
	}
	return false
}

// ---- requests ----

func (p *Proxy) onInvite(req *sip.Request, tx sip.ServerTransaction) {
	if !p.guards(req, tx) {
		return
	}
	if inDialog(req) {
		sigs := p.popRoutes(req)
		if p.allowDialog(req, tx, sigs) {
			p.relay(req, tx)
		}
		return
	}
	_ = tx.Respond(sip.NewResponseFromRequest(req, 100, "Trying", nil))

	rt := p.rt.Load()
	src, err := netip.ParseAddrPort(req.Source())
	peer := (*Peer)(nil)
	if err == nil {
		peer = rt.PeerFor(src.Addr())
	}
	if peer == nil {
		p.log.Info("refused", "from", req.Source(), "call_id", callID(req))
		respond(tx, req, 403, "Forbidden")
		return
	}
	number := req.Recipient.User
	if peer.MatchToUser && req.To() != nil {
		number = req.To().Address.User
	}
	number = rt.Normalise(number)
	rule, caps := rt.Match(string(sip.INVITE), number, req)
	if rule == nil {
		p.log.Info("no rule", "number", number, "peer", peer.Name, "call_id", callID(req))
		respond(tx, req, 404, "Not Found")
		return
	}
	p.popRoutes(req) // a preloaded Route to the leaf itself
	c := &call{p: p, rt: rt, req: req, tx: tx, rule: rule, caps: caps, start: time.Now(),
		cancelled: make(chan struct{})}
	c.recordID = callID(req)
	caller := req.Source()
	if from := req.From(); from != nil && from.Address.User != "" {
		caller = from.Address.User
	}
	p.startCall(&CallRecord{
		ID: c.recordID, Number: number, Caller: caller, Peer: peer.Name,
		Rule: rule.Name, Started: c.start.UTC().Format(time.RFC3339Nano),
		Result: "in progress",
	})
	p.callEvent(c.recordID, "caller", "leaf", "INVITE", 0, "")
	p.callEvent(c.recordID, "leaf", "caller", "", 100, "Trying")
	var once sync.Once
	tx.OnCancel(func(*sip.Request) { once.Do(func() { close(c.cancelled) }) })
	c.run(number)
}

func callID(m sip.Message) string {
	if h := m.CallID(); h != nil {
		return h.Value()
	}
	return ""
}

// onAck forwards the ACK for a 2xx along the route set, statelessly. The ACK
// for a non-2xx response never gets here: its server transaction absorbs it.
func (p *Proxy) onAck(req *sip.Request, _ sip.ServerTransaction) {
	if !p.guards(req, nil) {
		return
	}
	sigs := p.popRoutes(req)
	if p.dialogRoute(req, sigs) != relayDialog {
		return // ACKs get no response: drop it instead
	}
	out := req.Clone()
	decMaxForwards(out)
	dest := nextHop(out)
	s := p.sideFor(dest)
	out.SetDestination(dest)
	if err := s.client.WriteRequest(out, sipgo.ClientRequestAddVia, s.laddrOpt()); err != nil {
		p.log.Warn("ACK not forwarded", "dest", dest, "error", err)
		return
	}
	p.callEvent(callID(req), "caller", "leaf", "ACK", 0, "")
}

func (p *Proxy) onStrayCancel(req *sip.Request, tx sip.ServerTransaction) {
	respond(tx, req, 481, "Call/Transaction Does Not Exist")
}

// onOther handles every other method: in-dialog requests are loose-routed,
// out-of-dialog OPTIONS to the leaf itself are answered, the rest refused.
func (p *Proxy) onOther(req *sip.Request, tx sip.ServerTransaction) {
	if !p.guards(req, tx) {
		return
	}
	sigs := p.popRoutes(req)
	// Out-of-dialog OPTIONS to the leaf itself is answered here. Everything
	// else has to pass the dialog and source checks before it is relayed.
	if !inDialog(req) && len(sigs) == 0 && p.ours(req.Recipient) {
		if req.Method == sip.OPTIONS {
			respond(tx, req, 200, "OK", sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS"))
		} else {
			respond(tx, req, 405, "Method Not Allowed", sip.NewHeader("Allow", "INVITE, ACK, CANCEL, BYE, OPTIONS"))
		}
		return
	}
	if !p.allowDialog(req, tx, sigs) {
		return
	}
	if req.Method == sip.BYE {
		p.state.CallEnded(callID(req))
		p.callEvent(callID(req), "caller", "leaf", "BYE", 0, "")
		defer p.callEnded(callID(req))
	}
	p.relay(req, tx)
}

// relay forwards an in-dialog request statefully and relays every response.
func (p *Proxy) relay(req *sip.Request, tx sip.ServerTransaction) {
	out := req.Clone()
	decMaxForwards(out)
	dest := nextHop(out)
	s := p.sideFor(dest)
	out.SetDestination(dest)
	if req.Method != sip.BYE {
		p.callEvent(callID(req), "caller", "leaf", string(req.Method), 0, "")
	}
	ctx, err := s.client.TransactionRequest(context.Background(), out, sipgo.ClientRequestAddVia, s.laddrOpt())
	if err != nil {
		p.log.Warn("in-dialog request not forwarded", "method", req.Method, "dest", dest, "error", err)
		respond(tx, req, 503, "Service Unavailable")
		return
	}
	defer ctx.Terminate()
	if req.IsInvite() {
		ctx.OnRetransmission(func(r *sip.Response) {
			if r.IsSuccess() {
				_ = tx.Respond(stripVia(r))
			}
		})
	}
	for {
		select {
		case res := <-ctx.Responses():
			if res.StatusCode == 100 {
				continue
			}
			p.callEvent(callID(req), dest, "leaf", "", int(res.StatusCode), "")
			p.callEvent(callID(req), "leaf", "caller", "", int(res.StatusCode), "")
			_ = tx.Respond(stripVia(res))
			if res.StatusCode >= 200 {
				return
			}
		case <-ctx.Done():
			respond(tx, req, 408, "Request Timeout")
			return
		}
	}
}

// onUnhandledResponse relays a response no transaction matches, statelessly
// along the Via: a 2xx retransmission after the client transaction ended
// (RFC 6026 makes the proxy pass these on). An answer on an abandoned branch
// is the exception: it is never sent to the caller. A 2xx is ACKed and BYEd
// once; a non-2xx is only ACKed and leaves the claim for a later 2xx.
func (p *Proxy) onUnhandledResponse(res *sip.Response) {
	v := res.Via()
	if v == nil {
		return
	}
	branch := viaBranch(v)
	if e := p.late.get(branch); e != nil {
		if res.IsSuccess() {
			if _, fresh := p.late.claim(branch); !fresh {
				return
			}
		}
		p.closeAbandoned(e, res)
		return
	}
	port := v.Port
	if port == 0 {
		port = 5060
	}
	if !p.ours(sip.Uri{Host: v.Host, Port: port}) {
		return
	}
	out := stripVia(res)
	if out.Via() == nil {
		return
	}
	if err := p.srv.WriteResponse(out); err != nil {
		p.log.Debug("unmatched response not relayed", "error", err)
	}
}

// ---- one call ----

type call struct {
	p         *Proxy
	rt        *Runtime
	req       *sip.Request
	tx        sip.ServerTransaction
	rule      *Rule
	caps      []string
	start     time.Time
	recordID  string // Call-ID of the stored record for the web UI
	cancelled chan struct{}

	ringing  bool
	tried    []string
	canceled bool
	lastLeg  string // outcome of the last member tried
}

type outcome int

const (
	done outcome = iota
	next
)

func (c *call) run(number string) {
	rule := c.rule
	var result string
	defer func() {
		// A call that did not reach a member still gets a final row so the
		// ladder explains the outcome the caller saw.
		switch result {
		case "relayed":
		case "cancelled":
			c.p.callEvent(c.recordID, "leaf", "caller", "", 487, "call cancelled")
		case "503":
			c.p.callEvent(c.recordID, "leaf", "caller", "", 503, "")
		default:
			c.p.callEvent(c.recordID, "leaf", "caller", "", 500, result)
		}
		c.p.finishCall(c.recordID, result)
		c.p.metrics.call(rule.Name, callResult(result, c.lastLeg), time.Since(c.start))
		c.p.log.Info("call", "call_id", callID(c.req), "number", number, "rule", rule.Name,
			"tried", strings.Join(c.tried, ","), "result", result, "ms", time.Since(c.start).Milliseconds())
	}()

	if rule.Pool == nil {
		// A fixed target has no pool to fail over to: attempt() gets an empty
		// failoverOn, so the r == next branch below is unreachable here.
		var u sip.Uri
		if err := sip.ParseUri(Expand(rule.Target, c.caps, nil), &u); err != nil {
			result = "bad target"
			respond(c.tx, c.req, 500, "Server Internal Error")
			return
		}
		transport, err := uriTransport(u)
		if err != nil {
			result = "bad target transport"
			respond(c.tx, c.req, 500, "Server Internal Error")
			return
		}
		m := &Member{URI: u, Key: hostPort(u), Transport: transport}
		c.tried = append(c.tried, m.Key)
		out := c.build(m, u)
		if r := c.attempt(out, m, defaultAttempt, defaultDeadline, map[string]bool{}); r == next {
			result = "503"
			respond(c.tx, c.req, 503, "Service Unavailable", retryAfter(defaultRetryAfter))
			return
		}
		result = "relayed"
		return
	}

	pool := rule.Pool
	for _, m := range pool.Order(c.p.state) {
		var u sip.Uri
		uri := rule.RequestURI
		if uri == "" {
			uri = "sip:" + c.req.Recipient.User + "@${selected_host}:${selected_port}"
		}
		if err := sip.ParseUri(Expand(uri, c.caps, m), &u); err != nil {
			result = "bad request_uri"
			respond(c.tx, c.req, 500, "Server Internal Error")
			return
		}
		c.tried = append(c.tried, m.Key)
		if c.attempt(c.build(m, u), m, pool.AttemptTimeout, pool.SetupDeadline, pool.FailoverOn) == done {
			result = "relayed"
			return
		}
		if c.canceled || time.Since(c.start) >= pool.SetupDeadline {
			break
		}
	}
	if c.canceled {
		result = "cancelled"
		return
	}
	result = "503"
	respond(c.tx, c.req, 503, "Service Unavailable", retryAfter(pool.RetryAfter))
}

// build makes the request for one attempt: the rewritten Request-URI, one
// Max-Forwards less, Record-Route, and the rule's extra headers. The Via is
// added when it's sent.
func (c *call) build(m *Member, ruri sip.Uri) *sip.Request {
	out := c.req.Clone()
	out.Recipient = ruri
	out.SetDestination(m.Key)
	out.SetTransport(m.Transport)
	decMaxForwards(out)
	sig := c.p.routeSig(callID(c.req), m.Key)
	rr := func(s Socket) *sip.RecordRouteHeader {
		return &sip.RecordRouteHeader{Address: sip.Uri{Host: s.Advertise, Port: s.Port,
			// RFC 5658: the transport parameter is required when a proxy
			// changes transport between two Record-Route hops.
			UriParams: sip.HeaderParams{{K: "transport", V: s.Transport}, {K: "lr", V: ""},
				{K: rrSigParam, V: sig}}}}
	}
	if c.rt.DoubleRR {
		// RFC 5658: the LAN/outgoing side on top, the peer-facing one below.
		out.PrependHeader(rr(c.rt.Peer))
		out.PrependHeader(rr(c.rt.LAN))
	} else {
		out.PrependHeader(rr(c.rt.Peer))
	}
	for _, name := range c.rule.RemoveHeaders {
		// sipgo's RemoveHeader is case-sensitive; GetHeaders is not.
		for _, h := range out.GetHeaders(name) {
			out.RemoveHeader(h.Name())
		}
	}
	for _, h := range c.rule.AddHeaders {
		out.AppendHeader(sip.NewHeader(h[0], h[1]))
	}
	return out
}

// attempt sends one INVITE and follows it to an outcome: done (a final
// response was relayed or the call ended) or next (fail over).
func (c *call) attempt(out *sip.Request, m *Member, attemptTimeout, deadline time.Duration, failoverOn map[string]bool) (verdict outcome) {
	reason := "" // why the call moves on, set wherever this returns next
	leg := CallLeg{Member: m.Key, StartMs: time.Since(c.start).Milliseconds(), Outcome: "failed"}
	defer func() {
		leg.Ms = time.Since(c.start).Milliseconds() - leg.StartMs
		c.p.addCallLeg(c.recordID, leg)
		c.lastLeg = leg.Outcome
		if verdict == next && c.rule.Pool != nil {
			c.p.metrics.failover(c.rule.Pool.Name, m.Key, reason)
		}
	}()
	c.p.callEvent(c.recordID, "leaf", m.Key, "INVITE", 0, "")
	s := c.p.lan
	ctx, err := s.client.TransactionRequest(context.Background(), out, sipgo.ClientRequestAddVia, s.laddrOpt())
	if err != nil {
		leg.Outcome = "transport_error"
		c.p.callEvent(c.recordID, "leaf", m.Key, "", 0, "INVITE not sent: "+err.Error())
		c.p.log.Warn("attempt not sent", "member", m.Key, "error", err)
		c.failMember(m)
		if failoverOn["transport_error"] {
			reason = "transport_error"
			return next
		}
		respond(c.tx, c.req, 503, "Service Unavailable")
		return done
	}
	ctx.OnRetransmission(func(r *sip.Response) {
		if r.IsSuccess() {
			_ = c.tx.Respond(stripVia(r))
		}
	})

	// Once the call has chosen another outcome, this leg is abandoned. A 2xx
	// that still arrives must be ACKed and BYEd by us, not relayed. The client
	// transaction is terminated as soon as we no longer need its responses:
	// a completed sipgo INVITE transaction would otherwise swallow a late 2xx
	// (RFC 6026 leaves that to the TU), and no hook or relay would see it.
	abandoned := false
	mark := func(terminate bool) {
		if !abandoned {
			abandoned = true
			c.p.late.mark(viaBranch(out.Via()), out, s)
			if terminate {
				ctx.Terminate()
			}
		}
	}

	attemptT := time.NewTimer(attemptTimeout)
	defer attemptT.Stop()
	remaining := deadline - time.Since(c.start)
	if remaining < time.Millisecond {
		remaining = time.Millisecond
	}
	deadlineT := time.NewTimer(remaining)
	defer deadlineT.Stop()
	var ringT <-chan time.Time
	cancelled := c.cancelled
	provisional, cancelPending := false, false

	sendCancel := func() { c.p.sendCancel(s, out) }

	for {
		select {
		case res, ok := <-ctx.Responses():
			if !ok || res == nil {
				// The transaction ended without a final response reaching
				// us; the leg keeps its default outcome, "failed".
				return done
			}
			attemptT.Stop()
			code := int(res.StatusCode)
			switch {
			case code < 200:
				provisional = true
				if cancelPending {
					cancelPending = false
					sendCancel()
					ctx.Terminate() // the caller already has its 487
				}
				if code >= 180 && !c.canceled {
					if !c.ringing {
						c.ringing = true
						deadlineT.Stop()
						ringT = time.After(ringingTimeout)
					}
					c.p.callEvent(c.recordID, m.Key, "leaf", "", code, "")
					c.p.callEvent(c.recordID, "leaf", "caller", "", code, "")
					_ = c.tx.Respond(stripVia(res))
				}
			case code < 300:
				if abandoned || c.canceled {
					// The caller already has a final response (487, 503, or
					// another member's answer): this is a late answer.
					leg.Status = code
					leg.Outcome = lateAnswerOutcome(c.canceled)
					c.p.callEvent(c.recordID, m.Key, "leaf", "", code, "late answer, not relayed")
					c.p.handleLate2xx(s, res, out)
					return done
				}
				leg.Status = code
				leg.Outcome = "answered"
				c.p.callEvent(c.recordID, m.Key, "leaf", "", code, "")
				c.p.callEvent(c.recordID, "leaf", "caller", "", code, "")
				c.p.state.CallStarted(callID(c.req), m.Key)
				_ = c.tx.Respond(stripVia(res))
				return done
			default:
				mark(true)
				leg.Status = code
				if c.canceled {
					leg.Outcome = "cancelled"
					c.p.callEvent(c.recordID, m.Key, "leaf", "", code, "caller cancelled")
					return done // the caller already has its 487
				}
				if code >= 500 && code < 600 {
					c.failMember(m)
				}
				if code >= 500 && code < 600 && !c.ringing && failoverOn["5xx"] {
					leg.Outcome = "failover"
					c.p.callEvent(c.recordID, m.Key, "leaf", "", code, "trying next member")
					reason = "5xx"
					return next
				}
				leg.Outcome = "rejected"
				c.p.callEvent(c.recordID, m.Key, "leaf", "", code, "")
				c.p.callEvent(c.recordID, "leaf", "caller", "", code, "")
				_ = c.tx.Respond(stripVia(res))
				return done
			}

		case <-ctx.Done():
			// Timer B or a transport error, with no final response.
			mark(true)
			if c.canceled {
				leg.Outcome = "cancelled"
				return done
			}
			leg.Outcome = "transport_error"
			c.p.callEvent(c.recordID, m.Key, "leaf", "", 0, "no final response")
			c.failMember(m)
			if !c.ringing && failoverOn["transport_error"] {
				leg.Outcome = "failover"
				reason = "transport_error"
				return next
			}
			respond(c.tx, c.req, 408, "Request Timeout")
			return done

		case <-attemptT.C:
			// Not even a 100 Trying: abandon quietly (no CANCEL before a
			// provisional, RFC 3261 §9.1) and try the next member.
			mark(true)
			ctx.Terminate()
			if c.canceled {
				leg.Outcome = "cancelled"
				return done
			}
			leg.Outcome = "timeout"
			c.p.callEvent(c.recordID, m.Key, "leaf", "", 0, "attempt timeout")
			c.failMember(m)
			if failoverOn["timeout"] {
				leg.Outcome = "failover"
				reason = "timeout"
				return next
			}
			respond(c.tx, c.req, 408, "Request Timeout")
			return done

		case <-deadlineT.C:
			// No 18x within the setup deadline: end the call here.
			mark(true)
			if c.canceled {
				leg.Outcome = "cancelled"
				return done // the caller already has its 487
			}
			leg.Outcome = "setup_timeout"
			c.p.callEvent(c.recordID, m.Key, "leaf", "", 0, "setup deadline reached")
			if provisional {
				sendCancel()
			} else {
				ctx.Terminate()
			}
			respond(c.tx, c.req, 503, "Service Unavailable", retryAfter(c.retryAfter()))
			return done

		case <-ringT:
			mark(true)
			if c.canceled {
				leg.Outcome = "cancelled"
				return done // the caller already has its 487
			}
			leg.Outcome = "no_answer"
			c.p.callEvent(c.recordID, m.Key, "leaf", "", 408, "ringing timeout")
			c.failMember(m)
			sendCancel()
			respond(c.tx, c.req, 408, "Request Timeout")
			return done

		case <-cancelled:
			// The caller cancelled; the server transaction has already
			// answered the CANCEL and sent 487. Stop this attempt and don't
			// start another.
			// With a provisional, the CANCEL goes out now and the INVITE
			// transaction can be terminated. Before one, keep it alive just
			// long enough to send the pending CANCEL when a 1xx arrives.
			mark(provisional)
			cancelled = nil
			c.canceled = true
			if provisional {
				sendCancel()
			} else {
				cancelPending = true
			}
		}
	}
}

// lateAnswerOutcome labels a leg whose member answered after the caller had
// already been given a final response. The 2xx is ACKed and BYEd by the leaf,
// never relayed. After the caller's CANCEL the call ended as cancelled; any
// other abandoned branch is reported as a late answer.
func lateAnswerOutcome(canceled bool) string {
	if canceled {
		return "cancelled"
	}
	return "late_answer"
}

func (c *call) retryAfter() time.Duration {
	if c.rule.Pool != nil {
		return c.rule.Pool.RetryAfter
	}
	return defaultRetryAfter
}

// failMember applies health.passive: a member that failed a real call is
// skipped for cool_down without waiting for the next OPTIONS probe.
func (c *call) failMember(m *Member) {
	pool := c.rule.Pool
	if pool == nil || !pool.Passive {
		return
	}
	if c.p.state.PassiveDown(m.Key, pool.CoolDown) {
		c.p.log.Info("member marked down by call failure", "member", m.Key, "cool_down", pool.CoolDown)
	}
}

// sendCancel CANCELs an attempt (RFC 3261 §9.1): same Request-URI, top Via,
// Call-ID, From, To and CSeq number as the INVITE.
func (p *Proxy) sendCancel(s side, inv *sip.Request) {
	cancel := sip.NewRequest(sip.CANCEL, inv.Recipient)
	if v := inv.Via(); v != nil {
		cancel.AppendHeader(v.Clone())
	}
	for _, h := range inv.GetHeaders("Route") {
		cancel.AppendHeader(sip.HeaderClone(h))
	}
	for _, h := range []sip.Header{inv.From(), inv.To(), inv.CallID()} {
		if h != nil {
			cancel.AppendHeader(sip.HeaderClone(h))
		}
	}
	// RFC 3261 §9.1: the CANCEL is constructed like the request it cancels, so
	// it carries that request's Max-Forwards (one less than the caller's), not
	// a fresh 70.
	mf := sip.MaxForwardsHeader(70)
	if invMF := inv.MaxForwards(); invMF != nil {
		mf = sip.MaxForwardsHeader(invMF.Val())
	}
	cancel.AppendHeader(&mf)
	cancel.AppendHeader(&sip.CSeqHeader{SeqNo: inv.CSeq().SeqNo, MethodName: sip.CANCEL})
	cancel.SetBody(nil)
	cancel.SetDestination(inv.Destination())
	cancel.SetTransport(inv.Transport())
	if !sip.IsReliable(cancel.Transport()) {
		cancel.Laddr = s.laddr
	}
	ctx, err := s.client.TransactionRequest(context.Background(), cancel, func(*sipgo.Client, *sip.Request) error { return nil })
	if err != nil {
		p.log.Warn("CANCEL not sent", "error", err)
		return
	}
	go func() {
		select {
		case <-ctx.Responses():
		case <-ctx.Done():
		case <-time.After(32 * time.Second):
		}
		ctx.Terminate()
	}()
}
