package register

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// Config is one peer's REGISTER binding.
type Config struct {
	Peer          string
	Registrar     string // SIP URI, e.g. sip:sip.carrier.example:5061;transport=tls
	Username      string
	PasswordEnv   string // name of the environment variable holding the secret
	Expires       time.Duration
	OutboundProxy string // optional SIP URI; sends through this hop with Route
	ContactUser   string // optional user part of our Contact URI
	Transport     string // udp, tcp or tls
	Hostname      string // address advertised in Via and Contact
	Laddr         sip.Addr
	Refresh       time.Duration // test override; default 75% of Expires
	Backoff       time.Duration // test override; default 1 s, doubling to 60 s
}

// Status is a point-in-time view of a binding. It is deliberately JSON- and
// log-friendly: no secret is ever included.
type Status struct {
	Peer        string     `json:"peer"`
	Registrar   string     `json:"registrar"`
	State       string     `json:"state"` // registered, failing, unregistered or starting
	LastError   string     `json:"last_error,omitempty"`
	Expires     int        `json:"expires,omitempty"` // seconds granted by the registrar
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
}

// Sender is the part of sipgo.Client the registrar needs. Keeping it as an
// interface lets unit tests supply a recording sender without sockets.
type Sender interface {
	Do(ctx context.Context, req *sip.Request, opts ...sipgo.ClientRequestOption) (*sip.Response, error)
}

// Client keeps one binding alive. Run is meant to be started once per peer.
type Client struct {
	cfg      Config
	sender   Sender
	log      *slog.Logger
	onChange func(Status)

	mu      sync.Mutex
	status  Status
	seq     uint32
	callID  string
	fromTag string
}

// New builds a registration client. onChange, when non-nil, is called with a
// copy of each new status so callers can log it or publish metrics.
func New(cfg Config, sender Sender, log *slog.Logger, onChange func(Status)) *Client {
	if log == nil {
		log = slog.Default()
	}
	c := &Client{
		cfg: cfg, sender: sender, log: log, onChange: onChange,
		status: Status{Peer: cfg.Peer, Registrar: cfg.Registrar, State: "starting"},
	}
	c.callID = randomHex(8) + "@" + cfg.Hostname
	c.fromTag = randomHex(8)
	return c
}

// Status returns a copy of the current state.
func (c *Client) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status
}

func (c *Client) setStatus(state, lastError string, expires int) {
	c.mu.Lock()
	c.status.State = state
	c.status.LastError = lastError
	c.status.Expires = expires
	now := time.Now()
	c.status.LastAttempt = &now
	s := c.status
	c.mu.Unlock()
	if c.onChange != nil {
		c.onChange(s)
	}
}

// Run registers immediately and keeps the binding alive until ctx ends. It
// refreshes before expiry and retries failures with exponential backoff.
func (c *Client) Run(ctx context.Context) {
	backoff := c.cfg.Backoff
	if backoff <= 0 {
		backoff = time.Second
	}
	for {
		if ctx.Err() != nil {
			return
		}
		granted, err := c.registerOnce(ctx)
		wait := c.cfg.Refresh
		if wait <= 0 {
			wait = c.cfg.Expires * 3 / 4
		}
		if wait <= 0 {
			wait = 30 * time.Second
		}
		if err != nil {
			c.setStatus("failing", err.Error(), 0)
			c.log.Warn("registration failed", "peer", c.cfg.Peer, "error", err,
				"retry_in", backoff.String())
			wait = backoff
			backoff *= 2
			if backoff > time.Minute {
				backoff = time.Minute
			}
		} else {
			c.log.Info("registered", "peer", c.cfg.Peer, "registrar", c.cfg.Registrar,
				"expires", granted, "refresh_in", wait.String())
			if granted == 0 {
				c.setStatus("unregistered", "", 0)
			} else {
				c.setStatus("registered", "", granted)
			}
			backoff = c.cfg.Backoff
			if backoff <= 0 {
				backoff = time.Second
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// registerOne sends an unauthenticated REGISTER and, on a digest challenge,
// retries with credentials. It returns the granted expiry in seconds.
func (c *Client) registerOnce(ctx context.Context) (int, error) {
	uri, err := parseRegistrar(c.cfg.Registrar)
	if err != nil {
		return 0, err
	}
	expires := int(c.cfg.Expires / time.Second)
	if expires < 60 {
		expires = 60
	}
	contactUser := c.cfg.ContactUser
	if contactUser == "" {
		contactUser = c.cfg.Username
	}
	contactHost := c.cfg.Hostname
	if port := c.cfg.Laddr.Port; port != 0 {
		contactHost = net.JoinHostPort(contactHost, strconv.Itoa(port))
	}

	c.mu.Lock()
	c.seq++
	seq := c.seq
	callID := c.callID
	fromTag := c.fromTag
	c.mu.Unlock()

	build := func(authName, withAuth string) *sip.Request {
		to := sip.Uri{Scheme: uri.Scheme, User: c.cfg.Username, Host: uri.Host, Port: uri.Port}
		req := sip.NewRequest(sip.REGISTER, uri)
		req.AppendHeader(&sip.FromHeader{Address: sip.Uri{Scheme: "sip", User: c.cfg.Username, Host: c.cfg.Hostname},
			Params: sip.HeaderParams{{K: "tag", V: fromTag}}})
		req.AppendHeader(&sip.ToHeader{Address: to})
		req.AppendHeader((*sip.CallIDHeader)(&callID))
		mf := sip.MaxForwardsHeader(70)
		req.AppendHeader(&mf)
		req.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: sip.REGISTER})
		eh := sip.ExpiresHeader(uint32(expires))
		req.AppendHeader(&eh)
		req.AppendHeader(&sip.ContactHeader{Address: sip.Uri{
			Scheme: "sip", User: contactUser, Host: contactHost,
		}, Params: sip.HeaderParams{{K: "expires", V: strconv.Itoa(expires)}}})
		if c.cfg.OutboundProxy != "" {
			req.AppendHeader(&sip.RouteHeader{Address: uriWithLR(c.cfg.OutboundProxy)})
			req.SetDestination(hostPort(c.cfg.OutboundProxy))
		} else {
			req.SetDestination(hostPort(c.cfg.Registrar))
		}
		req.SetTransport(c.cfg.Transport)
		if withAuth != "" {
			req.AppendHeader(sip.NewHeader(authName, withAuth))
		}
		return req
	}

	send := func(req *sip.Request) (*sip.Response, error) {
		return c.sender.Do(ctx, req, sipgo.ClientRequestAddVia, func(_ *sipgo.Client, r *sip.Request) error {
			if sip.IsReliable(r.Transport()) {
				r.Laddr = sip.Addr{}
			} else {
				r.Laddr = c.cfg.Laddr
			}
			return nil
		})
	}

	res, err := send(build("", ""))
	if err != nil {
		return 0, err
	}
	code := int(res.StatusCode)
	if code == 401 || code == 407 {
		header, authName := "WWW-Authenticate", "Authorization"
		if code == 407 {
			header, authName = "Proxy-Authenticate", "Proxy-Authorization"
		}
		h := res.GetHeader(header)
		if h == nil {
			return 0, fmt.Errorf("REGISTER got %d without a %s header", code, header)
		}
		ch, err := parseChallenge(h.Value())
		if err != nil {
			return 0, err
		}
		password, found := os.LookupEnv(c.cfg.PasswordEnv)
		if !found {
			return 0, fmt.Errorf("password_env %q is not set in the environment", c.cfg.PasswordEnv)
		}
		cnonce, err := newCnonce()
		if err != nil {
			return 0, err
		}
		value := Authorization(ch, c.cfg.Username, password, string(sip.REGISTER),
			uri.String(), cnonce, "00000001")
		retry := build(authName, value)
		// A challenge response is a new transaction: a new branch, same
		// Call-ID and tags, and a CSeq one higher than the first REGISTER.
		c.mu.Lock()
		c.seq++
		seq = c.seq
		c.mu.Unlock()
		if cseq := retry.CSeq(); cseq != nil {
			cseq.SeqNo = seq
		}
		res, err = send(retry)
		if err != nil {
			return 0, err
		}
		code = int(res.StatusCode)
	}
	if code >= 300 {
		return 0, fmt.Errorf("REGISTER rejected: %d %s", code, res.Reason)
	}
	if code < 200 {
		return 0, fmt.Errorf("REGISTER got unexpected %d", code)
	}
	granted := expires
	if h := res.GetHeader("Expires"); h != nil {
		if n, err := strconv.Atoi(strings.TrimSpace(h.Value())); err == nil {
			granted = n
		}
	}
	return granted, nil
}

func parseRegistrar(raw string) (sip.Uri, error) {
	var u sip.Uri
	if err := sip.ParseUri(raw, &u); err != nil {
		return u, fmt.Errorf("registrar URI %q: %w", raw, err)
	}
	if u.Host == "" {
		return u, errors.New("registrar URI has no host")
	}
	u.Host = strings.Trim(u.Host, "[]")
	return u, nil
}

func hostPort(raw string) string {
	u, err := parseRegistrar(raw)
	if err != nil {
		return raw
	}
	port := u.Port
	if port == 0 {
		if strings.EqualFold(u.Scheme, "sips") {
			port = 5061
		} else {
			port = 5060
		}
	}
	return net.JoinHostPort(u.Host, strconv.Itoa(port))
}

func uriWithLR(raw string) sip.Uri {
	u, err := parseRegistrar(raw)
	if err != nil {
		return sip.Uri{Host: raw}
	}
	u.UriParams.Add("lr", "")
	return u
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand should never fail; a fixed value still keeps the header
		// well formed if the platform random source is unavailable.
		return strings.Repeat("0", n*2)
	}
	return hex.EncodeToString(b)
}
