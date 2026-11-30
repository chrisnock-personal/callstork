package proxy

import (
	"sort"
	"time"

	"github.com/chrisnock-personal/callstork/internal/register"
)

// Snapshot is a read-only view of the running config and live state. It is
// deliberately free of secrets: registrations expose only the environment
// variable that holds a password, never its value.
type Snapshot struct {
	PeerSocket    SocketView        `json:"peer_socket"`
	LANSocket     SocketView        `json:"lan_socket"`
	DoubleRR      bool              `json:"double_record_route"`
	Peers         []PeerView        `json:"peers"`
	Rules         []RuleView        `json:"rules"`
	Pools         []PoolView        `json:"pools"`
	Registrations []register.Status `json:"registrations"`
}

// SocketView is one listening socket as the UI shows it.
type SocketView struct {
	Listen    string `json:"listen"`
	Advertise string `json:"advertise"`
	Port      int    `json:"port"`
	Transport string `json:"transport"`
}

// PeerView is an allowed source and, when configured, its binding.
type PeerView struct {
	Name         string            `json:"name"`
	Allow        []string          `json:"allow"`
	MatchToUser  bool              `json:"match_to_user"`
	Registration *RegistrationView `json:"registration,omitempty"`
}

// RegistrationView never carries a password, only the env var name.
type RegistrationView struct {
	Registrar   string `json:"registrar"`
	Username    string `json:"username"`
	PasswordEnv string `json:"password_env"`
	Expires     string `json:"expires"`
	State       string `json:"state"`
}

// RuleView is one rule in file order.
type RuleView struct {
	Name          string      `json:"name"`
	Number        string      `json:"number,omitempty"`
	ToHost        string      `json:"to_host,omitempty"`
	FromUser      string      `json:"from_user,omitempty"`
	Pool          string      `json:"pool,omitempty"`
	Target        string      `json:"target,omitempty"`
	RequestURI    string      `json:"request_uri,omitempty"`
	AddHeaders    [][2]string `json:"add_headers,omitempty"`
	RemoveHeaders []string    `json:"remove_headers,omitempty"`
}

// PoolView is one pool with the current health and call count of its members.
type PoolView struct {
	Name     string       `json:"name"`
	Strategy string       `json:"strategy"`
	Members  []MemberView `json:"members"`
}

// MemberView is one member's live status.
type MemberView struct {
	URI           string `json:"uri"`
	Up            bool   `json:"up"`
	Calls         int    `json:"calls"`
	CoolDownUntil string `json:"cool_down_until,omitempty"`
}

func socketView(s Socket) SocketView {
	return SocketView{Listen: s.Listen, Advertise: s.Advertise, Port: s.Port, Transport: s.Transport}
}

// Snapshot takes a consistent-enough view of the running config and state.
// Each side is read under its own lock; a reload or a call ending between
// reads can make the result a moment old, which is expected for a live view.
func (p *Proxy) Snapshot() Snapshot {
	rt := p.rt.Load()
	s := Snapshot{
		PeerSocket: socketView(rt.Peer), LANSocket: socketView(rt.LAN),
		DoubleRR: rt.DoubleRR, Peers: []PeerView{}, Rules: []RuleView{},
		Pools: []PoolView{}, Registrations: p.RegistrationStatuses(),
	}
	statuses := map[string]register.Status{}
	for _, st := range s.Registrations {
		statuses[st.Peer] = st
	}
	for _, peer := range rt.Peers {
		v := PeerView{Name: peer.Name, MatchToUser: peer.MatchToUser, Allow: []string{}}
		for _, pfx := range peer.Prefixes {
			v.Allow = append(v.Allow, pfx.String())
		}
		if r := peer.Registration; r != nil {
			v.Registration = &RegistrationView{
				Registrar: r.Registrar, Username: r.Username,
				PasswordEnv: r.PasswordEnv, Expires: r.Expires.String(),
				State: statuses[peer.Name].State,
			}
		}
		s.Peers = append(s.Peers, v)
	}
	for _, rule := range rt.Rules {
		v := RuleView{
			Name: rule.Name, Target: rule.Target, RequestURI: rule.RequestURI,
			AddHeaders: rule.AddHeaders, RemoveHeaders: rule.RemoveHeaders,
		}
		if rule.Number != nil {
			v.Number = rule.Number.String()
		}
		if rule.ToHost != nil {
			v.ToHost = rule.ToHost.String()
		}
		if rule.FromUser != nil {
			v.FromUser = rule.FromUser.String()
		}
		if rule.Pool != nil {
			v.Pool = rule.Pool.Name
		}
		s.Rules = append(s.Rules, v)
	}
	names := make([]string, 0, len(rt.Pools))
	for name := range rt.Pools {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		pv := PoolView{Name: name, Strategy: rt.Pools[name].Strategy, Members: []MemberView{}}
		for _, m := range rt.Pools[name].Members {
			up, calls, until := p.state.memberStatus(m)
			pv.Members = append(pv.Members, MemberView{
				URI: m.URI.String(), Up: up, Calls: calls, CoolDownUntil: until,
			})
		}
		s.Pools = append(s.Pools, pv)
	}
	return s
}

// memberStatus reports the live health of one member. The caller holds no
// lock, so this takes State's lock itself.
func (s *State) memberStatus(m *Member) (up bool, calls int, coolDownUntil string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	up = s.available(m.Key)
	calls = s.calls[m.Key]
	if until, ok := s.downUntil[m.Key]; ok && time.Now().Before(until) {
		coolDownUntil = until.UTC().Format(time.RFC3339)
	}
	return up, calls, coolDownUntil
}
