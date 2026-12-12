package proxy

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/emiago/sipgo"
	"github.com/emiago/sipgo/sip"
)

// State is what the proxy knows about pool members, kept across reloads:
// health, call counts, and the rotation cursor of round-robin and weighted
// pools.
type State struct {
	mu        sync.Mutex
	down      map[string]bool           // failed OPTIONS probe
	downUntil map[string]time.Time      // passive failure cool-down
	calls     map[string]int            // member key -> answered calls
	owner     map[string]ownedCall      // Call-ID -> member and start time, until BYE or expiry
	rr        map[string]int            // pool name -> next index
	weights   map[string]map[string]int // pool -> member key -> current weight
	maxAge    time.Duration             // longest a call is counted before it is released
}

// ownedCall is a call counted against a member, until its BYE or expiry.
type ownedCall struct {
	key   string
	since time.Time
}

// defaultMaxCallAge bounds how long a counted call can hold a member's
// least-calls count. A BYE that never reaches the leaf (lost, a crashed
// endpoint, a session-timer expiry, a PBX failover) would otherwise hold it
// forever (#43). Calls longer than this are not expected in practice.
const defaultMaxCallAge = 12 * time.Hour

func NewState() *State {
	return &State{
		down: map[string]bool{}, downUntil: map[string]time.Time{},
		calls: map[string]int{}, owner: map[string]ownedCall{},
		rr: map[string]int{}, weights: map[string]map[string]int{},
		maxAge: defaultMaxCallAge,
	}
}

func (s *State) available(key string) bool {
	if s.down[key] {
		return false
	}
	if until, ok := s.downUntil[key]; ok {
		if time.Now().Before(until) {
			return false
		}
		delete(s.downUntil, key)
	}
	return true
}

func (s *State) Up(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.available(key)
}

// PassiveDown marks a member down for d after a real call failed. A later
// successful OPTIONS probe clears it early.
func (s *State) PassiveDown(key string, d time.Duration) (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed = s.available(key)
	until := time.Now().Add(d)
	if cur, ok := s.downUntil[key]; !ok || until.After(cur) {
		s.downUntil[key] = until
	}
	return changed
}

func (s *State) setUp(key string, up bool) (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed = s.down[key] == up
	s.down[key] = !up
	if up {
		delete(s.downUntil, key)
	}
	return changed
}

func (s *State) Calls(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[key]
}

// CallStarted counts an answered call against a member.
func (s *State) CallStarted(callID, key string) {
	s.callStarted(callID, key, time.Now())
}

func (s *State) callStarted(callID, key string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, seen := s.owner[callID]; seen {
		return
	}
	s.owner[callID] = ownedCall{key: key, since: now}
	s.calls[key]++
}

// CallEnded releases the member a call was counted against.
func (s *State) CallEnded(callID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releaseLocked(callID)
}

// releaseLocked drops one counted call. The caller holds s.mu.
func (s *State) releaseLocked(callID string) {
	if c, ok := s.owner[callID]; ok {
		delete(s.owner, callID)
		if s.calls[c.key] > 0 {
			s.calls[c.key]--
		}
	}
}

// SweepStale releases every counted call older than the maximum call age, so a
// BYE that never reached the leaf can't hold a member's count or its owner entry
// forever. It returns how many were released. A released call that later sends
// its BYE is a no-op, so nothing is counted twice.
func (s *State) SweepStale(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	released := 0
	for callID, c := range s.owner {
		if now.Sub(c.since) > s.maxAge {
			s.releaseLocked(callID)
			released++
		}
	}
	return released
}

// order returns the members to try for one call. The rotation cursor and
// smooth weights advance once per call, not once per failover attempt.
func (s *State) order(p *Pool) []*Member {
	s.mu.Lock()
	defer s.mu.Unlock()

	var up []*Member
	for _, m := range p.Members {
		if s.available(m.Key) {
			up = append(up, m)
		}
	}
	switch p.Strategy {
	case "first-available":
		sort.SliceStable(up, func(i, j int) bool { return up[i].Priority > up[j].Priority })
	case "least-calls":
		sort.SliceStable(up, func(i, j int) bool { return s.calls[up[i].Key] < s.calls[up[j].Key] })
	case "round-robin":
		if len(up) == 0 || len(p.Members) == 0 {
			return up
		}
		start := s.rr[p.Name] % len(p.Members)
		ordered := make([]*Member, 0, len(up))
		for i := 0; i < len(p.Members); i++ {
			m := p.Members[(start+i)%len(p.Members)]
			if s.available(m.Key) {
				ordered = append(ordered, m)
			}
		}
		for i, m := range p.Members {
			if m == ordered[0] {
				s.rr[p.Name] = (i + 1) % len(p.Members)
				break
			}
		}
		return ordered
	case "weighted":
		if len(up) == 0 {
			return up
		}
		cur := s.weights[p.Name]
		if cur == nil {
			cur = map[string]int{}
			s.weights[p.Name] = cur
		}
		total := 0
		for _, m := range up {
			w := m.Weight
			if w <= 0 {
				w = 1
			}
			total += w
			cur[m.Key] += w
		}
		best := up[0]
		for _, m := range up[1:] {
			if cur[m.Key] > cur[best.Key] {
				best = m
			}
		}
		cur[best.Key] -= total
		ordered := []*Member{best}
		for _, m := range up {
			if m != best {
				ordered = append(ordered, m)
			}
		}
		return ordered
	}
	return up
}

// prober sends OPTIONS to every pool member at its pool's interval and marks
// members up or down. A member starts up; one that fails a probe is skipped
// until a probe succeeds again.
type prober struct {
	client *sipgo.Client
	laddr  sip.Addr
	state  *State
	log    *slog.Logger
}

func (pr *prober) run(ctx context.Context, rt *Runtime) {
	seen := map[string]bool{}
	for _, pool := range rt.Pools {
		for _, m := range pool.Members {
			if seen[m.Key] {
				continue
			}
			seen[m.Key] = true
			go pr.probeLoop(ctx, pool, m)
		}
	}
}

func (pr *prober) probeLoop(ctx context.Context, pool *Pool, m *Member) {
	t := time.NewTicker(pool.OptionsInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			up := pr.probe(ctx, pool, m)
			if pr.state.setUp(m.Key, up) {
				pr.log.Info("member health changed", "member", m.Key, "up", up)
			}
		}
	}
}

func (pr *prober) probe(ctx context.Context, pool *Pool, m *Member) bool {
	uri := m.URI
	if pool.OptionsURI != "" {
		var u sip.Uri
		if err := sip.ParseUri(Expand(pool.OptionsURI, nil, m), &u); err == nil {
			uri = u
		}
	}
	req := sip.NewRequest(sip.OPTIONS, uri)
	req.SetDestination(m.Key)
	req.SetTransport(m.Transport)
	laddr := pr.laddr
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	res, err := pr.client.Do(ctx, req, sipgo.ClientRequestBuild, func(_ *sipgo.Client, r *sip.Request) error {
		if sip.IsReliable(r.Transport()) {
			r.Laddr = sip.Addr{}
		} else {
			r.Laddr = laddr
		}
		return nil
	})
	if err != nil {
		return false
	}
	return healthUp(int(res.StatusCode), pool.Accept)
}

// healthUp is whether an OPTIONS reply counts as up. An empty accept set is
// the dispatcher default: any final reply means up.
func healthUp(status int, accept map[int]bool) bool {
	if len(accept) == 0 {
		return status >= 200
	}
	return accept[status]
}
