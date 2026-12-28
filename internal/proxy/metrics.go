package proxy

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// setupBuckets are the upper bounds, in seconds, of the setup-time histogram.
var setupBuckets = []float64{0.1, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 120}

var registrationStates = []string{"starting", "registered", "failing", "unregistered"}

// metrics holds the counters. They live on the Proxy, so a reload keeps them
// and a restart clears them. Every label value is a configured name or one of
// a fixed set of words: never a number, a Call-ID or error text.
type metrics struct {
	mu        sync.Mutex
	calls     map[[2]string]uint64 // rule, result
	failovers map[[3]string]uint64 // pool, member, reason
	buckets   []uint64             // same order as setupBuckets, not cumulative
	count     uint64
	sum       float64
}

// callResult turns how a call was set up into the result label. result is
// what call.run decided; leg is the outcome of the last member tried.
func callResult(result, leg string) string {
	switch result {
	case "relayed":
		return leg
	case "503":
		return "unavailable"
	case "cancelled":
		return result
	}
	return "config_error"
}

func (m *metrics) call(rule, result string, setup time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.calls == nil {
		m.calls = map[[2]string]uint64{}
	}
	m.calls[[2]string{rule, result}]++
	if m.buckets == nil {
		m.buckets = make([]uint64, len(setupBuckets))
	}
	s := setup.Seconds()
	if i := sort.SearchFloat64s(setupBuckets, s); i < len(setupBuckets) {
		m.buckets[i]++
	}
	m.count++
	m.sum += s
}

func (m *metrics) failover(pool, member, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failovers == nil {
		m.failovers = map[[3]string]uint64{}
	}
	m.failovers[[3]string{pool, member, reason}]++
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// labels renders name/value pairs as {a="1",b="2"}.
func labels(pairs ...string) string {
	out := make([]string, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, pairs[i]+`="`+labelEscaper.Replace(pairs[i+1])+`"`)
	}
	return "{" + strings.Join(out, ",") + "}"
}

// family writes one metric's header and its samples, sorted. A metric with no
// samples is left out.
func family(w io.Writer, name, kind, help string, samples []string) {
	if len(samples) == 0 {
		return
	}
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	sort.Strings(samples)
	for _, s := range samples {
		fmt.Fprintln(w, name+s)
	}
}

// WriteMetrics writes the live state and the counters in the Prometheus text
// format.
func (p *Proxy) WriteMetrics(w io.Writer) {
	rt := p.rt.Load()
	var up, active []string
	for _, pool := range rt.Pools {
		seen := map[string]bool{} // a member listed twice is one series
		for _, m := range pool.Members {
			if seen[m.Key] {
				continue
			}
			seen[m.Key] = true
			ok, calls, _ := p.state.memberStatus(m)
			v := "0"
			if ok {
				v = "1"
			}
			l := labels("pool", pool.Name, "member", m.Key)
			up = append(up, l+" "+v)
			active = append(active, l+" "+strconv.Itoa(calls))
		}
	}
	family(w, "callstork_member_up", "gauge", "Whether the member is offered new calls.", up)
	family(w, "callstork_member_calls", "gauge", "Calls in progress on the member.", active)

	var regs []string
	for _, st := range p.RegistrationStatuses() {
		for _, state := range registrationStates {
			v := "0"
			if st.State == state {
				v = "1"
			}
			regs = append(regs, labels("peer", st.Peer, "state", state)+" "+v)
		}
	}
	family(w, "callstork_registration_state", "gauge", "1 for the state each registration is in.", regs)

	m := &p.metrics
	m.mu.Lock()
	defer m.mu.Unlock()
	var calls, failovers []string
	for k, n := range m.calls {
		calls = append(calls, labels("rule", k[0], "result", k[1])+" "+strconv.FormatUint(n, 10))
	}
	family(w, "callstork_calls_total", "counter", "Calls that matched a rule, by how their setup ended.", calls)
	for k, n := range m.failovers {
		failovers = append(failovers, labels("pool", k[0], "member", k[1], "reason", k[2])+" "+strconv.FormatUint(n, 10))
	}
	family(w, "callstork_failovers_total", "counter", "Attempts given up on a member so the call could move on.", failovers)

	if m.count == 0 {
		return
	}
	// Written directly: histogram buckets must stay in numeric order.
	const h = "callstork_setup_seconds"
	fmt.Fprintf(w, "# HELP %s Time from the INVITE to the end of call setup.\n# TYPE %s histogram\n", h, h)
	var total uint64
	for i, le := range setupBuckets {
		total += m.buckets[i]
		fmt.Fprintf(w, "%s_bucket%s %d\n", h, labels("le", strconv.FormatFloat(le, 'g', -1, 64)), total)
	}
	fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n%s_sum %g\n%s_count %d\n", h, m.count, h, m.sum, h, m.count)
}
