package proxy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/emiago/sipgo/sip"
)

func TestSnapshotShowsHealthWithoutSecrets(t *testing.T) {
	var u sip.Uri
	if err := sip.ParseUri("sip:192.0.2.30:5060", &u); err != nil {
		t.Fatal(err)
	}
	m := &Member{URI: u, Key: "192.0.2.30:5060", Priority: 1}
	rt := &Runtime{
		Peer: Socket{Listen: "0.0.0.0:5060", Advertise: "192.0.2.10", Port: 5060, Transport: "udp"},
		LAN:  Socket{Listen: "0.0.0.0:5060", Advertise: "192.0.2.10", Port: 5060, Transport: "udp"},
		Peers: []Peer{{Name: "itsp", Registration: &Registration{
			Registrar: "sip:198.51.100.9", Username: "1234567", PasswordEnv: "ITSP_PASSWORD",
			Expires: 10 * time.Minute,
		}}},
		Pools: map[string]*Pool{"pbx": {Name: "pbx", Strategy: "least-calls", Members: []*Member{m}}},
	}
	p := &Proxy{state: NewState()}
	p.rt.Store(rt)
	p.state.setUp(m.Key, false)
	p.state.PassiveDown(m.Key, time.Minute)
	p.state.CallStarted("call-1", m.Key)

	snap := p.Snapshot()
	if len(snap.Pools) != 1 || len(snap.Pools[0].Members) != 1 {
		t.Fatalf("unexpected pools: %+v", snap.Pools)
	}
	member := snap.Pools[0].Members[0]
	if member.Up || member.Calls != 1 || member.CoolDownUntil == "" {
		t.Fatalf("member view: %+v", member)
	}
	if len(snap.Peers) != 1 || snap.Peers[0].Registration == nil ||
		snap.Peers[0].Registration.PasswordEnv != "ITSP_PASSWORD" {
		t.Fatalf("peer view: %+v", snap.Peers)
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"password"`) {
		t.Fatalf("snapshot has a password field: %s", data)
	}
}
