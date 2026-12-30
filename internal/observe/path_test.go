package observe

import (
	"testing"
	"time"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestPathPortUsesOnlyAuthorizedLocalReplay(t *testing.T) {
	lab, r, _ := setup(t)
	calls := lab.calls.Load()
	inv, err := r.inventory.Read(t.Context(), r.path)
	if err != nil {
		t.Fatal(err)
	}
	row := r.visible(t.Context(), "assurance", inv)[0]
	r.managed = true
	at := time.Now().UTC().Add(-time.Minute)
	stamp := at.Format(time.RFC3339Nano)
	s := Snapshot{Device: row.DeviceID, Port: row.Port, QueriedAt: at, Assessment: "observed_up", Issues: []string{},
		Netdisco: &netdisco.PortState{Address: row.device.Mgmt.String(), Port: row.Netdisco.Port, IfIndex: new(int64(8)), LastDiscover: &stamp, Oper: new("up")},
		Zabbix:   &monitoring{Host: host{ID: "101", Collecting: true}, Samples: []sample{{Role: "oper_status", Status: "current", ItemID: "201", Value: new("1"), ObservedAt: &at}}}}
	if err := r.save(t.Context(), "assurance", row, &s); err != nil {
		t.Fatal(err)
	}
	q := PathBinding{Environment: "lab", DeviceKey: cache.DeviceKey(row.device, ""), Management: row.device.Mgmt.String(), Interface: row.Netdisco.Port,
		First: at.Add(-time.Minute), Last: at, Now: at.Add(time.Minute), Cutoff: at.Add(-time.Hour)}
	check := func(input PathBinding, deny, want string) {
		t.Helper()
		ctx := (operator.Operation{}).WithDeviceAuthorization(t.Context(), func(module string, _ device.Device) bool { return module != deny })
		id, state := r.PathPort(ctx, input)
		if id != want || want != "" && state != "observed_up" || want == "" && state != "" {
			t.Fatalf("deny=%q: got %q %q", deny, id, state)
		}
	}
	// Recent unrelated interfaces cannot hide an authorized observation.
	other := row
	other.Port = "unrelated"
	for i := range 21 {
		newer := s
		newer.Port = other.Port
		newer.QueriedAt = at.Add(time.Duration(i+1) * time.Second)
		if err := r.save(t.Context(), "assurance", other, &newer); err != nil {
			t.Fatal(err)
		}
	}
	check(q, "", s.Collection)
	for _, module := range []string{"assurance", "netdisco", "zabbix"} {
		check(q, module, "")
	}
	wrong := q
	wrong.Interface = "Eth1/2"
	check(wrong, "", "")
	wrong = q
	wrong.First = at.Add(-6 * time.Minute)
	check(wrong, "", "")
	wrong = q
	wrong.Region = "not-this-site"
	check(wrong, "", "")
	wrong = q
	wrong.DeviceKey = "other"
	check(wrong, "", "")
	r.bindings[0].Zabbix.IfIndex = 9
	check(q, "", "")
	r.bindings[0].Zabbix.IfIndex = 8
	// An inconclusive newer observation of this very binding must not
	// expose an older positive from the same lookup window.
	inconclusive := s
	inconclusive.QueriedAt = at.Add(30 * time.Second)
	inconclusive.Assessment = "insufficient_evidence"
	if err := r.save(t.Context(), "assurance", row, &inconclusive); err != nil {
		t.Fatal(err)
	}
	check(q, "", "")
	if lab.calls.Load() != calls {
		t.Fatal("historical replay contacted upstream")
	}
}
