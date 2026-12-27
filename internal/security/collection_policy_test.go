package security

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/device"
)

func TestCollectionDimensionsStayBoundToDevice(t *testing.T) {
	t.Parallel()
	p, err := compilePolicy([]byte(`environment: lab
actors:
  reader:
    - role: admin
      modules: [fabric, wireless]
      permissions: [collect]
      scope: [id=leaf]
      collect_dimensions: [nve_vnis, clients]
    - role: admin
      modules: [fabric, wireless]
      permissions: [collect]
      scope: [id=other]
      collect_dimensions: [configuration, nve_vnis, ap]
`))
	if err != nil {
		t.Fatal(err)
	}
	token := Token{Actor: "reader", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}
	d := []device.Device{{ID: "leaf", Mgmt: netip.MustParseAddr("192.0.2.1")}}
	if p.Permits(token, "wireless", "collect", nil) || p.Permits(token, "wireless", "collect", d) ||
		!p.PermitsCollection(token, "wireless", d, []string{"clients"}) ||
		p.PermitsCollection(token, "wireless", d, []string{"ap"}) ||
		p.PermitsCollection(token, "fabric", d, []string{"nve_vnis"}) {
		t.Fatal("grant merged outside scope or bypassed configuration dependency")
	}
	d[0].ID = "other"
	if !p.PermitsCollection(token, "fabric", d, []string{"nve_vnis"}) {
		t.Fatal("complete grant rejected")
	}
	access := p.CatalogAccess(token)
	if access.Allows("fabric", "collect", true) || !access.Allows("fabric", "collect", false) {
		t.Fatal("unexpected projection")
	}
}

func TestTelemetryDependenciesStayInGrant(t *testing.T) {
	t.Parallel()
	p, err := compilePolicy([]byte(`environment: lab
actors:
  reader:
    - {role: admin, modules: [swtele], permissions: [collect], scope: [id=leaf], collect_dimensions: [cpu, rates, counters, flap, optics]}
    - {role: admin, modules: [swtele], permissions: [collect], scope: [id=leaf], collect_dimensions: [interfaces]}
    - {role: admin, modules: [swtele], permissions: [collect], scope: [id=other], collect_dimensions: [cpu, rates, counters, flap, optics, interfaces]}
`))
	if err != nil {
		t.Fatal(err)
	}
	token := Token{Actor: "reader", Environment: "lab", ExpiresAt: time.Now().Add(time.Hour)}
	for _, id := range []string{"leaf", "other"} {
		ds := []device.Device{{ID: id, Mgmt: netip.MustParseAddr("192.0.2.1")}}
		if !p.PermitsCollection(token, "swtele", ds, []string{"cpu"}) {
			t.Fatal("independent dimension denied")
		}
		for _, dim := range []string{"rates", "counters", "flap", "optics"} {
			if p.PermitsCollection(token, "swtele", ds, []string{"cpu", dim}) != (id == "other") {
				t.Fatal("dependency permission", id, dim)
			}
		}
	}
}
