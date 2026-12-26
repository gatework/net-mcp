// Command routefixture seeds private acceptance fixtures through the public store.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/store/journal"
)

func main() {
	ctx := context.Background()
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "evidence":
		err = evidence(ctx, os.Args[2], time.Now().UTC().Truncate(time.Second))
	case len(os.Args) == 3 && os.Args[1] == "routing":
		err = evidence(ctx, os.Args[2], time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC))
	case len(os.Args) == 3 && os.Args[1] == "routing-ledger":
		err = routingLedger(ctx, os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "attempt":
		var a *journal.Attempt
		a, err = journal.StartAttempt(ctx, os.Args[2], os.Args[3])
		if err == nil {
			fmt.Println(a.ID)
			err = a.Close()
		}
	default:
		err = fmt.Errorf("usage: routefixture evidence ROOT | routing ROOT | routing-ledger ROOT | attempt ROOT PLAN")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func evidence(ctx context.Context, root string, now time.Time) error {
	sw := device.Device{ID: "LAB-EDGE", Name: "LAB-EDGE", Site: "campus", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("127.0.0.1")}
	key := cache.DeviceKey(sw, "")
	out := capture.Output{Command: "show version", RecordedAt: now, Raw: "Cisco Nexus Operating System (NX-OS) Software\n  Device name: LAB-EDGE\n"}
	m := environment.Member{Device: sw, Receipt: cache.Receipt{Device: sw, Source: cache.SourceStored, Stored: true},
		Capture: capture.Capture{Host: sw.Mgmt, DeviceKey: key, Outputs: []capture.Output{out}}}
	ev := environment.ObservationID("swtele-fixture", key, 0)
	c := environment.Collection{ID: "swtele-fixture", Module: "swtele", Started: now, Finished: now,
		Devices: []environment.Member{m}, Locations: []environment.Location{{DeviceKey: key, ObservationID: ev,
			Subject: "192.0.2.71", Kind: "attachment", Location: "Ethernet1/7", ObservedAt: now}},
		Findings: []environment.Finding{{DeviceKey: key, ObservationID: ev, Rule: "fixture.crc", Status: "fail", Severity: "high"}}}
	if err := environment.Publish(ctx, root, "lab", c); err != nil {
		return err
	}
	ac := device.Device{ID: "AC", Site: "campus", Platform: "h3c_wireless", Mgmt: netip.MustParseAddr("192.0.2.36")}
	m = environment.Member{Device: ac, Receipt: cache.Receipt{Device: ac, Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}}
	return environment.Publish(ctx, root, "lab", environment.Collection{ID: "wireless-fixture", Module: "wireless", Started: now, Finished: now, Devices: []environment.Member{m}})
}
