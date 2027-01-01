// Command routefixture seeds private acceptance fixtures through the public store.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/gatework/netops/v2/assess"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/store/journal"
)

func main() {
	ctx := context.Background()
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "port":
		err = seedPort(ctx, os.Args[2])
	case len(os.Args) == 3 && (os.Args[1] == "ticket" || os.Args[1] == "incident"):
		err = seedTicket(ctx, os.Args[2], os.Args[1] == "incident")
	case len(os.Args) == 3 && os.Args[1] == "recovery":
		err = seedRecovery(ctx, os.Args[2])
	case len(os.Args) == 3 && os.Args[1] == "evidence":
		err = seedEvidence(ctx, os.Args[2], time.Now().UTC().Truncate(time.Second))
	case len(os.Args) == 3 && os.Args[1] == "routing":
		err = seedEvidence(ctx, os.Args[2], time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC))
	case len(os.Args) == 3 && os.Args[1] == "routing-ledger":
		err = routingLedger(ctx, os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "export":
		err = exportRuntime(ctx, os.Args[2], os.Args[3])
	case len(os.Args) == 4 && os.Args[1] == "attempt":
		var a *journal.Attempt
		a, err = journal.StartAttempt(ctx, os.Args[2], os.Args[3])
		if err == nil {
			fmt.Println(a.ID)
			err = a.Close()
		}
	default:
		err = fmt.Errorf("usage: routefixture port ROOT | ticket ROOT | incident ROOT | recovery ROOT | evidence ROOT | routing ROOT | routing-ledger ROOT | attempt ROOT PLAN | export INVENTORY DEVICE_DIR")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func seedEvidence(ctx context.Context, root string, now time.Time) error {
	sw := device.Device{ID: "LAB-EDGE", Name: "LAB-EDGE", Site: "campus", Platform: "cisco_nxos", Mgmt: netip.MustParseAddr("127.0.0.1")}
	key := cache.DeviceKey(sw, "")
	out := capture.Output{Command: "show version", RecordedAt: now, Raw: "Cisco Nexus Operating System (NX-OS) Software\n  Device name: LAB-EDGE\n"}
	proof := cache.CommandReceipt{Command: out.Command, ObservedAt: now, Digest: out.Digest(), Source: cache.SourceStored}
	m := environment.Member{Device: sw, Receipt: cache.Receipt{Device: sw, Source: cache.SourceStored, Stored: true, Dimensions: []cache.DimensionReceipt{{Dimension: "version", Status: evidence.StatusComplete, ObservedAt: now, Source: proof.Source, Commands: []cache.CommandReceipt{proof}}}},
		Capture: capture.Capture{Host: sw.Mgmt, DeviceKey: key, Outputs: []capture.Output{out}}}
	ev := environment.ObservationID("swtele-fixture", key, 0)
	c := environment.Collection{ID: "swtele-fixture", Module: "swtele", Started: now, Finished: now,
		Devices: []environment.Member{m}, Locations: []environment.Location{{DeviceKey: key, ObservationID: ev,
			Subject: "192.0.2.71", Kind: "attachment", Location: "Ethernet1/7", ObservedAt: now}},
		Findings: []environment.Finding{{DeviceKey: key, ObservationID: ev, Rule: "fixture.crc", Status: "fail", Severity: "high"}}}
	if err := environment.Publish(ctx, root, "lab", c); err != nil {
		return err
	}
	before := now.Add(-time.Minute)
	old := environment.Collection{ID: "swtele-before", Module: "swtele", Started: before, Finished: before, Devices: []environment.Member{m}}
	if err := environment.Publish(ctx, root, "lab", old); err != nil {
		return err
	}
	for _, run := range []environment.Collection{old, c} {
		if err := environment.PublishOutcomes(ctx, root, "lab", run.ID, []assess.Observation{{DeviceKey: key, Rule: "fixture.crc", Subject: "Ethernet1/7", Policy: "crc.v1", Status: "fail", Severity: "high", ObservationID: environment.ObservationID(run.ID, key, 0), ObservedAt: run.Finished}}); err != nil {
			return err
		}
	}
	ac := device.Device{ID: "AC", Site: "campus", Platform: "h3c_wireless", Mgmt: netip.MustParseAddr("192.0.2.36")}
	m = environment.Member{Device: ac, Receipt: cache.Receipt{Device: ac, Source: cache.SourceUnavailable, Failure: failure.CodeIncomplete}}
	return environment.Publish(ctx, root, "lab", environment.Collection{ID: "wireless-fixture", Module: "wireless", Started: now, Finished: now, Devices: []environment.Member{m}})
}
