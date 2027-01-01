package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

// A distinct earlier batch has a verified identity and a conflicting VLAN.
// The incomplete batch must never borrow this identity by falling back.
func seedTicket(ctx context.Context, root string, movement bool) error {
	at := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	if movement {
		if err := ticketSample(ctx, root, "wireless-before", "AP-Lobby", "2", at.Add(-time.Minute)); err != nil {
			return err
		}
	}
	return ticketSample(ctx, root, "wireless-ticket", "AP-Ticket", "3", at)
}

func ticketSample(ctx context.Context, root, id, ap, apID string, at time.Time) error {
	return publishTicket(ctx, root, id, ap, apID, at, -1)
}

// The middle round has an empty, complete station table. The returning
// station has a matching session, but no application-level observation.
func seedRecovery(ctx context.Context, root string) error {
	start := time.Now().UTC().Truncate(time.Second).Add(-3 * time.Minute)
	for i, id := range []string{"wireless-before", "wireless-missing", "wireless-ticket"} {
		at := start.Add(time.Duration(i) * time.Minute)
		if err := publishTicket(ctx, root, id, "AP-Ticket", "3", at, i); err != nil {
			return err
		}
	}
	return nil
}

func publishTicket(ctx context.Context, root, id, ap, apID string, at time.Time, recoveryRound int) error {
	dev := device.Device{ID: "AC", Site: "campus", Platform: h3c.Platform, Mgmt: netip.MustParseAddr("192.0.2.36")}
	clients := `display wlan client verbose
Total number of clients: 1
 MAC address   : 0200-5e10-0001
 IPv4 address  : 192.0.2.10
 Username      : fixture-private-user
 AP ID         : ` + apID + `
 AP name       : ` + ap + `
 Radio ID      : 1
 SSID          : Corp
 VLAN ID       : 100
<AC>
`
	sessions := `display dot1x connection
Total connections: 1
User MAC address : 0200-5e10-0001
AP name : ` + ap + `
Username : fixture-private-user
Authorization VLAN : 120
<AC>
`
	if recoveryRound == 1 {
		clients = "display wlan client verbose\nTotal number of clients: 0\n<AC>\n"
		sessions = "display dot1x connection\nTotal connections: 0\n<AC>\n"
	} else if recoveryRound >= 0 {
		sessions = strings.Replace(sessions, "VLAN : 120", "VLAN : 100", 1)
	}
	c := capture.Capture{Host: dev.Mgmt, Outputs: []capture.Output{
		{Command: h3c.CommandClients, RecordedAt: at, Raw: clients},
		{Command: h3c.CommandDot1X, RecordedAt: at, Raw: sessions},
	}}
	dims := []evidence.Dimension{wireless.DimensionClients, wireless.DimensionDot1X}
	if recoveryRound >= 0 {
		dims = append(dims, wireless.DimensionAccessPoints)
		raw := fmt.Sprintf(`display wlan ap all verbose
Total number of APs: 1
AP name: AP-Ticket
AP ID: 3
MAC address: 0200-5e10-0010
Serial ID: LAB-ONE
State: Run
Backup type: Master
System uptime: 2 hours %d minutes 0 seconds
Online time: 1 hours %d minutes 0 seconds
Echo requests: %d
Lost echo responses: %d
<AC>
`, recoveryRound, recoveryRound, 1000+10*recoveryRound, 10+recoveryRound)
		c.Outputs = append(c.Outputs, capture.Output{Command: h3c.CommandAccessPoints, RecordedAt: at, Raw: raw})
	}
	receipt := ops.Receipt(dev, h3c.New(h3c.Options{}), dims, c, cache.SourceCollected, nil)
	m := environment.Member{Device: dev, Capture: c, Receipt: receipt}
	key := receipt.DeviceKey()
	subjects := []string{"192.0.2.10", "02:00:5e:10:00:01"}
	if recoveryRound == 1 {
		subjects = nil
	}
	for _, subject := range subjects {
		m.Locations = append(m.Locations, environment.Location{DeviceKey: key, ObservationID: environment.ObservationID(id, key, 0), Subject: subject, Kind: "wireless_association", Location: ap, ObservedAt: at})
	}
	return environment.Publish(ctx, root, "lab", environment.Collection{ID: id, Module: "wireless", Started: at, Finished: at, Devices: []environment.Member{m}})
}
