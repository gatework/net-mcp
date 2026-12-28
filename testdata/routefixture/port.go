package main

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/environment"
)

const (
	portConfig = `hostname sw
!
interface GigabitEthernet1/0/1
 description PRIVATE_SENTINEL
 switchport mode access
 no shutdown
 authentication port-control auto
 dot1x pae authenticator
 mab
!
dot1x system-auth-control
ntp server 192.0.2.2
end
`
	portClock   = "Clock is synchronized, stratum 2, reference is 192.0.2.2\nclock offset is -0.125 msec, root delay is 0.3 msec\n"
	portAccess  = "Interface MAC Address Method Domain Status Session ID\nGi1/0/1 0200.0000.0001 dot1x DATA Authz Success 000000000000000000000001\n"
	portPackets = "  1 packets input, 50 bytes, 0 no buffer\n  9 packets output, 90 bytes, 0 underruns\n"
)

type portCommand struct {
	name, raw string
	dims      []evidence.Dimension
}

func uplinkCommands(uptime, errors string) []portCommand {
	return []portCommand{
		{"show interfaces", "GigabitEthernet1/0/1 is up, line protocol is up\n" + portPackets + "  " + errors + "\n", []evidence.Dimension{"interfaces", "counters"}},
		{"show version", "Cisco IOS Software, Version 15.2(4), RELEASE SOFTWARE\nsw uptime is " + uptime + "\n", []evidence.Dimension{"system"}},
		{"show cdp neighbors detail", "Device ID: PRIVATE_SENTINEL\nInterface: Gi1/0/1, Port ID (outgoing port): Gi1/0/2\n", []evidence.Dimension{"neighbors"}},
		{"show etherchannel summary", "Group  Port-channel  Protocol    Ports\n------+-------------+-----------+-----------------------------------------------\n81     Po81(SU)       LACP        Gi1/0/1(P)\n", []evidence.Dimension{"aggregates"}},
	}
}

// The uplink samples predate the single-port state. Each current read must
// pick the matching dimension, even with overlapping commands in the store.
func seedPort(ctx context.Context, root string) error {
	dev := device.Device{ID: "sw", Name: "sw", Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: "cisco_ios", Vendor: "ios"}
	key := cache.DeviceKey(dev, "")
	now := time.Now().UTC().Truncate(time.Second)
	for _, f := range []struct {
		module, id string
		at         time.Time
		commands   []portCommand
	}{
		{"swtele", "uplink-before", now.Add(-2 * time.Minute), uplinkCommands("2 hours", "4 input errors, 3 CRC, 0 frame, 0 overrun, 0 ignored")},
		{"swtele", "uplink-after", now.Add(-time.Minute), uplinkCommands("2 hours, 1 minute", "7 input errors, 5 CRC, 0 frame, 0 overrun, 0 ignored")},
		{"baseline", "port-config", now, []portCommand{{"running-config", portConfig, []evidence.Dimension{"configuration"}}}},
		{"swtele", "port-state", now, []portCommand{{"show interfaces", "GigabitEthernet1/0/1 is down, line protocol is down\n" + portPackets, []evidence.Dimension{"interfaces"}}}},
		{"swtele", "port-clock", now, []portCommand{{"show ntp status", portClock, []evidence.Dimension{"ntp"}}}},
		{"swtele", "port-access", now, []portCommand{{"show authentication sessions", portAccess, []evidence.Dimension{"access_sessions"}}}},
	} {
		m := environment.Member{
			Device: dev, Receipt: cache.Receipt{Device: dev, Stored: true, Source: cache.SourceCollected, Identity: cache.IdentityMatched},
			Capture: capture.Capture{Host: dev.Mgmt, DeviceKey: key},
		}
		for _, cmd := range f.commands {
			out := capture.Output{Command: cmd.name, Raw: cmd.raw, RecordedAt: f.at, CollectionID: f.id, Identity: cache.IdentityMatched}
			m.Capture.Outputs = append(m.Capture.Outputs, out)
			proof := cache.CommandReceipt{Command: cmd.name, Digest: out.Digest(), ObservedAt: f.at, Source: cache.SourceCollected, Identity: out.Identity, CollectionID: out.CollectionID}
			for _, dim := range cmd.dims {
				m.Receipt.Dimensions = append(m.Receipt.Dimensions, cache.SummarizeCommands(dim, []cache.CommandReceipt{proof}))
			}
		}
		c := environment.Collection{ID: f.id, Module: f.module, Started: f.at, Finished: f.at, Devices: []environment.Member{m}}
		if err := environment.Publish(ctx, root, "lab", c); err != nil {
			return err
		}
	}
	_, err := fmt.Println(key)
	return err
}
