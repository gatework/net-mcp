package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/swtele"
	"github.com/gatework/swtele/adapter/store"
)

// Two different batches distinguish a pinned read from a silent fallback to latest.
func routingLedger(ctx context.Context, root string) error {
	env := bootstrap.Env{App: "swtele", Environ: map[string]string{"GATEWORK_HOME": root}}
	p := env.Paths("lab")
	s, err := (store.CollectionLayout{Root: p.Collections(), Batches: p.Batches()}).Open(ctx, false)
	if err != nil {
		return err
	}
	var batches []string
	for i, crc := range []uint64{7, 33} {
		at := time.Date(2026, 1, 15, 10+i, 0, 0, 0, time.UTC)
		d := swtele.New(device.Device{ID: "LAB-EDGE", Name: "LAB-EDGE", Mgmt: netip.MustParseAddr("127.0.0.1"), Site: "campus"}, at)
		p := d.Interfaces.Ensure("Ethernet1/7")
		p.Kind, p.Admin, p.Oper = swtele.KindPhysical, swtele.StateUp, swtele.StateUp
		p.Counters.CRC = swtele.Some(crc)
		p.Optics = &swtele.Transceiver{Present: true, Lanes: []swtele.Lane{{Index: 1,
			RxPower: swtele.Reading{Value: swtele.Some(-12.5 + float64(i))}}}}
		for _, dim := range []evidence.Dimension{swtele.DimInterfaces, swtele.DimCounters, swtele.DimOptics} {
			d.Observe(dim, evidence.StatusComplete)
			d.Collect(dim, at)
		}
		m, err := s.Save(ctx, at, "routing", []*swtele.Device{d}, nil)
		if err != nil {
			return err
		}
		batches = append(batches, m.Batch)
	}
	return json.NewEncoder(os.Stdout).Encode(batches)
}
