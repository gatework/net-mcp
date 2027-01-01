// Command wireless publishes two synthetic AP sweeps into a fresh fixture lab.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/wireless"
	"github.com/gatework/wireless/vendors/h3c"
)

func main() {
	if len(os.Args) != 3 || os.Args[1] == "" {
		panic("usage: wireless FIXTURE_HOME INVENTORY")
	}
	ctx := context.Background()
	layout := bootstrap.Env{App: "wireless", Environ: map[string]string{"GATEWORK_HOME": os.Args[1]}}
	target := layout.DatabaseTarget("lab")
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		panic("expected a new lab database")
	}
	controllers, err := inventory.ReadFile(ctx, os.Args[2])
	if err != nil || controllers.Len() != 2 {
		panic("expected two synthetic ACs in lab inventory")
	}
	now := time.Now().UTC().Add(-time.Second)
	for i, name := range []string{"paired", "conflict"} {
		at := now.Add(time.Duration(i-1) * time.Second)
		run := environment.Collection{Module: "wireless", ID: name, Started: at, Finished: at}
		for j, d := range controllers.All() {
			role := "Master"
			if i == 0 && j == 1 {
				role = "Backup"
			}
			raw := fmt.Sprintf("AP name: AP-1F-01\nAP ID: 3\nState: Run\nSerial ID: LAB-1\nMAC address: 0200-5e20-0010\nBackup type: %s\n", role)
			c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{{Command: h3c.CommandAccessPoints, Raw: raw, RecordedAt: at}}}
			receipt := ops.Receipt(d, h3c.New(h3c.Options{}), []evidence.Dimension{wireless.DimensionAccessPoints}, c, cache.SourceCollected, nil)
			run.Devices = append(run.Devices, environment.Member{Device: d, Capture: c, Receipt: receipt})
		}
		if err := environment.Publish(ctx, target, "lab", run); err != nil {
			panic(err)
		}
	}
}
