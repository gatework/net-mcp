package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/snapshot"
)

// Only the synthetic command body and observation metadata come from the
// fixture. WriteExport binds the inventory identity and writes every receipt.
// No fixture may assert that a device identity was verified on a live session.
func exportRuntime(ctx context.Context, path, dir string) error {
	inv, err := inventory.ReadFile(ctx, path)
	if err != nil {
		return err
	}
	host, err := netip.ParseAddr(filepath.Base(dir))
	if err != nil {
		return fmt.Errorf("fixture address: %w", err)
	}
	d, ok := inv.ByAddr(host)
	if !ok {
		return fmt.Errorf("fixture requires one device at %s", host)
	}
	var rows []struct {
		capture.Output
		Body []byte `json:"body"`
	}
	dec := json.NewDecoder(os.Stdin)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rows); err != nil {
		return fmt.Errorf("fixture commands: %w", err)
	}
	c := capture.Capture{Host: host}
	for _, row := range rows {
		if row.Identity != "" || row.CollectionID != "" {
			return fmt.Errorf("unexpected live session metadata")
		}
		row.Raw = string(row.Body)
		c.Outputs = append(c.Outputs, row.Output)
	}
	return snapshot.WriteExport(ctx, dir, "lab", d, c)
}
