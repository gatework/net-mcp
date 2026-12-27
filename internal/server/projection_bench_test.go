package server_test

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/net-mcp/internal/security"
	"github.com/gatework/net-mcp/internal/server"
	"github.com/gatework/netops-cli/suite"
	"github.com/gatework/netops/v2/operator"
)

func BenchmarkManagedViewHit(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "policy.yml")
	if err := os.WriteFile(path, []byte("environment: lab\nactors: {reader: [{role: viewer, modules: [netops, fabric]}]}\n"), 0600); err != nil {
		b.Fatal(err)
	}
	policy, err := security.LoadPolicy(path)
	if err != nil {
		b.Fatal(err)
	}
	store, err := security.Open(b.Context(), filepath.Join(dir, "state.sqlite"), "lab")
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()
	who := server.Identity{Policy: policy, Token: security.Token{Environment: "lab", Actor: "reader", ExpiresAt: time.Now().Add(time.Hour)}}
	for _, tc := range []struct {
		name string
		ops  func(string, string) []operator.Operation
	}{
		{"netops", suite.ForEnvironment}, {"fabric", fabric.OperationsForEnvironment},
	} {
		m, err := server.NewManaged(tc.name, "fixture", "", path, tc.ops("lab", ""), map[string]bool{"read": true, "online_read": true}, store, slog.New(slog.DiscardHandler), server.NewLimits())
		if err != nil {
			b.Fatal(err)
		}
		if v, err := m.View(b.Context(), who); err != nil || v == nil {
			b.Fatalf("empty %s catalog", tc.name)
		}
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := m.View(b.Context(), who); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
