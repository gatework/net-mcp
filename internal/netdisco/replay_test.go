package netdisco_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/net-mcp/internal/netdisco"
	"github.com/gatework/net-mcp/internal/netdiscochange"
)

func TestTenantDeleteRequiresCompleteRejection(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		rejection, probe, deletes, probes int
		want                              netdiscochange.Status
	}{
		{"oversize 401", 4097, 0, 1, 0, netdiscochange.StatusFailed},
		{"oversize probe 404", 4096, 4097, 1, 1, netdiscochange.StatusFailed},
		{"complete rejection and probe", 4096, 4096, 2, 1, netdiscochange.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var deletes, probes atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch {
				case req.Method == http.MethodDelete:
					if deletes.Add(1) == 1 {
						w.WriteHeader(http.StatusUnauthorized)
						_, _ = io.WriteString(w, strings.Repeat("x", tc.rejection))
						return
					}
					_, _ = io.WriteString(w, `{"deleted":1}`)
				case strings.HasSuffix(req.URL.Path, "/device/192.0.2.10"):
					_, _ = io.WriteString(w, `{"ip":"192.0.2.10"}`)
				default:
					probes.Add(1)
					w.WriteHeader(http.StatusNotFound)
					_, _ = io.WriteString(w, strings.Repeat("x", tc.probe))
				}
			}))
			defer srv.Close()
			cfg := fmt.Sprintf("environment: lab\nurl: %s\nread_token: fixture-reader\ntenant: blue\nmanagement:\n  queue: {username: writer, token: fixture-writer}\n", srv.URL)
			s, err := netdisco.NewManaged([]byte(cfg), "lab", "inventory", false)
			if err != nil {
				t.Fatal(err)
			}
			const review = `{"version":1,"input":{"action":"macsuck"},"operation":"queue_delete","writer":"writer","device_ip":"192.0.2.10"}`
			out, err := s.ExecuteManagement(t.Context(), review, func(string) error { return nil }, nil)
			if err != nil || out.Status != tc.want || int(deletes.Load()) != tc.deletes || int(probes.Load()) != tc.probes {
				t.Fatalf("status=%s err=%v deletes=%d probes=%d", out.Status, err, deletes.Load(), probes.Load())
			}
		})
	}
}
