package netdisco_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gatework/net-mcp/internal/netdisco"
)

func TestDiscoveryPreflight(t *testing.T) {
	const queued = `[{"device":"192.0.2.10","action":"discover","job":1,"status":"queued"}]`
	for _, tc := range []struct {
		name       string
		history    string
		checkOlder bool
	}{
		{"already queued", queued, false},
		{"wrong target", strings.ReplaceAll(queued, "192.0.2.10", "192.0.2.11"), false},
		{"unknown state", strings.ReplaceAll(queued, "queued", "other"), false},
		{"busy history", "", true},
		{"journal unavailable", "[]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var older atomic.Bool
			s := discoveryFixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Error("submitted despite failed preflight")
					return
				}
				if r.URL.Query().Get("status") == "queued" && r.URL.Query().Get("limit") == "1" {
					older.Store(true)
					_, _ = io.WriteString(w, queued)
					return
				}
				if tc.history != "" {
					_, _ = io.WriteString(w, tc.history)
					return
				}
				var rows []string
				for i := range 100 {
					rows = append(rows, fmt.Sprintf(`{"device":"192.0.2.10","action":"discover","job":%d,"status":"done"}`, 101-i))
				}
				_, _ = io.WriteString(w, "["+strings.Join(rows, ",")+"]")
			})
			var recorded bool
			receipt, status, err := s.Submit(t.Context(), netip.MustParseAddr("192.0.2.10"), func(string) error {
				recorded = true
				return errors.New("journal unavailable")
			})
			if err == nil || receipt != "" || status != "failed" || older.Load() != tc.checkOlder || recorded != (tc.history == "[]") {
				t.Fatalf("got %s, err %v, checked older %v, recorded %v", status, err, older.Load(), recorded)
			}
		})
	}
}

func discoveryFixture(t *testing.T, h http.HandlerFunc) *netdisco.Service {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/t/lab/api/v1/object/device/192.0.2.10":
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-reader" {
				t.Error("unexpected device request")
			}
			_, _ = io.WriteString(w, `{"ip":"192.0.2.10"}`)
		case "/t/lab/api/v1/queue/jobs":
			if r.Header.Get("Authorization") != "Bearer fixture-writer" {
				t.Error("unexpected queue account")
			}
			h(w, r)
		default:
			t.Errorf("wrong tenant path: %s", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	body := strings.ReplaceAll(config, "https://netdisco.invalid", srv.URL) + `tenant: lab
discovery:
  username: fixture
  token: fixture-writer
  single_device_verified: true
  tenant_body_verified: true
`
	s, err := netdisco.NewManaged([]byte(body), "lab", "/devices.yml", true)
	if err != nil || !s.Ready() {
		t.Fatalf("test installation unavailable: %v", err)
	}
	return s
}

func TestLostTenantReceipt(t *testing.T) {
	var posts atomic.Int32
	var recorded atomic.Bool
	s := discoveryFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, "[]")
			return
		}
		if !recorded.Load() {
			t.Error("missing durable intent")
		}
		posts.Add(1)
		_, _ = io.WriteString(w, `{"success":`)
	})
	receipt, status, err := s.Submit(t.Context(), netip.MustParseAddr("192.0.2.10"), func(string) error {
		recorded.Store(true)
		return nil
	})
	if err != nil || status != "unconfirmed" || receipt == "" || posts.Load() != 1 {
		t.Fatalf("status %s, err %v, submissions %d", status, err, posts.Load())
	}
}
