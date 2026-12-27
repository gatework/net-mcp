package netdisco

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/gatework/go-netdisco"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
)

func TestEndpointStatus(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	fresh, stale := now.Add(-time.Hour).Format(time.RFC3339Nano), now.Add(-time.Hour-time.Second).Format(time.RFC3339Nano)
	for _, tc := range []struct {
		name, want string
		change     func(*Endpoint)
	}{
		{"current", "confirmed", func(*Endpoint) {}},
		{"local timestamp", "unknown", func(e *Endpoint) { e.TimeLast = new("2026-11-07 02:03:04.123") }},
		{"missing", "unknown", func(e *Endpoint) { e.Binding.Active = nil }},
		{"future", "unknown", func(e *Endpoint) { e.TimeLast = new(now.Add(time.Hour).Format(time.RFC3339)) }},
		{"binding old", "stale", func(e *Endpoint) { e.Binding.TimeLast = &stale }},
		{"switch old", "stale", func(e *Endpoint) { e.TimeLast = &stale }},
		{"uplink", "candidate", func(e *Endpoint) { e.Uplink = new(true) }},
		{"unknown uplink", "candidate", func(e *Endpoint) { e.Uplink = nil }},
	} {
		e := Endpoint{Active: new(true), Uplink: new(false), TimeLast: &fresh, Binding: &Binding{Active: new(true), TimeLast: &fresh}}
		tc.change(&e)
		if got := e.status(now); got != tc.want {
			t.Errorf("%s: %s", tc.name, got)
		}
	}
}

func TestResolveEndpointBindingEvidence(t *testing.T) {
	t.Parallel()
	stamp := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	for _, tc := range []struct{ name, extra, want string }{
		{"unique", "", "confirmed"},
		{"multiple VRFs", `,{"ip":"198.51.100.1","mac":"02:00:00:00:00:01","vrf":"blue","active":true}`, "ambiguous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Query().Get("q") {
				case "198.51.100.1":
					_, _ = fmt.Fprintf(w, `{"macs":[{"ip":"198.51.100.1","mac":"02:00:00:00:00:01","active":true,"time_last":%q,"vrf":""}%s]}`, stamp, tc.extra)
				case "02:00:00:00:00:01":
					_, _ = fmt.Fprintf(w, `{"sightings":[{"mac":"02:00:00:00:00:01","switch":"192.0.2.10","port":"Gi1","vlan":"100","active":true,"port_is_uplink":false,"time_last":%q}]}`, stamp)
				default:
					t.Error("wrong query")
				}
			}))
			defer up.Close()
			s, err := NewManaged([]byte("environment: lab\nurl: "+up.URL+"\nread_token: fixture-reader\n"), "lab", "", false)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = s.ResolveEndpoint(t.Context(), "198.51.100.1", ""); !errors.Is(err, operator.ErrDenied) {
				t.Fatal(err)
			}
			ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(_ string, _ device.Device) bool { return true })
			rows, truncated, err := s.ResolveEndpoint(ctx, "198.51.100.1", "")
			if err != nil || truncated || len(rows) != 1 || rows[0].Status != tc.want {
				t.Fatalf("unexpected location %+v %v %v", rows, truncated, err)
			}
			if tc.extra == "" && (rows[0].Binding == nil || field(rows[0].Binding.TimeLast) != stamp) {
				t.Fatalf("missing binding %+v", rows)
			}
		})
	}
}

func TestQueryFailureAndOutputLimit(t *testing.T) {
	t.Parallel()
	resource := &sdk.HTTPError{Method: "GET", Path: "/api/v1/object/device", StatusCode: 404}
	for _, err := range []error{fmt.Errorf("transport: %w", resource), &sdk.HTTPError{Method: "POST", Path: "/login", StatusCode: 404}, &sdk.HTTPError{Method: "GET", Path: "/login", StatusCode: 404}} {
		if doc, got := queryFailure("query", err); doc != nil || !errors.Is(got, err) {
			t.Fatal("misclassified non-resource 404", doc, got)
		}
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ip":"192.0.2.10","name":"`+strings.Repeat("x", maxResult)+`"}`)
	}))
	defer up.Close()
	s, err := NewManaged([]byte("environment: lab\nurl: "+up.URL+"\nread_token: fixture-reader\n"), "lab", "", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(_ string, _ device.Device) bool { return true })
	op := s.read("device.get", "", nil, nil, s.device)
	if doc, err := op.Invoke(ctx, object{"device": "192.0.2.10"}); doc != nil || failure.Primary(err) != failure.CodeLimit {
		t.Fatalf("unexpected output limit %v", err)
	}
}
