package netdisco_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"

	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/operator"
)

func TestRelationRejectsWrongParentAfterLimit(t *testing.T) {
	t.Parallel()
	r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
		const (
			port     = `{"ip":"192.0.2.10","port":"Gi1"}`
			other    = `{"ip":"192.0.2.11","port":"private"}`
			sighting = `{"switch":"192.0.2.10","port":"Gi1","mac":"02:00:00:00:00:01"}`
			hidden   = `{"switch":"192.0.2.11","port":"Gi1","mac":"private"}`
		)
		switch strings.TrimPrefix(req.URL.Path, "/api/v1/object/device/192.0.2.10/") {
		case "port/Gi1":
			_, _ = io.WriteString(w, port)
		case "ports", "port/Gi1/port_vlans":
			_, _ = io.WriteString(w, "["+port+","+port+","+other+"]")
		case "nodes", "port/Gi1/nodes", "port/Gi1/active_nodes_with_age":
			_, _ = io.WriteString(w, "["+sighting+","+sighting+","+hidden+"]")
		default:
			t.Errorf("unexpected request: %s", req.URL.Path)
		}
	})
	for _, name := range []string{"device.ports", "device.nodes", "port.node_history", "port.get", "port.nodes"} {
		in := args{"device": "192.0.2.10", "limit": 1}
		if strings.HasPrefix(name, "port.") {
			in["port"] = "Gi1"
		}
		doc, err := r.Call(ctx, "netdisco."+name, in, operator.Grants{"collect": true})
		if !errors.Is(err, operator.ErrResult) || doc != nil {
			t.Errorf("%s: returned a partial result for a mismatched parent: %v, %v", name, doc, err)
		}
	}
}

func TestIssueDrillDown(t *testing.T) {
	t.Parallel()
	r, _ := registry(t, func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.WriteString(w, `[{"left_ip":"192.0.2.10","left_port":"p1","right_ip":"192.0.2.11","right_port":"p2"}]`)
	})
	ctx := operator.Operation{}.WithDeviceAuthorization(t.Context(), func(string, device.Device) bool { return true })
	for _, kind := range []string{"duplex_mismatch", "vlan_mismatch"} {
		for _, target := range []string{"", "192.0.2.10", "192.0.2.11"} {
			in := args{"kind": kind}
			if target != "" {
				in["device"] = target
			}
			want := args{"device": "192.0.2.10", "port": "p1"}
			if target == "192.0.2.11" {
				want = args{"device": target, "port": "p2"}
			}
			doc := call(ctx, t, r, "port.issues", in)
			var got struct {
				Actions []struct {
					Arguments args `json:"arguments"`
				} `json:"next_actions"`
				Result struct {
					Rows []args `json:"results"`
				} `json:"result"`
			}
			if err := json.Unmarshal([]byte(doc), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Result.Rows) != 1 || got.Result.Rows[0]["device"] != "192.0.2.10" || len(got.Actions) != 1 || got.Actions[0].Arguments["device"] != want["device"] || got.Actions[0].Arguments["port"] != want["port"] {
				t.Errorf("target %q: %s", target, doc)
			}
		}
	}
}

func TestIncompleteNotFound(t *testing.T) {
	t.Parallel()
	r, ctx := registry(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "32")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "short")
	})
	doc, err := r.Call(ctx, "netdisco.device.get", args{"device": "192.0.2.10"}, operator.Grants{"collect": true})
	if !errors.Is(err, io.ErrUnexpectedEOF) || doc != nil {
		t.Fatalf("incomplete 404: %v, %v", doc, err)
	}
}

func TestCanceledNotFound(t *testing.T) {
	t.Parallel()
	r, ctx := registry(t, func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Length", "32")
		w.WriteHeader(http.StatusNotFound)
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
		}
		<-req.Context().Done()
	})
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The server has sent a 404 but the body is still pending.
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotFirstResponseByte: cancel})
	doc, err := r.Call(ctx, "netdisco.device.get", args{"device": "192.0.2.10"}, operator.Grants{"collect": true})
	if !errors.Is(err, context.Canceled) || doc != nil {
		t.Fatalf("canceled 404: %v, %v", doc, err)
	}
}

func TestModuleProjection(t *testing.T) {
	t.Parallel()
	r, ctx := registry(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `[{"ip":"192.0.2.10","name":"module","serial":"private","hw_ver":"1.2"}]`)
	})
	doc := call(ctx, t, r, "device.modules", args{"device": "192.0.2.10"})
	op, _ := r.Lookup("netdisco.device.modules")
	schema, err := json.Marshal(op.OutputSchema)
	if err != nil || strings.Contains(string(schema), `"serial"`) || strings.Contains(doc, `"serial"`) || strings.Contains(doc, "private") || !strings.Contains(doc, `"hw_ver":"1.2"`) {
		t.Fatalf("unexpected module projection: %s %v", doc, err)
	}
}
