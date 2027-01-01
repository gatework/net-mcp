package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const resolutionOK = `{"operation":"wireless.collection.resolve","status":"ok","result":{"scope":{"operation":"client.associations","environment":"lab","device_key":"ac1","devices":1,"authorized_only":true},"total":1,"rows":[{"collection_id":"first","devices":1,"complete_devices":1,"recommended":true}]}}`

func TestWirelessReadDispatch(t *testing.T) {
	idx := dutySuiteIndex()
	for _, tc := range []struct {
		name, change, with, resolution string
		lookups, reads                 int
	}{
		{"first", "", "", resolutionOK, 1, 1},
		{"explicit", `,"collection_id":"another"`, "", resolutionOK, 0, 0},
		{"cursor", `,"offset":1`, "", resolutionOK, 0, 0},
		{"unsupported", `,"other":true`, "", resolutionOK, 0, 0},
		{"scope changed", "", "", strings.Replace(resolutionOK, "ac1", "ac2", 1), 1, 0},
		{"operation changed", "", "", strings.Replace(resolutionOK, "client.associations", "ap.list", 1), 1, 0},
		{"environment changed", "", "", strings.Replace(resolutionOK, "lab", "other", 1), 1, 0},
		{"incomplete", "", "", strings.Replace(resolutionOK, "\"recommended\":true", "\"recommended\":false", 1), 1, 0},
		{"several", "", "", strings.Replace(resolutionOK, "\"total\":1", "\"total\":2", 1), 1, 0},
		{"partial", "", "", strings.Replace(resolutionOK, "\"ok\"", "\"partial\"", 1), 1, 0},
		{"private", "", "", `{"status":"denied"}`, 1, 0},
		{"no reader", "", "absent", resolutionOK, 0, 0},
		{"missing target", "", "empty", resolutionOK, 0, 0},
		{"pinned", `,"collection_id":"first"`, "pin", resolutionOK, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lookups, reads int
			op := idx.byID["wireless.client.associations"]
			resolver := idx.byID["wireless.collection.resolve"]
			resolver.call = func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				lookups++
				var got map[string]any
				if json.Unmarshal(req.Params.Arguments, &got) != nil || got["environment"] != "lab" || got["device_key"] != "ac1" || got["operation"] != "client.associations" || got["target"] != nil {
					t.Error("invalid lookup scope")
				}
				return response([]byte(tc.resolution), tc.name == "private"), nil
			}
			op.call = func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				reads++
				var got map[string]any
				if json.Unmarshal(req.Params.Arguments, &got) != nil || got["collection_id"] != "first" || got["environment"] != "lab" || got["device_key"] != "ac1" || got["target"] != "192.0.2.10" || len(got) != 4 {
					t.Error("changed scope or target")
				}
				return response([]byte(`{"operation":"wireless.client.associations","status":"ok"}`), false), nil
			}
			entries := []catalogEntry{op}
			if tc.with != "absent" {
				entries = append(entries, resolver)
			}
			visible := newOperationIndex(entries)
			hit := visible.search("无线用户掉线", 1)
			data, err := json.Marshal(hit)
			if err != nil || len(hit.Matches) != 1 || strings.Contains(string(data), `"resolve_collection":true`) != (tc.with != "absent") {
				t.Error("resolution hint must match the authorized readers")
			}
			args := `{"operation":"wireless.client.associations","resolve_collection":true,"arguments":{"environment":"lab","device_key":"ac1","target":"192.0.2.10"` + tc.change + `}}`
			if tc.with == "pin" {
				args = strings.Replace(args, `"resolve_collection":true,`, "", 1)
			}
			if tc.with == "empty" {
				args = strings.Replace(args, `,"target":"192.0.2.10"`, "", 1)
			}
			call := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: readTool, Arguments: json.RawMessage(args)}}
			got, err := visible.dispatch(readTool, nil)(t.Context(), call)
			if err != nil || got == nil || lookups != tc.lookups || reads != tc.reads || tc.reads == 1 && got.IsError {
				t.Fatalf("lookup=%d, read=%d, err=%v", lookups, reads, err)
			}
		})
	}
}

func TestFirstPageRejectsInvalidFilters(t *testing.T) {
	idx := dutySuiteIndex()
	for _, tc := range []struct {
		id   string
		args map[string]any
	}{
		{"wireless.client.associations", map[string]any{"target": "not-an-ip"}},
		{"wireless.auth.sessions", map[string]any{"target": "192.0.2.10"}},
		{"wireless.ap.list", map[string]any{"ap_ip": "0.0.0.0"}},
	} {
		entry, ok := idx.byID[tc.id]
		if !ok || validFirstPage(entry, tc.args) {
			t.Errorf("invalid filter for %s should fail before resolving a collection", tc.id)
		}
	}
}
