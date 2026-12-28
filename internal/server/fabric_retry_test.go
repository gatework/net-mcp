package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	fabric "github.com/gatework/fabric/operator"
	"github.com/gatework/fabric/vendors/nxos"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	opfailure "github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/environment"
)

// Keep the original scope in the same transaction as the source member,
// just as the provider does. No live device or user environment is involved.
func fabricBatch(ctx context.Context, path, id string, d device.Device, interrupted bool) error {
	db, err := environment.OpenWriter(ctx, path, "lab")
	if err != nil {
		return err
	}
	at := time.Now().UTC()
	c := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{
		{Command: nxos.RunningConfig, Raw: "hostname leaf\ninterface mgmt0\n  ip address 192.0.2.11/24\n", RecordedAt: at, CollectionID: "config", Identity: cache.IdentityMatched},
	}}
	var cause error
	var member environment.Member
	if interrupted {
		c.Outputs = append(c.Outputs, capture.Output{Command: nxos.RawCaptures()[1], Failure: opfailure.CodeTimeout, RecordedAt: at, CollectionID: "extra", Identity: cache.IdentityMatched})
		cause = opfailure.New(opfailure.CodeTimeout, "read")
		member.Index = func(ctx context.Context, tx *sql.Tx, id string) error {
			if _, err := tx.ExecContext(ctx, "CREATE TABLE fabric_collection_scope(collection_id TEXT PRIMARY KEY REFERENCES collections ON DELETE CASCADE, plan BLOB, digest TEXT, parent TEXT DEFAULT '', job TEXT DEFAULT '', claimed TEXT DEFAULT '') WITHOUT ROWID"); err != nil {
				return err
			}
			if err := environment.RegisterPrivateIndexes(ctx, tx, "fabric_collection_scope"); err != nil {
				return err
			}
			const data = `{"Dimensions":["configuration","vpc"],"Optional":false,"Workers":1}`
			digest := evidence.NewHasher("fabric/collection-scope/v1").String("collection", id).String("plan", data).String("parent", "").String("job", "").Sum()
			_, err := tx.ExecContext(ctx, "INSERT INTO fabric_collection_scope(collection_id,plan,digest) VALUES(?,?,?)", id, []byte(data), string(digest))
			return err
		}
	}
	var commands []string
	for _, o := range c.Outputs {
		commands = append(commands, o.Command)
	}
	member.Device, member.Capture = d, c
	member.Receipt = ops.Receipt(d, ops.CommandSet{"commands": commands}, []evidence.Dimension{"commands"}, c, cache.SourceCollected, cause)
	batch := environment.Collection{ID: id, Module: "fabric", Started: at, Finished: at, Devices: []environment.Member{member}}
	return errors.Join(db.Save(ctx, batch), db.Close())
}

func dialManagedFabric(t *testing.T, m *Managed, id Identity, protocol string) *mcp.ClientSession {
	t.Helper()
	u := NewUnified(map[string]*Managed{"/mcp/fabric": m})
	s, err := u.View(t.Context(), id)
	if err != nil || s == nil {
		t.Fatalf("empty directory %v", err)
	}
	s.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			return next(WithIdentity(ctx, id), method, req)
		}
	})
	var transport mcp.Transport
	switch protocol {
	case "http":
		httpServer := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, &mcp.StreamableHTTPOptions{Stateless: true}))
		t.Cleanup(httpServer.Close)
		transport = &mcp.StreamableClientTransport{Endpoint: httpServer.URL}
	case "stdio":
		stdin, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		reader, stdout, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		session, err := s.Connect(t.Context(), &mcp.IOTransport{Reader: stdin, Writer: stdout}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = session.Close() })
		transport = &mcp.IOTransport{Reader: reader, Writer: writer}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "test"}, nil)
	session, err := client.Connect(t.Context(), transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func TestFabricCollectionRetry(t *testing.T) {
	for _, protocol := range []string{"http", "stdio"} {
		t.Run(protocol, func(t *testing.T) {
			type obj = map[string]any
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("GATEWORK_HOME", "")
			t.Setenv("GATEWORK_CONFIG_HOME", filepath.Join(home, "conf"))
			t.Setenv("GATEWORK_DATA_HOME", filepath.Join(home, "data"))
			t.Setenv("GATEWORK_ENVIRONMENT", "")
			t.Setenv("FABRIC_CONFIG", "")
			conf := filepath.Join(home, "conf", "environments")
			if err := os.MkdirAll(conf, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(conf, "lab.yml"), []byte("inventory: devices.yml\n"), 0600); err != nil {
				t.Fatal(err)
			}
			d := device.Device{ID: "leaf", Name: "leaf", Platform: nxos.Platform, Mgmt: netip.MustParseAddr("192.0.2.11")}
			var calls atomic.Int32
			var path string
			var operations []operator.Operation
			for _, op := range fabric.OperationsForEnvironment("lab", t.TempDir()) {
				switch op.ID {
				case "fabric.collect.preview":
					// Exercise the actual CLI preview and bound environment.
				case "fabric.collect":
					op.OutputSchema = operator.ResultSchema()
					op.Invoke = func(ctx context.Context, input obj) (obj, error) {
						if operator.LimitParallel(ctx, 8, 8) != 1 || !slices.Equal(input["dimension"].([]string), []string{"configuration", "vpc"}) {
							t.Error("original limits or dimensions changed")
						}
						if err := collection.ValidateTargets(ctx, []device.Device{d}); err != nil {
							return nil, err
						}
						calls.Add(1)
						if err := fabricBatch(ctx, path, "child", d, false); err != nil {
							t.Error(err)
							return nil, err
						}
						evidence.Published(ctx, "fabric", "collection_id", "child")
						return obj{"schema": "fabric.collect.v1", "status": "ok", "result": nil, "evidence": []any{}, "issues": []any{}, "next_actions": []any{}}, nil
					}
				default:
					continue
				}
				operations = append(operations, op)
			}
			m, id := collectionServiceFor(t, "fabric", operations)
			if err := m.BindCollectionStore(filepath.Dir(m.inventory)); err != nil {
				t.Fatal(err)
			}
			path = m.bulk.database
			m.inventory = filepath.Join(conf, "devices.yml")
			inventory := "devices:\n  - {id: leaf, name: leaf, mgmt: 192.0.2.11, platform: " + nxos.Platform + "}\n"
			if err := os.WriteFile(m.inventory, []byte(inventory), 0600); err != nil {
				t.Fatal(err)
			}
			if err := fabricBatch(t.Context(), path, "source", d, true); err != nil {
				t.Fatal(err)
			}
			if _, _, err := fabric.RetryCollectionTargets(t.Context(), path, "lab", "source"); err != nil {
				t.Fatal(err)
			}
			session := dialManagedFabric(t, m, id, protocol)
			names := map[string]bool{}
			for tool, err := range session.Tools(t.Context(), nil) {
				if err != nil {
					t.Fatal(err)
				}
				names[tool.Name] = true
			}
			for _, action := range []string{"plan", "submit", "status", "cancel"} {
				if !names["fabric_collection_"+action] {
					t.Fatalf("missing direct action %s: %v", action, names)
				}
				op, ok := m.registry.Lookup("fabric.collection." + action)
				if !ok {
					t.Fatal(action)
				}
				for _, grant := range []string{"collect", "collect_bulk"} {
					limited := id
					limited.Token.Limits.Permissions = []string{grant}
					if m.visible(limited, op) {
						t.Fatalf("%s alone exposed %s", grant, action)
					}
				}
			}
			call := func(action string, args obj, allow bool) obj {
				t.Helper()
				res, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "fabric_collection_" + action, Arguments: args})
				if !allow {
					if err == nil && !res.IsError {
						t.Fatalf("accepted %s %v", action, args)
					}
					return nil
				}
				if err != nil || res.IsError {
					t.Fatalf("%s: %v %+v", action, err, res)
				}
				b, _ := json.Marshal(res.StructuredContent)
				if strings.Contains(string(b), d.Mgmt.String()) || strings.Contains(string(b), "leaf") {
					t.Fatal("identity leak")
				}
				return res.StructuredContent.(obj)["result"].(obj)
			}
			for name, val := range (obj{"select": []string{"ip=192.0.2.11"}, "exclude": []string{"id=leaf"}, "all": true, "dimension": []string{"vpc"}, "parallel": 5}) {
				call("plan", obj{"retry_collection_id": "source", name: val}, false)
			}
			source := obj{"retry_collection_id": "source"}
			regular := call("plan", obj{"all": true}, true)
			if regular["retry_collection_id"] != nil || regular["parallel_limit"] != nil {
				t.Fatalf("ordinary plan got retry fields %v", regular)
			}
			call("cancel", obj{"job_id": regular["job_id"]}, true)
			stale := call("plan", source, true)
			drift := strings.Replace(inventory, "name: leaf", "name: replacement", 1)
			if err := os.WriteFile(m.inventory, []byte(drift), 0600); err != nil {
				t.Fatal(err)
			}
			call("plan", source, false)
			call("submit", obj{"job_id": stale["job_id"], "digest": stale["digest"]}, true)
			m.bulk.wg.Wait()
			if r := call("status", obj{"job_id": stale["job_id"]}, true); r["state"] != "failed" || calls.Load() != 0 {
				t.Fatalf("dispatch on changed inventory %v", r)
			}
			if err := os.WriteFile(m.inventory, []byte(inventory), 0600); err != nil {
				t.Fatal(err)
			}
			plan := call("plan", source, true)
			if plan["parallel_limit"] != float64(1) || plan["retry_collection_id"] != "source" || calls.Load() != 0 {
				t.Fatal(plan)
			}
			if r := call("cancel", obj{"job_id": plan["job_id"]}, true); r["state"] != "cancelled" {
				t.Fatal(r)
			}
			plan = call("plan", source, true)
			job := obj{"job_id": plan["job_id"]}
			call("submit", obj{"job_id": plan["job_id"], "digest": "wrong"}, false)
			submit := obj{"job_id": plan["job_id"], "digest": plan["digest"]}
			call("submit", submit, true)
			m.bulk.wg.Wait()
			if r := call("status", job, true); r["state"] != "completed" || r["completed_targets"] != float64(1) || r["retry_collection_id"] != "source" {
				t.Fatalf("status %v, calls %d", r, calls.Load())
			}
			call("submit", submit, true)
			call("plan", source, false)
			if calls.Load() != 1 {
				t.Fatal("not exactly one dispatch")
			}
			if err := m.store.Revoke(t.Context(), "admin", id.Token.ID); err != nil {
				t.Fatal(err)
			}
			call("status", job, false)
		})
	}
}
