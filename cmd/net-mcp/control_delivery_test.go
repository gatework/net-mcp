package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gatework/net-mcp/internal/security"
)

func TestServiceTokenPublication(t *testing.T) {
	for _, scenario := range []string{"success", "lost reply", "concurrent creator"} {
		t.Run(scenario, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "nd-out-") //nolint:usetesting // Darwin unix socket paths are limited to 104 bytes.
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			path, socket := filepath.Join(dir, "out"), filepath.Join(dir, "sock")
			listener, err := net.Listen("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			done := make(chan struct{})
			const secret = "fixture-secret"
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				var req controlRequest
				if err = json.NewDecoder(conn).Decode(&req); err != nil || req.Output != "" {
					t.Error("invalid RPC")
					return
				}
				if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
					t.Error("destination was visible during issuance")
				}
				if scenario == "lost reply" {
					return
				}
				if scenario == "concurrent creator" {
					if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
						t.Error(err)
						return
					}
				}
				if err := json.NewEncoder(conn).Encode(controlReply{Secret: secret}); err != nil {
					t.Error(err)
				}
			}()
			err = receiveServiceToken(t.Context(), socket, controlRequest{Output: path, Action: "change.issue-token", ID: "change"})
			_ = listener.Close()
			<-done
			if (err == nil) != (scenario == "success") || err != nil && strings.Contains(err.Error(), secret) {
				t.Fatal("unexpected delivery status or leaked secret")
			}
			files, readErr := os.ReadDir(dir)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if scenario == "lost reply" {
				if len(files) != 0 {
					t.Fatal("left files after failed issue")
				}
				return
			}
			if len(files) != 1 || files[0].Name() != "out" {
				t.Fatal("unexpected staging files")
			}
			want := secret
			if scenario == "concurrent creator" {
				want = "existing"
			}
			got, readErr := os.ReadFile(path)
			if readErr != nil || string(got) != want {
				t.Fatal("corrupted token or replaced file")
			}
		})
	}
}

func TestAuditServiceTokenDisconnect(t *testing.T) {
	store, err := security.Open(t.Context(), filepath.Join(t.TempDir(), "db.sqlite"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	s := controlServer{store: store}
	ctx, cancel := context.WithCancel(security.WithRequestID(t.Context(), "request"))
	cancel()
	reader, w := io.Pipe()
	_ = reader.Close()
	defer w.Close()
	req := controlRequest{ID: "change", Action: "change.issue-token", Output: "private-file"}
	s.writeReply(ctx, w, "123", req, controlReply{Secret: "private-token"})
	events, err := store.Events(t.Context(), security.Filter{ChangeID: req.ID})
	if err != nil || len(events) != 1 || events[0].RequestID != "request" || events[0].Decision != "delivery_failed" || events[0].Actor != "uid-123" {
		t.Fatal("missing failed delivery event")
	}
	raw, err := json.Marshal(events)
	if err != nil || strings.Contains(string(raw), "private-") {
		t.Fatal("unsafe audit data")
	}
}
