package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestObservationStdio(t *testing.T) {
	if name := os.Getenv("GATEWORK_TEST_OBSERVE_CHILD"); name != "" {
		if err := run(context.Background(), []string{"--catalog", name, "--config", "net-mcp.yml"}, os.Stdout); err != nil {
			t.Fatal(err)
		}
		os.Exit(0)
	}
	home := t.TempDir()
	inv := ndFile(t, filepath.Join(home, "devices.yml"), ndInventory)
	base := "environment: lab\nurl: https://example.invalid\nread_token: test-readonly\ninventory: " + inv + "\nscope: ['site=west']\n"
	ndFile(t, filepath.Join(home, "nd.yml"), base)
	ndFile(t, filepath.Join(home, "z.yml"), base+"version: '7.4'\n")
	ndFile(t, filepath.Join(home, "bindings.yml"), observeBindings)
	ndFile(t, filepath.Join(home, "net-mcp.yml"), "version: 1\nnetdisco: nd.yml\nzabbix: z.yml\nbindings: bindings.yml\n")
	for _, name := range []string{"zabbix", "assurance", "netdisco"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), transportTestTimeout)
			defer cancel()
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			child := exec.CommandContext(ctx, exe, "-test.run=^TestObservationStdio$")
			child.Dir = home
			child.Env = []string{"GATEWORK_TEST_OBSERVE_CHILD=" + name, "HOME=" + home, "GATEWORK_DATA_HOME=" + filepath.Join(home, "data")}
			client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
			session, err := client.Connect(ctx, &mcp.CommandTransport{Command: child}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			names := sessionNames(t, session)
			if !slices.Contains(names, name+"_collections") || slices.Contains(names, name+"_refresh") || slices.Contains(names, "netdisco_change_prepare") {
				t.Fatal(names)
			}
			doc := ndCall(t, session, name+"_collections", ndArgs{}, "ok")
			if doc["operation"] != name+".collections" || doc["result_version"] != float64(1) {
				t.Fatal(doc)
			}
		})
	}
}
